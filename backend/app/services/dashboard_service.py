"""Read-only security metrics and bounded, database-derived alert summaries."""
from datetime import datetime, timedelta, timezone

from sqlalchemy import case, func, literal, select, union_all

from backend.app.models.audit import AuditLog
from backend.app.models.document import Document, DocumentVersion, VersionState
from backend.app.models.enums import KeyStatus
from backend.app.models.key import PublicKey
from backend.app.models.verification import VerificationEvent
from backend.app.models.certificate import Certificate, CertificateAuthority, IdentityReview
from backend.app.models.signature import Signature
from backend.app.models.workflow import SignatureAttestation, SigningWorkflow, WorkflowParticipant
from backend.app.crypto.jcs import parse_strict_json
from backend.app.schemas.verify import VerificationSummaryStatus
from backend.app.services.audit_service import DETAIL_FIELDS, begin_read_snapshot, sanitize_details


ALERT_WINDOW_MINUTES = 15
VERIFICATION_FAILURE_THRESHOLD = 3
ALERT_LIMIT = 20
UNSUCCESSFUL_STATUSES = tuple(
    status.value for status in VerificationSummaryStatus if status != VerificationSummaryStatus.VERIFIED
)


def security_alerts(db, now):
    cutoff = now - timedelta(minutes=ALERT_WINDOW_MINUTES)
    principal = case(
        (AuditLog.actor_id.is_not(None), literal("user:") + AuditLog.actor_id),
        else_=literal("ip:") + AuditLog.client_ip,
    )
    identified = (AuditLog.actor_id.is_not(None) | AuditLog.client_ip.is_not(None))
    # A corrupted details column must remain inspectable through the admin UI.
    summary = case(
        ((AuditLog.action == 'CERTIFICATE_VERIFY') & (AuditLog.status == 'FAILURE'), literal('UNVERIFIABLE')),
        ((AuditLog.action == 'CERTIFICATE_VERIFY') & (AuditLog.status == 'SUCCESS'), literal('VERIFIED')),
        (func.json_valid(AuditLog.details_json) == 1, func.json_extract(AuditLog.details_json, "$.summary_status")),
        else_=None,
    )
    recent_verifications = select(
        principal.label("principal"), AuditLog.actor_id, AuditLog.client_ip, AuditLog.created_at, AuditLog.action,
        summary.label("summary"),
        func.row_number().over(partition_by=(principal, AuditLog.action), order_by=AuditLog.id.desc()).label("position"),
    ).where(
        AuditLog.action.in_(['DOCUMENT_VERIFY', 'CERTIFICATE_VERIFY']), AuditLog.created_at >= cutoff,
        AuditLog.created_at <= now, identified,
    ).cte("recent_verifications")
    failures = select(
        case((recent_verifications.c.action == 'CERTIFICATE_VERIFY', literal('REPEATED_CERTIFICATE_FAILURE')),
             else_=literal("REPEATED_VERIFICATION_FAILURE")).label("code"),
        recent_verifications.c.actor_id,
        func.max(recent_verifications.c.client_ip).label("client_ip"),
        func.count().label("count"),
        func.min(recent_verifications.c.created_at).label("first_at"),
        func.max(recent_verifications.c.created_at).label("last_at"),
    ).where(recent_verifications.c.position <= VERIFICATION_FAILURE_THRESHOLD).group_by(
        recent_verifications.c.principal, recent_verifications.c.actor_id, recent_verifications.c.action,
    ).having(
        func.count() == VERIFICATION_FAILURE_THRESHOLD,
        func.sum(case((recent_verifications.c.summary.in_(UNSUCCESSFUL_STATUSES), 1), else_=0)) == VERIFICATION_FAILURE_THRESHOLD,
    )
    idor = select(
        literal("IDOR_ATTEMPT").label("code"), AuditLog.actor_id,
        func.max(AuditLog.client_ip).label("client_ip"), func.count().label("count"),
        func.min(AuditLog.created_at).label("first_at"), func.max(AuditLog.created_at).label("last_at"),
    ).where(
        AuditLog.action == "ACCESS_DENIED_IDOR", AuditLog.status == "DENIED",
        AuditLog.created_at >= cutoff, AuditLog.created_at <= now, identified,
    ).group_by(principal, AuditLog.actor_id)
    alerts = union_all(failures, idor).subquery()
    total = db.scalar(select(func.count()).select_from(alerts))
    rows = db.execute(select(alerts).order_by(
        alerts.c.last_at.desc(), alerts.c.code, alerts.c.actor_id, alerts.c.client_ip,
    ).limit(ALERT_LIMIT)).mappings().all()
    return rows, total


def dashboard_stats(db):
    begin_read_snapshot(db)
    now = datetime.now(timezone.utc)
    since = now - timedelta(days=30)
    counts = dict(db.execute(select(
        VerificationEvent.summary_status, func.count(),
    ).where(VerificationEvent.created_at >= since, VerificationEvent.created_at <= now)
      .group_by(VerificationEvent.summary_status)).all())
    total = sum(counts.values())
    verified = counts.get("VERIFIED", 0)
    first_day = now.date() - timedelta(days=6)
    daily = db.execute(select(
        func.date(VerificationEvent.created_at).label("day"),
        func.sum(case((VerificationEvent.summary_status == "VERIFIED", 1), else_=0)).label("verified"),
        func.sum(case((VerificationEvent.summary_status != "VERIFIED", 1), else_=0)).label("unsuccessful"),
    ).where(
        VerificationEvent.created_at >= datetime.combine(first_day, datetime.min.time(), timezone.utc),
        VerificationEvent.created_at <= now,
    ).group_by(func.date(VerificationEvent.created_at))).mappings().all()
    by_day = {row["day"]: row for row in daily}
    days = []
    for offset in range(7):
        day = (first_day + timedelta(days=offset)).isoformat()
        row = by_day.get(day, {})
        days.append({"date": day, "verified": row.get("verified", 0), "unsuccessful": row.get("unsuccessful", 0)})
    alerts, alert_total = security_alerts(db, now)
    pki_counts = {
        'certificates': db.scalar(select(func.count()).select_from(Certificate)),
        'revoked': db.scalar(select(func.count()).select_from(Certificate).where(Certificate.revoked_at.is_not(None))),
        'expiring': db.scalar(select(func.count()).select_from(Certificate).where(Certificate.revoked_at.is_(None),
            Certificate.not_after > now, Certificate.not_after <= now + timedelta(days=30))),
        'pending_reviews': db.scalar(select(func.count()).select_from(IdentityReview).where(IdentityReview.status == 'PENDING')),
        'untrusted_authorities': db.scalar(select(func.count()).select_from(CertificateAuthority).where(CertificateAuthority.trust_status != 'TRUSTED')),
    }
    alerts = list(alerts)
    for key, code in [('expiring', 'CERTIFICATE_EXPIRING'), ('untrusted_authorities', 'CA_UNTRUSTED')]:
        if pki_counts[key]:
            alert_total += 1
            alerts.insert(0, dict(code=code, actor_id=None, client_ip=None, count=pki_counts[key], first_at=now, last_at=now))
    alerts = alerts[:ALERT_LIMIT]
    verification_counts = []
    for status in VerificationSummaryStatus:
        verification_counts.append({"status": status.value, "count": counts.pop(status.value, 0)})
    if counts:
        verification_counts.append({"status": "OTHER", "count": sum(counts.values())})
    return {
        "pki_counts": pki_counts,
        "generated_at": now,
        "total_documents": db.scalar(select(func.count()).select_from(Document)),
        "total_versions": db.scalar(select(func.count()).select_from(DocumentVersion)),
        "signed_versions": db.scalar(select(func.count()).select_from(DocumentVersion).where(DocumentVersion.state == VersionState.SIGNED)),
        "active_keys": db.scalar(select(func.count()).select_from(PublicKey).where(PublicKey.status == KeyStatus.ACTIVE, PublicKey.revoked_at.is_(None))),
        "verification_since": since,
        "verification_total": total,
        "verification_success_rate": round(verified * 100 / total, 2) if total else None,
        "verification_counts": verification_counts,
        "verification_daily": days,
        "alert_window_minutes": ALERT_WINDOW_MINUTES,
        "verification_failure_threshold": VERIFICATION_FAILURE_THRESHOLD,
        "alerts": alerts,
        "alert_total": alert_total,
    }


def _utc(value: datetime) -> datetime:
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def personal_dashboard_stats(db, user_id: str) -> dict:
    """Scoped read-only overview of documents awaiting signature, X.509 certificate expiry, 7-day charts, and recent signing activity."""
    now = datetime.now(timezone.utc)
    documents_total = db.scalar(select(func.count()).select_from(Document).where(Document.owner_id == user_id)) or 0

    ver_rows = db.execute(
        select(DocumentVersion.state, func.count())
        .join(Document, DocumentVersion.document_id == Document.id)
        .where(Document.owner_id == user_id)
        .group_by(DocumentVersion.state)
    ).all()
    ver_map = {state.value if hasattr(state, "value") else str(state): cnt for state, cnt in ver_rows}
    version_counts = {
        "draft": int(ver_map.get(VersionState.DRAFT.value, 0)),
        "ready_to_sign": int(ver_map.get(VersionState.READY_TO_SIGN.value, 0)),
        "signed": int(ver_map.get(VersionState.SIGNED.value, 0)),
    }

    # Workflow turns awaiting this user's signature right now
    wf_ids = db.scalars(
        select(SigningWorkflow.id)
        .join(WorkflowParticipant, WorkflowParticipant.workflow_id == SigningWorkflow.id)
        .where(
            (SigningWorkflow.owner_id == user_id) | (WorkflowParticipant.user_id == user_id)
        )
        .distinct()
    ).all()
    workflows = db.scalars(
        select(SigningWorkflow).where(SigningWorkflow.id.in_(wf_ids)).order_by(SigningWorkflow.created_at.desc())
    ).all() if wf_ids else []

    all_participants = db.scalars(
        select(WorkflowParticipant)
        .where(WorkflowParticipant.workflow_id.in_(wf_ids))
        .order_by(WorkflowParticipant.sequence_order.asc())
    ).all() if wf_ids else []
    by_wf: dict[str, list[WorkflowParticipant]] = {}
    for p in all_participants:
        by_wf.setdefault(p.workflow_id, []).append(p)

    wf_active_version_ids: set[str] = set()
    wf_completed_version_ids: set[str] = set()
    pending_items: list[dict] = []
    workflows_active = 0
    workflows_completed = 0
    pending_workflow_turns_count = 0

    for wf in workflows:
        wf_exp = _utc(wf.expires_at)
        if wf.status == "COMPLETED":
            workflows_completed += 1
            wf_completed_version_ids.add(wf.document_version_id)
            continue
        if wf.status in ("CANCELLED", "DECLINED", "EXPIRED") or wf_exp <= now:
            continue
        workflows_active += 1
        wf_active_version_ids.add(wf.document_version_id)
        plist = by_wf.get(wf.id, [])
        mine = next((p for p in plist if p.user_id == user_id), None)
        if mine and mine.status in ("PENDING", "ACCEPTED"):
            is_turn = wf.signing_mode == "PARALLEL" or all(
                other.status == "SIGNED" for other in plist if other.sequence_order < mine.sequence_order
            )
            if is_turn:
                pending_workflow_turns_count += 1
                pending_items.append({
                    "kind": "WORKFLOW_TURN",
                    "id": wf.id,
                    "document_id": wf.document_id,
                    "title": wf.title,
                    "subtitle": f"Quy trình {'song song' if wf.signing_mode == 'PARALLEL' else f'tuần tự #{mine.sequence_order}'} · Vai trò: {mine.role}",
                    "route": "/workflows",
                    "due_at": wf_exp,
                })

    ready_versions = db.execute(
        select(DocumentVersion, Document.title)
        .join(Document, DocumentVersion.document_id == Document.id)
        .where(Document.owner_id == user_id, DocumentVersion.state == VersionState.READY_TO_SIGN)
        .order_by(DocumentVersion.created_at.desc())
    ).all()
    completed_ready_count = sum(1 for v, _ in ready_versions if v.id in wf_completed_version_ids)
    if completed_ready_count > 0:
        version_counts["ready_to_sign"] = max(0, version_counts["ready_to_sign"] - completed_ready_count)
        version_counts["signed"] += completed_ready_count

    excluded_ready_ids = wf_active_version_ids | wf_completed_version_ids
    unattached_ready = [(v, title) for v, title in ready_versions if v.id not in excluded_ready_ids]
    for v, title in unattached_ready[:5]:
        pending_items.append({
            "kind": "READY_VERSION",
            "id": v.id,
            "document_id": v.document_id,
            "title": title,
            "subtitle": f"Phiên bản v{v.version_no} đã khóa sẵn sàng ký đơn lẻ",
            "route": f"/documents/{v.document_id}",
            "due_at": _utc(v.created_at),
        })

    pending_items = pending_items[:6]
    pending_to_sign_count = pending_workflow_turns_count + len(unattached_ready)

    # Keys summary
    keys_active = db.scalar(
        select(func.count()).select_from(PublicKey).where(
            PublicKey.user_id == user_id, PublicKey.status == KeyStatus.ACTIVE, PublicKey.revoked_at.is_(None)
        )
    ) or 0
    keys_revoked = db.scalar(
        select(func.count()).select_from(PublicKey).where(
            PublicKey.user_id == user_id, (PublicKey.status != KeyStatus.ACTIVE) | (PublicKey.revoked_at.is_not(None))
        )
    ) or 0

    # Certificates & expiry status
    certs = db.scalars(
        select(Certificate).where(Certificate.user_id == user_id).order_by(Certificate.not_after.asc())
    ).all()
    certs_active = 0
    certs_revoked = 0
    certs_expired = 0
    expiring_soon: list[dict] = []
    nearest_certificate: dict | None = None
    soon_cutoff = now + timedelta(days=30)

    for cert in certs:
        not_after = _utc(cert.not_after)
        days_rem = max(0, int((not_after - now).total_seconds() // 86400))
        if cert.revoked_at is not None:
            certs_revoked += 1
            continue
        if not_after <= now:
            certs_expired += 1
            continue
        certs_active += 1
        cert_dto = {
            "id": cert.id,
            "subject": cert.subject,
            "serial": cert.serial,
            "not_after": not_after,
            "days_remaining": days_rem,
            "status": "EXPIRING_SOON" if not_after <= soon_cutoff else "ACTIVE",
        }
        if nearest_certificate is None:
            nearest_certificate = cert_dto
        if not_after <= soon_cutoff:
            expiring_soon.append(cert_dto)

    # Last 7 days personal signing & upload activity
    first_day = now.date() - timedelta(days=6)
    window_start = datetime.combine(first_day, datetime.min.time(), timezone.utc)

    single_rows = db.execute(
        select(func.date(Signature.signed_at).label("day"), func.count().label("cnt"))
        .where(Signature.signer_id == user_id, Signature.signed_at >= window_start, Signature.signed_at <= now)
        .group_by(func.date(Signature.signed_at))
    ).all()
    wf_sig_rows = db.execute(
        select(func.date(SignatureAttestation.signed_at).label("day"), func.count().label("cnt"))
        .where(SignatureAttestation.signer_user_id == user_id, SignatureAttestation.signed_at >= window_start, SignatureAttestation.signed_at <= now)
        .group_by(func.date(SignatureAttestation.signed_at))
    ).all()
    upload_rows = db.execute(
        select(func.date(DocumentVersion.created_at).label("day"), func.count().label("cnt"))
        .join(Document, DocumentVersion.document_id == Document.id)
        .where(Document.owner_id == user_id, DocumentVersion.created_at >= window_start, DocumentVersion.created_at <= now)
        .group_by(func.date(DocumentVersion.created_at))
    ).all()

    single_by_day = {str(d): int(c) for d, c in single_rows}
    wf_by_day = {str(d): int(c) for d, c in wf_sig_rows}
    upload_by_day = {str(d): int(c) for d, c in upload_rows}
    daily_activity = []
    for offset in range(7):
        day_str = (first_day + timedelta(days=offset)).isoformat()
        daily_activity.append({
            "date": day_str,
            "single_signatures": single_by_day.get(day_str, 0),
            "workflow_signatures": wf_by_day.get(day_str, 0),
            "uploads": upload_by_day.get(day_str, 0),
        })

    # Recent personal signing & security audit events (bounded & sanitized)
    recent_rows = db.scalars(
        select(AuditLog)
        .where(AuditLog.actor_id == user_id, AuditLog.action != "USER_LOGIN")
        .order_by(AuditLog.id.desc())
        .limit(8)
    ).all()
    recent_activities = []
    for row in recent_rows:
        details = {}
        try:
            if row.action in DETAIL_FIELDS and len(row.details_json) <= 8192:
                parsed = parse_strict_json(row.details_json)
                if isinstance(parsed, dict):
                    details = sanitize_details(row.action, parsed)
        except Exception:
            details = {}
        recent_activities.append({
            "id": str(row.id),
            "action": row.action,
            "status": row.status,
            "target_type": row.target_type,
            "target_id": row.target_id,
            "created_at": _utc(row.created_at),
            "details": details,
        })

    return {
        "generated_at": now,
        "documents_total": documents_total,
        "version_counts": version_counts,
        "pending_to_sign_count": pending_to_sign_count,
        "pending_workflow_turns_count": pending_workflow_turns_count,
        "pending_ready_versions_count": len(unattached_ready),
        "pending_items": pending_items,
        "keys_active": int(keys_active),
        "keys_revoked": int(keys_revoked),
        "certificates_total": len(certs),
        "certificates_active": certs_active,
        "certificates_revoked": certs_revoked,
        "certificates_expired": certs_expired,
        "certificates_expiring_soon_count": len(expiring_soon),
        "expiring_certificates": expiring_soon[:5],
        "nearest_certificate": nearest_certificate,
        "workflows_active": workflows_active,
        "workflows_completed": workflows_completed,
        "daily_activity": daily_activity,
        "recent_activities": recent_activities,
    }
