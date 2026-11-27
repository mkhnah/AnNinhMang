"""Multi-party digital signing workflow service, sequential/parallel state machine, and verification."""
import base64
import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import HTTPException
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.crypto.jcs import canonicalize, parse_strict_json
from backend.app.models.certificate import Certificate
from backend.app.models.document import Document, DocumentVersion, VersionState
from backend.app.models.enums import KeyStatus, UserStatus
from backend.app.models.key import PublicKey
from backend.app.models.user import User
from backend.app.models.visual_stamp import QrReservation
from backend.app.models.workflow import (
    SignatureAttestation,
    SigningWorkflow,
    WorkflowParticipant,
    WorkflowSigningSession,
)
from backend.app.schemas.signature import SignedManifestV3
from backend.app.schemas.workflow import (
    ParticipantResponse,
    SignerVerificationDetail,
    WorkflowCreateRequest,
    WorkflowPrepareSignRequest,
    WorkflowPrepareSignResponse,
    WorkflowResponse,
    WorkflowSubmitSignatureRequest,
    WorkflowVerificationResponse,
)
from backend.app.services.audit_service import append_audit, log_access_denied
from backend.app.services.document_service import lock_version, owned_document, owned_version, verified_file
from backend.app.services.pki_verification import inspect_certificate, signing_certificate
from backend.app.services.qr_reservation_service import activate_reservation
from backend.app.services.timestamp_service import issue_timestamp, verify_timestamp
from backend.app.storage.base import IStorageService


def _utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def _sync_expiry(db: Session, wf: SigningWorkflow) -> SigningWorkflow:
    now = datetime.now(timezone.utc)
    if wf.status in ("PENDING", "IN_PROGRESS", "PARTIALLY_SIGNED") and _utc(wf.expires_at) <= now:
        wf.status = "EXPIRED"
        for p in wf.participants:
            if p.status in ("PENDING", "ACCEPTED"):
                p.status = "EXPIRED"
        db.commit()
        db.refresh(wf)
    return wf


def compute_workflow_policy(wf: SigningWorkflow, version: DocumentVersion) -> tuple[dict, str]:
    policy = {
        "workflow_id": wf.id,
        "document_version_id": wf.document_version_id,
        "document_sha256": version.file_sha256,
        "owner_id": wf.owner_id,
        "signing_mode": wf.signing_mode,
        "completion_policy": wf.completion_policy,
        "require_pki": bool(wf.require_pki),
        "require_tsa": bool(wf.require_tsa),
        "required_signers": [
            {
                "participant_id": p.id,
                "user_id": p.user_id,
                "role": p.role,
                "signing_step": p.sequence_order,
            }
            for p in sorted(wf.participants, key=lambda x: x.sequence_order)
        ],
    }
    policy_sha256 = hashlib.sha256(canonicalize(policy)).hexdigest()
    return policy, policy_sha256


def _to_workflow_response(db: Session, wf: SigningWorkflow) -> WorkflowResponse:
    doc = db.get(Document, wf.document_id)
    ver = db.get(DocumentVersion, wf.document_version_id)
    owner = db.get(User, wf.owner_id)
    parts: list[ParticipantResponse] = []
    for p in sorted(wf.participants, key=lambda x: x.sequence_order):
        u = db.get(User, p.user_id)
        parts.append(
            ParticipantResponse(
                id=p.id,
                user_id=p.user_id,
                email=u.email if u else "",
                full_name=u.full_name if u else "",
                role=p.role,
                sequence_order=p.sequence_order,
                status=p.status,
                stamp_slot_index=p.stamp_slot_index,
                invited_at=p.invited_at,
                accepted_at=p.accepted_at,
                signed_at=p.signed_at,
                declined_at=p.declined_at,
                decline_reason=p.decline_reason,
            )
        )
    return WorkflowResponse(
        id=wf.id,
        document_id=wf.document_id,
        document_version_id=wf.document_version_id,
        document_title=doc.title if doc else "",
        document_sha256=ver.file_sha256 if ver else "",
        original_filename=ver.original_filename if ver else "",
        owner_id=wf.owner_id,
        owner_name=owner.full_name if owner else "",
        title=wf.title,
        signing_mode=wf.signing_mode,
        completion_policy=wf.completion_policy,
        status=wf.status,
        require_pki=wf.require_pki,
        require_tsa=wf.require_tsa,
        qr_reservation_id=wf.qr_reservation_id,
        created_at=wf.created_at,
        expires_at=wf.expires_at,
        completed_at=wf.completed_at,
        cancelled_at=wf.cancelled_at,
        participants=parts,
    )


def _require_access(db: Session, user_id: str, workflow_id: str) -> tuple[SigningWorkflow, WorkflowParticipant | None]:
    wf = db.get(SigningWorkflow, workflow_id)
    if wf is None:
        log_access_denied(db, user_id, "WORKFLOW", workflow_id, reason="RESOURCE_UNAVAILABLE")
        raise HTTPException(404, "Không tìm thấy quy trình ký")
    participant = db.scalar(
        select(WorkflowParticipant).where(
            WorkflowParticipant.workflow_id == workflow_id,
            WorkflowParticipant.user_id == user_id,
        )
    )
    if wf.owner_id != user_id and participant is None:
        log_access_denied(db, user_id, "WORKFLOW", workflow_id)
        raise HTTPException(404, "Không tìm thấy quy trình ký")
    _sync_expiry(db, wf)
    return wf, participant


def create_workflow(
    db: Session,
    owner_id: str,
    req: WorkflowCreateRequest,
    storage: IStorageService,
) -> WorkflowResponse:
    doc = owned_document(db, req.document_id, owner_id)
    version = owned_version(db, req.document_id, req.document_version_id, owner_id)
    if version.state == VersionState.SIGNED:
        raise HTTPException(409, "Phiên bản này đã ký đơn lẻ; hãy tạo phiên bản mới cho quy trình nhiều người ký")
    if version.state == VersionState.DRAFT:
        version = lock_version(db, storage, req.document_id, req.document_version_id, owner_id)

    if req.require_pki and not settings.PKI_ENABLED:
        raise HTTPException(409, "PKI chưa được kích hoạt trên hệ thống")
    if req.require_tsa and not settings.TSA_ENABLED:
        raise HTTPException(409, "TSA chưa được kích hoạt trên hệ thống")

    reservation = None
    if req.qr_reservation_id:
        reservation = db.get(QrReservation, req.qr_reservation_id)
        if (
            reservation is None
            or reservation.document_id != str(doc.id)
            or reservation.owner_id != owner_id
            or reservation.status != "RESERVED"
        ):
            raise HTTPException(404, "Đặt chỗ QR không hợp lệ hoặc đã sử dụng")

    seen_users: set[str] = set()
    resolved_users: list[tuple[User, str, int, int | None]] = []
    for idx, p_in in enumerate(req.participants, start=1):
        email = p_in.email.strip().lower()
        target_user = db.scalar(select(User).where(User.email == email))
        if target_user is None or target_user.status != UserStatus.ACTIVE:
            raise HTTPException(404, f"Không tìm thấy tài khoản hoạt động với email {email}")
        if target_user.id in seen_users:
            raise HTTPException(422, f"Người tham gia {email} bị trùng lặp trong quy trình")
        seen_users.add(target_user.id)
        resolved_users.append((target_user, p_in.role.strip(), idx, p_in.stamp_slot_index))

    now = datetime.now(timezone.utc)
    wf_id = str(uuid.uuid4())
    wf = SigningWorkflow(
        id=wf_id,
        document_id=str(doc.id),
        document_version_id=str(version.id),
        owner_id=owner_id,
        title=req.title.strip(),
        signing_mode=req.signing_mode,
        completion_policy="ALL_REQUIRED_SIGNERS",
        status="PENDING",
        require_pki=req.require_pki,
        require_tsa=req.require_tsa,
        qr_reservation_id=req.qr_reservation_id,
        expires_at=now + timedelta(days=req.expires_in_days),
    )
    try:
        db.add(wf)
        db.flush()
        for target_user, role, seq, slot_idx in resolved_users:
            p = WorkflowParticipant(
                id=str(uuid.uuid4()),
                workflow_id=wf_id,
                user_id=target_user.id,
                role=role,
                sequence_order=seq,
                status="PENDING",
                stamp_slot_index=slot_idx,
            )
            db.add(p)
        if reservation is not None:
            reservation.workflow_id = wf_id
            reservation.target_version_id = str(version.id)
        db.flush()
        append_audit(
            db,
            "WORKFLOW_CREATED",
            actor_id=owner_id,
            target_type="WORKFLOW",
            target_id=wf_id,
            details={"document_id": str(doc.id), "version_id": str(version.id)},
        )
        append_audit(
            db,
            "SIGNER_INVITED",
            actor_id=owner_id,
            target_type="WORKFLOW",
            target_id=wf_id,
            details={"workflow_id": wf_id},
        )
        db.commit()
        db.refresh(wf)
        return _to_workflow_response(db, wf)
    except Exception:
        db.rollback()
        raise


def list_workflows(db: Session, user_id: str) -> list[WorkflowResponse]:
    invited_ids = select(WorkflowParticipant.workflow_id).where(WorkflowParticipant.user_id == user_id)
    rows = db.scalars(
        select(SigningWorkflow)
        .where((SigningWorkflow.owner_id == user_id) | (SigningWorkflow.id.in_(invited_ids)))
        .order_by(SigningWorkflow.created_at.desc())
        .limit(100)
    ).all()
    return [_to_workflow_response(db, _sync_expiry(db, wf)) for wf in rows]


def get_workflow_detail(db: Session, user_id: str, workflow_id: str) -> WorkflowResponse:
    wf, _ = _require_access(db, user_id, workflow_id)
    return _to_workflow_response(db, wf)


def accept_invitation(db: Session, user_id: str, workflow_id: str) -> WorkflowResponse:
    wf, participant = _require_access(db, user_id, workflow_id)
    if participant is None:
        raise HTTPException(403, "Bạn không nằm trong danh sách người ký")
    if wf.status in ("DECLINED", "CANCELLED", "EXPIRED", "COMPLETED"):
        raise HTTPException(409, f"Quy trình đang ở trạng thái {wf.status}")
    if participant.status == "PENDING":
        participant.status = "ACCEPTED"
        participant.accepted_at = datetime.now(timezone.utc)
        if wf.status == "PENDING":
            wf.status = "IN_PROGRESS"
        append_audit(
            db,
            "INVITATION_ACCEPTED",
            actor_id=user_id,
            target_type="PARTICIPANT",
            target_id=participant.id,
            details={"workflow_id": wf.id},
        )
        db.commit()
        db.refresh(wf)
    return _to_workflow_response(db, wf)


def decline_invitation(db: Session, user_id: str, workflow_id: str, reason: str) -> WorkflowResponse:
    wf, participant = _require_access(db, user_id, workflow_id)
    if participant is None:
        raise HTTPException(403, "Bạn không nằm trong danh sách người ký")
    if participant.status == "SIGNED":
        raise HTTPException(409, "Bạn đã ký tài liệu này, không thể từ chối")
    if wf.status in ("CANCELLED", "EXPIRED", "COMPLETED"):
        raise HTTPException(409, f"Quy trình đang ở trạng thái {wf.status}")
    clean_reason = "".join(ch for ch in reason if ch >= " " and ch != "\x7f").strip()[:500]
    if len(clean_reason) < 3:
        raise HTTPException(422, "Lý do từ chối tối thiểu 3 ký tự")

    now = datetime.now(timezone.utc)
    participant.status = "DECLINED"
    participant.declined_at = now
    participant.decline_reason = clean_reason
    wf.status = "DECLINED"
    append_audit(
        db,
        "INVITATION_REJECTED",
        actor_id=user_id,
        target_type="PARTICIPANT",
        target_id=participant.id,
        details={"workflow_id": wf.id},
    )
    db.commit()
    db.refresh(wf)
    return _to_workflow_response(db, wf)


def cancel_workflow(db: Session, user_id: str, workflow_id: str) -> WorkflowResponse:
    wf, _ = _require_access(db, user_id, workflow_id)
    if wf.owner_id != user_id:
        raise HTTPException(403, "Chỉ chủ sở hữu tài liệu mới được hủy quy trình")
    if wf.status == "COMPLETED":
        raise HTTPException(409, "Quy trình đã hoàn tất, không thể hủy")
    if wf.status != "CANCELLED":
        wf.status = "CANCELLED"
        wf.cancelled_at = datetime.now(timezone.utc)
        append_audit(
            db,
            "WORKFLOW_CANCELLED",
            actor_id=user_id,
            target_type="WORKFLOW",
            target_id=wf.id,
            details={"workflow_id": wf.id},
        )
        db.commit()
        db.refresh(wf)
    return _to_workflow_response(db, wf)


def _check_turn(wf: SigningWorkflow, participant: WorkflowParticipant) -> None:
    if wf.status in ("DECLINED", "CANCELLED", "EXPIRED", "COMPLETED"):
        raise HTTPException(409, f"Quy trình đang ở trạng thái {wf.status}")
    if participant.status == "SIGNED":
        raise HTTPException(409, "Bạn đã ký tài liệu trong quy trình này")
    if participant.status not in ("PENDING", "ACCEPTED"):
        raise HTTPException(409, f"Trạng thái người ký không hợp lệ: {participant.status}")
    if wf.signing_mode == "SEQUENTIAL":
        prior_unsigned = [
            p for p in wf.participants
            if p.sequence_order < participant.sequence_order and p.status != "SIGNED"
        ]
        if prior_unsigned:
            raise HTTPException(409, "Chưa đến lượt ký của bạn theo thứ tự tuần tự")


def prepare_workflow_sign(
    db: Session,
    user_id: str,
    workflow_id: str,
    req: WorkflowPrepareSignRequest,
    storage: IStorageService,
) -> WorkflowPrepareSignResponse:
    wf, participant = _require_access(db, user_id, workflow_id)
    if participant is None:
        raise HTTPException(403, "Bạn không phải người tham gia quy trình này")
    _check_turn(wf, participant)

    version = db.get(DocumentVersion, wf.document_version_id)
    if version is None:
        raise HTTPException(404, "Phiên bản tài liệu không tồn tại")

    # Verify PDF bytes integrity on disk before issuing challenge
    with verified_file(storage, version):
        pass

    key = db.get(PublicKey, req.key_id, populate_existing=True)
    if key is None or key.user_id != user_id:
        raise HTTPException(404, "Khóa công khai không tồn tại")
    if key.status != KeyStatus.ACTIVE or key.revoked_at is not None:
        raise HTTPException(409, "Khóa công khai đã bị thu hồi")

    cert = None
    issuer_pem = None
    if wf.require_pki or (settings.PKI_ENABLED and (req.certificate_id or key.current_certificate_id)):
        cert = signing_certificate(db, user_id, key.id, req.certificate_id)
        if settings.CA_CERTIFICATE_PATH:
            try:
                from pathlib import Path
                issuer_pem = Path(settings.CA_CERTIFICATE_PATH).read_text(encoding="utf-8")
            except OSError:
                issuer_pem = None

    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=5)
    nonce = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    ts_str = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"

    _, policy_sha256 = compute_workflow_policy(wf, version)
    manifest = SignedManifestV3(
        manifest_version=3,
        document_version_id=version.id,
        document_sha256=version.file_sha256,
        key_id=key.id,
        signer_fingerprint=key.fingerprint,
        algorithm="RSA-PSS-3072",
        signing_nonce=nonce,
        signing_timestamp=ts_str,
        signing_context="DOCSIGN_WORKFLOW_SIGNATURE_V3",
        signer_user_id=user_id,
        workflow_id=wf.id,
        participant_id=participant.id,
        signing_step_id=participant.sequence_order,
        workflow_policy_sha256=policy_sha256,
        certificate_sha256=cert.fingerprint if cert is not None else None,
    )
    canonical_bytes = canonicalize(manifest.model_dump(mode="json"))
    manifest_sha256 = hashlib.sha256(canonical_bytes).hexdigest()

    session_row = WorkflowSigningSession(
        id=str(uuid.uuid4()),
        workflow_id=wf.id,
        participant_id=participant.id,
        user_id=user_id,
        key_id=key.id,
        signing_nonce=nonce,
        manifest_sha256=manifest_sha256,
        canonical_manifest_json=canonical_bytes.decode("utf-8"),
        expires_at=expires_at,
    )
    db.add(session_row)
    append_audit(
        db,
        "SIGNING_PREPARED",
        actor_id=user_id,
        target_type="WORKFLOW",
        target_id=wf.id,
        details={"workflow_id": wf.id, "key_id": key.id},
    )
    db.commit()

    return WorkflowPrepareSignResponse(
        manifest=manifest,
        manifest_sha256=manifest_sha256,
        expires_at=expires_at,
        certificate_pem=cert.certificate_pem if cert is not None else None,
        issuer_certificate_pem=issuer_pem,
    )


def submit_workflow_signature(
    db: Session,
    user_id: str,
    workflow_id: str,
    req: WorkflowSubmitSignatureRequest,
    storage: IStorageService,
) -> WorkflowResponse:
    wf, participant = _require_access(db, user_id, workflow_id)
    if participant is None:
        raise HTTPException(403, "Bạn không phải người tham gia quy trình này")
    _check_turn(wf, participant)

    if req.manifest.workflow_id != wf.id or req.manifest.participant_id != participant.id:
        raise HTTPException(422, "Manifest không khớp với quy trình hoặc người ký")
    if req.manifest.signer_user_id != user_id or req.manifest.key_id != req.key_id:
        raise HTTPException(422, "Manifest không khớp người ký hoặc khóa ký")

    version = db.get(DocumentVersion, wf.document_version_id)
    if version is None or req.manifest.document_version_id != version.id or req.manifest.document_sha256 != version.file_sha256:
        raise HTTPException(422, "Manifest không khớp phiên bản hoặc mã băm PDF")

    key = db.get(PublicKey, req.key_id, populate_existing=True)
    if key is None or key.user_id != user_id or key.status != KeyStatus.ACTIVE or key.revoked_at is not None:
        raise HTTPException(409, "Khóa ký không hợp lệ hoặc đã thu hồi")
    if req.manifest.signer_fingerprint != key.fingerprint:
        raise HTTPException(422, "Fingerprint khóa không khớp")

    cert = None
    if wf.require_pki or req.manifest.certificate_sha256 is not None:
        cert = signing_certificate(db, user_id, key.id, certificate_sha256=req.manifest.certificate_sha256)

    canonical_bytes = canonicalize(req.manifest.model_dump(mode="json"))
    manifest_sha256 = hashlib.sha256(canonical_bytes).hexdigest()

    # Verify RSA-PSS cryptography BEFORE entering SQLite write transaction
    public_key = serialization.load_pem_public_key(key.spki_pem.encode("utf-8"))
    sig_bytes = base64.b64decode(req.signature_b64, validate=True)
    try:
        public_key.verify(
            sig_bytes,
            canonical_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
            hashes.SHA256(),
        )
    except InvalidSignature:
        raise HTTPException(422, "Chữ ký RSA-PSS không hợp lệ")

    with verified_file(storage, version):
        pass

    now = datetime.now(timezone.utc)
    # Atomic SQLite writer transaction
    db.rollback()
    attestation_id = str(uuid.uuid4())
    try:
        db.connection().exec_driver_sql("BEGIN IMMEDIATE")
        session_row = db.scalar(
            select(WorkflowSigningSession).where(
                WorkflowSigningSession.signing_nonce == req.manifest.signing_nonce,
                WorkflowSigningSession.workflow_id == wf.id,
                WorkflowSigningSession.participant_id == participant.id,
                WorkflowSigningSession.user_id == user_id,
                WorkflowSigningSession.key_id == key.id,
            )
        )
        if session_row is None or session_row.manifest_sha256 != manifest_sha256:
            raise HTTPException(422, "Phiên ký không tồn tại hoặc manifest đã bị thay đổi")
        if _utc(session_row.expires_at) <= now:
            raise HTTPException(409, "Phiên ký đã hết hạn")

        consumed = db.execute(
            update(WorkflowSigningSession)
            .where(WorkflowSigningSession.id == session_row.id, WorkflowSigningSession.is_used.is_(False))
            .values(is_used=True, consumed_at=now)
            .execution_options(synchronize_session=False)
        )
        if consumed.rowcount != 1:
            raise HTTPException(409, "Phiên ký này đã được sử dụng (chống replay)")

        fresh_wf = db.get(SigningWorkflow, wf.id, populate_existing=True)
        fresh_p = db.get(WorkflowParticipant, participant.id, populate_existing=True)
        _check_turn(fresh_wf, fresh_p)

        att = SignatureAttestation(
            id=attestation_id,
            workflow_id=fresh_wf.id,
            participant_id=fresh_p.id,
            document_version_id=version.id,
            document_sha256=version.file_sha256,
            signer_user_id=user_id,
            key_id=key.id,
            certificate_id=cert.id if cert is not None else None,
            certificate_sha256=cert.fingerprint if cert is not None else None,
            algorithm="RSA-PSS-3072",
            canonical_manifest_json=canonical_bytes.decode("utf-8"),
            manifest_sha256=manifest_sha256,
            signature_b64=req.signature_b64,
            manifest_version=3,
            signed_at=now,
        )
        db.add(att)
        fresh_p.status = "SIGNED"
        fresh_p.signed_at = now
        if fresh_p.accepted_at is None:
            fresh_p.accepted_at = now

        db.flush()
        all_parts = db.scalars(
            select(WorkflowParticipant).where(WorkflowParticipant.workflow_id == fresh_wf.id)
        ).all()
        all_signed = all(p.status == "SIGNED" for p in all_parts)
        if all_signed:
            fresh_wf.status = "COMPLETED"
            fresh_wf.completed_at = now
        else:
            fresh_wf.status = "PARTIALLY_SIGNED"

        append_audit(
            db,
            "SIGNATURE_SUBMITTED",
            actor_id=user_id,
            target_type="ATTESTATION",
            target_id=attestation_id,
            details={"workflow_id": fresh_wf.id, "key_id": key.id, "manifest_sha256": manifest_sha256},
        )
        if all_signed:
            append_audit(
                db,
                "WORKFLOW_COMPLETED",
                actor_id=user_id,
                target_type="WORKFLOW",
                target_id=fresh_wf.id,
                details={"workflow_id": fresh_wf.id, "version_id": version.id},
            )
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "Chữ ký đã được ghi nhận trước đó")
    except Exception:
        db.rollback()
        raise

    # Issue optional/required RFC 3161 TSA token OUTSIDE SQLite write lock
    if wf.require_tsa or settings.TSA_ENABLED:
        try:
            token_b64 = issue_timestamp(req.signature_b64, db)
            if token_b64:
                db.execute(
                    update(SignatureAttestation)
                    .where(SignatureAttestation.id == attestation_id, SignatureAttestation.timestamp_token_b64.is_(None))
                    .values(timestamp_token_b64=token_b64)
                    .execution_options(synchronize_session=False)
                )
                db.commit()
        except HTTPException:
            if wf.require_tsa:
                raise

    # Auto-activate reserved QR when workflow reaches COMPLETED (non-fatal if activation fails post-commit; owner can retry)
    fresh_wf = db.get(SigningWorkflow, wf.id, populate_existing=True)
    if fresh_wf.status == "COMPLETED" and fresh_wf.qr_reservation_id:
        res = db.get(QrReservation, fresh_wf.qr_reservation_id)
        if res is not None and res.status == "RESERVED":
            try:
                activate_reservation(db, fresh_wf.owner_id, res.id)
            except Exception:
                pass

    db.refresh(fresh_wf)
    return _to_workflow_response(db, fresh_wf)


def verify_workflow_package_offline(
    pdf_bytes: bytes,
    package: dict,
    *,
    roots: list[str] | None = None,
    expected_policy_sha256: str | None = None,
) -> dict:
    """
    Independent offline verification of workflow-package-v3.json against raw PDF bytes.
    Cryptographically verifies workflow_policy_sha256 inside every signed manifest,
    checks that ALL required_signers signed, and separates mathematical validity from CA-verified identity.
    """
    if package.get("package_version") != 3:
        raise HTTPException(422, "Chỉ hỗ trợ gói đa chữ ký package_version=3")
    attestations = package.get("attestations")
    if not isinstance(attestations, list) or len(attestations) == 0:
        raise HTTPException(422, "Gói đa chữ ký không chứa danh sách attestations")

    workflow_policy = package.get("workflow_policy")
    if not isinstance(workflow_policy, dict) or not isinstance(workflow_policy.get("required_signers"), list):
        raise HTTPException(422, "Gói đa chữ ký thiếu workflow_policy hoặc required_signers")

    computed_policy_sha256 = hashlib.sha256(canonicalize(workflow_policy)).hexdigest()
    policy_tampered = (
        expected_policy_sha256 is not None and computed_policy_sha256 != expected_policy_sha256
    ) or (
        package.get("workflow_policy_sha256") is not None and package.get("workflow_policy_sha256") != computed_policy_sha256
    )

    computed_sha256 = hashlib.sha256(pdf_bytes).hexdigest()
    pkg_sha256 = package.get("document_sha256")
    doc_intact = (computed_sha256 == pkg_sha256) and (workflow_policy.get("document_sha256") == computed_sha256)

    results = []
    all_crypto_ok = True
    all_doc_ok = doc_intact
    all_trust_ok = True
    all_identity_ca_trusted = True
    verified_participant_keys: set[tuple[str, str, int]] = set()
    require_pki = bool(workflow_policy.get("require_pki", False))

    for item in attestations:
        manifest = item.get("manifest") or {}
        sig_b64 = item.get("signature_b64") or ""
        pub_pem = item.get("public_key_pem") or ""
        cert_pem = item.get("certificate_pem")
        tsa_b64 = item.get("timestamp_token_b64")

        manifest_doc_ok = doc_intact and manifest.get("document_sha256") == computed_sha256
        if not manifest_doc_ok:
            all_doc_ok = False

        if manifest.get("workflow_policy_sha256") != computed_policy_sha256:
            policy_tampered = True

        crypto_ok = False
        try:
            canonical_bytes = canonicalize(manifest)
            pub_key = serialization.load_pem_public_key(pub_pem.encode("utf-8"))
            if not isinstance(pub_key, rsa.RSAPublicKey) or pub_key.key_size != 3072:
                raise ValueError("Invalid key profile")
            spki_der = pub_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            if hashlib.sha256(spki_der).hexdigest() != manifest.get("signer_fingerprint"):
                raise ValueError("Fingerprint mismatch")
            pub_key.verify(
                base64.b64decode(sig_b64, validate=True),
                canonical_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                hashes.SHA256(),
            )
            crypto_ok = True
        except Exception:
            crypto_ok = False
            all_crypto_ok = False

        cert_status = "SELF_DECLARED_KEY_UNVERIFIED_IDENTITY"
        if cert_pem or manifest.get("certificate_sha256"):
            c_res = inspect_certificate(
                None,
                cert_pem or "",
                roots=roots,
                expected_user=manifest.get("signer_user_id"),
                expected_fingerprint=manifest.get("certificate_sha256"),
            )
            if c_res.get("verified"):
                cert_status = "INTERNAL_CA_TRUSTED"
            else:
                cert_status = "UNTRUSTED_OR_INVALID"
                all_trust_ok = False
                all_identity_ca_trusted = False
        else:
            all_identity_ca_trusted = False
            if require_pki:
                all_trust_ok = False

        tsa_status = "NOT_PRESENT"
        if tsa_b64:
            try:
                verify_timestamp(tsa_b64, sig_b64, db=None)
                tsa_status = "VALID_INTERNAL_TSA"
            except Exception:
                tsa_status = "INVALID_TSA"
                all_trust_ok = False

        if crypto_ok and manifest_doc_ok and manifest.get("workflow_policy_sha256") == computed_policy_sha256:
            verified_participant_keys.add((
                str(manifest.get("participant_id", "")),
                str(manifest.get("signer_user_id", "")),
                int(manifest.get("signing_step_id", 0) or 0),
            ))

        results.append({
            "participant_id": item.get("participant_id"),
            "signing_step": item.get("signing_step"),
            "signer_user_id": manifest.get("signer_user_id"),
            "cryptographic_validity": "VALID" if crypto_ok else "INVALID",
            "document_integrity": "UNCHANGED" if manifest_doc_ok else "TAMPERED",
            "certificate_trust": cert_status,
            "tsa_status": tsa_status,
        })

    required_keys = {
        (str(r.get("participant_id", "")), str(r.get("user_id", "")), int(r.get("signing_step", 0) or 0))
        for r in workflow_policy["required_signers"]
    }
    missing_signers = len(required_keys - verified_participant_keys)

    if policy_tampered:
        overall = "POLICY_TAMPERED"
    elif not all_doc_ok:
        overall = "INTEGRITY_COMPROMISED"
    elif not all_crypto_ok:
        overall = "SIGNATURE_INVALID"
    elif missing_signers > 0:
        overall = "WORKFLOW_INCOMPLETE"
    elif not all_trust_ok:
        overall = "UNVERIFIABLE"
    else:
        overall = "ALL_VALID"

    return {
        "package_version": 3,
        "workflow_id": workflow_policy.get("workflow_id"),
        "document_sha256": computed_sha256,
        "policy_sha256": computed_policy_sha256,
        "overall_status": overall,
        "identity_verified_by_ca": all_identity_ca_trusted,
        "verified_count": len(verified_participant_keys & required_keys),
        "required_signers_count": len(required_keys),
        "total_attestations": len(results),
        "signers": results,
    }


def verify_workflow_signatures(
    db: Session,
    workflow_id: str,
    user_id: str | None,
    storage: IStorageService,
) -> WorkflowVerificationResponse:
    if user_id is not None:
        wf, _ = _require_access(db, user_id, workflow_id)
    else:
        wf = db.get(SigningWorkflow, workflow_id)
        if wf is None:
            raise HTTPException(404, "Không tìm thấy quy trình ký")

    version = db.get(DocumentVersion, wf.document_version_id)
    if version is None:
        raise HTTPException(404, "Phiên bản tài liệu không tồn tại")

    # Verify stored PDF bytes hash
    pdf_unchanged = True
    try:
        with verified_file(storage, version) as stream:
            actual_hash = hashlib.sha256(stream.read()).hexdigest()
        if actual_hash != version.file_sha256:
            pdf_unchanged = False
    except Exception:
        pdf_unchanged = False

    participants = sorted(wf.participants, key=lambda p: p.sequence_order)
    signers: list[SignerVerificationDetail] = []
    any_invalid = False
    any_revoked = False

    for p in participants:
        if p.status != "SIGNED" or p.attestation is None:
            continue
        att = p.attestation
        u = db.get(User, p.user_id)
        key = db.get(PublicKey, att.key_id)

        crypto_status = "INVALID"
        doc_integrity = "UNCHANGED" if (pdf_unchanged and att.document_sha256 == version.file_sha256) else "TAMPERED"
        cert_trust = "SELF_REGISTERED"
        cert_subject = None
        rev_status = "UNKNOWN"
        tsa_status = "NOT_PRESENT"
        tsa_time = None
        declared_ts = ""

        try:
            manifest_obj = parse_strict_json(att.canonical_manifest_json)
            declared_ts = str(manifest_obj.get("signing_timestamp", ""))
            canonical_bytes = canonicalize(manifest_obj)
            if hashlib.sha256(canonical_bytes).hexdigest() == att.manifest_sha256 and key is not None:
                pub = serialization.load_pem_public_key(key.spki_pem.encode("utf-8"))
                pub.verify(
                    base64.b64decode(att.signature_b64, validate=True),
                    canonical_bytes,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                    hashes.SHA256(),
                )
                crypto_status = "VALID"
        except Exception:
            crypto_status = "INVALID"
            any_invalid = True

        if key is not None:
            rev_status = "REVOKED" if (key.status == KeyStatus.REVOKED or key.revoked_at is not None) else "ACTIVE"
            if rev_status == "REVOKED":
                any_revoked = True

        if att.certificate_id:
            cert = db.get(Certificate, att.certificate_id)
            if cert is not None:
                c_res = inspect_certificate(
                    db,
                    cert.certificate_pem,
                    expected_user=att.signer_user_id,
                    expected_fingerprint=att.certificate_sha256,
                )
                cert_subject = c_res.get("subject")
                if c_res.get("certificate_revocation") == "REVOKED":
                    rev_status = "REVOKED"
                    any_revoked = True
                if c_res.get("verified"):
                    cert_trust = "INTERNAL_CA_TRUSTED"
                else:
                    cert_trust = "CA_INVALID"
                    any_invalid = True

        if att.timestamp_token_b64:
            try:
                proof = verify_timestamp(att.timestamp_token_b64, att.signature_b64, db)
                tsa_status = "VALID_INTERNAL_TSA"
                tsa_time = proof["time"]
            except Exception:
                tsa_status = "INVALID_TSA"
                any_invalid = True

        if doc_integrity != "UNCHANGED":
            any_invalid = True

        signers.append(
            SignerVerificationDetail(
                participant_id=p.id,
                signer_user_id=att.signer_user_id,
                signer_name=u.full_name if u else "",
                signer_email=u.email if u else "",
                role=p.role,
                signing_step=p.sequence_order,
                key_fingerprint=key.fingerprint if key else "",
                cryptographic_validity=crypto_status,
                document_integrity=doc_integrity,
                certificate_trust=cert_trust,
                certificate_subject=cert_subject,
                revocation_status=rev_status,
                tsa_status=tsa_status,
                tsa_time=tsa_time,
                declared_timestamp=declared_ts,
                signed_at=att.signed_at,
            )
        )

    if not pdf_unchanged:
        overall = "INTEGRITY_COMPROMISED"
    elif any_invalid or any_revoked:
        overall = "SIGNATURE_INVALID"
    elif wf.status == "COMPLETED" and len(signers) == len(participants) and len(signers) > 0:
        overall = "ALL_VALID"
    elif len(signers) > 0:
        overall = "PARTIALLY_SIGNED"
    else:
        overall = "WORKFLOW_INCOMPLETE"

    return WorkflowVerificationResponse(
        workflow_id=wf.id,
        document_id=wf.document_id,
        document_version_id=wf.document_version_id,
        document_sha256=version.file_sha256,
        signing_mode=wf.signing_mode,
        workflow_status=wf.status,
        overall_status=overall,
        signed_count=len(signers),
        total_participants=len(participants),
        signers=signers,
        checked_at=datetime.now(timezone.utc),
    )
