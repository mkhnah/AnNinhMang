"""Lifecycle management for QR verification link reservations (RESERVED -> ACTIVATED / REVOKED)."""
import base64
import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import urljoin

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.models.document import Document, DocumentVersion, VersionState
from backend.app.models.enums import KeyStatus
from backend.app.models.key import PublicKey
from backend.app.models.share import ShareToken
from backend.app.models.signature import Signature
from backend.app.models.visual_stamp import QrReservation
from backend.app.models.workflow import SignatureAttestation, SigningWorkflow, WorkflowParticipant
from backend.app.schemas.visual_stamp import QrReservationResponse, QrReserveRequest
from backend.app.services.audit_service import append_audit, log_access_denied
from backend.app.services.document_service import owned_document, owned_version


def _to_response(row: QrReservation, reserved_url: str | None = None) -> QrReservationResponse:
    return QrReservationResponse(
        id=row.id,
        document_id=row.document_id,
        source_version_id=row.source_version_id,
        target_version_id=row.target_version_id,
        status=row.status,
        reserved_url=reserved_url,
        share_token_id=row.share_token_id,
        label=row.label,
        expires_at=row.expires_at,
        created_at=row.created_at,
        activated_at=row.activated_at,
        revoked_at=row.revoked_at,
    )


def create_reservation(
    db: Session,
    user_id: str,
    document_id: str,
    req: QrReserveRequest,
) -> QrReservationResponse:
    doc = owned_document(db, document_id, user_id)
    version = owned_version(db, document_id, req.source_version_id, user_id)

    raw_token = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode("ascii")
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=req.expires_in_days)
    res_id = str(uuid.uuid4())
    clean_label = req.label.strip()[:100] if req.label else None

    row = QrReservation(
        id=res_id,
        document_id=str(doc.id),
        source_version_id=str(version.id),
        owner_id=user_id,
        token_hash=token_hash,
        status="RESERVED",
        label=clean_label,
        expires_at=expires_at,
    )
    try:
        db.add(row)
        db.flush()
        append_audit(
            db,
            "QR_RESERVATION_CREATED",
            actor_id=user_id,
            target_type="QR_RESERVATION",
            target_id=res_id,
            details={"document_id": str(doc.id)},
        )
        db.commit()
        db.refresh(row)
    except Exception:
        db.rollback()
        raise

    base = settings.PUBLIC_APP_BASE_URL.rstrip("/") + "/"
    reserved_url = urljoin(base, f"verify/share/{raw_token}")
    return _to_response(row, reserved_url=reserved_url)


def list_reservations(db: Session, user_id: str, document_id: str) -> list[QrReservationResponse]:
    owned_document(db, document_id, user_id)
    rows = db.scalars(
        select(QrReservation)
        .where(QrReservation.document_id == str(document_id), QrReservation.owner_id == user_id)
        .order_by(QrReservation.created_at.desc())
    ).all()
    return [_to_response(r) for r in rows]


def _has_valid_signing_evidence(db: Session, version: DocumentVersion) -> bool:
    if version.state == VersionState.SIGNED:
        sig = db.scalar(select(Signature).where(Signature.version_id == version.id))
        if sig is not None:
            key = db.get(PublicKey, sig.key_id)
            if key is not None and key.status == KeyStatus.ACTIVE and key.revoked_at is None:
                return True

    wf = db.scalar(
        select(SigningWorkflow).where(
            SigningWorkflow.document_version_id == version.id,
            SigningWorkflow.status == "COMPLETED",
        )
    )
    if wf is not None:
        participants = db.scalars(
            select(WorkflowParticipant).where(WorkflowParticipant.workflow_id == wf.id)
        ).all()
        attestations = db.scalars(
            select(SignatureAttestation).where(SignatureAttestation.workflow_id == wf.id)
        ).all()
        if participants and all(p.status == "SIGNED" for p in participants) and len(attestations) == len(participants):
            return True
    return False


def activate_reservation(db: Session, user_id: str, reservation_id: str) -> QrReservationResponse:
    row = db.get(QrReservation, reservation_id)
    if row is None or row.owner_id != user_id:
        log_access_denied(db, user_id, "QR_RESERVATION", reservation_id, reason="RESOURCE_UNAVAILABLE")
        raise HTTPException(404, "Không tìm thấy đặt chỗ QR")

    if row.status in ("REVOKED", "CANCELLED"):
        raise HTTPException(409, "Đặt chỗ QR đã bị thu hồi hoặc hủy bỏ")
    if row.status == "ACTIVATED":
        return _to_response(row)

    now = datetime.now(timezone.utc)
    exp = row.expires_at.replace(tzinfo=timezone.utc) if row.expires_at.tzinfo is None else row.expires_at
    if exp <= now:
        row.status = "EXPIRED"
        db.commit()
        raise HTTPException(410, "Đặt chỗ QR đã hết hạn")

    target_id = row.target_version_id or row.source_version_id
    version = db.get(DocumentVersion, target_id)
    if version is None or not _has_valid_signing_evidence(db, version):
        raise HTTPException(409, "Tài liệu chưa hoàn tất ký số hợp lệ để kích hoạt mã QR")

    share_id = str(uuid.uuid4())
    try:
        share = ShareToken(
            id=share_id,
            version_id=version.id,
            created_by=user_id,
            token_hash=row.token_hash,
            expires_at=row.expires_at,
            label=row.label,
        )
        db.add(share)
        db.flush()
        row.status = "ACTIVATED"
        row.share_token_id = share_id
        row.activated_at = now
        append_audit(
            db,
            "QR_ACTIVATED",
            actor_id=user_id,
            target_type="QR_RESERVATION",
            target_id=row.id,
            details={"document_id": row.document_id, "version_id": version.id},
        )
        db.commit()
        db.refresh(row)
        return _to_response(row)
    except Exception:
        db.rollback()
        raise


def revoke_reservation(db: Session, user_id: str, reservation_id: str) -> QrReservationResponse:
    row = db.get(QrReservation, reservation_id)
    if row is None or row.owner_id != user_id:
        log_access_denied(db, user_id, "QR_RESERVATION", reservation_id, reason="RESOURCE_UNAVAILABLE")
        raise HTTPException(404, "Không tìm thấy đặt chỗ QR")

    if row.status == "REVOKED":
        return _to_response(row)

    now = datetime.now(timezone.utc)
    try:
        row.status = "REVOKED"
        row.revoked_at = now
        if row.share_token_id:
            share = db.get(ShareToken, row.share_token_id)
            if share is not None and share.revoked_at is None:
                share.revoked_at = now
        append_audit(
            db,
            "QR_REVOKED",
            actor_id=user_id,
            target_type="QR_RESERVATION",
            target_id=row.id,
        )
        db.commit()
        db.refresh(row)
        return _to_response(row)
    except Exception:
        db.rollback()
        raise
