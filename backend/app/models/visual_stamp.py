"""Pending verification link reservations for QR codes embedded prior to signing."""
import uuid
from sqlalchemy import CheckConstraint, Column, DateTime, DDL, ForeignKey, String, event
from sqlalchemy.orm import relationship

from backend.app.core.database import Base
from backend.app.models.user import utc_now


class QrReservation(Base):
    """
    Holds a reserved verification token hash embedded in a stamped PDF before signing.
    Cannot disclose document metadata until status == 'ACTIVATED' and a valid ShareToken exists.
    """
    __tablename__ = "qr_reservations"
    __table_args__ = (
        CheckConstraint("length(token_hash) = 64", name="qr_res_token_hash_length"),
        CheckConstraint(
            "status IN ('RESERVED', 'ACTIVATED', 'REVOKED', 'EXPIRED', 'CANCELLED')",
            name="qr_res_status_check",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    document_id = Column(String(36), ForeignKey("documents.id"), nullable=False, index=True)
    source_version_id = Column(String(36), ForeignKey("document_versions.id"), nullable=False)
    target_version_id = Column(String(36), ForeignKey("document_versions.id"), nullable=True, index=True)
    workflow_id = Column(String(36), nullable=True, index=True)
    owner_id = Column(String(36), ForeignKey("users.id"), nullable=False, index=True)

    token_hash = Column(String(64), nullable=False, unique=True, index=True)
    status = Column(String(16), nullable=False, default="RESERVED")
    share_token_id = Column(String(36), ForeignKey("share_tokens.id"), nullable=True)
    label = Column(String(100), nullable=True)

    expires_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    activated_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)

    document = relationship("Document")
    owner = relationship("User")


QR_RESERVATION_GUARDS = (
    """CREATE TRIGGER qr_reservation_immutable BEFORE UPDATE ON qr_reservations
    WHEN NEW.id IS NOT OLD.id OR NEW.document_id IS NOT OLD.document_id
      OR NEW.source_version_id IS NOT OLD.source_version_id
      OR NEW.owner_id IS NOT OLD.owner_id OR NEW.token_hash IS NOT OLD.token_hash
      OR NEW.created_at IS NOT OLD.created_at
      OR (OLD.status = 'REVOKED' AND NEW.status != 'REVOKED')
      OR (OLD.status = 'CANCELLED' AND NEW.status != 'CANCELLED')
    BEGIN SELECT RAISE(ABORT, 'QR reservation evidence is immutable'); END;""",
    """CREATE TRIGGER qr_reservation_no_delete BEFORE DELETE ON qr_reservations
    BEGIN SELECT RAISE(ABORT, 'QR reservation retention forbids deletion'); END;""",
)
for guard in QR_RESERVATION_GUARDS:
    event.listen(QrReservation.__table__, "after_create", DDL(guard).execute_if(dialect="sqlite"))
