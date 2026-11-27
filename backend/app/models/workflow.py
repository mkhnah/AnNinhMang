"""Multi-party digital signing workflow models and immutable attestations."""
import uuid
from sqlalchemy import (
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    DDL,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    event,
)
from sqlalchemy.orm import relationship

from backend.app.core.database import Base
from backend.app.models.user import utc_now


class SigningWorkflow(Base):
    __tablename__ = "signing_workflows"
    __table_args__ = (
        CheckConstraint("signing_mode IN ('SEQUENTIAL', 'PARALLEL')", name="wf_mode_check"),
        CheckConstraint("completion_policy IN ('ALL_REQUIRED_SIGNERS')", name="wf_policy_check"),
        CheckConstraint(
            "status IN ('DRAFT', 'PENDING', 'IN_PROGRESS', 'PARTIALLY_SIGNED', 'COMPLETED', 'DECLINED', 'CANCELLED', 'EXPIRED')",
            name="wf_status_check",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    document_id = Column(String(36), ForeignKey("documents.id"), nullable=False, index=True)
    document_version_id = Column(String(36), ForeignKey("document_versions.id"), nullable=False, index=True)
    owner_id = Column(String(36), ForeignKey("users.id"), nullable=False, index=True)
    title = Column(String(255), nullable=False)

    signing_mode = Column(String(16), nullable=False, default="SEQUENTIAL")
    completion_policy = Column(String(32), nullable=False, default="ALL_REQUIRED_SIGNERS")
    status = Column(String(24), nullable=False, default="PENDING")

    require_pki = Column(Boolean, nullable=False, default=False)
    require_tsa = Column(Boolean, nullable=False, default=False)
    qr_reservation_id = Column(String(36), ForeignKey("qr_reservations.id"), nullable=True)

    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    cancelled_at = Column(DateTime(timezone=True), nullable=True)

    document = relationship("Document")
    version = relationship("DocumentVersion")
    owner = relationship("User")
    participants = relationship(
        "WorkflowParticipant",
        back_populates="workflow",
        order_by="WorkflowParticipant.sequence_order",
    )
    attestations = relationship("SignatureAttestation", back_populates="workflow")


class WorkflowParticipant(Base):
    __tablename__ = "workflow_participants"
    __table_args__ = (
        UniqueConstraint("workflow_id", "user_id", name="uq_wf_participant_user"),
        UniqueConstraint("workflow_id", "sequence_order", name="uq_wf_participant_order"),
        CheckConstraint("sequence_order >= 1", name="wf_participant_seq_positive"),
        CheckConstraint(
            "status IN ('PENDING', 'ACCEPTED', 'SIGNED', 'DECLINED', 'EXPIRED')",
            name="wf_participant_status_check",
        ),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    workflow_id = Column(String(36), ForeignKey("signing_workflows.id"), nullable=False, index=True)
    user_id = Column(String(36), ForeignKey("users.id"), nullable=False, index=True)
    role = Column(String(64), nullable=False, default="SIGNER")
    sequence_order = Column(Integer, nullable=False)
    status = Column(String(16), nullable=False, default="PENDING")
    stamp_slot_index = Column(Integer, nullable=True)

    invited_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)
    accepted_at = Column(DateTime(timezone=True), nullable=True)
    signed_at = Column(DateTime(timezone=True), nullable=True)
    declined_at = Column(DateTime(timezone=True), nullable=True)
    decline_reason = Column(String(500), nullable=True)

    workflow = relationship("SigningWorkflow", back_populates="participants")
    user = relationship("User")
    attestation = relationship("SignatureAttestation", back_populates="participant", uselist=False)


class WorkflowSigningSession(Base):
    __tablename__ = "workflow_signing_sessions"
    __table_args__ = (
        CheckConstraint("length(signing_nonce) >= 32", name="wf_sess_nonce_len"),
        CheckConstraint("length(manifest_sha256) = 64", name="wf_sess_hash_len"),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    workflow_id = Column(String(36), ForeignKey("signing_workflows.id"), nullable=False, index=True)
    participant_id = Column(String(36), ForeignKey("workflow_participants.id"), nullable=False, index=True)
    user_id = Column(String(36), ForeignKey("users.id"), nullable=False, index=True)
    key_id = Column(String(36), ForeignKey("public_keys.id"), nullable=False)

    signing_nonce = Column(String(64), nullable=False, unique=True, index=True)
    manifest_sha256 = Column(String(64), nullable=False)
    canonical_manifest_json = Column(Text, nullable=False)

    is_used = Column(Boolean, default=False, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    consumed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)


class SignatureAttestation(Base):
    """Immutable per-participant RSA-PSS signature attestation bound to a workflow & version."""
    __tablename__ = "signature_attestations"
    __table_args__ = (
        UniqueConstraint("participant_id", name="uq_attestation_participant"),
        CheckConstraint("length(document_sha256) = 64", name="att_doc_sha_len"),
        CheckConstraint("length(manifest_sha256) = 64", name="att_man_sha_len"),
        CheckConstraint("algorithm IN ('RSA-PSS-3072')", name="att_alg_check"),
        CheckConstraint("manifest_version IN (3)", name="att_manifest_ver_check"),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    workflow_id = Column(String(36), ForeignKey("signing_workflows.id"), nullable=False, index=True)
    participant_id = Column(String(36), ForeignKey("workflow_participants.id"), nullable=False, index=True)
    document_version_id = Column(String(36), ForeignKey("document_versions.id"), nullable=False, index=True)
    document_sha256 = Column(String(64), nullable=False)
    signer_user_id = Column(String(36), ForeignKey("users.id"), nullable=False, index=True)
    key_id = Column(String(36), ForeignKey("public_keys.id"), nullable=False)
    certificate_id = Column(String(36), ForeignKey("certificates.id"), nullable=True)
    certificate_sha256 = Column(String(64), nullable=True)

    algorithm = Column(String(32), nullable=False, default="RSA-PSS-3072")
    canonical_manifest_json = Column(Text, nullable=False)
    manifest_sha256 = Column(String(64), nullable=False, index=True)
    signature_b64 = Column(Text, nullable=False)
    manifest_version = Column(Integer, nullable=False, default=3)
    timestamp_token_b64 = Column(Text, nullable=True)

    signed_at = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), default=utc_now, nullable=False)

    workflow = relationship("SigningWorkflow", back_populates="attestations")
    participant = relationship("WorkflowParticipant", back_populates="attestation")
    signer = relationship("User")
    key = relationship("PublicKey")
    certificate = relationship("Certificate")


ATTESTATION_GUARDS = (
    """CREATE TRIGGER attestation_no_update BEFORE UPDATE ON signature_attestations
    WHEN NEW.id IS NOT OLD.id OR NEW.workflow_id IS NOT OLD.workflow_id
      OR NEW.participant_id IS NOT OLD.participant_id OR NEW.document_version_id IS NOT OLD.document_version_id
      OR NEW.document_sha256 IS NOT OLD.document_sha256 OR NEW.signer_user_id IS NOT OLD.signer_user_id
      OR NEW.key_id IS NOT OLD.key_id OR NEW.canonical_manifest_json IS NOT OLD.canonical_manifest_json
      OR NEW.manifest_sha256 IS NOT OLD.manifest_sha256 OR NEW.signature_b64 IS NOT OLD.signature_b64
      OR NEW.signed_at IS NOT OLD.signed_at
      OR (OLD.timestamp_token_b64 IS NOT NULL AND NEW.timestamp_token_b64 IS NOT OLD.timestamp_token_b64)
    BEGIN SELECT RAISE(ABORT, 'Attestation evidence is immutable'); END;""",
    """CREATE TRIGGER attestation_no_delete BEFORE DELETE ON signature_attestations
    BEGIN SELECT RAISE(ABORT, 'Attestation retention forbids deletion'); END;""",
)
for guard in ATTESTATION_GUARDS:
    event.listen(SignatureAttestation.__table__, "after_create", DDL(guard).execute_if(dialect="sqlite"))
