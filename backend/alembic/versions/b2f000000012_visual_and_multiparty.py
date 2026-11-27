"""Add QR reservations, multi-party signing workflows, and signature attestations."""
from alembic import op
import sqlalchemy as sa

revision = "b2f000000012"
down_revision = "b1f000000011"
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        "qr_reservations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("document_id", sa.String(36), sa.ForeignKey("documents.id"), nullable=False, index=True),
        sa.Column("source_version_id", sa.String(36), sa.ForeignKey("document_versions.id"), nullable=False),
        sa.Column("target_version_id", sa.String(36), sa.ForeignKey("document_versions.id"), nullable=True, index=True),
        sa.Column("workflow_id", sa.String(36), nullable=True, index=True),
        sa.Column("owner_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False, index=True),
        sa.Column("token_hash", sa.String(64), nullable=False, unique=True, index=True),
        sa.Column("status", sa.String(16), nullable=False, server_default="RESERVED"),
        sa.Column("share_token_id", sa.String(36), sa.ForeignKey("share_tokens.id"), nullable=True),
        sa.Column("label", sa.String(100), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("length(token_hash) = 64", name="qr_res_token_hash_length"),
        sa.CheckConstraint("status IN ('RESERVED', 'ACTIVATED', 'REVOKED', 'EXPIRED', 'CANCELLED')", name="qr_res_status_check"),
    )
    from backend.app.models.visual_stamp import QR_RESERVATION_GUARDS
    for guard in QR_RESERVATION_GUARDS:
        op.execute(guard)

    op.create_table(
        "signing_workflows",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("document_id", sa.String(36), sa.ForeignKey("documents.id"), nullable=False, index=True),
        sa.Column("document_version_id", sa.String(36), sa.ForeignKey("document_versions.id"), nullable=False, index=True),
        sa.Column("owner_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False, index=True),
        sa.Column("title", sa.String(255), nullable=False),
        sa.Column("signing_mode", sa.String(16), nullable=False, server_default="SEQUENTIAL"),
        sa.Column("completion_policy", sa.String(32), nullable=False, server_default="ALL_REQUIRED_SIGNERS"),
        sa.Column("status", sa.String(24), nullable=False, server_default="PENDING"),
        sa.Column("require_pki", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("require_tsa", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("qr_reservation_id", sa.String(36), sa.ForeignKey("qr_reservations.id"), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("completed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("cancelled_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("signing_mode IN ('SEQUENTIAL', 'PARALLEL')", name="wf_mode_check"),
        sa.CheckConstraint("completion_policy IN ('ALL_REQUIRED_SIGNERS')", name="wf_policy_check"),
        sa.CheckConstraint(
            "status IN ('DRAFT', 'PENDING', 'IN_PROGRESS', 'PARTIALLY_SIGNED', 'COMPLETED', 'DECLINED', 'CANCELLED', 'EXPIRED')",
            name="wf_status_check",
        ),
    )

    op.create_table(
        "workflow_participants",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("workflow_id", sa.String(36), sa.ForeignKey("signing_workflows.id"), nullable=False, index=True),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False, index=True),
        sa.Column("role", sa.String(64), nullable=False, server_default="SIGNER"),
        sa.Column("sequence_order", sa.Integer(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False, server_default="PENDING"),
        sa.Column("stamp_slot_index", sa.Integer(), nullable=True),
        sa.Column("invited_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("accepted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("signed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("declined_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decline_reason", sa.String(500), nullable=True),
        sa.UniqueConstraint("workflow_id", "user_id", name="uq_wf_participant_user"),
        sa.UniqueConstraint("workflow_id", "sequence_order", name="uq_wf_participant_order"),
        sa.CheckConstraint("sequence_order >= 1", name="wf_participant_seq_positive"),
        sa.CheckConstraint("status IN ('PENDING', 'ACCEPTED', 'SIGNED', 'DECLINED', 'EXPIRED')", name="wf_participant_status_check"),
    )

    op.create_table(
        "workflow_signing_sessions",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("workflow_id", sa.String(36), sa.ForeignKey("signing_workflows.id"), nullable=False, index=True),
        sa.Column("participant_id", sa.String(36), sa.ForeignKey("workflow_participants.id"), nullable=False, index=True),
        sa.Column("user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False, index=True),
        sa.Column("key_id", sa.String(36), sa.ForeignKey("public_keys.id"), nullable=False),
        sa.Column("signing_nonce", sa.String(64), nullable=False, unique=True, index=True),
        sa.Column("manifest_sha256", sa.String(64), nullable=False),
        sa.Column("canonical_manifest_json", sa.Text(), nullable=False),
        sa.Column("is_used", sa.Boolean(), nullable=False, server_default=sa.text("0")),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("consumed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("length(signing_nonce) >= 32", name="wf_sess_nonce_len"),
        sa.CheckConstraint("length(manifest_sha256) = 64", name="wf_sess_hash_len"),
    )

    op.create_table(
        "signature_attestations",
        sa.Column("id", sa.String(36), primary_key=True),
        sa.Column("workflow_id", sa.String(36), sa.ForeignKey("signing_workflows.id"), nullable=False, index=True),
        sa.Column("participant_id", sa.String(36), sa.ForeignKey("workflow_participants.id"), nullable=False, index=True),
        sa.Column("document_version_id", sa.String(36), sa.ForeignKey("document_versions.id"), nullable=False, index=True),
        sa.Column("document_sha256", sa.String(64), nullable=False),
        sa.Column("signer_user_id", sa.String(36), sa.ForeignKey("users.id"), nullable=False, index=True),
        sa.Column("key_id", sa.String(36), sa.ForeignKey("public_keys.id"), nullable=False),
        sa.Column("certificate_id", sa.String(36), sa.ForeignKey("certificates.id"), nullable=True),
        sa.Column("certificate_sha256", sa.String(64), nullable=True),
        sa.Column("algorithm", sa.String(32), nullable=False, server_default="RSA-PSS-3072"),
        sa.Column("canonical_manifest_json", sa.Text(), nullable=False),
        sa.Column("manifest_sha256", sa.String(64), nullable=False, index=True),
        sa.Column("signature_b64", sa.Text(), nullable=False),
        sa.Column("manifest_version", sa.Integer(), nullable=False, server_default="3"),
        sa.Column("timestamp_token_b64", sa.Text(), nullable=True),
        sa.Column("signed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("participant_id", name="uq_attestation_participant"),
        sa.CheckConstraint("length(document_sha256) = 64", name="att_doc_sha_len"),
        sa.CheckConstraint("length(manifest_sha256) = 64", name="att_man_sha_len"),
        sa.CheckConstraint("algorithm IN ('RSA-PSS-3072')", name="att_alg_check"),
        sa.CheckConstraint("manifest_version IN (3)", name="att_manifest_ver_check"),
    )
    from backend.app.models.workflow import ATTESTATION_GUARDS
    for guard in ATTESTATION_GUARDS:
        op.execute(guard)


def downgrade():
    if op.get_bind().exec_driver_sql("SELECT count(*) FROM signature_attestations").scalar_one():
        raise RuntimeError("Attestation evidence retention forbids downgrade")
    op.drop_table("signature_attestations")
    op.drop_table("workflow_signing_sessions")
    op.drop_table("workflow_participants")
    op.drop_table("signing_workflows")
    op.drop_table("qr_reservations")
