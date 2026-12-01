"""Support direct group signing without personal keys and enforce strict group immutability.

Revision ID: b6f000000016
Revises: b5f000000015
Create Date: 2026-11-30 23:05:00.000000
"""

from alembic import op
import sqlalchemy as sa

from backend.app.models.document import IMMUTABILITY_SQL
from backend.app.models.group import (
    GROUP_DOCUMENTS_NO_DELETE_SQL,
    GROUP_DOCUMENTS_NO_SOFT_DELETE_SQL,
    GROUP_FOLDERS_NO_DELETE_SQL,
    GROUP_FOLDERS_NO_SOFT_DELETE_SQL,
    GROUPS_NO_DELETE_SQL,
)


revision = 'b6f000000016'
down_revision = 'b5f000000015'
branch_labels = None
depends_on = None

GROUP_SIGNATURE_TRIGGERS = (
    "CREATE TRIGGER group_signatures_no_update BEFORE UPDATE ON group_signatures "
    "BEGIN SELECT RAISE(ABORT, 'Group signing evidence is immutable'); END",
    "CREATE TRIGGER group_signatures_no_delete BEFORE DELETE ON group_signatures "
    "BEGIN SELECT RAISE(ABORT, 'Group signing evidence is immutable'); END",
)

OLD_IMMUTABILITY_SQL = """CREATE TRIGGER version_immutable BEFORE UPDATE ON document_versions
WHEN NEW.id IS NOT OLD.id OR NEW.document_id IS NOT OLD.document_id
 OR NEW.version_no IS NOT OLD.version_no OR NEW.file_sha256 IS NOT OLD.file_sha256
 OR NEW.storage_key IS NOT OLD.storage_key OR NEW.file_size_bytes IS NOT OLD.file_size_bytes
 OR NEW.original_filename IS NOT OLD.original_filename OR NEW.created_at IS NOT OLD.created_at
 OR (OLD.state != NEW.state AND NOT (
     (OLD.state = 'DRAFT' AND NEW.state = 'READY_TO_SIGN')
     OR (OLD.state = 'READY_TO_SIGN' AND NEW.state = 'SIGNED' AND (
         (NOT EXISTS (SELECT 1 FROM group_documents WHERE document_id = NEW.document_id)
          AND EXISTS (SELECT 1 FROM signatures WHERE version_id = NEW.id))
         OR EXISTS (SELECT 1 FROM group_signatures s
                    JOIN group_upload_signatures u ON u.version_id = s.version_id AND u.group_id = s.group_id
                    JOIN group_documents d ON d.document_id = NEW.document_id
                    JOIN group_folders f ON f.id = d.folder_id AND f.group_id = s.group_id
                    WHERE s.version_id = NEW.id)
     ))
 ))
 OR (OLD.locked_at IS NOT NULL AND NEW.locked_at IS NOT OLD.locked_at)
BEGIN SELECT RAISE(ABORT, 'Immutable version or invalid transition'); END"""


def upgrade():
    op.execute('DROP TRIGGER IF EXISTS version_immutable')
    with op.batch_alter_table('document_versions') as batch_op:
        batch_op.add_column(sa.Column('uploaded_by', sa.String(length=36), nullable=True))

    op.execute("""
        UPDATE document_versions
        SET uploaded_by = (
            SELECT gus.uploader_id FROM group_upload_signatures gus
            WHERE gus.version_id = document_versions.id
        )
        WHERE uploaded_by IS NULL AND EXISTS (
            SELECT 1 FROM group_upload_signatures gus WHERE gus.version_id = document_versions.id
        )
    """)

    op.execute('DROP TRIGGER IF EXISTS group_signatures_no_update')
    op.execute('DROP TRIGGER IF EXISTS group_signatures_no_delete')
    op.execute('DROP INDEX IF EXISTS ix_group_signatures_history')

    op.create_table(
        'group_signatures_new',
        sa.Column('version_id', sa.String(length=36), sa.ForeignKey('document_versions.id'), primary_key=True),
        sa.Column('challenge_id', sa.String(length=36), nullable=False, unique=True),
        sa.Column('group_id', sa.String(length=36), nullable=False),
        sa.Column('group_key_id', sa.String(length=36), nullable=False),
        sa.Column('uploader_id', sa.String(length=36), sa.ForeignKey('users.id'), nullable=True),
        sa.Column('actor_id', sa.String(length=36), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('actor_key_id', sa.String(length=36), sa.ForeignKey('public_keys.id'), nullable=True),
        sa.Column('grant_id', sa.String(length=36), sa.ForeignKey('group_signing_grants.id'), nullable=False),
        sa.Column('group_name', sa.String(length=100), nullable=False),
        sa.Column('actor_name', sa.String(length=255), nullable=False),
        sa.Column('document_title', sa.String(length=255), nullable=False),
        sa.Column('canonical_approval_json', sa.Text(), nullable=True),
        sa.Column('approval_signature_b64', sa.Text(), nullable=True),
        sa.Column('canonical_manifest_json', sa.Text(), nullable=False),
        sa.Column('manifest_sha256', sa.String(length=64), nullable=False),
        sa.Column('signature_b64', sa.Text(), nullable=False),
        sa.Column('timestamp_token_b64', sa.Text(), nullable=True),
        sa.Column('signed_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['group_id', 'group_key_id'], ['group_signing_keys.group_id', 'group_signing_keys.id']),
    )

    op.execute("""
        INSERT INTO group_signatures_new (
            version_id, challenge_id, group_id, group_key_id, uploader_id,
            actor_id, actor_key_id, grant_id, group_name, actor_name, document_title,
            canonical_approval_json, approval_signature_b64,
            canonical_manifest_json, manifest_sha256, signature_b64, timestamp_token_b64, signed_at
        )
        SELECT
            gs.version_id, gs.challenge_id, gs.group_id, gs.group_key_id, gus.uploader_id,
            gs.actor_id, gs.actor_key_id, gs.grant_id, gs.group_name, gs.actor_name, gs.document_title,
            gs.canonical_approval_json, gs.approval_signature_b64,
            gs.canonical_manifest_json, gs.manifest_sha256, gs.signature_b64, NULL, gs.signed_at
        FROM group_signatures gs
        LEFT JOIN group_upload_signatures gus ON gus.version_id = gs.version_id
    """)

    op.drop_table('group_signatures')
    op.rename_table('group_signatures_new', 'group_signatures')
    op.create_index('ix_group_signatures_history', 'group_signatures', ['group_id', 'signed_at', 'version_id'])

    for trigger_sql in GROUP_SIGNATURE_TRIGGERS:
        op.execute(trigger_sql)

    op.execute(IMMUTABILITY_SQL)
    op.execute(GROUPS_NO_DELETE_SQL)
    op.execute(GROUP_FOLDERS_NO_DELETE_SQL)
    op.execute(GROUP_FOLDERS_NO_SOFT_DELETE_SQL)
    op.execute(GROUP_DOCUMENTS_NO_DELETE_SQL)
    op.execute(GROUP_DOCUMENTS_NO_SOFT_DELETE_SQL)


def downgrade():
    conn = op.get_bind()
    missing_approval = conn.execute(
        sa.text('SELECT COUNT(*) FROM group_signatures WHERE actor_key_id IS NULL')
    ).scalar()
    if missing_approval:
        raise RuntimeError('Cannot downgrade group_signatures rows without actor_key_id')
    missing_upload = conn.execute(
        sa.text(
            'SELECT COUNT(*) FROM group_signatures gs '
            'WHERE NOT EXISTS (SELECT 1 FROM group_upload_signatures gus WHERE gus.version_id = gs.version_id)'
        )
    ).scalar()
    if missing_upload:
        raise RuntimeError('Cannot downgrade direct group signatures without group_upload_signatures')

    op.execute('DROP TRIGGER IF EXISTS group_documents_no_soft_delete')
    op.execute('DROP TRIGGER IF EXISTS group_documents_no_delete')
    op.execute('DROP TRIGGER IF EXISTS group_folders_no_soft_delete')
    op.execute('DROP TRIGGER IF EXISTS group_folders_no_delete')
    op.execute('DROP TRIGGER IF EXISTS groups_no_delete')
    op.execute('DROP TRIGGER IF EXISTS version_immutable')
    op.execute('DROP TRIGGER IF EXISTS group_signatures_no_update')
    op.execute('DROP TRIGGER IF EXISTS group_signatures_no_delete')
    op.execute('DROP INDEX IF EXISTS ix_group_signatures_history')

    op.create_table(
        'group_signatures_old',
        sa.Column('version_id', sa.String(length=36), sa.ForeignKey('group_upload_signatures.version_id'), primary_key=True),
        sa.Column('challenge_id', sa.String(length=36), nullable=False, unique=True),
        sa.Column('group_id', sa.String(length=36), nullable=False),
        sa.Column('group_key_id', sa.String(length=36), nullable=False),
        sa.Column('actor_id', sa.String(length=36), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('actor_key_id', sa.String(length=36), sa.ForeignKey('public_keys.id'), nullable=False),
        sa.Column('grant_id', sa.String(length=36), sa.ForeignKey('group_signing_grants.id'), nullable=False),
        sa.Column('group_name', sa.String(length=100), nullable=False),
        sa.Column('actor_name', sa.String(length=255), nullable=False),
        sa.Column('document_title', sa.String(length=255), nullable=False),
        sa.Column('canonical_approval_json', sa.Text(), nullable=False),
        sa.Column('approval_signature_b64', sa.Text(), nullable=False),
        sa.Column('canonical_manifest_json', sa.Text(), nullable=False),
        sa.Column('manifest_sha256', sa.String(length=64), nullable=False),
        sa.Column('signature_b64', sa.Text(), nullable=False),
        sa.Column('signed_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['group_id', 'group_key_id'], ['group_signing_keys.group_id', 'group_signing_keys.id']),
    )
    op.execute("""
        INSERT INTO group_signatures_old (
            version_id, challenge_id, group_id, group_key_id, actor_id, actor_key_id, grant_id,
            group_name, actor_name, document_title, canonical_approval_json, approval_signature_b64,
            canonical_manifest_json, manifest_sha256, signature_b64, signed_at
        )
        SELECT
            version_id, challenge_id, group_id, group_key_id, actor_id, actor_key_id, grant_id,
            group_name, actor_name, document_title, canonical_approval_json, approval_signature_b64,
            canonical_manifest_json, manifest_sha256, signature_b64, signed_at
        FROM group_signatures
    """)
    op.drop_table('group_signatures')
    op.rename_table('group_signatures_old', 'group_signatures')
    op.create_index('ix_group_signatures_history', 'group_signatures', ['group_id', 'signed_at', 'version_id'])

    for trigger_sql in GROUP_SIGNATURE_TRIGGERS:
        op.execute(trigger_sql)

    with op.batch_alter_table('document_versions') as batch_op:
        batch_op.drop_column('uploaded_by')

    op.execute(OLD_IMMUTABILITY_SQL)
