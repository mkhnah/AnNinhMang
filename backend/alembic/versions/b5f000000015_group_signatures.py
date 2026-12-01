"""Add group signing credentials, approvals and retained signatures."""
from alembic import op
import sqlalchemy as sa

revision = 'b5f000000015'
down_revision = 'b4f000000014'
branch_labels = None
depends_on = None

PERSONAL_EVIDENCE = 'EXISTS (SELECT 1 FROM signatures WHERE version_id = NEW.id)'
SCOPED_EVIDENCE = f"""(
 (NOT EXISTS (SELECT 1 FROM group_documents WHERE document_id = NEW.document_id) AND {PERSONAL_EVIDENCE})
 OR EXISTS (SELECT 1 FROM group_signatures s
            JOIN group_upload_signatures u ON u.version_id = s.version_id AND u.group_id = s.group_id
            JOIN group_documents d ON d.document_id = NEW.document_id
            JOIN group_folders f ON f.id = d.folder_id AND f.group_id = s.group_id
            WHERE s.version_id = NEW.id)
)"""


def replace_version_trigger(evidence):
    op.execute('DROP TRIGGER IF EXISTS version_immutable')
    op.execute(f"""CREATE TRIGGER version_immutable BEFORE UPDATE ON document_versions
WHEN NEW.id IS NOT OLD.id OR NEW.document_id IS NOT OLD.document_id
 OR NEW.version_no IS NOT OLD.version_no OR NEW.file_sha256 IS NOT OLD.file_sha256
 OR NEW.storage_key IS NOT OLD.storage_key OR NEW.file_size_bytes IS NOT OLD.file_size_bytes
 OR NEW.original_filename IS NOT OLD.original_filename OR NEW.created_at IS NOT OLD.created_at
 OR (OLD.state != NEW.state AND NOT (
     (OLD.state = 'DRAFT' AND NEW.state = 'READY_TO_SIGN')
     OR (OLD.state = 'READY_TO_SIGN' AND NEW.state = 'SIGNED' AND {evidence})
 ))
 OR (OLD.locked_at IS NOT NULL AND NEW.locked_at IS NOT OLD.locked_at)
BEGIN SELECT RAISE(ABORT, 'Immutable version or invalid transition'); END""")


def group_key_fk():
    return sa.ForeignKeyConstraint(['group_id', 'group_key_id'], ['group_signing_keys.group_id', 'group_signing_keys.id'])


def upgrade():
    op.create_table(
        'group_signing_keys',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('group_id', sa.String(36), sa.ForeignKey('groups.id'), nullable=False),
        sa.Column('ca_id', sa.String(36), sa.ForeignKey('certificate_authorities.id'), nullable=False),
        sa.Column('certificate_pem', sa.Text(), nullable=False),
        sa.Column('certificate_sha256', sa.String(64), nullable=False, unique=True),
        sa.Column('not_after', sa.DateTime(timezone=True), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('retired_at', sa.DateTime(timezone=True)),
        sa.UniqueConstraint('group_id', 'id', name='uq_group_signing_key_scope'),
    )
    active = sa.text('retired_at IS NULL')
    op.create_index('uq_group_current_key', 'group_signing_keys', ['group_id'], unique=True,
                    sqlite_where=active, postgresql_where=active)
    op.create_table(
        'group_private_keys',
        sa.Column('key_id', sa.String(36), sa.ForeignKey('group_signing_keys.id'), primary_key=True),
        sa.Column('wrapped_key', sa.LargeBinary(), nullable=False),
    )
    op.create_table(
        'group_signing_challenges',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('group_id', sa.String(36), nullable=False),
        sa.Column('group_key_id', sa.String(36), nullable=False),
        sa.Column('version_id', sa.String(36), sa.ForeignKey('group_upload_signatures.version_id'), nullable=False),
        sa.Column('actor_id', sa.String(36), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('actor_key_id', sa.String(36), sa.ForeignKey('public_keys.id'), nullable=False),
        sa.Column('grant_id', sa.String(36), sa.ForeignKey('group_signing_grants.id'), nullable=False),
        sa.Column('canonical_approval_json', sa.Text(), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        group_key_fk(),
    )
    op.create_index('ix_group_signing_challenges_expires_at', 'group_signing_challenges', ['expires_at'])
    op.create_table(
        'group_signatures',
        sa.Column('version_id', sa.String(36), sa.ForeignKey('group_upload_signatures.version_id'), primary_key=True),
        sa.Column('challenge_id', sa.String(36), nullable=False, unique=True),
        sa.Column('group_id', sa.String(36), nullable=False),
        sa.Column('group_key_id', sa.String(36), nullable=False),
        sa.Column('actor_id', sa.String(36), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('actor_key_id', sa.String(36), sa.ForeignKey('public_keys.id'), nullable=False),
        sa.Column('grant_id', sa.String(36), sa.ForeignKey('group_signing_grants.id'), nullable=False),
        sa.Column('group_name', sa.String(100), nullable=False),
        sa.Column('actor_name', sa.String(255), nullable=False),
        sa.Column('document_title', sa.String(255), nullable=False),
        sa.Column('canonical_approval_json', sa.Text(), nullable=False),
        sa.Column('approval_signature_b64', sa.Text(), nullable=False),
        sa.Column('canonical_manifest_json', sa.Text(), nullable=False),
        sa.Column('manifest_sha256', sa.String(64), nullable=False),
        sa.Column('signature_b64', sa.Text(), nullable=False),
        sa.Column('signed_at', sa.DateTime(timezone=True), nullable=False),
        group_key_fk(),
    )
    op.create_index('ix_group_signatures_history', 'group_signatures', ['group_id', 'signed_at', 'version_id'])
    for table, operations in (('group_signatures', ('UPDATE', 'DELETE')), ('group_signing_keys', ('DELETE',))):
        for operation in operations:
            op.execute(f'CREATE TRIGGER {table}_no_{operation.lower()} BEFORE {operation} ON {table} '
                       "BEGIN SELECT RAISE(ABORT, 'Group signing evidence is immutable'); END")
    op.execute("""CREATE TRIGGER group_signing_key_immutable BEFORE UPDATE ON group_signing_keys
WHEN NEW.id IS NOT OLD.id OR NEW.group_id IS NOT OLD.group_id OR NEW.ca_id IS NOT OLD.ca_id
 OR NEW.certificate_pem IS NOT OLD.certificate_pem OR NEW.certificate_sha256 IS NOT OLD.certificate_sha256
 OR NEW.not_after IS NOT OLD.not_after OR NEW.created_at IS NOT OLD.created_at
 OR (OLD.retired_at IS NOT NULL AND NEW.retired_at IS NOT OLD.retired_at)
BEGIN SELECT RAISE(ABORT, 'Group signing credential is immutable'); END""")
    replace_version_trigger(SCOPED_EVIDENCE)


def downgrade():
    connection = op.get_bind()
    keys = sa.table('group_signing_keys', sa.column('id'))
    if connection.scalar(sa.select(keys.c.id).limit(1)) is not None:
        raise RuntimeError('Group signing credentials require a retention procedure before downgrade')
    replace_version_trigger(PERSONAL_EVIDENCE)
    for table in ('group_signatures', 'group_signing_challenges', 'group_private_keys', 'group_signing_keys'):
        op.drop_table(table)
