"""Stage group PDFs and retain their uploader signatures."""
from alembic import op
import sqlalchemy as sa

revision = 'b4f000000014'
down_revision = 'b3f000000013'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'group_uploads',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('group_id', sa.String(36), nullable=False),
        sa.Column('folder_id', sa.String(36), nullable=False),
        sa.Column('existing_document_id', sa.String(36), sa.ForeignKey('group_documents.document_id')),
        sa.Column('uploader_id', sa.String(36), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('membership_joined_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('key_id', sa.String(36), sa.ForeignKey('public_keys.id'), nullable=False),
        sa.Column('signer_fingerprint', sa.String(64), nullable=False),
        sa.Column('signing_nonce', sa.String(43), nullable=False, unique=True),
        sa.Column('title', sa.String(255), nullable=False),
        sa.Column('original_filename', sa.String(255), nullable=False),
        sa.Column('file_sha256', sa.String(64), nullable=False),
        sa.Column('file_size_bytes', sa.Integer(), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('expires_at', sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(['group_id', 'folder_id'], ['group_folders.group_id', 'group_folders.id']),
    )
    op.create_index('ix_group_uploads_expires_at', 'group_uploads', ['expires_at'])
    op.create_table(
        'group_upload_signatures',
        sa.Column('version_id', sa.String(36), sa.ForeignKey('document_versions.id'), primary_key=True),
        sa.Column('group_id', sa.String(36), sa.ForeignKey('groups.id'), nullable=False),
        sa.Column('uploader_id', sa.String(36), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('key_id', sa.String(36), sa.ForeignKey('public_keys.id'), nullable=False),
        sa.Column('canonical_manifest_json', sa.Text(), nullable=False),
        sa.Column('manifest_sha256', sa.String(64), nullable=False),
        sa.Column('signature_b64', sa.Text(), nullable=False),
        sa.Column('signed_at', sa.DateTime(timezone=True), nullable=False),
    )
    for operation in ('UPDATE', 'DELETE'):
        op.execute(f'CREATE TRIGGER group_upload_signature_no_{operation.lower()} BEFORE {operation} ON group_upload_signatures '
                   "BEGIN SELECT RAISE(ABORT, 'Upload signature evidence is immutable'); END")


def downgrade():
    connection = op.get_bind()
    for name in ('group_upload_signatures', 'group_uploads'):
        table = sa.table(name)
        if connection.scalar(sa.select(sa.literal(1)).select_from(table).limit(1)) is not None:
            raise RuntimeError('Group uploads require a retention procedure before downgrade')
    op.drop_table('group_upload_signatures')
    op.drop_table('group_uploads')
