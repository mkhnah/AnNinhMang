"""Add groups, memberships, signing grants and document placement."""
from alembic import op
import sqlalchemy as sa

revision = 'b3f000000013'
down_revision = 'b2f000000012'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table(
        'groups',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('name', sa.String(100), nullable=False),
        sa.Column('leader_id', sa.String(36), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        'group_members',
        sa.Column('group_id', sa.String(36), sa.ForeignKey('groups.id'), primary_key=True),
        sa.Column('user_id', sa.String(36), sa.ForeignKey('users.id'), primary_key=True),
        sa.Column('joined_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('left_at', sa.DateTime(timezone=True)),
    )
    op.create_index('ix_group_members_user_id', 'group_members', ['user_id'])
    op.create_table(
        'group_admissions',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('group_id', sa.String(36), sa.ForeignKey('groups.id'), nullable=False),
        sa.Column('user_id', sa.String(36), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('created_by', sa.String(36), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('kind', sa.String(10), nullable=False),
        sa.Column('status', sa.String(10), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('decided_at', sa.DateTime(timezone=True)),
        sa.Column('decided_by', sa.String(36), sa.ForeignKey('users.id')),
        sa.CheckConstraint("kind IN ('INVITATION', 'REQUEST')", name='group_admission_kind'),
        sa.CheckConstraint("status IN ('PENDING', 'ACCEPTED', 'REJECTED')", name='group_admission_status'),
    )
    op.create_index('ix_group_admissions_group_id', 'group_admissions', ['group_id'])
    op.create_index('ix_group_admissions_user_id', 'group_admissions', ['user_id'])
    pending = sa.text("status = 'PENDING'")
    op.create_index('uq_group_pending_admission', 'group_admissions', ['group_id', 'user_id'],
                    unique=True, sqlite_where=pending, postgresql_where=pending)

    op.create_table(
        'group_signing_grants',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('group_id', sa.String(36), nullable=False),
        sa.Column('user_id', sa.String(36), nullable=False),
        sa.Column('granted_by', sa.String(36), sa.ForeignKey('users.id'), nullable=False),
        sa.Column('granted_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('revoked_by', sa.String(36), sa.ForeignKey('users.id')),
        sa.Column('revoked_at', sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(['group_id', 'user_id'], ['group_members.group_id', 'group_members.user_id']),
    )
    active_grant = sa.text('revoked_at IS NULL')
    op.create_index('uq_group_active_signing_grant', 'group_signing_grants', ['group_id', 'user_id'],
                    unique=True, sqlite_where=active_grant, postgresql_where=active_grant)

    op.create_table(
        'group_folders',
        sa.Column('id', sa.String(36), primary_key=True),
        sa.Column('group_id', sa.String(36), sa.ForeignKey('groups.id'), nullable=False),
        sa.Column('parent_id', sa.String(36)),
        sa.Column('name', sa.String(100), nullable=False),
        sa.Column('created_at', sa.DateTime(timezone=True), nullable=False),
        sa.Column('deleted_at', sa.DateTime(timezone=True)),
        sa.UniqueConstraint('group_id', 'id', name='uq_group_folder_scope'),
        sa.ForeignKeyConstraint(['group_id', 'parent_id'], ['group_folders.group_id', 'group_folders.id']),
        sa.CheckConstraint('parent_id IS NULL OR parent_id != id', name='group_folder_distinct_parent'),
    )
    root = sa.text('parent_id IS NULL')
    op.create_index('uq_group_root_folder', 'group_folders', ['group_id'], unique=True,
                    sqlite_where=root, postgresql_where=root)
    op.create_index('ix_group_folder_children', 'group_folders', ['group_id', 'parent_id'])

    op.create_table(
        'group_documents',
        sa.Column('document_id', sa.String(36), sa.ForeignKey('documents.id'), primary_key=True),
        sa.Column('folder_id', sa.String(36), sa.ForeignKey('group_folders.id'), nullable=False),
        sa.Column('deleted_at', sa.DateTime(timezone=True)),
    )
    op.create_index('ix_group_documents_folder_id', 'group_documents', ['folder_id'])


def downgrade():
    groups = sa.table('groups', sa.column('id'))
    if op.get_bind().scalar(sa.select(groups.c.id).limit(1)) is not None:
        raise RuntimeError('Group data requires a reviewed retention procedure before downgrade')
    for name in ('group_documents', 'group_folders', 'group_signing_grants',
                 'group_admissions', 'group_members', 'groups'):
        op.drop_table(name)
