from uuid import uuid4

from sqlalchemy import (
    CheckConstraint, Column, DDL, DateTime, ForeignKey, ForeignKeyConstraint, Index,
    String, UniqueConstraint, event, text,
)

from backend.app.core.database import Base
from backend.app.models.user import utc_now


class Group(Base):
    __tablename__ = 'groups'

    id = Column(String(36), primary_key=True, default=lambda: str(uuid4()))
    name = Column(String(100), nullable=False)
    leader_id = Column(String(36), ForeignKey('users.id'), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)


class GroupMember(Base):
    __tablename__ = 'group_members'

    group_id = Column(String(36), ForeignKey('groups.id'), primary_key=True)
    user_id = Column(String(36), ForeignKey('users.id'), primary_key=True, index=True)
    joined_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    left_at = Column(DateTime(timezone=True))


class GroupAdmission(Base):
    __tablename__ = 'group_admissions'
    __table_args__ = (
        CheckConstraint("kind IN ('INVITATION', 'REQUEST')", name='group_admission_kind'),
        CheckConstraint("status IN ('PENDING', 'ACCEPTED', 'REJECTED')", name='group_admission_status'),
        Index('uq_group_pending_admission', 'group_id', 'user_id', unique=True,
              sqlite_where=text("status = 'PENDING'"), postgresql_where=text("status = 'PENDING'")),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid4()))
    group_id = Column(String(36), ForeignKey('groups.id'), nullable=False, index=True)
    user_id = Column(String(36), ForeignKey('users.id'), nullable=False, index=True)
    created_by = Column(String(36), ForeignKey('users.id'), nullable=False)
    kind = Column(String(10), nullable=False)
    status = Column(String(10), nullable=False, default='PENDING')
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    decided_at = Column(DateTime(timezone=True))
    decided_by = Column(String(36), ForeignKey('users.id'))


class GroupSigningGrant(Base):
    __tablename__ = 'group_signing_grants'
    __table_args__ = (
        ForeignKeyConstraint(['group_id', 'user_id'], ['group_members.group_id', 'group_members.user_id']),
        Index('uq_group_active_signing_grant', 'group_id', 'user_id', unique=True,
              sqlite_where=text('revoked_at IS NULL'), postgresql_where=text('revoked_at IS NULL')),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid4()))
    group_id = Column(String(36), nullable=False)
    user_id = Column(String(36), nullable=False)
    granted_by = Column(String(36), ForeignKey('users.id'), nullable=False)
    granted_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    revoked_by = Column(String(36), ForeignKey('users.id'))
    revoked_at = Column(DateTime(timezone=True))


class GroupFolder(Base):
    __tablename__ = 'group_folders'
    __table_args__ = (
        UniqueConstraint('group_id', 'id', name='uq_group_folder_scope'),
        ForeignKeyConstraint(['group_id', 'parent_id'], ['group_folders.group_id', 'group_folders.id']),
        CheckConstraint('parent_id IS NULL OR parent_id != id', name='group_folder_distinct_parent'),
        Index('uq_group_root_folder', 'group_id', unique=True,
              sqlite_where=text('parent_id IS NULL'), postgresql_where=text('parent_id IS NULL')),
        Index('ix_group_folder_children', 'group_id', 'parent_id'),
    )

    id = Column(String(36), primary_key=True, default=lambda: str(uuid4()))
    group_id = Column(String(36), ForeignKey('groups.id'), nullable=False)
    parent_id = Column(String(36))
    name = Column(String(100), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utc_now)
    deleted_at = Column(DateTime(timezone=True))


class GroupDocument(Base):
    __tablename__ = 'group_documents'

    document_id = Column(String(36), ForeignKey('documents.id'), primary_key=True)
    folder_id = Column(String(36), ForeignKey('group_folders.id'), nullable=False, index=True)
    deleted_at = Column(DateTime(timezone=True))


GROUPS_NO_DELETE_SQL = """CREATE TRIGGER groups_no_delete BEFORE DELETE ON groups
BEGIN SELECT RAISE(ABORT, 'Groups cannot be deleted'); END"""
GROUP_FOLDERS_NO_DELETE_SQL = """CREATE TRIGGER group_folders_no_delete BEFORE DELETE ON group_folders
BEGIN SELECT RAISE(ABORT, 'Group folders cannot be deleted'); END"""
GROUP_FOLDERS_NO_SOFT_DELETE_SQL = """CREATE TRIGGER group_folders_no_soft_delete BEFORE UPDATE ON group_folders
WHEN NEW.deleted_at IS NOT NULL AND OLD.deleted_at IS NULL
BEGIN SELECT RAISE(ABORT, 'Group folders cannot be deleted'); END"""
GROUP_DOCUMENTS_NO_DELETE_SQL = """CREATE TRIGGER group_documents_no_delete BEFORE DELETE ON group_documents
BEGIN SELECT RAISE(ABORT, 'Group documents cannot be deleted'); END"""
GROUP_DOCUMENTS_NO_SOFT_DELETE_SQL = """CREATE TRIGGER group_documents_no_soft_delete BEFORE UPDATE ON group_documents
WHEN NEW.deleted_at IS NOT NULL AND OLD.deleted_at IS NULL
BEGIN SELECT RAISE(ABORT, 'Group documents cannot be deleted'); END"""

event.listen(Group.__table__, 'after_create', DDL(GROUPS_NO_DELETE_SQL).execute_if(dialect='sqlite'))
event.listen(GroupFolder.__table__, 'after_create', DDL(GROUP_FOLDERS_NO_DELETE_SQL).execute_if(dialect='sqlite'))
event.listen(GroupFolder.__table__, 'after_create', DDL(GROUP_FOLDERS_NO_SOFT_DELETE_SQL).execute_if(dialect='sqlite'))
event.listen(GroupDocument.__table__, 'after_create', DDL(GROUP_DOCUMENTS_NO_DELETE_SQL).execute_if(dialect='sqlite'))
event.listen(GroupDocument.__table__, 'after_create', DDL(GROUP_DOCUMENTS_NO_SOFT_DELETE_SQL).execute_if(dialect='sqlite'))
