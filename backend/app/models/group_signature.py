from sqlalchemy import (
    Column, DateTime, DDL, ForeignKey, ForeignKeyConstraint, Index, LargeBinary,
    String, Text, UniqueConstraint, event, text,
)

from backend.app.core.database import Base


class GroupSigningKey(Base):
    __tablename__ = 'group_signing_keys'
    __table_args__ = (
        UniqueConstraint('group_id', 'id', name='uq_group_signing_key_scope'),
        Index('uq_group_current_key', 'group_id', unique=True,
              sqlite_where=text('retired_at IS NULL'), postgresql_where=text('retired_at IS NULL')),
    )

    id = Column(String(36), primary_key=True)
    group_id = Column(String(36), ForeignKey('groups.id'), nullable=False)
    ca_id = Column(String(36), ForeignKey('certificate_authorities.id'), nullable=False)
    certificate_pem = Column(Text, nullable=False)
    certificate_sha256 = Column(String(64), nullable=False, unique=True)
    not_after = Column(DateTime(timezone=True), nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False)
    retired_at = Column(DateTime(timezone=True))


class GroupPrivateKey(Base):
    __tablename__ = 'group_private_keys'

    key_id = Column(String(36), ForeignKey('group_signing_keys.id'), primary_key=True)
    wrapped_key = Column(LargeBinary, nullable=False)


class GroupSigningChallenge(Base):
    __tablename__ = 'group_signing_challenges'
    __table_args__ = (
        ForeignKeyConstraint(['group_id', 'group_key_id'], ['group_signing_keys.group_id', 'group_signing_keys.id']),
    )

    id = Column(String(36), primary_key=True)
    group_id = Column(String(36), nullable=False)
    group_key_id = Column(String(36), nullable=False)
    version_id = Column(String(36), ForeignKey('group_upload_signatures.version_id'), nullable=False)
    actor_id = Column(String(36), ForeignKey('users.id'), nullable=False)
    actor_key_id = Column(String(36), ForeignKey('public_keys.id'), nullable=False)
    grant_id = Column(String(36), ForeignKey('group_signing_grants.id'), nullable=False)
    canonical_approval_json = Column(Text, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)


class GroupSignature(Base):
    __tablename__ = 'group_signatures'
    __table_args__ = (
        ForeignKeyConstraint(['group_id', 'group_key_id'], ['group_signing_keys.group_id', 'group_signing_keys.id']),
        Index('ix_group_signatures_history', 'group_id', 'signed_at', 'version_id'),
    )

    version_id = Column(String(36), ForeignKey('document_versions.id'), primary_key=True)
    challenge_id = Column(String(36), nullable=False, unique=True)
    group_id = Column(String(36), nullable=False)
    group_key_id = Column(String(36), nullable=False)
    uploader_id = Column(String(36), ForeignKey('users.id'), nullable=True)
    actor_id = Column(String(36), ForeignKey('users.id'), nullable=False)
    actor_key_id = Column(String(36), ForeignKey('public_keys.id'), nullable=True)
    grant_id = Column(String(36), ForeignKey('group_signing_grants.id'), nullable=False)
    group_name = Column(String(100), nullable=False)
    actor_name = Column(String(255), nullable=False)
    document_title = Column(String(255), nullable=False)
    canonical_approval_json = Column(Text, nullable=True)
    approval_signature_b64 = Column(Text, nullable=True)
    canonical_manifest_json = Column(Text, nullable=False)
    manifest_sha256 = Column(String(64), nullable=False)
    signature_b64 = Column(Text, nullable=False)
    timestamp_token_b64 = Column(Text, nullable=True)
    signed_at = Column(DateTime(timezone=True), nullable=False)


for table in (GroupSignature.__table__, GroupSigningKey.__table__):
    operations = ('UPDATE', 'DELETE') if table.name == 'group_signatures' else ('DELETE',)
    for operation in operations:
        event.listen(table, 'after_create', DDL(
            f'CREATE TRIGGER {table.name}_no_{operation.lower()} BEFORE {operation} ON {table.name} '
            "BEGIN SELECT RAISE(ABORT, 'Group signing evidence is immutable'); END"
        ).execute_if(dialect='sqlite'))

event.listen(GroupSigningKey.__table__, 'after_create', DDL("""CREATE TRIGGER group_signing_key_immutable
BEFORE UPDATE ON group_signing_keys
WHEN NEW.id IS NOT OLD.id OR NEW.group_id IS NOT OLD.group_id OR NEW.ca_id IS NOT OLD.ca_id
 OR NEW.certificate_pem IS NOT OLD.certificate_pem OR NEW.certificate_sha256 IS NOT OLD.certificate_sha256
 OR NEW.not_after IS NOT OLD.not_after OR NEW.created_at IS NOT OLD.created_at
 OR (OLD.retired_at IS NOT NULL AND NEW.retired_at IS NOT OLD.retired_at)
BEGIN SELECT RAISE(ABORT, 'Group signing credential is immutable'); END""").execute_if(dialect='sqlite'))
