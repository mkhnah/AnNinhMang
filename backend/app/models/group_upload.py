from sqlalchemy import Column, DateTime, DDL, ForeignKey, ForeignKeyConstraint, Integer, String, Text, event

from backend.app.core.database import Base


class GroupUpload(Base):
    __tablename__ = 'group_uploads'
    __table_args__ = (
        ForeignKeyConstraint(['group_id', 'folder_id'], ['group_folders.group_id', 'group_folders.id']),
    )

    id = Column(String(36), primary_key=True)
    group_id = Column(String(36), nullable=False)
    folder_id = Column(String(36), nullable=False)
    existing_document_id = Column(String(36), ForeignKey('group_documents.document_id'))
    uploader_id = Column(String(36), ForeignKey('users.id'), nullable=False)
    membership_joined_at = Column(DateTime(timezone=True), nullable=False)
    key_id = Column(String(36), ForeignKey('public_keys.id'), nullable=False)
    signer_fingerprint = Column(String(64), nullable=False)
    signing_nonce = Column(String(43), nullable=False, unique=True)
    title = Column(String(255), nullable=False)
    original_filename = Column(String(255), nullable=False)
    file_sha256 = Column(String(64), nullable=False)
    file_size_bytes = Column(Integer, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)

    @property
    def storage_key(self):
        # The blob stays at this opaque key when its DB reference moves to a published version.
        return f'00000000-0000-0000-0000-000000000000/v1_{self.id}.pdf'

    @property
    def document_id(self):
        return self.existing_document_id or self.id


class GroupUploadSignature(Base):
    __tablename__ = 'group_upload_signatures'

    version_id = Column(String(36), ForeignKey('document_versions.id'), primary_key=True)
    group_id = Column(String(36), ForeignKey('groups.id'), nullable=False)
    uploader_id = Column(String(36), ForeignKey('users.id'), nullable=False)
    key_id = Column(String(36), ForeignKey('public_keys.id'), nullable=False)
    canonical_manifest_json = Column(Text, nullable=False)
    manifest_sha256 = Column(String(64), nullable=False)
    signature_b64 = Column(Text, nullable=False)
    signed_at = Column(DateTime(timezone=True), nullable=False)


for operation in ('UPDATE', 'DELETE'):
    event.listen(GroupUploadSignature.__table__, 'after_create', DDL(
        f'CREATE TRIGGER group_upload_signature_no_{operation.lower()} BEFORE {operation} ON group_upload_signatures '
        "BEGIN SELECT RAISE(ABORT, 'Upload signature evidence is immutable'); END"
    ).execute_if(dialect='sqlite'))
