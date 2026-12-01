"""Document business rules depend only on the storage protocol."""
import errno
import logging
import uuid
from fastapi import HTTPException
from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import contains_eager
from backend.app.models.document import Document, DocumentVersion, VersionState, Visibility, personal_document_scope
from backend.app.models.group import GroupDocument, GroupFolder, GroupMember
from backend.app.models.group_upload import GroupUploadSignature
from backend.app.models.user import utc_now
from backend.app.crypto.hasher import sha256_stream
from backend.app.storage.base import IStorageService
from backend.app.services.pdf_validator import validate_pdf, sanitize_filename
from backend.app.services.audit_service import append_audit, log_access_denied
from backend.app.services.group_service import (
    active_folders, active_membership, group_write, require_folder, require_member,
)

logger = logging.getLogger('docsign.documents')


def owned_document(db, document_id, owner_id):
    doc = db.scalar(select(Document).where(Document.id == str(document_id), personal_document_scope(owner_id)))
    if doc is None:
        log_access_denied(db, owner_id, "DOCUMENT", str(document_id), reason="RESOURCE_UNAVAILABLE")
        raise HTTPException(404, 'Không tìm thấy tài liệu')
    return doc


def owned_version(db, document_id, version_id, owner_id):
    owned_document(db, document_id, owner_id)
    version = db.scalar(select(DocumentVersion).where(DocumentVersion.id == str(version_id), DocumentVersion.document_id == str(document_id)))
    if version is None:
        log_access_denied(db, owner_id, "VERSION", str(version_id), reason="RESOURCE_UNAVAILABLE")
        raise HTTPException(404, 'Không tìm thấy phiên bản')
    return version


def group_documents(group_id, actor_id, *, published=True):
    query = (select(Document, GroupDocument.folder_id)
            .join(GroupDocument, GroupDocument.document_id == Document.id)
            .join(GroupFolder, GroupFolder.id == GroupDocument.folder_id)
            .join(GroupMember, active_membership(GroupFolder.group_id, actor_id))
            .where(active_folders(group_id), GroupDocument.deleted_at.is_(None)))
    if published:
        query = query.where(select(DocumentVersion.id).where(
            DocumentVersion.document_id == Document.id,
            DocumentVersion.state != VersionState.DRAFT,
        ).exists())
    return query


def group_document(db, group_id, actor_id, document_id, *, published=True):
    row = db.execute(group_documents(group_id, actor_id, published=published).where(Document.id == document_id)).one_or_none()
    if row is None:
        raise HTTPException(404, 'Group document unavailable')
    return row


def group_versions(group_id, actor_id, document_id):
    accessible = group_documents(group_id, actor_id, published=False).where(Document.id == document_id).with_only_columns(Document.id)
    return (select(DocumentVersion).outerjoin(DocumentVersion.upload_signature)
            .options(contains_eager(DocumentVersion.upload_signature))
            .where(
                DocumentVersion.document_id.in_(accessible),
                or_(
                    DocumentVersion.state != VersionState.DRAFT,
                    GroupUploadSignature.group_id == group_id,
                ),
            ))


def group_version(db, group_id, actor_id, document_id, version_id):
    version = db.scalar(group_versions(group_id, actor_id, document_id).where(DocumentVersion.id == version_id))
    if version is None:
        raise HTTPException(404, 'Group document version unavailable')
    return version


def create_group_version(db, storage: IStorageService, group_id, actor_id, upload, *, folder_id=None, document_id=None, title=None):
    size, name = validate_upload(upload)
    saved = False
    key = None
    try:
        with group_write(db, group_id):
            require_member(db, group_id, actor_id)
            if folder_id is not None:
                require_folder(db, group_id, folder_id)
                doc = Document(
                    id=str(uuid.uuid4()),
                    owner_id=actor_id,
                    title=sanitize_filename(title.strip()) if title and title.strip() else name,
                    visibility=Visibility.PRIVATE,
                )
                db.add(doc)
                db.flush()
                db.add(GroupDocument(document_id=doc.id, folder_id=folder_id))
            else:
                doc, _ = group_document(db, group_id, actor_id, document_id, published=False)
                doc.updated_at = utc_now()
            number = (db.scalar(select(func.max(DocumentVersion.version_no)).where(DocumentVersion.document_id == doc.id)) or 0) + 1
            version_id = str(uuid.uuid4())
            key = f'{doc.id}/v{number}_{version_id}.pdf'
            before = sha256_stream(upload.file)
            upload.file.seek(0)
            storage.save_file(key, upload.file)
            saved = True
            with storage.get_file(key) as stored:
                digest = sha256_stream(stored)
                if digest != before or stored.tell() != size:
                    raise HTTPException(409, 'Lỗi toàn vẹn khi lưu PDF')
            version = DocumentVersion(
                id=version_id,
                document_id=doc.id,
                version_no=number,
                original_filename=name,
                file_sha256=digest,
                storage_key=key,
                file_size_bytes=size,
                state=VersionState.READY_TO_SIGN,
                uploaded_by=actor_id,
                locked_at=utc_now(),
            )
            db.add(version)
            append_audit(
                db,
                'DOCUMENT_UPLOAD',
                actor_id=actor_id,
                target_type='VERSION',
                target_id=version_id,
                details={
                    'group_id': group_id,
                    'document_id': doc.id,
                    'version_no': number,
                    'file_size_bytes': size,
                    'file_sha256': digest,
                },
            )
        return version
    except BaseException as error:
        if saved and key is not None:
            try:
                storage.delete_file(key)
            except OSError:
                logger.critical('Rollback cleanup failed for operation key %s; run storage reconciliation', key)
        if isinstance(error, SQLAlchemyError):
            raise HTTPException(503, 'Không thể lưu metadata; vui lòng thử lại') from None
        if isinstance(error, OSError):
            code = 507 if error.errno in (errno.ENOSPC, errno.EDQUOT) else 503
            raise HTTPException(code, 'Không thể lưu tệp; vui lòng thử lại') from None
        raise


def verified_file(storage: IStorageService, version):
    try:
        source = storage.get_file(version.storage_key)
    except FileNotFoundError:
        raise HTTPException(409, 'Tệp lưu trữ không tồn tại; cần khôi phục từ bản sao lưu')
    except (OSError, ValueError):
        raise HTTPException(503, 'Không thể đọc tệp lưu trữ')
    try:
        digest = sha256_stream(source)
        size = source.tell()
        if digest != version.file_sha256 or size != version.file_size_bytes:
            logger.error('Integrity mismatch for version %s', version.id)
            raise HTTPException(409, 'Kiểm tra toàn vẹn thất bại')
        source.seek(0)
        return source
    except BaseException:
        source.close()
        raise


def validate_upload(upload):
    try:
        size = validate_pdf(upload.file, upload.filename or '', upload.content_type)
    except OSError as error:
        code = 507 if error.errno in (errno.ENOSPC, errno.EDQUOT) else 503
        raise HTTPException(code, 'Không thể xử lý tệp tạm; vui lòng thử lại') from None
    return size, sanitize_filename(upload.filename or '')


def create_version(db, storage: IStorageService, owner_id, upload, document_id=None, title=None):
    if document_id is not None:
        owned_document(db, document_id, owner_id)
    size, name = validate_upload(upload)
    saved = False
    key = None
    try:
        if document_id is None:
            doc = Document(id=str(uuid.uuid4()), owner_id=owner_id,
                           title=sanitize_filename(title.strip()) if title and title.strip() else name)
            db.add(doc)
            db.flush()
        else:
            # First write serializes writers in SQLite BEFORE reading MAX(version_no).
            result = db.execute(update(Document).where(Document.id == str(document_id), personal_document_scope(owner_id))
                                .values(updated_at=utc_now()))
            if result.rowcount != 1:
                raise HTTPException(404, 'Không tìm thấy tài liệu')
            doc = owned_document(db, document_id, owner_id)
        number = (db.scalar(select(func.max(DocumentVersion.version_no)).where(DocumentVersion.document_id == doc.id)) or 0) + 1
        version_id = str(uuid.uuid4())
        key = f'{doc.id}/v{number}_{version_id}.pdf'
        before = sha256_stream(upload.file)
        upload.file.seek(0)
        storage.save_file(key, upload.file)
        saved = True
        with storage.get_file(key) as stored:
            digest = sha256_stream(stored)
            if digest != before or stored.tell() != size:
                raise HTTPException(409, 'Lỗi toàn vẹn khi lưu PDF')
        version = DocumentVersion(id=version_id, document_id=doc.id, version_no=number,
                                  original_filename=name, file_sha256=digest, storage_key=key,
                                  file_size_bytes=size, state=VersionState.DRAFT)
        db.add(version)
        doc.updated_at = utc_now()
        details = {"document_id": doc.id, "version_no": number, "file_size_bytes": size, "file_sha256": digest}
        append_audit(db, "DOCUMENT_UPLOAD", actor_id=owner_id, target_type="VERSION", target_id=version_id, details=details)
        db.commit()
        return version
    except BaseException as error:
        db.rollback()
        if saved:
            try:
                storage.delete_file(key)
            except OSError:
                logger.critical('Rollback cleanup failed for operation key %s; run storage reconciliation', key)
        if isinstance(error, SQLAlchemyError):
            raise HTTPException(503, 'Không thể lưu metadata; vui lòng thử lại') from None
        if isinstance(error, OSError):
            code = 507 if error.errno in (errno.ENOSPC, errno.EDQUOT) else 503
            raise HTTPException(code, 'Không thể lưu tệp; vui lòng thử lại') from None
        raise


def lock_version(db, storage: IStorageService, document_id, version_id, owner_id):
    version = owned_version(db, document_id, version_id, owner_id)
    with verified_file(storage, version):
        pass
    try:
        result = db.execute(update(DocumentVersion).where(DocumentVersion.id == version.id, DocumentVersion.state == VersionState.DRAFT).values(state=VersionState.READY_TO_SIGN, locked_at=utc_now()))
        if result.rowcount != 1:
            raise HTTPException(409, 'Chỉ có thể khóa phiên bản DRAFT')
        db.commit()
        db.refresh(version)
        return version
    except BaseException as error:
        db.rollback()
        if isinstance(error, SQLAlchemyError):
            raise HTTPException(409, 'Không thể chuyển trạng thái phiên bản') from None
        raise
