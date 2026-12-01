"""Stage PDFs privately and publish only versions with a verified uploader signature."""
import base64
import errno
import hashlib
import logging
import secrets
from datetime import timedelta, timezone
from hmac import compare_digest
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from fastapi import HTTPException
from sqlalchemy import delete, func, select
from sqlalchemy.exc import SQLAlchemyError

from backend.app.crypto.hasher import sha256_stream
from backend.app.crypto.jcs import canonicalize
from backend.app.models.audit import AuditLog
from backend.app.models.document import Document, DocumentVersion, VersionState, Visibility
from backend.app.models.enums import KeyStatus
from backend.app.models.group import GroupDocument, GroupMember
from backend.app.models.group_upload import GroupUpload, GroupUploadSignature
from backend.app.models.key import PublicKey
from backend.app.models.user import utc_now
from backend.app.schemas.group import GroupUploadManifest, GroupUploadPrepared, GroupVersionResponse
from backend.app.services.audit_service import append_audit
from backend.app.services.document_service import group_document, group_documents, group_version, validate_upload, verified_file
from backend.app.services.group_service import group_write, require_folder, require_member
from backend.app.services.pdf_validator import sanitize_filename
from backend.app.services.verification_service import get_spki_fingerprint, parse_profile, verify_rsa_pss

logger = logging.getLogger('docsign.group_uploads')
UPLOAD_TTL = timedelta(minutes=15)


def utc(value):
    return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)


def manifest_for(upload):
    return GroupUploadManifest(
        manifest_version=1, signing_context='DOCSIGN_GROUP_UPLOAD_V1', algorithm='RSA-PSS-3072',
        group_id=upload.group_id, folder_id=upload.folder_id, document_id=upload.document_id,
        document_version_id=upload.id, document_sha256=upload.file_sha256, signer_user_id=upload.uploader_id,
        key_id=upload.key_id, signer_fingerprint=upload.signer_fingerprint, signing_nonce=upload.signing_nonce,
        signing_timestamp=utc(upload.created_at).isoformat(timespec='milliseconds').replace('+00:00', 'Z'),
    )


def signing_key(db, actor_id, key_id):
    key = db.scalar(select(PublicKey).where(PublicKey.id == key_id, PublicKey.user_id == actor_id,
                                          PublicKey.status == KeyStatus.ACTIVE, PublicKey.revoked_at.is_(None),
                                          PublicKey.algorithm == 'RSA-PSS-3072').with_for_update())
    if key is None:
        raise HTTPException(409, 'An active personal signing key is required')
    try:
        public = parse_profile(key.spki_pem)
        if get_spki_fingerprint(public) != key.fingerprint:
            raise ValueError('Stored fingerprint mismatch')
    except ValueError as error:
        raise HTTPException(409, 'Personal signing key profile is invalid') from error
    return key, public


def stage_upload(db, storage, group_id, actor_id, key_id, file, *, folder_id=None, document_id=None, title=None):
    require_member(db, group_id, actor_id)
    size, filename = validate_upload(file)
    digest = sha256_stream(file.file)
    file.file.seek(0)
    saved_key = None
    try:
        with group_write(db, group_id):
            require_member(db, group_id, actor_id)
            member = db.get(GroupMember, (group_id, actor_id))
            if document_id is not None:
                _, folder_id = group_document(db, group_id, actor_id, document_id, published=False)
            else:
                require_folder(db, group_id, folder_id)
            key, _ = signing_key(db, actor_id, key_id)
            now = utc_now()
            upload = GroupUpload(
                id=str(uuid4()), group_id=group_id, folder_id=folder_id, existing_document_id=document_id,
                uploader_id=actor_id, membership_joined_at=member.joined_at, key_id=key.id,
                signer_fingerprint=key.fingerprint, signing_nonce=secrets.token_urlsafe(32),
                title=sanitize_filename(title.strip()) if title and title.strip() else filename,
                original_filename=filename, file_sha256=digest, file_size_bytes=size,
                created_at=now, expires_at=now + UPLOAD_TTL,
            )
            storage.save_file(upload.storage_key, file.file)
            saved_key = upload.storage_key
            with verified_file(storage, upload):
                pass
            db.add(upload)
            manifest = manifest_for(upload)
            return GroupUploadPrepared(id=upload.id, original_filename=filename, file_size_bytes=size,
                                       expires_at=upload.expires_at, manifest=manifest,
                                       manifest_sha256=hashlib.sha256(canonicalize(manifest.model_dump())).hexdigest())
    except BaseException as error:
        if saved_key is not None:
            try:
                storage.delete_file(saved_key)
            except OSError:
                logger.exception('Staged file rollback failed for %s', saved_key)
        if isinstance(error, SQLAlchemyError):
            raise HTTPException(503, 'Could not save the staged upload') from error
        if isinstance(error, OSError):
            code = 507 if error.errno in (errno.ENOSPC, errno.EDQUOT) else 503
            raise HTTPException(code, 'Could not store the staged PDF') from error
        raise


def get_upload(db, group_id, actor_id, upload_id, *, lock=False):
    query = select(GroupUpload).where(GroupUpload.id == upload_id, GroupUpload.group_id == group_id,
                                     GroupUpload.uploader_id == actor_id)
    return db.scalar(query.with_for_update() if lock else query)


def check_upload_access(db, upload):
    if upload is None:
        raise HTTPException(404, 'Staged upload unavailable')
    member = db.get(GroupMember, (upload.group_id, upload.uploader_id))
    if member is None or member.left_at is not None or utc(member.joined_at) != utc(upload.membership_joined_at):
        raise HTTPException(404, 'Staged upload unavailable')
    if utc(upload.expires_at) <= utc_now():
        raise HTTPException(410, 'Staged upload expired')
    if upload.existing_document_id is not None:
        document, folder_id = group_document(db, upload.group_id, upload.uploader_id, upload.existing_document_id, published=False)
        if folder_id != upload.folder_id:
            raise HTTPException(409, 'Upload destination has changed')
        return document
    require_folder(db, upload.group_id, upload.folder_id)
    return None


def preview_upload(db, group_id, actor_id, upload_id):
    upload = get_upload(db, group_id, actor_id, upload_id)
    check_upload_access(db, upload)
    return upload


def confirm_upload(db, storage, group_id, actor_id, upload_id, signature_b64):
    with group_write(db, group_id):
        require_member(db, group_id, actor_id)
        upload = get_upload(db, group_id, actor_id, upload_id, lock=True)
        if upload is None:
            # Recover a committed result after a lost response using the exact same signature.
            evidence = db.get(GroupUploadSignature, upload_id)
            if evidence is None or evidence.group_id != group_id or evidence.uploader_id != actor_id:
                raise HTTPException(404, 'Staged upload unavailable')
            version = db.get(DocumentVersion, upload_id)
            version = group_version(db, group_id, actor_id, version.document_id, upload_id)
            if not compare_digest(evidence.signature_b64, signature_b64):
                raise HTTPException(409, 'Upload already confirmed with another signature')
            return GroupVersionResponse.model_validate(version)
        document = check_upload_access(db, upload)
        key, public = signing_key(db, actor_id, upload.key_id)
        if key.fingerprint != upload.signer_fingerprint:
            raise HTTPException(409, 'Personal signing key has changed')
        canonical = canonicalize(manifest_for(upload).model_dump())
        try:
            verify_rsa_pss(public, base64.b64decode(signature_b64, validate=True), canonical)
        except (InvalidSignature, ValueError) as error:
            raise HTTPException(422, 'Invalid uploader signature') from error
        with verified_file(storage, upload):
            pass
        now = utc_now()
        if utc(upload.expires_at) <= now:
            raise HTTPException(410, 'Staged upload expired')
        if document is None:
            document = Document(id=upload.document_id, owner_id=actor_id, title=upload.title, visibility=Visibility.SHARED)
            db.add(document)
            db.flush()
            db.add(GroupDocument(document_id=document.id, folder_id=upload.folder_id))
        last_number = db.scalar(select(func.max(DocumentVersion.version_no)).where(DocumentVersion.document_id == document.id)) or 0
        evidence = GroupUploadSignature(group_id=group_id, uploader_id=actor_id, key_id=key.id,
                                        canonical_manifest_json=canonical.decode('utf-8'),
                                        manifest_sha256=hashlib.sha256(canonical).hexdigest(), signature_b64=signature_b64, signed_at=now)
        version = DocumentVersion(id=upload.id, document_id=document.id, version_no=last_number + 1,
                                  original_filename=upload.original_filename, file_sha256=upload.file_sha256,
                                  storage_key=upload.storage_key, file_size_bytes=upload.file_size_bytes,
                                  state=VersionState.READY_TO_SIGN, locked_at=now, created_at=now, upload_signature=evidence)
        document.updated_at = now
        db.add(version)
        db.delete(upload)
        append_audit(db, 'DOCUMENT_UPLOAD', actor_id=actor_id, target_type='VERSION', target_id=version.id,
                     details={'group_id': group_id, 'document_id': document.id, 'version_no': version.version_no,
                              'file_sha256': version.file_sha256, 'file_size_bytes': version.file_size_bytes,
                              'key_id': key.id, 'manifest_sha256': evidence.manifest_sha256})
        return GroupVersionResponse.model_validate(version)


def legacy_uploads(group_id, actor_id):
    accessible = group_documents(group_id, actor_id, published=False).with_only_columns(Document.id)
    return (select(DocumentVersion).join(AuditLog, AuditLog.target_id == DocumentVersion.id)
            .where(DocumentVersion.document_id.in_(accessible), AuditLog.actor_id == actor_id,
                   AuditLog.action == 'DOCUMENT_UPLOAD', AuditLog.target_type == 'VERSION',
                   ~DocumentVersion.upload_signature.has()))


def purge_expired_uploads(db, storage, limit=100):
    now = utc_now()
    ids = db.scalars(select(GroupUpload.id).where(GroupUpload.expires_at <= now)
                     .order_by(GroupUpload.expires_at).limit(limit)).all()
    for upload_id in ids:
        try:
            upload = db.scalar(select(GroupUpload).where(GroupUpload.id == upload_id, GroupUpload.expires_at <= now))
            if upload is not None:
                removed = db.scalar(delete(GroupUpload).where(GroupUpload.id == upload_id, GroupUpload.expires_at <= now)
                                    .returning(GroupUpload.id).execution_options(synchronize_session='fetch'))
                if removed is not None:
                    try:
                        storage.delete_file(upload.storage_key)
                    except FileNotFoundError:
                        pass
            db.commit()
        except OSError:
            db.rollback()
            logger.exception('Could not clean up expired group upload %s', upload_id)
