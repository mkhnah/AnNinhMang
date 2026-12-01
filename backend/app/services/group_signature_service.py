"""Sign a published version with its group's credential after personal approval."""
import base64
import hashlib
import secrets
from datetime import timedelta
from hmac import compare_digest
from uuid import uuid4

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from fastapi import HTTPException
from sqlalchemy import func, select

from backend.app.core.config import settings
from backend.app.crypto.jcs import canonicalize, parse_strict_json
from backend.app.models.certificate import CertificateAuthority
from backend.app.models.document import DocumentVersion, VersionState
from backend.app.models.enums import UserStatus
from backend.app.models.group import GroupSigningGrant
from backend.app.models.group_signature import GroupSignature, GroupSigningChallenge, GroupSigningKey
from backend.app.models.group_upload import GroupUploadSignature
from backend.app.models.key import PublicKey
from backend.app.models.user import User, utc_now
from backend.app.schemas.group import GroupUploadManifest
from backend.app.schemas.group_signature import (
    GroupApprovalEvidencePackage, GroupApprovalManifest, GroupCredentialSignaturePackage,
    GroupCredentialSignaturePackageV2, GroupSignatureManifest, GroupSignatureManifestV2,
    GroupSignaturePackage, GroupSignaturePackageV2, GroupSignatureSummary, GroupSignPrepared,
    GroupUploadEvidencePackage,
)
from backend.app.services import timestamp_service
from backend.app.services.audit_service import append_audit
from backend.app.services.document_service import group_version, verified_file
from backend.app.services.group_credentials import authority_for, certified_public_key, current_credential, private_key_for
from backend.app.services.group_service import group_write, require_member, signing_grants
from backend.app.services.group_upload_service import signing_key, utc
from backend.app.services.verification_service import get_spki_fingerprint, parse_profile, verify_rsa_pss

SIGNING_TTL = timedelta(minutes=5)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def evidence_digest(manifest_bytes, signature_b64):
    return digest(canonicalize({'manifest_sha256': digest(manifest_bytes), 'signature_b64': signature_b64}))


def active_grant(db, group_id, actor_id):
    grant = db.scalar(select(GroupSigningGrant).where(signing_grants(group_id, actor_id)))
    if grant is None:
        raise HTTPException(403, 'GROUP_SIGNING_GRANT_REQUIRED')
    return grant


def upload_evidence(db, version, group_id):
    upload = version.upload_signature
    try:
        manifest = GroupUploadManifest.model_validate(parse_strict_json(upload.canonical_manifest_json))
        payload = canonicalize(manifest.model_dump())
        key = db.get(PublicKey, upload.key_id)
        if (key is None or key.algorithm != manifest.algorithm or upload.group_id != group_id or manifest.group_id != group_id
                or manifest.document_id != version.document_id or manifest.document_version_id != version.id
                or manifest.document_sha256 != version.file_sha256 or manifest.signer_user_id != upload.uploader_id
                or key.user_id != upload.uploader_id or manifest.key_id != key.id or manifest.signer_fingerprint != key.fingerprint
                or payload.decode() != upload.canonical_manifest_json or digest(payload) != upload.manifest_sha256):
            raise ValueError('Inconsistent uploader evidence')
        public = parse_profile(key.spki_pem)
        if get_spki_fingerprint(public) != key.fingerprint:
            raise ValueError('Uploader fingerprint mismatch')
        verify_rsa_pss(public, base64.b64decode(upload.signature_b64, validate=True), payload)
        return evidence_digest(payload, upload.signature_b64)
    except (ValueError, InvalidSignature, TypeError):
        raise HTTPException(409, 'GROUP_UPLOAD_EVIDENCE_INVALID') from None


def timestamp(value):
    return utc(value).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def approval_for(group, version, key, grant, credential, upload_hash, challenge_id, nonce, issued_at):
    return GroupApprovalManifest(
        manifest_version=1, signing_context='DOCSIGN_GROUP_SIGNING_APPROVAL_V1', algorithm='RSA-PSS-3072',
        challenge_id=challenge_id, group_id=group.id, group_name=group.name, document_id=version.document_id,
        document_version_id=version.id, document_sha256=version.file_sha256, signer_user_id=key.user_id,
        key_id=key.id, signer_fingerprint=key.fingerprint, grant_id=grant.id, group_key_id=credential.id,
        certificate_sha256=credential.certificate_sha256, upload_evidence_sha256=upload_hash,
        signing_nonce=nonce, signing_timestamp=issued_at,
    )


def prepare_signature(db, group_id, actor_id, document_id, version_id, key_id):
    with group_write(db, group_id):
        group = require_member(db, group_id, actor_id)
        grant = active_grant(db, group_id, actor_id)
        version = group_version(db, group_id, actor_id, document_id, version_id)
        if version.state != VersionState.READY_TO_SIGN or db.get(GroupSignature, version.id) is not None:
            raise HTTPException(409, 'GROUP_VERSION_ALREADY_SIGNED')
        key, _ = signing_key(db, actor_id, key_id)
        upload_hash = upload_evidence(db, version, group_id)
        credential = current_credential(db, group_id, actor_id, utc_now())
        now = utc_now()
        challenge_id = str(uuid4())
        manifest = approval_for(group, version, key, grant, credential, upload_hash, challenge_id,
                                secrets.token_urlsafe(32), timestamp(now))
        payload = canonicalize(manifest.model_dump())
        expires = min(now + SIGNING_TTL, utc(credential.not_after))
        db.add(GroupSigningChallenge(id=challenge_id, group_id=group_id, group_key_id=credential.id, version_id=version.id,
                                     actor_id=actor_id, actor_key_id=key.id, grant_id=grant.id,
                                     canonical_approval_json=payload.decode(), expires_at=expires))
        return GroupSignPrepared(challenge_id=challenge_id, manifest=manifest, manifest_sha256=digest(payload), expires_at=expires)


def confirm_signature(db, storage, group_id, actor_id, document_id, version_id, challenge_id, approval_b64):
    with group_write(db, group_id):
        group = require_member(db, group_id, actor_id)
        version = group_version(db, group_id, actor_id, document_id, version_id)
        existing = db.get(GroupSignature, version.id)
        if existing is not None:
            if (existing.actor_id == actor_id and existing.challenge_id == challenge_id
                    and compare_digest(existing.approval_signature_b64, approval_b64)):
                return history_detail(db, group_id, version.id)
            raise HTTPException(409, 'GROUP_VERSION_ALREADY_SIGNED')
        if version.state != VersionState.READY_TO_SIGN:
            raise HTTPException(409, 'GROUP_VERSION_NOT_READY')
        grant = active_grant(db, group_id, actor_id)
        challenge = db.scalar(select(GroupSigningChallenge).where(
            GroupSigningChallenge.id == challenge_id, GroupSigningChallenge.group_id == group_id,
            GroupSigningChallenge.actor_id == actor_id, GroupSigningChallenge.version_id == version.id,
        ).with_for_update())
        if challenge is None:
            raise HTTPException(404, 'GROUP_SIGNING_CHALLENGE_UNAVAILABLE')
        if challenge.grant_id != grant.id:
            raise HTTPException(409, 'GROUP_SIGNING_GRANT_CHANGED')
        if utc(challenge.expires_at) <= utc_now():
            raise HTTPException(410, 'GROUP_SIGNING_CHALLENGE_EXPIRED')
        if not settings.PKI_ENABLED:
            raise HTTPException(503, 'PKI_DISABLED')
        actor = db.scalar(select(User).where(User.id == actor_id, User.status == UserStatus.ACTIVE)
                          .with_for_update().execution_options(populate_existing=True))
        if actor is None:
            raise HTTPException(403, 'SIGNER_UNAVAILABLE')
        key, public = signing_key(db, actor_id, challenge.actor_key_id)
        credential = db.get(GroupSigningKey, challenge.group_key_id)
        issuer = authority_for(db, credential)
        upload_hash = upload_evidence(db, version, group_id)
        try:
            stored = GroupApprovalManifest.model_validate(parse_strict_json(challenge.canonical_approval_json))
            expected = approval_for(group, version, key, grant, credential, upload_hash, challenge.id,
                                    stored.signing_nonce, stored.signing_timestamp)
            approval = canonicalize(expected.model_dump())
            if approval.decode() != challenge.canonical_approval_json:
                raise HTTPException(409, 'GROUP_SIGNING_APPROVAL_CHANGED')
            verify_rsa_pss(public, base64.b64decode(approval_b64, validate=True), approval)
        except (ValueError, InvalidSignature, TypeError):
            raise HTTPException(422, 'GROUP_SIGNING_APPROVAL_INVALID') from None
        with verified_file(storage, version):
            pass
        now = utc_now()
        if utc(challenge.expires_at) <= now:
            raise HTTPException(410, 'GROUP_SIGNING_CHALLENGE_EXPIRED')
        certified_public = certified_public_key(credential, issuer, now)
        private = private_key_for(db, credential, certified_public)
        manifest = GroupSignatureManifest(
            manifest_version=1, signing_context='DOCSIGN_GROUP_SIGNATURE_V1', algorithm='RSA-PSS-3072',
            group_id=group.id, group_name=group.name, group_key_id=credential.id, certificate_sha256=credential.certificate_sha256,
            document_id=version.document_id, document_title=version.document.title, document_version_id=version.id,
            document_sha256=version.file_sha256, actor_id=actor.id, actor_name=actor.full_name, grant_id=grant.id,
            upload_evidence_sha256=upload_hash, approval_evidence_sha256=evidence_digest(approval, approval_b64), signed_at=timestamp(now),
        )
        payload = canonicalize(manifest.model_dump())
        signature = private.sign(payload, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        evidence = GroupSignature(version_id=version.id, challenge_id=challenge.id, group_id=group.id, group_key_id=credential.id,
                                  uploader_id=version.upload_signature.uploader_id,
                                  actor_id=actor_id, actor_key_id=key.id, grant_id=grant.id, group_name=group.name,
                                  actor_name=actor.full_name, document_title=version.document.title,
                                  canonical_approval_json=approval.decode(), approval_signature_b64=approval_b64,
                                  canonical_manifest_json=payload.decode(), manifest_sha256=digest(payload),
                                  signature_b64=base64.b64encode(signature).decode(), signed_at=now)
        db.add(evidence)
        db.flush()
        version.state = VersionState.SIGNED
        db.delete(challenge)
        append_audit(db, 'GROUP_DOCUMENT_SIGNED', actor_id=actor_id, target_type='VERSION', target_id=version.id,
                     details={'group_id': group.id, 'grant_id': grant.id, 'group_key_id': credential.id,
                              'key_id': key.id, 'manifest_sha256': evidence.manifest_sha256})
        uploader_name = db.scalar(select(User.full_name).where(User.id == version.upload_signature.uploader_id))
        return signature_summary(evidence, version.document_id, version.version_no, version.upload_signature.uploader_id,
                                 credential.certificate_sha256, uploader_name)


def sign_with_group_key(db, storage, group_id, actor_id, document_id, version_id):
    with group_write(db, group_id):
        group = require_member(db, group_id, actor_id)
        version = group_version(db, group_id, actor_id, document_id, version_id)
        existing = db.get(GroupSignature, version.id)
        if existing is not None:
            raise HTTPException(409, 'GROUP_VERSION_ALREADY_SIGNED')
        if version.state != VersionState.READY_TO_SIGN:
            raise HTTPException(409, 'GROUP_VERSION_NOT_READY')
        grant = active_grant(db, group_id, actor_id)
        if not settings.PKI_ENABLED:
            raise HTTPException(503, 'PKI_DISABLED')
        actor = db.scalar(select(User).where(User.id == actor_id, User.status == UserStatus.ACTIVE)
                          .with_for_update().execution_options(populate_existing=True))
        if actor is None:
            raise HTTPException(403, 'SIGNER_UNAVAILABLE')
        with verified_file(storage, version):
            pass
        now = utc_now()
        credential = current_credential(db, group.id, actor_id, now, group_name=group.name)
        issuer = authority_for(db, credential)
        certified_public = certified_public_key(credential, issuer, now)
        private = private_key_for(db, credential, certified_public)
        uploader_id = (
            version.uploaded_by
            or (version.upload_signature.uploader_id if version.upload_signature is not None else version.document.owner_id)
        )
        manifest = GroupSignatureManifestV2(
            manifest_version=2,
            signing_context='DOCSIGN_GROUP_SIGNATURE_V2',
            algorithm='RSA-PSS-3072',
            group_id=group.id,
            group_name=group.name,
            group_key_id=credential.id,
            certificate_sha256=credential.certificate_sha256,
            document_id=version.document_id,
            document_title=version.document.title,
            document_version_id=version.id,
            document_sha256=version.file_sha256,
            uploader_id=uploader_id,
            actor_id=actor.id,
            actor_name=actor.full_name,
            grant_id=grant.id,
            signed_at=timestamp(now),
        )
        payload = canonicalize(manifest.model_dump())
        signature = private.sign(payload, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        signature_b64 = base64.b64encode(signature).decode()
        ts_token_b64 = None
        if settings.TSA_ENABLED:
            try:
                ts_token_b64 = timestamp_service.issue_timestamp(signature_b64, db=db)
            except Exception:
                ts_token_b64 = None
        evidence = GroupSignature(
            version_id=version.id,
            challenge_id=str(uuid4()),
            group_id=group.id,
            group_key_id=credential.id,
            uploader_id=uploader_id,
            actor_id=actor_id,
            actor_key_id=None,
            grant_id=grant.id,
            group_name=group.name,
            actor_name=actor.full_name,
            document_title=version.document.title,
            canonical_approval_json=None,
            approval_signature_b64=None,
            canonical_manifest_json=payload.decode(),
            manifest_sha256=digest(payload),
            signature_b64=signature_b64,
            timestamp_token_b64=ts_token_b64,
            signed_at=now,
        )
        db.add(evidence)
        db.flush()
        version.state = VersionState.SIGNED
        append_audit(
            db,
            'GROUP_DOCUMENT_SIGNED',
            actor_id=actor_id,
            target_type='VERSION',
            target_id=version.id,
            details={
                'group_id': group.id,
                'grant_id': grant.id,
                'group_key_id': credential.id,
                'manifest_sha256': evidence.manifest_sha256,
            },
        )
        uploader_name = db.scalar(select(User.full_name).where(User.id == uploader_id)) if uploader_id else None
        return signature_summary(evidence, version.document_id, version.version_no, uploader_id,
                                 credential.certificate_sha256, uploader_name)


def signature_summary(signature, document_id, version_no, uploader_id, certificate_sha256, uploader_name=None):
    return GroupSignatureSummary(group_id=signature.group_id, group_name=signature.group_name, group_key_id=signature.group_key_id,
                                 certificate_sha256=certificate_sha256, document_id=document_id, document_title=signature.document_title,
                                 version_id=signature.version_id, version_no=version_no, uploader_id=uploader_id,
                                 uploader_name=uploader_name, actor_id=signature.actor_id,
                                 actor_name=signature.actor_name, actor_key_id=signature.actor_key_id, grant_id=signature.grant_id,
                                 signed_at=utc(signature.signed_at))


def history_query(group_id):
    uploader_col = func.coalesce(GroupSignature.uploader_id, GroupUploadSignature.uploader_id, DocumentVersion.uploaded_by)
    return (select(GroupSignature, DocumentVersion.document_id, DocumentVersion.version_no,
                   uploader_col, GroupSigningKey.certificate_sha256, User.full_name)
            .join(DocumentVersion, DocumentVersion.id == GroupSignature.version_id)
            .outerjoin(GroupUploadSignature, GroupUploadSignature.version_id == GroupSignature.version_id)
            .outerjoin(User, User.id == uploader_col)
            .join(GroupSigningKey, GroupSigningKey.id == GroupSignature.group_key_id)
            .where(GroupSignature.group_id == group_id))


def history_detail(db, group_id, version_id):
    row = db.execute(history_query(group_id).where(GroupSignature.version_id == version_id)).one_or_none()
    if row is None:
        raise HTTPException(404, 'GROUP_SIGNATURE_UNAVAILABLE')
    return signature_summary(*row)


def _build_v2_group_signature_package(db, group_id, version, sig):
    if sig.group_id != group_id or sig.version_id != version.id:
        raise ValueError('Group signature scope mismatch')
    credential = db.get(GroupSigningKey, sig.group_key_id)
    issuer = db.get(CertificateAuthority, credential.ca_id) if credential is not None else None
    if credential is None or issuer is None or credential.group_id != group_id:
        raise ValueError('Group signature references missing credentials')

    group_manifest = GroupSignatureManifestV2.model_validate(parse_strict_json(sig.canonical_manifest_json))
    group_payload = canonicalize(group_manifest.model_dump())
    expected_uploader = sig.uploader_id or version.uploaded_by
    if (group_payload.decode() != sig.canonical_manifest_json
            or digest(group_payload) != sig.manifest_sha256
            or group_manifest.group_id != group_id or group_manifest.group_name != sig.group_name
            or group_manifest.group_key_id != credential.id
            or group_manifest.certificate_sha256 != credential.certificate_sha256
            or group_manifest.document_id != version.document_id
            or group_manifest.document_version_id != version.id
            or group_manifest.document_sha256 != version.file_sha256
            or group_manifest.uploader_id != expected_uploader
            or group_manifest.actor_id != sig.actor_id or group_manifest.grant_id != sig.grant_id):
        raise ValueError('Inconsistent group signature manifest')

    group_cert = x509.load_pem_x509_certificate(credential.certificate_pem.encode())
    group_pub_pem = group_cert.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    group_public = parse_profile(group_pub_pem)
    verify_rsa_pss(group_public, base64.b64decode(sig.signature_b64, validate=True), group_payload)

    group_signature = GroupCredentialSignaturePackageV2(
        manifest=group_manifest,
        signature_b64=sig.signature_b64,
        certificate_pem=credential.certificate_pem,
        issuer_chain_pem=[issuer.certificate_pem],
        timestamp_token_b64=sig.timestamp_token_b64,
    )
    return GroupSignaturePackageV2(
        package_version=2,
        signature_format='DETACHED_GROUP_JCS_V2',
        group_signature=group_signature,
        created_at=utc(sig.signed_at),
    )


def build_group_signature_package(db, group_id, version):
    sig = db.get(GroupSignature, version.id)
    if sig is not None and sig.actor_key_id is None:
        return _build_v2_group_signature_package(db, group_id, version, sig)

    upload = version.upload_signature
    if upload is None or upload.group_id != group_id:
        raise ValueError('Missing uploader signature')
    upload_manifest = GroupUploadManifest.model_validate(parse_strict_json(upload.canonical_manifest_json))
    upload_payload = canonicalize(upload_manifest.model_dump())
    upload_key = db.get(PublicKey, upload.key_id)
    if (upload_key is None or upload_key.algorithm != upload_manifest.algorithm
            or upload_manifest.group_id != group_id or upload_manifest.document_id != version.document_id
            or upload_manifest.document_version_id != version.id or upload_manifest.document_sha256 != version.file_sha256
            or upload_manifest.signer_user_id != upload.uploader_id or upload_key.user_id != upload.uploader_id
            or upload_manifest.key_id != upload_key.id or upload_manifest.signer_fingerprint != upload_key.fingerprint
            or upload_payload.decode() != upload.canonical_manifest_json or digest(upload_payload) != upload.manifest_sha256):
        raise ValueError('Inconsistent uploader evidence')
    upload_public = parse_profile(upload_key.spki_pem)
    if get_spki_fingerprint(upload_public) != upload_key.fingerprint:
        raise ValueError('Uploader fingerprint mismatch')
    verify_rsa_pss(upload_public, base64.b64decode(upload.signature_b64, validate=True), upload_payload)
    upload_hash = evidence_digest(upload_payload, upload.signature_b64)

    upload_evidence = GroupUploadEvidencePackage(
        manifest=upload_manifest,
        signature_b64=upload.signature_b64,
        public_key_spki_pem=upload_key.spki_pem,
        signed_at=utc(upload.signed_at),
    )

    sig = db.get(GroupSignature, version.id)
    if sig is None:
        return GroupSignaturePackage(
            package_version=1,
            signature_format='DETACHED_GROUP_JCS_V1',
            upload_evidence=upload_evidence,
            created_at=utc_now(),
        )

    if sig.group_id != group_id or sig.version_id != version.id:
        raise ValueError('Group signature scope mismatch')
    actor_key = db.get(PublicKey, sig.actor_key_id)
    credential = db.get(GroupSigningKey, sig.group_key_id)
    issuer = db.get(CertificateAuthority, credential.ca_id) if credential is not None else None
    if actor_key is None or credential is None or issuer is None or credential.group_id != group_id:
        raise ValueError('Group signature references missing credentials')

    approval_manifest = GroupApprovalManifest.model_validate(parse_strict_json(sig.canonical_approval_json))
    approval_payload = canonicalize(approval_manifest.model_dump())
    if (approval_payload.decode() != sig.canonical_approval_json
            or approval_manifest.challenge_id != sig.challenge_id
            or approval_manifest.group_id != group_id or approval_manifest.group_name != sig.group_name
            or approval_manifest.document_id != version.document_id or approval_manifest.document_version_id != version.id
            or approval_manifest.document_sha256 != version.file_sha256
            or approval_manifest.signer_user_id != sig.actor_id or actor_key.user_id != sig.actor_id
            or approval_manifest.key_id != actor_key.id or approval_manifest.signer_fingerprint != actor_key.fingerprint
            or approval_manifest.grant_id != sig.grant_id or approval_manifest.group_key_id != credential.id
            or approval_manifest.certificate_sha256 != credential.certificate_sha256
            or approval_manifest.upload_evidence_sha256 != upload_hash):
        raise ValueError('Inconsistent approval evidence')
    actor_public = parse_profile(actor_key.spki_pem)
    if get_spki_fingerprint(actor_public) != actor_key.fingerprint:
        raise ValueError('Actor fingerprint mismatch')
    verify_rsa_pss(actor_public, base64.b64decode(sig.approval_signature_b64, validate=True), approval_payload)
    approval_hash = evidence_digest(approval_payload, sig.approval_signature_b64)

    group_manifest = GroupSignatureManifest.model_validate(parse_strict_json(sig.canonical_manifest_json))
    group_payload = canonicalize(group_manifest.model_dump())
    if (group_payload.decode() != sig.canonical_manifest_json
            or digest(group_payload) != sig.manifest_sha256
            or group_manifest.group_id != group_id or group_manifest.group_name != sig.group_name
            or group_manifest.group_key_id != credential.id
            or group_manifest.certificate_sha256 != credential.certificate_sha256
            or group_manifest.document_id != version.document_id
            or group_manifest.document_version_id != version.id
            or group_manifest.document_sha256 != version.file_sha256
            or group_manifest.actor_id != sig.actor_id or group_manifest.grant_id != sig.grant_id
            or group_manifest.upload_evidence_sha256 != upload_hash
            or group_manifest.approval_evidence_sha256 != approval_hash):
        raise ValueError('Inconsistent group signature manifest')

    from cryptography import x509 as _x509
    group_cert = _x509.load_pem_x509_certificate(credential.certificate_pem.encode())
    from cryptography.hazmat.primitives import serialization as _ser
    group_pub_pem = group_cert.public_key().public_bytes(
        _ser.Encoding.PEM, _ser.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    group_public = parse_profile(group_pub_pem)
    verify_rsa_pss(group_public, base64.b64decode(sig.signature_b64, validate=True), group_payload)

    approval_evidence = GroupApprovalEvidencePackage(
        manifest=approval_manifest,
        signature_b64=sig.approval_signature_b64,
        public_key_spki_pem=actor_key.spki_pem,
    )
    group_signature = GroupCredentialSignaturePackage(
        manifest=group_manifest,
        signature_b64=sig.signature_b64,
        certificate_pem=credential.certificate_pem,
        issuer_chain_pem=[issuer.certificate_pem],
    )
    return GroupSignaturePackage(
        package_version=1,
        signature_format='DETACHED_GROUP_JCS_V1',
        upload_evidence=upload_evidence,
        approval_evidence=approval_evidence,
        group_signature=group_signature,
        created_at=utc_now(),
    )


def export_group_signature_package(db, group_id, version):
    try:
        return build_group_signature_package(db, group_id, version)
    except (ValueError, InvalidSignature, TypeError, UnicodeError, RecursionError):
        raise HTTPException(409, 'EVIDENCE_INCONSISTENT: Cannot export corrupted group evidence') from None


def purge_expired_challenges(db):
    db.execute(delete(GroupSigningChallenge).where(GroupSigningChallenge.expires_at <= utc_now())
               .execution_options(synchronize_session=False))
    db.commit()
