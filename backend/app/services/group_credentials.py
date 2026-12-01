"""Provision group certificates and unwrap private keys only inside the signing service."""
import base64
from os import urandom
from uuid import uuid4

from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi import HTTPException
from sqlalchemy import select

from backend.app.core.config import settings
from backend.app.crypto.certificates import fingerprint, issue_group_leaf, load_ca, public_der, validate_group_leaf
from backend.app.models.certificate import CertificateAuthority
from backend.app.models.group import Group
from backend.app.models.group_signature import GroupPrivateKey, GroupSigningKey
from backend.app.models.user import utc_now
from backend.app.schemas.group_signature import GroupCredentialResponse
from backend.app.services.audit_service import append_audit
from backend.app.services.certificate_service import issuance_authority
from backend.app.services.group_upload_service import utc


def key_cipher():
    secret = settings.GROUP_SIGNING_KEY_SECRET
    try:
        raw = base64.b64decode(secret.get_secret_value(), validate=True) if secret else b''
        if len(raw) != 32:
            raise ValueError('Expected a 32-byte wrapping key')
        return AESGCM(raw)
    except ValueError:
        raise HTTPException(503, 'GROUP_SIGNING_KEY_SECRET_INVALID') from None


def key_binding(credential):
    return f'DOCSIGN_GROUP_KEY_V1:{credential.group_id}:{credential.id}:{credential.certificate_sha256}'.encode('ascii')


def authority_for(db, credential):
    return db.scalar(select(CertificateAuthority).where(CertificateAuthority.id == credential.ca_id)
                     .with_for_update().execution_options(populate_existing=True))


def certified_public_key(credential, issuer, now):
    if (credential.retired_at is not None or issuer is None or issuer.trust_status != 'TRUSTED' or issuer.compromised_at
            or issuer.fingerprint != settings.CA_TRUSTED_ROOT_SHA256.lower()):
        raise HTTPException(409, 'GROUP_SIGNING_CREDENTIAL_UNAVAILABLE')
    try:
        leaf = x509.load_pem_x509_certificate(credential.certificate_pem.encode())
        root = x509.load_pem_x509_certificate(issuer.certificate_pem.encode())
        public = leaf.public_key()
        validate_group_leaf(leaf, root, issuer.fingerprint, credential.group_id, public, now)
        if fingerprint(leaf) != credential.certificate_sha256 or leaf.not_valid_after_utc != utc(credential.not_after):
            raise ValueError('Certificate metadata mismatch')
        return public
    except (InvalidSignature, UnsupportedAlgorithm, ValueError, TypeError, x509.ExtensionNotFound, x509.DuplicateExtension):
        raise HTTPException(409, 'GROUP_SIGNING_CERTIFICATE_INVALID') from None


def private_key_for(db, credential, public):
    row = db.get(GroupPrivateKey, credential.id)
    cipher = key_cipher()
    try:
        if row is None:
            raise ValueError('Encrypted group key unavailable')
        data = row.wrapped_key
        der = cipher.decrypt(data[:12], data[12:], key_binding(credential))
        private = serialization.load_der_private_key(der, password=None)
        if not isinstance(private, rsa.RSAPrivateKey) or public_der(private.public_key()) != public_der(public):
            raise ValueError('Group key does not match certificate')
        return private
    except (InvalidTag, UnsupportedAlgorithm, ValueError, TypeError):
        raise HTTPException(503, 'GROUP_SIGNING_PRIVATE_KEY_UNAVAILABLE') from None


def current_credential(db, group_id, actor_id, now, group_name=None):
    if not settings.PKI_ENABLED:
        raise HTTPException(503, 'PKI_DISABLED')
    cipher = key_cipher()
    current = db.scalar(select(GroupSigningKey).where(GroupSigningKey.group_id == group_id, GroupSigningKey.retired_at.is_(None)))
    if current is not None:
        issuer = authority_for(db, current)
        if issuer is not None and issuer.fingerprint == settings.CA_TRUSTED_ROOT_SHA256.lower() and utc(current.not_after) > now:
            certified_public_key(current, issuer, now)
            return current
    ca = load_ca()
    issuer = issuance_authority(db, ca)
    resolved_name = group_name if group_name is not None else db.scalar(select(Group.name).where(Group.id == group_id))
    private = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    leaf = issue_group_leaf(ca, group_id, private.public_key(), group_name=resolved_name)
    if current is not None:
        current.retired_at = now
        db.flush()
    credential = GroupSigningKey(id=str(uuid4()), group_id=group_id, ca_id=issuer.id,
        certificate_pem=leaf.public_bytes(serialization.Encoding.PEM).decode(), certificate_sha256=fingerprint(leaf),
        not_after=leaf.not_valid_after_utc, created_at=leaf.not_valid_before_utc)
    db.add(credential)
    db.flush()
    nonce = urandom(12)
    der = private.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    db.add(GroupPrivateKey(key_id=credential.id, wrapped_key=nonce + cipher.encrypt(nonce, der, key_binding(credential))))
    append_audit(db, 'GROUP_SIGNING_KEY_ISSUED', actor_id=actor_id, target_type='GROUP', target_id=group_id,
                 details={'group_key_id': credential.id, 'fingerprint': credential.certificate_sha256})
    return credential


def credential_response(group, credential):
    return GroupCredentialResponse(
        id=credential.id,
        group_id=credential.group_id,
        group_name=group.name,
        ca_id=credential.ca_id,
        certificate_pem=credential.certificate_pem,
        certificate_sha256=credential.certificate_sha256,
        not_after=utc(credential.not_after),
        created_at=utc(credential.created_at),
        retired_at=utc(credential.retired_at) if credential.retired_at is not None else None,
    )


def active_credential(db, group, actor_id):
    current = db.scalar(select(GroupSigningKey).where(GroupSigningKey.group_id == group.id, GroupSigningKey.retired_at.is_(None)))
    if current is not None:
        return credential_response(group, current)
    if not settings.PKI_ENABLED or not settings.GROUP_SIGNING_KEY_SECRET:
        raise HTTPException(503, 'PKI_DISABLED')
    credential = current_credential(db, group.id, actor_id, utc_now(), group_name=group.name)
    db.commit()
    db.refresh(credential)
    return credential_response(group, credential)
