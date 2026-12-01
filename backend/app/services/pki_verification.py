"""Direct-root application policy. Public verification never loads the CA private key."""
import base64
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509.oid import NameOID
from sqlalchemy import select

from backend.app.core.config import settings
from backend.app.crypto.certificates import fingerprint, public_der, validate_group_leaf, validate_leaf
from backend.app.crypto.jcs import canonicalize_jcs, parse_strict_json
from backend.app.models.certificate import Certificate, CertificateAuthority, IdentityReview
from backend.app.models.group import Group
from backend.app.models.group_signature import GroupSigningKey
from backend.app.models.key import PublicKey
from backend.app.models.enums import KeyStatus
from backend.app.models.user import User
from backend.app.models.enums import UserStatus
from fastapi import HTTPException


def signing_certificate(db, user_id, key_id, certificate_id=None, certificate_sha256=None):
    key = db.get(PublicKey, key_id, populate_existing=True)
    if (key is None or key.user_id != user_id or key.status != KeyStatus.ACTIVE or key.revoked_at
            or db.scalar(select(User.status).where(User.id == user_id)) != UserStatus.ACTIVE):
        raise HTTPException(409, 'SIGNER_UNAVAILABLE')
    cert = (db.scalar(select(Certificate).where(Certificate.fingerprint == certificate_sha256)) if certificate_sha256
            else db.get(Certificate, certificate_id or key.current_certificate_id) if certificate_id or key.current_certificate_id else None)
    if cert is None or cert.user_id != user_id or cert.key_id != key_id:
        raise HTTPException(409, 'CERTIFICATE_REQUIRED_FOR_SIGNING')
    result = inspect_certificate(db, cert.certificate_pem, expected_user=user_id,
        expected_fingerprint=certificate_sha256, expected_spki=serialization.load_pem_public_key(key.spki_pem.encode()))
    if not result['verified']:
        raise HTTPException(409, 'CERTIFICATE_NOT_VALID_FOR_SIGNING')
    return cert


def trusted_pins():
    return {p.strip().lower() for p in (settings.CA_TRUSTED_ROOT_SHA256 + ',' +
            settings.CA_ADDITIONAL_TRUSTED_ROOT_SHA256).split(',') if p.strip()}


def account_id(cert):
    uris = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)
    if len(uris) != 1:
        raise ValueError('Expected single account SAN')
    uri = uris[0]
    if uri.startswith('urn:uuid:'):
        return uri[9:]
    if uri.startswith('https://docsign.invalid/accounts/'):
        return unquote(uri.split('/accounts/', 1)[1])
    raise ValueError('Unsupported account SAN')


def group_id_from_cert(cert):
    uris = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.UniformResourceIdentifier)
    if len(uris) != 1:
        raise ValueError('Expected single group SAN')
    uri = uris[0]
    prefix = 'https://docsign.invalid/groups/'
    if not uri.startswith(prefix):
        raise ValueError('Unsupported group SAN')
    return str(UUID(uri[len(prefix):]))


def inspect_group_certificate(db, pem, *, roots=None, expected_group_id=None, expected_fingerprint=None, expected_spki=None):
    now = datetime.now(timezone.utc)
    result = dict(
        certificate_binding='UNKNOWN', certificate_chain='UNKNOWN', certificate_validity='UNKNOWN',
        certificate_revocation='UNKNOWN', identity_binding='UNKNOWN', identity_assurance='GROUP_CREDENTIAL',
        trust_scope='DOCSIGN_PRIVATE_CA', fingerprint=None, subject=None, issuer=None,
        not_before=None, not_after=None, serial=None, user_id=None, group_id=None, group_name=None, reviewed_at=None,
        verified=False, revocation_source='UNAVAILABLE', checked_at=now.isoformat(),
    )
    try:
        if len(pem.encode()) > 16384 or pem.count('-----BEGIN CERTIFICATE-----') != 1:
            raise ValueError('Certificate size/count')
        cert = x509.load_pem_x509_certificate(pem.encode())
        fp = fingerprint(cert)
        public = cert.public_key()
        cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        result.update(
            fingerprint=fp, subject=cert.subject.rfc4514_string(), issuer=cert.issuer.rfc4514_string(),
            serial=format(cert.serial_number, 'X'),
            not_before=cert.not_valid_before_utc.isoformat(), not_after=cert.not_valid_after_utc.isoformat(),
            certificate_validity='VALID' if cert.not_valid_before_utc <= now < cert.not_valid_after_utc else 'INVALID',
        )
        cert_group_id = group_id_from_cert(cert)
        result['group_id'] = cert_group_id
        db_group_name = db.scalar(select(Group.name).where(Group.id == cert_group_id)) if db is not None else None
        result['group_name'] = db_group_name or (cn_attrs[0].value if cn_attrs else None)
        result['certificate_binding'] = 'MATCHED' if expected_fingerprint is None or fp == expected_fingerprint else 'MISMATCH'
        result['identity_binding'] = 'MATCHED' if expected_group_id is None or cert_group_id == expected_group_id else 'MISMATCH'
        record = db.scalar(select(GroupSigningKey).where(GroupSigningKey.certificate_sha256 == fp).execution_options(populate_existing=True)) if db is not None else None
        issuer = db.get(CertificateAuthority, record.ca_id, populate_existing=True) if record is not None else None
        candidates = list(roots or [])
        if issuer is not None:
            candidates.insert(0, issuer.certificate_pem)
        try:
            candidates.append(Path(settings.CA_CERTIFICATE_PATH).read_text())
        except (OSError, ValueError):
            pass
        result['certificate_chain'] = 'INVALID'
        for root_pem in candidates[:3]:
            try:
                root = x509.load_pem_x509_certificate(root_pem.encode())
                pin = fingerprint(root)
                if pin not in trusted_pins():
                    continue
                validation_time = max(root.not_valid_before_utc, cert.not_valid_before_utc)
                validate_group_leaf(cert, root, pin, cert_group_id, public, validation_time)
                if expected_spki is not None and public_der(public) != public_der(expected_spki):
                    result['certificate_binding'] = 'MISMATCH'
                result['certificate_chain'] = 'VALID'
                result['certificate_validity'] = ('VALID' if root.not_valid_before_utc <= now < root.not_valid_after_utc
                    and cert.not_valid_before_utc <= now < cert.not_valid_after_utc else 'INVALID')
                break
            except Exception:
                continue
        if record is not None:
            evidence_matches = (
                fingerprint(x509.load_pem_x509_certificate(record.certificate_pem.encode())) == fp
                and record.group_id == cert_group_id
            )
            if not evidence_matches:
                result['identity_binding'] = 'MISMATCH'
            else:
                result['revocation_source'] = 'DOCSIGN_INTERNAL_DATABASE'
                if issuer is None or issuer.trust_status != 'TRUSTED' or issuer.compromised_at:
                    result['certificate_revocation'] = 'REVOKED'
                elif record.retired_at is not None:
                    result['certificate_revocation'] = 'RETIRED'
                else:
                    result['certificate_revocation'] = 'ACTIVE'
        result['verified'] = all((
            result['certificate_binding'] == 'MATCHED',
            result['identity_binding'] == 'MATCHED',
            result['certificate_chain'] == 'VALID',
            result['certificate_validity'] == 'VALID',
            result['certificate_revocation'] == 'ACTIVE',
        ))
    except Exception:
        result['certificate_chain'] = 'INVALID'
        result['verified'] = False
    return result


def inspect_certificate(db, pem, *, roots=None, expected_user=None, expected_fingerprint=None, expected_spki=None):
    if expected_user is None:
        try:
            if len(pem.encode()) <= 16384 and pem.count('-----BEGIN CERTIFICATE-----') == 1:
                cert = x509.load_pem_x509_certificate(pem.encode())
                group_id_from_cert(cert)
                return inspect_group_certificate(
                    db, pem, roots=roots, expected_fingerprint=expected_fingerprint, expected_spki=expected_spki,
                )
        except Exception:
            pass
    now = datetime.now(timezone.utc)
    result = dict(certificate_binding='UNKNOWN', certificate_chain='UNKNOWN', certificate_validity='UNKNOWN',
        certificate_revocation='UNKNOWN', identity_binding='UNKNOWN', identity_assurance='UNKNOWN',
        trust_scope='DOCSIGN_PRIVATE_CA', fingerprint=None, subject=None, issuer=None,
        not_before=None, not_after=None, serial=None, user_id=None, reviewed_at=None, verified=False,
        revocation_source='UNAVAILABLE', checked_at=now.isoformat())
    try:
        if len(pem.encode()) > 16384 or pem.count('-----BEGIN CERTIFICATE-----') != 1:
            raise ValueError('Certificate size/count')
        cert = x509.load_pem_x509_certificate(pem.encode())
        fp = fingerprint(cert)
        public = cert.public_key()
        result.update(fingerprint=fp, subject=cert.subject.rfc4514_string(), issuer=cert.issuer.rfc4514_string(),
            serial=format(cert.serial_number, 'X'),
            not_before=cert.not_valid_before_utc.isoformat(), not_after=cert.not_valid_after_utc.isoformat(),
            certificate_validity='VALID' if cert.not_valid_before_utc <= now < cert.not_valid_after_utc else 'INVALID')
        user_id = account_id(cert)
        result['user_id'] = user_id
        result['certificate_binding'] = 'MATCHED' if expected_fingerprint is None or fp == expected_fingerprint else 'MISMATCH'
        result['identity_binding'] = 'MATCHED' if expected_user is None or user_id == expected_user else 'MISMATCH'
        record = db.scalar(select(Certificate).where(Certificate.fingerprint == fp).execution_options(populate_existing=True)) if db is not None else None
        issuer = db.get(CertificateAuthority, record.ca_id, populate_existing=True) if record is not None else None
        candidates = list(roots or [])
        if issuer is not None:
            candidates.insert(0, issuer.certificate_pem)
        try:
            candidates.append(Path(settings.CA_CERTIFICATE_PATH).read_text())
        except (OSError, ValueError):
            pass
        result['certificate_chain'] = 'INVALID'
        for root_pem in candidates[:3]:
            try:
                root = x509.load_pem_x509_certificate(root_pem.encode())
                pin = fingerprint(root)
                if pin not in trusted_pins():
                    continue
                # Validate profile/signatures independently of current expiry, then report time separately.
                validation_time = max(root.not_valid_before_utc, cert.not_valid_before_utc)
                validate_leaf(cert, root, pin, user_id, public, validation_time)
                if expected_spki is not None and public_der(public) != public_der(expected_spki):
                    result['certificate_binding'] = 'MISMATCH'
                result['certificate_chain'] = 'VALID'
                result['certificate_validity'] = ('VALID' if root.not_valid_before_utc <= now < root.not_valid_after_utc
                    and cert.not_valid_before_utc <= now < cert.not_valid_after_utc else 'INVALID')
                break
            except Exception:
                continue
        if record is not None:
            key = db.get(PublicKey, record.key_id, populate_existing=True)
            evidence_matches = (fingerprint(x509.load_pem_x509_certificate(record.certificate_pem.encode())) == fp
                and record.user_id == user_id and key is not None and key.user_id == user_id
                and public_der(serialization.load_pem_public_key(key.spki_pem.encode())) == public_der(public)
                and key.fingerprint == hashlib.sha256(public_der(public)).hexdigest())
            if not evidence_matches:
                result['identity_binding'] = 'MISMATCH'
            else:
                result['revocation_source'] = 'DOCSIGN_INTERNAL_DATABASE'
                result['certificate_revocation'] = ('REVOKED' if record.revoked_at or key.revoked_at
                    or key.status == KeyStatus.REVOKED or issuer is None or issuer.trust_status != 'TRUSTED'
                    or issuer.compromised_at else 'ACTIVE')
                result['identity_assurance'] = 'ACCOUNT_BOUND'
                review = db.get(IdentityReview, record.identity_review_id) if record.identity_review_id else None
                if review is not None and review.status == 'APPROVED' and review.user_id == user_id:
                    name = parse_strict_json(review.claims_json)['full_name']
                    if cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == name:
                        result['identity_assurance'] = 'ADMIN_REVIEWED'
                        result['reviewed_at'] = review.reviewed_at.isoformat()
        result['verified'] = all((result['certificate_binding'] == 'MATCHED', result['identity_binding'] == 'MATCHED',
            result['certificate_chain'] == 'VALID', result['certificate_validity'] == 'VALID',
            result['certificate_revocation'] == 'ACTIVE'))
    except Exception:
        result['certificate_chain'] = 'INVALID'
        result['verified'] = False
    return result


def verify_signature_package(db, request):
    """Verify the signed manifest against an uploaded certificate without a PDF."""
    from backend.app.schemas.group_signature import GroupSignaturePackage, GroupSignaturePackageV2
    from backend.app.schemas.verify import parse_package, VerificationMode
    from backend.app.services.verification_service import VerificationService, parse_profile, verify_rsa_pss

    if len(request.signature_package.encode('utf-8')) > settings.VERIFY_MAX_PACKAGE_BYTES:
        raise HTTPException(413, 'Signature package exceeds 512KB limit')
    try:
        package = parse_package(parse_strict_json(request.signature_package))
    except (ValueError, RecursionError):
        raise HTTPException(422, 'Invalid signature package JSON/schema/profile/encoding') from None
    if isinstance(package, (GroupSignaturePackage, GroupSignaturePackageV2)):
        if package.group_signature is None:
            result = inspect_group_certificate(db, request.certificate_pem)
            result.update(
                cryptographic_validity='UNVERIFIABLE',
                document_integrity='UNKNOWN',
                purpose='SIGNATURE_PACKAGE',
                timestamp_trust='UNKNOWN',
                timestamp_status='ABSENT',
                trusted_timestamp=None,
                timestamp_authority=None,
                timestamp_scope=None,
                warnings=['GROUP_SIGNATURE_PENDING: Group signature is not yet present in this package'],
                verified=False,
            )
            return result
        group_manifest = package.group_signature.manifest.model_dump()
        result = inspect_group_certificate(
            db, request.certificate_pem,
            roots=package.group_signature.issuer_chain_pem,
            expected_group_id=group_manifest['group_id'],
            expected_fingerprint=group_manifest['certificate_sha256'],
        )
        crypto = 'UNVERIFIABLE'
        warnings = []
        try:
            cert = x509.load_pem_x509_certificate(request.certificate_pem.encode())
            public_pem = cert.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
            ).decode()
            parsed_public = parse_profile(public_pem)
            sig_bytes = base64.b64decode(package.group_signature.signature_b64, validate=True)
            verify_rsa_pss(parsed_public, sig_bytes, canonicalize_jcs(group_manifest))
            crypto = 'VALID'
        except Exception:
            crypto = 'INVALID' if result['fingerprint'] is not None else 'UNVERIFIABLE'
            warnings.append('GROUP_SIGNATURE_INVALID: Group certificate signature verification failed')
        ts_info = None
        ts_status = 'ABSENT'
        ts_trust = 'DECLARED'
        ts_token = getattr(package.group_signature, 'timestamp_token_b64', None)
        if ts_token is not None:
            try:
                from backend.app.services.timestamp_service import verify_timestamp
                ts_info = verify_timestamp(ts_token, package.group_signature.signature_b64, db)
                if crypto != 'VALID':
                    raise ValueError('Group signature is invalid')
                ts_status = 'VALID'
                ts_trust = 'TRUSTED_TSA'
            except Exception:
                ts_info = None
                ts_status = 'INVALID'
                ts_trust = 'UNKNOWN'
                warnings.append('TIMESTAMP_INVALID: TSA token failed signature, imprint, time or trust validation')
        result.update(
            cryptographic_validity=crypto,
            document_integrity='UNKNOWN',
            purpose='SIGNATURE_PACKAGE',
            timestamp_trust=ts_trust,
            timestamp_status=ts_status,
            trusted_timestamp=ts_info['time'].isoformat() if ts_info else None,
            timestamp_authority=ts_info['authority'] if ts_info else None,
            timestamp_scope=ts_info['scope'] if ts_info else None,
            warnings=warnings,
        )
        result['verified'] = (
            result['verified'] and crypto == 'VALID'
            and result['certificate_binding'] == 'MATCHED'
            and result['identity_binding'] == 'MATCHED'
            and ts_status != 'INVALID'
        )
        return result
    manifest = package.manifest.model_dump()
    result = inspect_certificate(db, request.certificate_pem,
        roots=getattr(package, 'issuer_chain_pem', None),
        expected_user=manifest.get('signer_user_id'), expected_fingerprint=manifest.get('certificate_sha256'))
    # Always use the explicitly supplied certificate for signature verification.
    # This also applies to legacy packages which have no signed certificate reference.
    try:
        cert = x509.load_pem_x509_certificate(request.certificate_pem.encode())
        public_pem = cert.public_key().public_bytes(serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    except (ValueError, TypeError):
        public_pem = None
    dims, warnings, _, _ = VerificationService._evaluate_six_dimensions(
        db, manifest, package.signature_b64, public_pem, '', VerificationMode.INDEPENDENT_DETACHED,
        certificate_pem=request.certificate_pem, roots=getattr(package, 'issuer_chain_pem', None),
        timestamp_token_b64=package.timestamp_token_b64)
    # An invalid uploaded certificate must never fall back to a registry key.
    crypto = dims.cryptographic_validity.value if public_pem is not None else 'UNVERIFIABLE'
    result.update(cryptographic_validity=crypto, document_integrity='UNKNOWN',
        purpose='SIGNATURE_PACKAGE', timestamp_trust=dims.timestamp_trust_level.value,
        timestamp_status=dims.timestamp_status, trusted_timestamp=dims.trusted_timestamp,
        timestamp_authority=dims.timestamp_authority, timestamp_scope=dims.timestamp_scope, warnings=warnings,
        certificate_binding=dims.certificate_binding if package.package_version == 2 else result['certificate_binding'])
    result['verified'] = (result['verified'] and crypto == 'VALID'
        and result['certificate_binding'] == 'MATCHED' and dims.key_registry_binding != 'MISMATCH' and dims.timestamp_status != 'INVALID')
    return result


def verify_detached(db, request):
    result = inspect_certificate(db, request.certificate_pem)
    result['cryptographic_validity'] = 'INVALID'
    try:
        message = base64.b64decode(request.message_b64, validate=True)
        signature = base64.b64decode(request.signature_b64, validate=True)
        if len(message) > 1048576 or len(signature) != 384 or base64.b64encode(signature).decode() != request.signature_b64:
            raise ValueError('Invalid signature/message size')
        from backend.app.services.verification_service import verify_rsa_pss, parse_profile
        cert = x509.load_pem_x509_certificate(request.certificate_pem.encode())
        key = parse_profile(cert.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode())
        verify_rsa_pss(key, signature, message)
        result['cryptographic_validity'] = 'VALID'
    except Exception:
        pass
    result['verified'] = result['verified'] and result['cryptographic_validity'] == 'VALID'
    result['purpose'] = 'DETACHED_MESSAGE_SIGNATURE'
    result['message_sha256'] = hashlib.sha256(message).hexdigest() if 'message' in locals() else None
    result['timestamp_trust'] = 'UNKNOWN'
    return result
