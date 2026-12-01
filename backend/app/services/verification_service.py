import base64
import hashlib
import logging
from datetime import datetime, timezone, timedelta
from typing import BinaryIO, Optional
import uuid
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi import HTTPException
from sqlalchemy import select, delete
from sqlalchemy.orm import Session
from backend.app.core.config import settings
from backend.app.crypto.jcs import canonicalize_jcs, parse_strict_json
from backend.app.models.document import Document, DocumentVersion, personal_document_scope
from backend.app.models.enums import KeyStatus
from backend.app.models.key import PublicKey
from backend.app.models.user import User
from backend.app.models.signature import Signature
from backend.app.models.timestamp import SignatureTimestamp
from backend.app.models.verification import VerificationEvent
from backend.app.services.audit_service import append_audit, log_access_denied
from backend.app.schemas.signature import SignedManifest, parse_manifest
from backend.app.models.certificate import Certificate, CertificateAuthority, SignatureCertificateBinding
from backend.app.models.group import Group, GroupDocument, GroupFolder, GroupMember, GroupSigningGrant
from backend.app.models.group_signature import GroupSignature, GroupSigningKey
from backend.app.schemas.group_signature import GroupSignaturePackage, GroupSignaturePackageV2
from backend.app.services.pki_verification import inspect_certificate, inspect_group_certificate
from backend.app.schemas.verify import (
    CertificateTrust, CryptographicValidity, DocumentIntegrity, GroupEvidenceCheck,
    GroupVerificationDetails, KeyOwnership, KeyRevocationStatus, SignaturePackage, SignaturePackageV2,
    parse_package, SixDimensionalResults, TimestampTrustLevel, VerificationMode,
    VerificationReportResponse, VerificationReportResult, VerificationResultResponse, VerificationSummaryStatus,
)
from backend.app.services.pdf_validator import validate_pdf
from backend.app.services import verification_receipts
from backend.app.storage.local import LocalStorageService
from backend.app.core.verification_limits import check_rate_limit, _ip_request_history

logger = logging.getLogger("docsign.verification")

def compute_stream_sha256(stream: BinaryIO) -> str:
    stream.seek(0)
    digest = hashlib.sha256()
    while chunk := stream.read(65536):
        digest.update(chunk)
    stream.seek(0)
    return digest.hexdigest()

def compute_bytes_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()

def get_spki_fingerprint(public_key) -> str:
    return hashlib.sha256(public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()

def parse_profile(pem: str):
    if len(pem.encode("utf-8")) > 4096:
        raise ValueError("PEM too large")
    lines = pem.strip().splitlines()
    if len(lines) < 3 or lines[0] != "-----BEGIN PUBLIC KEY-----" or lines[-1] != "-----END PUBLIC KEY-----":
        raise ValueError("Expected SPKI PEM")
    der = base64.b64decode("".join(lines[1:-1]), validate=True)
    try:
        public = serialization.load_der_public_key(der)
    except UnsupportedAlgorithm:
        raise ValueError("Unsupported SPKI algorithm")
    if public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo) != der:
        raise ValueError("Expected canonical SPKI DER")
    if not isinstance(public, rsa.RSAPublicKey) or public.key_size != 3072 or public.public_numbers().e != 65537:
        raise ValueError("Expected RSA-PSS-3072/e65537")
    return public

def verify_rsa_pss(public, signature, canonical):
    public.verify(signature, canonical, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())

class VerificationService:
    @staticmethod
    def _evaluate_six_dimensions(db, manifest_dict, signature_b64, public_key_pem,
                                 computed_pdf_sha256, verification_mode,
                                 server_signed_at=None, key_record=None, certificate_pem=None, roots=None, timestamp_token_b64=None):
        warnings = []
        is_v2 = manifest_dict.get('manifest_version') == 2
        cert_result = None
        if is_v2:
            cert_result = inspect_certificate(db, certificate_pem or '', roots=roots,
                expected_user=manifest_dict.get('signer_user_id'), expected_fingerprint=manifest_dict.get('certificate_sha256'))
            try:
                from cryptography import x509
                cert_public = x509.load_pem_x509_certificate(certificate_pem.encode()).public_key()
                cert_spki = cert_public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
                if public_key_pem is not None and get_spki_fingerprint(parse_profile(public_key_pem)) != get_spki_fingerprint(cert_public):
                    cert_result['certificate_binding'] = 'MISMATCH'
                public_key_pem = cert_spki
                if db is not None:
                    cert_record = db.scalar(select(Certificate).where(Certificate.fingerprint == cert_result['fingerprint']))
                    if cert_record is not None and cert_record.key_id != manifest_dict.get('key_id'):
                        cert_result['certificate_binding'] = 'MISMATCH'
            except Exception:
                cert_result['certificate_binding'] = 'MISMATCH'
                public_key_pem = None
        expected = manifest_dict.get("document_sha256")
        integrity = DocumentIntegrity.UNKNOWN
        if computed_pdf_sha256 and expected:
            integrity = DocumentIntegrity.UNCHANGED if computed_pdf_sha256 == expected else DocumentIntegrity.TAMPERED
            if integrity == DocumentIntegrity.TAMPERED:
                warnings.append("DOCUMENT_HASH_MISMATCH: PDF bytes do not match the signed manifest hash")
        elif not computed_pdf_sha256:
            warnings.append("DOCUMENT_UNAVAILABLE: No readable PDF bytes available")
        key_id = manifest_dict.get("key_id")
        declared_fp = manifest_dict.get("signer_fingerprint")
        registry = key_record
        if registry is None and db is not None and key_id:
            registry = db.scalar(select(PublicKey).where(PublicKey.id == key_id))
        binding = "UNREGISTERED" if db is not None and key_id else "UNKNOWN"
        if registry is not None:
            try:
                registry_public = parse_profile(registry.spki_pem)
                owner_exists = db is not None and db.scalar(select(User.id).where(User.id == registry.user_id)) is not None
                if (registry.id == key_id and registry.fingerprint == declared_fp == get_spki_fingerprint(registry_public) and owner_exists and registry.algorithm == "RSA-PSS-3072"):
                    binding = "MATCHED"
                    if public_key_pem is None:
                        public_key_pem = registry.spki_pem
                else:
                    binding = "MISMATCH"
            except (ValueError, TypeError):
                binding = "MISMATCH"
        if binding == "MISMATCH":
            warnings.append("KEY_REGISTRY_MISMATCH: Signed key ID/fingerprint does not match registry evidence")
        crypto = CryptographicValidity.UNVERIFIABLE
        fingerprint = None
        parsed = None
        if public_key_pem:
            try:
                parsed = parse_profile(public_key_pem)
                fingerprint = get_spki_fingerprint(parsed)
                if fingerprint != declared_fp:
                    crypto = CryptographicValidity.INVALID
                    warnings.append("KEY_FINGERPRINT_MISMATCH: Attached SPKI differs from the signed fingerprint")
                elif manifest_dict.get("algorithm") != "RSA-PSS-3072":
                    crypto = CryptographicValidity.INVALID
                    warnings.append("KEY_PROFILE_INVALID: Unsupported algorithm")
                else:
                    signature = base64.b64decode(signature_b64, validate=True)
                    if len(signature) != 384 or base64.b64encode(signature).decode() != signature_b64:
                        raise ValueError("Invalid Base64 signature/profile")
                    verify_rsa_pss(parsed, signature, canonicalize_jcs(manifest_dict))
                    crypto = CryptographicValidity.VALID
            except InvalidSignature:
                crypto = CryptographicValidity.INVALID
                warnings.append("SIGNATURE_INVALID: RSA-PSS verification failed")
            except (ValueError, TypeError):
                crypto = CryptographicValidity.INVALID
                warnings.append("KEY_PROFILE_INVALID: Invalid SPKI, RSA profile or signature encoding")
        else:
            warnings.append("PUBLIC_KEY_UNAVAILABLE: No bound public key available")
        matched = binding == "MATCHED" and fingerprint == declared_fp and parsed is not None
        ownership = KeyOwnership.VERIFIED_POP if matched else (KeyOwnership.UNVERIFIED if parsed else KeyOwnership.UNKNOWN)
        trust = CertificateTrust.SELF_REGISTERED if parsed else CertificateTrust.UNKNOWN
        revocation = KeyRevocationStatus.UNKNOWN
        revoked_at = None
        source = "UNAVAILABLE"
        if matched:
            source = "DOCSIGN_INTERNAL_DATABASE"
            revoked_at = registry.revoked_at
            if revoked_at is not None:
                revoked_at = revoked_at.replace(tzinfo=timezone.utc) if revoked_at.tzinfo is None else revoked_at.astimezone(timezone.utc)
            revocation = KeyRevocationStatus.REVOKED if registry.status == KeyStatus.REVOKED or revoked_at is not None else KeyRevocationStatus.ACTIVE
            if revocation == KeyRevocationStatus.REVOKED:
                warnings.append("KEY_REVOKED: Current revocation does not establish when the signature was created")
        if not is_v2:
            warnings.append("LEGACY_NO_CERTIFICATE_BINDING: This v1 signature has no signed certificate reference")
            warnings.append("IDENTITY_NOT_CA_VERIFIED: Mathematical validity and registry PoP do not establish legal identity")
        elif cert_result:
            trust = CertificateTrust.TRUSTED_CA if cert_result['certificate_chain'] == 'VALID' else CertificateTrust.UNKNOWN
            for field, valid in [('certificate_binding','MATCHED'), ('certificate_chain','VALID'),
                ('certificate_validity','VALID'), ('certificate_revocation','ACTIVE'), ('identity_binding','MATCHED')]:
                if cert_result[field] != valid:
                    warnings.append(f"{field.upper()}_{cert_result[field]}: Private CA policy check failed or unavailable")
        timestamp = None
        timestamp_status = 'ABSENT'
        if timestamp_token_b64 is not None:
            try:
                from backend.app.services.timestamp_service import verify_timestamp
                timestamp = verify_timestamp(timestamp_token_b64, signature_b64, db)
                if crypto != CryptographicValidity.VALID:
                    raise ValueError('Document signature is invalid')
                timestamp_status = 'VALID'
            except Exception:
                timestamp = None
                timestamp_status = 'INVALID'
                warnings.append('TIMESTAMP_INVALID: TSA token failed signature, imprint, time or trust validation')
        if timestamp is None:
            warnings.append("NO_TRUSTED_TIMESTAMP: No verified TSA evidence; declared signing time is not proven creation time")
        declared = manifest_dict.get("signing_timestamp")
        declared_date = datetime.fromisoformat(declared.replace("Z", "+00:00")) if declared else None
        recorded = server_signed_at if verification_mode == VerificationMode.INTERNAL else None
        if recorded is not None:
            recorded = recorded.replace(tzinfo=timezone.utc) if recorded.tzinfo is None else recorded.astimezone(timezone.utc)
        dims = SixDimensionalResults(
            timestamp_status=timestamp_status,
            timestamp_authority=timestamp['authority'] if timestamp else None,
            timestamp_authority_fingerprint=timestamp['fingerprint'] if timestamp else None,
            timestamp_serial=timestamp['serial'] if timestamp else None,
            timestamp_scope=timestamp['scope'] if timestamp else None,
            **({name: cert_result[name] for name in ('certificate_binding', 'certificate_chain', 'certificate_validity',
                'certificate_revocation', 'identity_binding', 'identity_assurance', 'trust_scope')} if cert_result else {}),
            certificate_sha256=cert_result.get('fingerprint') if cert_result else None,
            cryptographic_validity=crypto, document_integrity=integrity, key_ownership=ownership,
            certificate_trust=trust, key_revocation_status=revocation, revoked_at=revoked_at,
            revocation_checked_at=datetime.now(timezone.utc) if matched else None,
            revocation_source=source, declared_timestamp=declared_date, server_recorded_at=recorded,
            server_timestamp=recorded, verification_time=datetime.now(timezone.utc), trusted_timestamp=timestamp['time'] if timestamp else None,
            timestamp_trust_level=TimestampTrustLevel.TRUSTED_TSA if timestamp else (TimestampTrustLevel.SERVER_RECORDED if recorded else (TimestampTrustLevel.DECLARED if declared_date else TimestampTrustLevel.UNKNOWN)),
            key_registry_binding=binding,
        )
        return dims, warnings, fingerprint, key_id

    @staticmethod
    def _determine_summary_status(dims):
        if dims.cryptographic_validity == CryptographicValidity.INVALID:
            return VerificationSummaryStatus.SIGNATURE_INVALID
        if dims.document_integrity == DocumentIntegrity.TAMPERED:
            return VerificationSummaryStatus.INTEGRITY_COMPROMISED
        if dims.timestamp_status == 'INVALID':
            return VerificationSummaryStatus.UNVERIFIABLE
        if dims.key_registry_binding == "MISMATCH":
            return VerificationSummaryStatus.UNVERIFIABLE
        if dims.key_revocation_status == KeyRevocationStatus.REVOKED:
            return VerificationSummaryStatus.REVOKED_KEY
        if dims.certificate_binding != 'LEGACY_NO_CERTIFICATE_BINDING' and not all((
            dims.certificate_binding == 'MATCHED', dims.certificate_chain == 'VALID',
            dims.certificate_validity == 'VALID', dims.certificate_revocation == 'ACTIVE', dims.identity_binding == 'MATCHED')):
            return VerificationSummaryStatus.UNVERIFIABLE
        if dims.cryptographic_validity == CryptographicValidity.VALID and dims.document_integrity == DocumentIntegrity.UNCHANGED:
            return VerificationSummaryStatus.VERIFIED
        return VerificationSummaryStatus.UNVERIFIABLE

    @staticmethod
    def _owned_evidence(db, user_id, document_id, version_id):
        version = db.scalar(select(DocumentVersion).join(Document).where(
            DocumentVersion.id == version_id, Document.id == document_id, personal_document_scope(user_id)))
        if version is None:
            log_access_denied(db, user_id, "VERSION", version_id, reason="RESOURCE_UNAVAILABLE")
            raise HTTPException(404, "Document/version unavailable")
        sig = db.scalar(select(Signature).where(Signature.version_id == version.id))
        if sig is None:
            raise HTTPException(404, "Version has no signature")
        key = db.scalar(select(PublicKey).where(PublicKey.id == sig.key_id))
        return version, sig, key

    @staticmethod
    def _consistent_manifest(version, sig, key, user_id):
        manifest = parse_manifest(parse_strict_json(sig.canonical_manifest_json))
        canonical = canonicalize_jcs(manifest.model_dump())
        if canonical != sig.canonical_manifest_json.encode("utf-8"):
            raise ValueError("EVIDENCE_NONCANONICAL")
        if hashlib.sha256(canonical).hexdigest() != sig.manifest_sha256:
            raise ValueError("EVIDENCE_HASH_MISMATCH")
        if manifest.document_version_id != sig.version_id or sig.version_id != version.id:
            raise ValueError("EVIDENCE_VERSION_MISMATCH")
        if key is None or manifest.key_id != sig.key_id or key.id != sig.key_id:
            raise ValueError("EVIDENCE_KEY_MISMATCH")
        if key.user_id != sig.signer_id or sig.signer_id != user_id:
            raise ValueError("EVIDENCE_SIGNER_MISMATCH")
        public = parse_profile(key.spki_pem)
        if manifest.signer_fingerprint != key.fingerprint or key.fingerprint != get_spki_fingerprint(public):
            raise ValueError("EVIDENCE_FINGERPRINT_MISMATCH")
        if (manifest.algorithm != sig.algorithm or sig.algorithm != key.algorithm
                or sig.signature_format != f"DETACHED_JCS_V{manifest.manifest_version}"):
            raise ValueError("EVIDENCE_PROFILE_MISMATCH")
        if manifest.manifest_version == 2 and manifest.signer_user_id != user_id:
            raise ValueError('EVIDENCE_IDENTITY_MISMATCH')
        if manifest.document_sha256 != version.file_sha256:
            raise ValueError("EVIDENCE_DOCUMENT_HASH_MISMATCH")
        # Strict signature encoding/profile also applies to retained DB evidence.
        # Encoding is checked for both versions without constructing a different manifest.
        SignaturePackage.canonical_signature(sig.signature_b64)
        return manifest

    @staticmethod
    def _certificate_evidence(db, sig, manifest):
        if manifest.get('manifest_version') != 2:
            return None, None
        binding = db.get(SignatureCertificateBinding, sig.id)
        cert = db.get(Certificate, binding.certificate_id) if binding is not None else None
        if (cert is None or binding.certificate_sha256 != manifest['certificate_sha256']
                or cert.fingerprint != binding.certificate_sha256 or cert.key_id != sig.key_id or cert.user_id != sig.signer_id):
            raise ValueError('EVIDENCE_CERTIFICATE_MISMATCH')
        root = db.get(CertificateAuthority, cert.ca_id)
        if root is None:
            raise ValueError('EVIDENCE_ISSUER_MISSING')
        return cert.certificate_pem, [root.certificate_pem]

    @staticmethod
    def _finish(db, result, actor_id=None, document_id=None, issue_receipt=True):
        if db is not None:
            try:
                # Minimal events retained for 30 days; no manifest, PDF, IP or receipt token.
                db.execute(delete(VerificationEvent).where(VerificationEvent.created_at < datetime.now(timezone.utc) - timedelta(days=30)))
                d = result.results
                db.add(VerificationEvent(id=result.verification_id, actor_id=actor_id,
                    document_version_id=result.document_version_id if actor_id else None,
                    verification_mode=result.verification_mode.value, cryptographic_validity=d.cryptographic_validity.value,
                    document_integrity=d.document_integrity.value, key_ownership=d.key_ownership.value,
                    certificate_trust=d.certificate_trust.value, key_revocation_status=d.key_revocation_status.value,
                    summary_status=result.summary_status.value))
                append_audit(db, "DOCUMENT_VERIFY", actor_id=actor_id, target_type="VERIFICATION",
                             target_id=result.verification_id, details={
                                 "verification_id": result.verification_id,
                                 "verification_mode": result.verification_mode.value,
                                 "summary_status": result.summary_status.value,
                                 "cryptographic_validity": d.cryptographic_validity.value,
                                 "document_integrity": d.document_integrity.value,
                             })
                db.commit()
            except Exception:
                db.rollback()
                raise HTTPException(503, "Verification storage unavailable; retry verification")
        if issue_receipt:
            return verification_receipts.issue(result, actor_id, document_id)
        return result

    @staticmethod
    def _verify_personal_evidence_layer(db, manifest_dict, sig_b64, spki_pem, prefix):
        warnings = []
        sig_valid = False
        parsed = None
        fp = None
        declared_fp = manifest_dict.get('signer_fingerprint')
        key_id = manifest_dict.get('key_id')
        user_id = manifest_dict.get('signer_user_id')
        try:
            parsed = parse_profile(spki_pem)
            fp = get_spki_fingerprint(parsed)
            if fp != declared_fp:
                warnings.append(f'{prefix}_KEY_FINGERPRINT_MISMATCH: Attached SPKI differs from signed fingerprint')
            elif manifest_dict.get('algorithm') != 'RSA-PSS-3072':
                warnings.append(f'{prefix}_KEY_PROFILE_INVALID: Unsupported algorithm')
            else:
                sig_bytes = base64.b64decode(sig_b64, validate=True)
                if len(sig_bytes) != 384 or base64.b64encode(sig_bytes).decode() != sig_b64:
                    raise ValueError('Invalid Base64 signature')
                verify_rsa_pss(parsed, sig_bytes, canonicalize_jcs(manifest_dict))
                sig_valid = True
        except InvalidSignature:
            warnings.append(f'{prefix}_SIGNATURE_INVALID: RSA-PSS verification failed')
        except (ValueError, TypeError):
            warnings.append(f'{prefix}_KEY_PROFILE_INVALID: Invalid SPKI, RSA profile or signature encoding')

        registry = db.scalar(select(PublicKey).where(PublicKey.id == key_id)) if (db is not None and key_id) else None
        user_obj = db.scalar(select(User).where(User.id == user_id)) if (db is not None and user_id) else None
        user_name = user_obj.full_name if user_obj is not None else None
        matched = False
        mismatch = False
        key_status = 'UNKNOWN'
        revoked_at = None
        if registry is not None:
            try:
                reg_public = parse_profile(registry.spki_pem)
                if (registry.id == key_id and registry.user_id == user_id and user_obj is not None
                        and registry.fingerprint == declared_fp == get_spki_fingerprint(reg_public)
                        and registry.algorithm == 'RSA-PSS-3072'):
                    matched = True
                    revoked_at = registry.revoked_at
                    if revoked_at is not None:
                        revoked_at = revoked_at.replace(tzinfo=timezone.utc) if revoked_at.tzinfo is None else revoked_at.astimezone(timezone.utc)
                    is_revoked = registry.status == KeyStatus.REVOKED or revoked_at is not None
                    key_status = 'REVOKED' if is_revoked else 'ACTIVE'
                    if is_revoked:
                        warnings.append(f'{prefix}_KEY_REVOKED: Personal key was revoked')
                else:
                    mismatch = True
            except (ValueError, TypeError):
                mismatch = True
        if mismatch:
            warnings.append(f'{prefix}_KEY_REGISTRY_MISMATCH: Signed key does not match registry evidence')
        return {
            'sig_valid': sig_valid, 'matched': matched, 'mismatch': mismatch,
            'key_status': key_status, 'revoked_at': revoked_at, 'user_name': user_name,
            'fingerprint': fp or declared_fp, 'warnings': warnings,
        }

    @classmethod
    def _verify_group_package(cls, db, pkg: GroupSignaturePackage, computed_pdf_sha256: str,
                              verification_mode: VerificationMode, *, server_signed_at=None,
                              current_group_name=None, document_title=None):
        from cryptography import x509
        from backend.app.services.group_signature_service import evidence_digest

        now = datetime.now(timezone.utc)
        warnings = []
        upload_manifest = pkg.upload_evidence.manifest.model_dump()
        upload_payload = canonicalize_jcs(upload_manifest)
        upload_hash = evidence_digest(upload_payload, pkg.upload_evidence.signature_b64)
        upload_check = cls._verify_personal_evidence_layer(
            db, upload_manifest, pkg.upload_evidence.signature_b64,
            pkg.upload_evidence.public_key_spki_pem, 'UPLOADER',
        )
        warnings.extend(upload_check['warnings'])

        expected_sha = upload_manifest['document_sha256']
        integrity = DocumentIntegrity.UNKNOWN
        if computed_pdf_sha256:
            integrity = DocumentIntegrity.UNCHANGED if computed_pdf_sha256 == expected_sha else DocumentIntegrity.TAMPERED
            if integrity == DocumentIntegrity.TAMPERED:
                warnings.append('DOCUMENT_HASH_MISMATCH: PDF bytes do not match the signed manifest hash')
        else:
            warnings.append('DOCUMENT_UNAVAILABLE: No readable PDF bytes available')

        group_id = upload_manifest['group_id']
        if current_group_name is None and db is not None:
            current_group_name = db.scalar(select(Group.name).where(Group.id == group_id))

        upload_evidence_dto = GroupEvidenceCheck(
            status='VALID' if upload_check['sig_valid'] else 'INVALID',
            user_id=upload_manifest['signer_user_id'],
            user_name=upload_check['user_name'],
            key_id=upload_manifest['key_id'],
            key_fingerprint=upload_check['fingerprint'],
            key_status=upload_check['key_status'],
            signed_at=pkg.upload_evidence.signed_at or datetime.fromisoformat(upload_manifest['signing_timestamp'].replace('Z', '+00:00')),
        )

        # Case 1: Pending group signature (uploader signed only)
        if pkg.approval_evidence is None and pkg.group_signature is None:
            if upload_check['sig_valid']:
                warnings.append('GROUP_SIGNATURE_PENDING: Document has a verified uploader signature and is waiting for group signature')
            warnings.append('NO_TRUSTED_TIMESTAMP: No verified TSA evidence; declared signing time is not proven creation time')
            declared_date = datetime.fromisoformat(upload_manifest['signing_timestamp'].replace('Z', '+00:00'))
            crypto = CryptographicValidity.VALID if (upload_check['sig_valid'] and not upload_check['mismatch']) else CryptographicValidity.INVALID
            ownership = KeyOwnership.VERIFIED_POP if upload_check['matched'] else KeyOwnership.UNVERIFIED
            revocation = KeyRevocationStatus.REVOKED if upload_check['key_status'] == 'REVOKED' else (
                KeyRevocationStatus.ACTIVE if upload_check['key_status'] == 'ACTIVE' else KeyRevocationStatus.UNKNOWN
            )
            dims = SixDimensionalResults(
                certificate_binding='LEGACY_NO_CERTIFICATE_BINDING',
                certificate_chain='UNKNOWN', certificate_validity='UNKNOWN', certificate_revocation='UNKNOWN',
                identity_binding='UNKNOWN', identity_assurance='GROUP_CREDENTIAL', trust_scope='DOCSIGN_PRIVATE_CA',
                cryptographic_validity=crypto, document_integrity=integrity, key_ownership=ownership,
                certificate_trust=CertificateTrust.UNKNOWN, key_revocation_status=revocation,
                revoked_at=upload_check['revoked_at'],
                revocation_checked_at=now if upload_check['matched'] else None,
                revocation_source='DOCSIGN_INTERNAL_DATABASE' if upload_check['matched'] else 'UNAVAILABLE',
                declared_timestamp=declared_date, server_recorded_at=None, server_timestamp=None,
                verification_time=now, timestamp_trust_level=TimestampTrustLevel.DECLARED,
                key_registry_binding='MISMATCH' if upload_check['mismatch'] else ('MATCHED' if upload_check['matched'] else 'UNREGISTERED'),
            )
            if crypto == CryptographicValidity.INVALID:
                summary = VerificationSummaryStatus.SIGNATURE_INVALID
            elif integrity == DocumentIntegrity.TAMPERED:
                summary = VerificationSummaryStatus.INTEGRITY_COMPROMISED
            elif revocation == KeyRevocationStatus.REVOKED:
                summary = VerificationSummaryStatus.REVOKED_KEY
            else:
                summary = VerificationSummaryStatus.UNVERIFIABLE
            group_details = GroupVerificationDetails(
                signing_status='PENDING_GROUP_SIGNATURE',
                group_id=group_id,
                group_name=current_group_name,
                document_id=upload_manifest['document_id'],
                document_title=document_title,
                document_version_id=upload_manifest['document_version_id'],
                upload_signature=upload_evidence_dto,
                approval_signature=None,
                group_signature_status='ABSENT',
            )
            return VerificationResultResponse(
                verification_id=str(uuid.uuid4()), verification_mode=verification_mode,
                summary_status=summary, results=dims,
                document_version_id=upload_manifest['document_version_id'] if verification_mode == VerificationMode.INTERNAL else None,
                document_hash_expected=expected_sha, document_hash_computed=computed_pdf_sha256,
                signer_fingerprint=upload_check['fingerprint'],
                key_id=upload_manifest['key_id'] if verification_mode == VerificationMode.INTERNAL else None,
                signature_algorithm='RSA-PSS-3072', signature_format=pkg.signature_format,
                warnings=warnings, warning_codes=[w.split(':', 1)[0] for w in warnings],
                evidence_consistency='CONSISTENT' if not upload_check['mismatch'] else 'INCONSISTENT',
                group_verification=group_details,
            )

        # Case 2: Incomplete group evidence (one part missing)
        if pkg.approval_evidence is None or pkg.group_signature is None:
            warnings.append('GROUP_EVIDENCE_INCOMPLETE: Both actor approval evidence and group signature are required')
            declared_date = datetime.fromisoformat(upload_manifest['signing_timestamp'].replace('Z', '+00:00'))
            dims = SixDimensionalResults(
                certificate_binding='MISMATCH', certificate_chain='INVALID', certificate_validity='UNKNOWN',
                certificate_revocation='UNKNOWN', identity_binding='MISMATCH', identity_assurance='GROUP_CREDENTIAL',
                trust_scope='DOCSIGN_PRIVATE_CA',
                cryptographic_validity=CryptographicValidity.INVALID, document_integrity=integrity,
                key_ownership=KeyOwnership.VERIFIED_POP if upload_check['matched'] else KeyOwnership.UNVERIFIED,
                certificate_trust=CertificateTrust.UNKNOWN, key_revocation_status=KeyRevocationStatus.UNKNOWN,
                declared_timestamp=declared_date, verification_time=now,
                timestamp_trust_level=TimestampTrustLevel.DECLARED,
                key_registry_binding='MISMATCH',
            )
            group_details = GroupVerificationDetails(
                signing_status='INCONSISTENT',
                group_id=group_id,
                group_name=current_group_name,
                document_id=upload_manifest['document_id'],
                document_title=document_title,
                document_version_id=upload_manifest['document_version_id'],
                upload_signature=upload_evidence_dto,
                approval_signature=None,
                group_signature_status='ABSENT' if pkg.group_signature is None else 'INVALID',
            )
            return VerificationResultResponse(
                verification_id=str(uuid.uuid4()), verification_mode=verification_mode,
                summary_status=VerificationSummaryStatus.SIGNATURE_INVALID, results=dims,
                document_version_id=upload_manifest['document_version_id'] if verification_mode == VerificationMode.INTERNAL else None,
                document_hash_expected=expected_sha, document_hash_computed=computed_pdf_sha256,
                signer_fingerprint=upload_check['fingerprint'],
                key_id=None,
                signature_algorithm='RSA-PSS-3072', signature_format=pkg.signature_format,
                warnings=warnings, warning_codes=[w.split(':', 1)[0] for w in warnings],
                evidence_consistency='INCONSISTENT',
                group_verification=group_details,
            )

        # Case 3: Full group signature verification
        approval_manifest = pkg.approval_evidence.manifest.model_dump()
        approval_payload = canonicalize_jcs(approval_manifest)
        approval_hash = evidence_digest(approval_payload, pkg.approval_evidence.signature_b64)
        approval_check = cls._verify_personal_evidence_layer(
            db, approval_manifest, pkg.approval_evidence.signature_b64,
            pkg.approval_evidence.public_key_spki_pem, 'ACTOR',
        )
        warnings.extend(approval_check['warnings'])

        group_manifest = pkg.group_signature.manifest.model_dump()
        group_payload = canonicalize_jcs(group_manifest)
        cert_info = inspect_group_certificate(
            db, pkg.group_signature.certificate_pem,
            roots=pkg.group_signature.issuer_chain_pem,
            expected_group_id=group_manifest['group_id'],
            expected_fingerprint=group_manifest['certificate_sha256'],
        )
        group_sig_valid = False
        try:
            cert_obj = x509.load_pem_x509_certificate(pkg.group_signature.certificate_pem.encode())
            cert_pub_pem = cert_obj.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
            ).decode()
            group_public = parse_profile(cert_pub_pem)
            group_sig_bytes = base64.b64decode(pkg.group_signature.signature_b64, validate=True)
            if len(group_sig_bytes) != 384 or base64.b64encode(group_sig_bytes).decode() != pkg.group_signature.signature_b64:
                raise ValueError('Invalid Base64 group signature')
            verify_rsa_pss(group_public, group_sig_bytes, group_payload)
            group_sig_valid = True
        except InvalidSignature:
            warnings.append('GROUP_SIGNATURE_INVALID: Group RSA-PSS verification failed')
        except Exception:
            warnings.append('GROUP_KEY_PROFILE_INVALID: Group certificate public key or signature encoding is invalid')

        # Cross-evidence binding checks
        links_ok = True
        link_checks = [
            group_manifest['group_id'] == approval_manifest['group_id'] == upload_manifest['group_id'],
            group_manifest['group_name'] == approval_manifest['group_name'],
            group_manifest['group_key_id'] == approval_manifest['group_key_id'],
            group_manifest['certificate_sha256'] == approval_manifest['certificate_sha256'] == cert_info['fingerprint'],
            group_manifest['document_id'] == approval_manifest['document_id'] == upload_manifest['document_id'],
            group_manifest['document_version_id'] == approval_manifest['document_version_id'] == upload_manifest['document_version_id'],
            group_manifest['document_sha256'] == approval_manifest['document_sha256'] == upload_manifest['document_sha256'],
            group_manifest['actor_id'] == approval_manifest['signer_user_id'],
            group_manifest['grant_id'] == approval_manifest['grant_id'],
            group_manifest['upload_evidence_sha256'] == upload_hash == approval_manifest['upload_evidence_sha256'],
            group_manifest['approval_evidence_sha256'] == approval_hash,
        ]
        if not all(link_checks):
            links_ok = False
            warnings.append('GROUP_EVIDENCE_LINK_MISMATCH: Evidence layers do not reference matching IDs or digests')
        if computed_pdf_sha256 and computed_pdf_sha256 != group_manifest['document_sha256']:
            integrity = DocumentIntegrity.TAMPERED
            if not any(w.startswith('DOCUMENT_HASH_MISMATCH') for w in warnings):
                warnings.append('DOCUMENT_HASH_MISMATCH: PDF bytes do not match the group signed manifest hash')

        if db is not None and cert_info['fingerprint'] is not None:
            gsk = db.scalar(select(GroupSigningKey).where(GroupSigningKey.certificate_sha256 == cert_info['fingerprint']))
            if gsk is not None and (gsk.id != group_manifest['group_key_id'] or gsk.group_id != group_manifest['group_id']):
                links_ok = False
                cert_info['certificate_binding'] = 'MISMATCH'
                warnings.append('GROUP_KEY_REGISTRY_MISMATCH: Certificate does not match signed group_key_id or group_id')

        grant_status = 'UNKNOWN'
        if db is not None:
            grant = db.get(GroupSigningGrant, approval_manifest['grant_id'])
            if grant is not None:
                if grant.group_id != group_manifest['group_id'] or grant.user_id != group_manifest['actor_id']:
                    links_ok = False
                    warnings.append('GROUP_GRANT_MISMATCH: Signing grant does not belong to actor and group')
                elif grant.revoked_at is not None:
                    grant_status = 'REVOKED'
                    warnings.append('SIGNING_GRANT_REVOKED_LATER: Actor signing grant is currently revoked; historical signature remains verifiable')
                else:
                    grant_status = 'ACTIVE'

        if not links_ok and cert_info['certificate_binding'] == 'MATCHED' and cert_info['fingerprint'] != group_manifest['certificate_sha256']:
            cert_info['certificate_binding'] = 'MISMATCH'

        for field, valid in (('certificate_binding', 'MATCHED'), ('certificate_chain', 'VALID'),
                             ('certificate_validity', 'VALID'), ('certificate_revocation', 'ACTIVE'),
                             ('identity_binding', 'MATCHED')):
            if cert_info[field] != valid:
                warnings.append(f'{field.upper()}_{cert_info[field]}: Group certificate policy check failed or unavailable')

        warnings.append('NO_TRUSTED_TIMESTAMP: No verified TSA evidence; declared signing time is not proven creation time')

        all_sig_valid = upload_check['sig_valid'] and approval_check['sig_valid'] and group_sig_valid and links_ok
        crypto = CryptographicValidity.VALID if all_sig_valid else CryptographicValidity.INVALID
        reg_mismatch = upload_check['mismatch'] or approval_check['mismatch']
        all_matched = upload_check['matched'] and approval_check['matched'] and not reg_mismatch
        ownership = KeyOwnership.VERIFIED_POP if all_matched else (KeyOwnership.UNKNOWN if reg_mismatch else KeyOwnership.UNVERIFIED)
        trust = CertificateTrust.TRUSTED_CA if cert_info['certificate_chain'] == 'VALID' else CertificateTrust.UNKNOWN

        revoked_at = upload_check['revoked_at'] or approval_check['revoked_at']
        if cert_info['certificate_revocation'] == 'REVOKED' or upload_check['key_status'] == 'REVOKED' or approval_check['key_status'] == 'REVOKED':
            revocation = KeyRevocationStatus.REVOKED
        elif cert_info['certificate_revocation'] == 'ACTIVE' and upload_check['key_status'] in ('ACTIVE', 'UNKNOWN') and approval_check['key_status'] in ('ACTIVE', 'UNKNOWN'):
            revocation = KeyRevocationStatus.ACTIVE
        else:
            revocation = KeyRevocationStatus.UNKNOWN

        declared_date = datetime.fromisoformat(group_manifest['signed_at'].replace('Z', '+00:00'))
        recorded = server_signed_at if verification_mode == VerificationMode.INTERNAL else None
        if recorded is not None:
            recorded = recorded.replace(tzinfo=timezone.utc) if recorded.tzinfo is None else recorded.astimezone(timezone.utc)

        dims = SixDimensionalResults(
            certificate_binding=cert_info['certificate_binding'],
            certificate_chain=cert_info['certificate_chain'],
            certificate_validity=cert_info['certificate_validity'],
            certificate_revocation=cert_info['certificate_revocation'],
            identity_binding=cert_info['identity_binding'],
            identity_assurance=cert_info['identity_assurance'],
            trust_scope=cert_info['trust_scope'],
            certificate_sha256=cert_info['fingerprint'],
            cryptographic_validity=crypto,
            document_integrity=integrity,
            key_ownership=ownership,
            certificate_trust=trust,
            key_revocation_status=revocation,
            revoked_at=revoked_at,
            revocation_checked_at=now if (cert_info['revocation_source'] == 'DOCSIGN_INTERNAL_DATABASE' or all_matched) else None,
            revocation_source=cert_info['revocation_source'],
            declared_timestamp=declared_date,
            server_recorded_at=recorded,
            server_timestamp=recorded,
            verification_time=now,
            timestamp_trust_level=TimestampTrustLevel.SERVER_RECORDED if recorded else TimestampTrustLevel.DECLARED,
            key_registry_binding='MISMATCH' if reg_mismatch else ('MATCHED' if all_matched else ('UNREGISTERED' if db is not None else 'UNKNOWN')),
        )

        consistent = links_ok and not reg_mismatch
        if crypto == CryptographicValidity.INVALID or not consistent:
            summary = VerificationSummaryStatus.SIGNATURE_INVALID
        elif integrity == DocumentIntegrity.TAMPERED:
            summary = VerificationSummaryStatus.INTEGRITY_COMPROMISED
        elif revocation == KeyRevocationStatus.REVOKED:
            summary = VerificationSummaryStatus.REVOKED_KEY
        elif not all((
            dims.certificate_binding == 'MATCHED', dims.certificate_chain == 'VALID',
            dims.certificate_validity == 'VALID', dims.certificate_revocation == 'ACTIVE',
            dims.identity_binding == 'MATCHED', dims.key_registry_binding != 'MISMATCH',
        )):
            summary = VerificationSummaryStatus.UNVERIFIABLE
        else:
            summary = VerificationSummaryStatus.VERIFIED

        approval_evidence_dto = GroupEvidenceCheck(
            status='VALID' if approval_check['sig_valid'] else 'INVALID',
            user_id=approval_manifest['signer_user_id'],
            user_name=approval_check['user_name'] or group_manifest.get('actor_name'),
            key_id=approval_manifest['key_id'],
            key_fingerprint=approval_check['fingerprint'],
            key_status=approval_check['key_status'],
            grant_id=approval_manifest['grant_id'],
            grant_status=grant_status,
            signed_at=datetime.fromisoformat(approval_manifest['signing_timestamp'].replace('Z', '+00:00')),
        )
        group_details = GroupVerificationDetails(
            signing_status='SIGNED' if consistent else 'INCONSISTENT',
            group_id=group_manifest['group_id'],
            group_name=group_manifest['group_name'],
            group_key_id=group_manifest['group_key_id'],
            document_id=group_manifest['document_id'],
            document_title=document_title or group_manifest.get('document_title'),
            document_version_id=group_manifest['document_version_id'],
            certificate_sha256=cert_info['fingerprint'] or group_manifest['certificate_sha256'],
            certificate_subject=cert_info['subject'],
            certificate_group_id=cert_info['group_id'],
            uploader_id=upload_manifest.get('signer_user_id'),
            uploader_name=upload_check['user_name'],
            actor_id=group_manifest['actor_id'],
            actor_name=group_manifest.get('actor_name'),
            grant_id=group_manifest['grant_id'],
            grant_status=grant_status,
            upload_signature=upload_evidence_dto,
            approval_signature=approval_evidence_dto,
            group_signature_status='VALID' if (group_sig_valid and links_ok) else 'INVALID',
            signed_at=declared_date,
        )
        return VerificationResultResponse(
            verification_id=str(uuid.uuid4()),
            verification_mode=verification_mode,
            summary_status=summary,
            results=dims,
            document_version_id=group_manifest['document_version_id'] if verification_mode == VerificationMode.INTERNAL else None,
            document_hash_expected=group_manifest['document_sha256'],
            document_hash_computed=computed_pdf_sha256,
            signer_fingerprint=cert_info['fingerprint'] or group_manifest['certificate_sha256'],
            key_id=group_manifest['group_key_id'] if verification_mode == VerificationMode.INTERNAL else None,
            signature_algorithm='RSA-PSS-3072',
            signature_format=pkg.signature_format,
            warnings=warnings,
            warning_codes=[w.split(':', 1)[0] for w in warnings],
            evidence_consistency='CONSISTENT' if consistent else 'INCONSISTENT',
            group_verification=group_details,
        )

    @classmethod
    def _verify_group_package_v2(
        cls,
        db: Optional[Session],
        pkg: GroupSignaturePackageV2,
        computed_pdf_sha256: str,
        verification_mode: VerificationMode,
        server_signed_at=None,
        document_title=None,
    ) -> VerificationResultResponse:
        from cryptography import x509

        now = datetime.now(timezone.utc)
        warnings: list[str] = []
        group_manifest = pkg.group_signature.manifest.model_dump()
        group_payload = canonicalize_jcs(group_manifest)

        if computed_pdf_sha256 == '':
            integrity = DocumentIntegrity.UNKNOWN
            warnings.append('DOCUMENT_BYTES_UNAVAILABLE: Stored PDF bytes could not be read for integrity verification')
        elif computed_pdf_sha256 == group_manifest['document_sha256']:
            integrity = DocumentIntegrity.UNCHANGED
        else:
            integrity = DocumentIntegrity.TAMPERED
            warnings.append('DOCUMENT_HASH_MISMATCH: PDF bytes do not match the group signed manifest hash')

        cert_info = inspect_group_certificate(
            db, pkg.group_signature.certificate_pem,
            roots=pkg.group_signature.issuer_chain_pem,
            expected_group_id=group_manifest['group_id'],
            expected_fingerprint=group_manifest['certificate_sha256'],
        )
        group_sig_valid = False
        try:
            cert_obj = x509.load_pem_x509_certificate(pkg.group_signature.certificate_pem.encode())
            cert_pub_pem = cert_obj.public_key().public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo,
            ).decode()
            group_public = parse_profile(cert_pub_pem)
            group_sig_bytes = base64.b64decode(pkg.group_signature.signature_b64, validate=True)
            if len(group_sig_bytes) != 384 or base64.b64encode(group_sig_bytes).decode() != pkg.group_signature.signature_b64:
                raise ValueError('Invalid Base64 group signature')
            verify_rsa_pss(group_public, group_sig_bytes, group_payload)
            group_sig_valid = True
        except InvalidSignature:
            warnings.append('GROUP_SIGNATURE_INVALID: Group RSA-PSS verification failed')
        except Exception:
            warnings.append('GROUP_KEY_PROFILE_INVALID: Group certificate public key or signature encoding is invalid')

        links_ok = True
        if cert_info['fingerprint'] != group_manifest['certificate_sha256']:
            links_ok = False
            cert_info['certificate_binding'] = 'MISMATCH'
            warnings.append('GROUP_EVIDENCE_LINK_MISMATCH: Certificate fingerprint does not match manifest')

        reg_mismatch = False
        if db is not None and cert_info['fingerprint'] is not None:
            gsk = db.scalar(select(GroupSigningKey).where(GroupSigningKey.certificate_sha256 == cert_info['fingerprint']))
            if gsk is not None and (gsk.id != group_manifest['group_key_id'] or gsk.group_id != group_manifest['group_id']):
                links_ok = False
                reg_mismatch = True
                cert_info['certificate_binding'] = 'MISMATCH'
                warnings.append('GROUP_KEY_REGISTRY_MISMATCH: Certificate does not match signed group_key_id or group_id')

        grant_status = 'UNKNOWN'
        if db is not None:
            grant = db.get(GroupSigningGrant, group_manifest['grant_id'])
            if grant is not None:
                if grant.group_id != group_manifest['group_id'] or grant.user_id != group_manifest['actor_id']:
                    links_ok = False
                    reg_mismatch = True
                    warnings.append('GROUP_GRANT_MISMATCH: Signing grant does not belong to actor and group')
                elif grant.revoked_at is not None:
                    grant_status = 'REVOKED'
                    warnings.append('SIGNING_GRANT_REVOKED_LATER: Actor signing grant is currently revoked; historical signature remains verifiable')
                else:
                    grant_status = 'ACTIVE'

        for field, valid in (('certificate_binding', 'MATCHED'), ('certificate_chain', 'VALID'),
                             ('certificate_validity', 'VALID'), ('certificate_revocation', 'ACTIVE'),
                             ('identity_binding', 'MATCHED')):
            if cert_info[field] != valid:
                warnings.append(f'{field.upper()}_{cert_info[field]}: Group certificate policy check failed or unavailable')

        timestamp = None
        timestamp_status = 'ABSENT'
        if pkg.group_signature.timestamp_token_b64 is not None:
            try:
                from backend.app.services.timestamp_service import verify_timestamp
                timestamp = verify_timestamp(pkg.group_signature.timestamp_token_b64, pkg.group_signature.signature_b64, db)
                if not (group_sig_valid and links_ok):
                    raise ValueError('Group signature is invalid')
                timestamp_status = 'VALID'
            except Exception:
                timestamp = None
                timestamp_status = 'INVALID'
                warnings.append('TIMESTAMP_INVALID: TSA token failed signature, imprint, time or trust validation')
        if timestamp is None:
            warnings.append('NO_TRUSTED_TIMESTAMP: No verified TSA evidence; declared signing time is not proven creation time')

        crypto = CryptographicValidity.VALID if (group_sig_valid and links_ok) else CryptographicValidity.INVALID
        db_matched = cert_info['revocation_source'] == 'DOCSIGN_INTERNAL_DATABASE' and cert_info['certificate_binding'] == 'MATCHED' and not reg_mismatch
        ownership = KeyOwnership.VERIFIED_POP if db_matched else (KeyOwnership.UNKNOWN if reg_mismatch or db is None else KeyOwnership.UNVERIFIED)
        trust = CertificateTrust.TRUSTED_CA if cert_info['certificate_chain'] == 'VALID' else CertificateTrust.UNKNOWN
        if cert_info['certificate_revocation'] == 'REVOKED':
            revocation = KeyRevocationStatus.REVOKED
        elif cert_info['certificate_revocation'] == 'ACTIVE':
            revocation = KeyRevocationStatus.ACTIVE
        else:
            revocation = KeyRevocationStatus.UNKNOWN

        declared_date = datetime.fromisoformat(group_manifest['signed_at'].replace('Z', '+00:00'))
        recorded = server_signed_at if verification_mode == VerificationMode.INTERNAL else None
        if recorded is not None:
            recorded = recorded.replace(tzinfo=timezone.utc) if recorded.tzinfo is None else recorded.astimezone(timezone.utc)

        if timestamp is not None:
            ts_level = TimestampTrustLevel.TRUSTED_TSA
        elif recorded is not None:
            ts_level = TimestampTrustLevel.SERVER_RECORDED
        else:
            ts_level = TimestampTrustLevel.DECLARED

        dims = SixDimensionalResults(
            timestamp_status=timestamp_status,
            timestamp_authority=timestamp['authority'] if timestamp else None,
            timestamp_authority_fingerprint=timestamp['fingerprint'] if timestamp else None,
            timestamp_serial=timestamp['serial'] if timestamp else None,
            timestamp_scope=timestamp['scope'] if timestamp else None,
            trusted_timestamp=timestamp['time'] if timestamp else None,
            certificate_binding=cert_info['certificate_binding'],
            certificate_chain=cert_info['certificate_chain'],
            certificate_validity=cert_info['certificate_validity'],
            certificate_revocation=cert_info['certificate_revocation'],
            identity_binding=cert_info['identity_binding'],
            identity_assurance=cert_info['identity_assurance'],
            trust_scope=cert_info['trust_scope'],
            certificate_sha256=cert_info['fingerprint'],
            cryptographic_validity=crypto,
            document_integrity=integrity,
            key_ownership=ownership,
            certificate_trust=trust,
            key_revocation_status=revocation,
            revocation_checked_at=now if db_matched else None,
            revocation_source=cert_info['revocation_source'],
            declared_timestamp=declared_date,
            server_recorded_at=recorded,
            server_timestamp=recorded,
            verification_time=now,
            timestamp_trust_level=ts_level,
            key_registry_binding='MISMATCH' if reg_mismatch else ('MATCHED' if db_matched else ('UNREGISTERED' if db is not None else 'UNKNOWN')),
        )

        consistent = links_ok and not reg_mismatch
        if crypto == CryptographicValidity.INVALID or not consistent or timestamp_status == 'INVALID':
            summary = VerificationSummaryStatus.SIGNATURE_INVALID
        elif integrity == DocumentIntegrity.TAMPERED:
            summary = VerificationSummaryStatus.INTEGRITY_COMPROMISED
        elif revocation == KeyRevocationStatus.REVOKED:
            summary = VerificationSummaryStatus.REVOKED_KEY
        elif not all((
            dims.certificate_binding == 'MATCHED', dims.certificate_chain == 'VALID',
            dims.certificate_validity == 'VALID', dims.certificate_revocation == 'ACTIVE',
            dims.identity_binding == 'MATCHED', dims.key_registry_binding != 'MISMATCH',
        )):
            summary = VerificationSummaryStatus.UNVERIFIABLE
        else:
            summary = VerificationSummaryStatus.VERIFIED

        uploader_id = group_manifest.get('uploader_id')
        uploader_name = db.scalar(select(User.full_name).where(User.id == uploader_id)) if (db is not None and uploader_id) else None
        group_details = GroupVerificationDetails(
            signing_status='SIGNED' if consistent else 'INCONSISTENT',
            group_id=group_manifest['group_id'],
            group_name=group_manifest['group_name'],
            group_key_id=group_manifest['group_key_id'],
            document_id=group_manifest['document_id'],
            document_title=document_title or group_manifest.get('document_title'),
            document_version_id=group_manifest['document_version_id'],
            certificate_sha256=cert_info['fingerprint'] or group_manifest['certificate_sha256'],
            certificate_subject=cert_info['subject'],
            certificate_group_id=cert_info['group_id'],
            uploader_id=uploader_id,
            uploader_name=uploader_name,
            actor_id=group_manifest['actor_id'],
            actor_name=group_manifest['actor_name'],
            grant_id=group_manifest['grant_id'],
            grant_status=grant_status,
            upload_signature=None,
            approval_signature=None,
            group_signature_status='VALID' if (group_sig_valid and links_ok) else 'INVALID',
            signed_at=declared_date,
        )
        return VerificationResultResponse(
            verification_id=str(uuid.uuid4()),
            verification_mode=verification_mode,
            summary_status=summary,
            results=dims,
            document_version_id=group_manifest['document_version_id'] if verification_mode == VerificationMode.INTERNAL else None,
            document_hash_expected=group_manifest['document_sha256'],
            document_hash_computed=computed_pdf_sha256,
            signer_fingerprint=cert_info['fingerprint'] or group_manifest['certificate_sha256'],
            key_id=group_manifest['group_key_id'] if verification_mode == VerificationMode.INTERNAL else None,
            signature_algorithm='RSA-PSS-3072',
            signature_format=pkg.signature_format,
            warnings=warnings,
            warning_codes=[w.split(':', 1)[0] for w in warnings],
            evidence_consistency='CONSISTENT' if consistent else 'INCONSISTENT',
            group_verification=group_details,
        )

    @classmethod
    def verify_group_internal(cls, db, user_id, group_id, version, storage):
        from backend.app.services.group_signature_service import build_group_signature_package

        computed = ""
        try:
            if storage.exists(version.storage_key):
                with storage.get_file(version.storage_key) as stream:
                    computed = compute_stream_sha256(stream)
        except (OSError, HTTPException):
            pass

        sig = db.get(GroupSignature, version.id)
        try:
            pkg = build_group_signature_package(db, group_id, version)
            if isinstance(pkg, GroupSignaturePackageV2):
                result = cls._verify_group_package_v2(
                    db, pkg, computed, VerificationMode.INTERNAL,
                    server_signed_at=sig.signed_at if sig is not None else None,
                    document_title=sig.document_title if sig is not None else (version.document.title if version.document else None),
                )
            else:
                result = cls._verify_group_package(
                    db, pkg, computed, VerificationMode.INTERNAL,
                    server_signed_at=sig.signed_at if sig is not None else None,
                    document_title=sig.document_title if sig is not None else (version.document.title if version.document else None),
                )
        except (ValueError, InvalidSignature, TypeError, UnicodeError, RecursionError):
            now = datetime.now(timezone.utc)
            dims = SixDimensionalResults(
                certificate_binding='MISMATCH', certificate_chain='INVALID', certificate_validity='UNKNOWN',
                certificate_revocation='UNKNOWN', identity_binding='MISMATCH', identity_assurance='GROUP_CREDENTIAL',
                trust_scope='DOCSIGN_PRIVATE_CA',
                cryptographic_validity=CryptographicValidity.INVALID,
                document_integrity=DocumentIntegrity.UNCHANGED if computed == version.file_sha256 else (DocumentIntegrity.TAMPERED if computed else DocumentIntegrity.UNKNOWN),
                key_ownership=KeyOwnership.UNKNOWN, certificate_trust=CertificateTrust.UNKNOWN,
                key_revocation_status=KeyRevocationStatus.UNKNOWN,
                verification_time=now, timestamp_trust_level=TimestampTrustLevel.UNKNOWN,
                key_registry_binding='MISMATCH',
            )
            upload = version.upload_signature
            group_details = GroupVerificationDetails(
                signing_status='INCONSISTENT', group_id=group_id,
                document_id=version.document_id, document_version_id=version.id,
                upload_signature=GroupEvidenceCheck(
                    status='INVALID',
                    user_id=upload.uploader_id if upload else None,
                    key_id=upload.key_id if upload else None,
                ) if upload is not None else None,
                group_signature_status='INVALID' if sig is not None else 'ABSENT',
            )
            warnings = ['EVIDENCE_INCONSISTENT: Stored group signing evidence failed strict validation']
            fmt = 'DETACHED_GROUP_JCS_V2' if (sig is not None and sig.actor_key_id is None) else 'DETACHED_GROUP_JCS_V1'
            result = VerificationResultResponse(
                verification_id=str(uuid.uuid4()), verification_mode=VerificationMode.INTERNAL,
                summary_status=VerificationSummaryStatus.SIGNATURE_INVALID, results=dims,
                document_version_id=version.id, document_hash_expected=version.file_sha256,
                document_hash_computed=computed, signature_algorithm='RSA-PSS-3072',
                signature_format=fmt, warnings=warnings,
                warning_codes=['EVIDENCE_INCONSISTENT'], evidence_consistency='INCONSISTENT',
                group_verification=group_details,
            )
        return cls._finish(db, result, user_id, version.document_id)

    @classmethod
    def verify_internal(cls, db, user_id, document_id, version_id, storage):
        version, sig, key = cls._owned_evidence(db, user_id, document_id, version_id)
        try:
            manifest = cls._consistent_manifest(version, sig, key, user_id).model_dump()
            certificate_pem, roots = cls._certificate_evidence(db, sig, manifest)
            consistent = True
        except (ValueError, TypeError, UnicodeError, RecursionError):
            manifest = {}
            certificate_pem, roots = None, None
            consistent = False
        computed = ""
        try:
            if storage.exists(version.storage_key):
                with storage.get_file(version.storage_key) as stream:
                    computed = compute_stream_sha256(stream)
        except (OSError, HTTPException):
            pass
        dims, warnings, fp, key_id = cls._evaluate_six_dimensions(db if consistent else None, manifest,
            sig.signature_b64 if consistent else "", key.spki_pem if consistent else None, computed,
            VerificationMode.INTERNAL, sig.signed_at if consistent else None, key if consistent else None, certificate_pem, roots,
            cls._timestamp_evidence(db, sig) if consistent else None)
        if not consistent:
            warnings.insert(0, "EVIDENCE_INCONSISTENT: Stored evidence failed strict schema/canonical/hash/binding/profile validation")
        result = VerificationResultResponse(verification_id=str(uuid.uuid4()), verification_mode=VerificationMode.INTERNAL,
            summary_status=cls._determine_summary_status(dims), results=dims, document_version_id=version.id,
            document_hash_expected=manifest.get("document_sha256", ""), document_hash_computed=computed,
            signer_fingerprint=fp, key_id=key_id, signature_algorithm="RSA-PSS-3072", signature_format=sig.signature_format,
            warnings=warnings, warning_codes=[w.split(":",1)[0] for w in warnings],
            evidence_consistency="CONSISTENT" if consistent else "INCONSISTENT")
        return cls._finish(db, result, user_id, document_id)

    @classmethod
    def verify_independent_package(cls, db, pdf_stream, pdf_filename, package_json_str, client_ip=None, certificate_override=None):
        # HTTP rate/body/concurrency guards run in middleware before multipart parsing.
        if len(package_json_str.encode("utf-8")) > settings.VERIFY_MAX_PACKAGE_BYTES:
            raise HTTPException(413, "Signature package exceeds limit")
        try:
            raw = parse_strict_json(package_json_str)
        except (ValueError, RecursionError):
            raise HTTPException(400, "Invalid JSON syntax, values or duplicate keys (khóa trùng lặp)")
        try:
            pkg = parse_package(raw)
        except ValueError:
            raise HTTPException(422, "Invalid signature package schema/profile/encoding")
        if certificate_override is not None:
            if isinstance(pkg, (GroupSignaturePackage, GroupSignaturePackageV2)):
                if pkg.group_signature is None:
                    raise HTTPException(422, 'Pending group package has no group certificate')
                pkg.group_signature.certificate_pem = certificate_override
            elif pkg.package_version != 2:
                raise HTTPException(422, 'Legacy v1 signature has no certificate binding')
            else:
                pkg.certificate_pem = certificate_override
        # UploadFile is a SpooledTemporaryFile. fileno() rolls it to disk without reading it all into RAM.
        import tempfile
        temp = None
        try:
            try:
                pdf_stream.fileno()
            except (AttributeError, OSError):
                temp = tempfile.TemporaryFile()
                pdf_stream.seek(0)
                size = 0
                while chunk := pdf_stream.read(65536):
                    size += len(chunk)
                    if size > settings.MAX_UPLOAD_BYTES:
                        raise HTTPException(413, "PDF exceeds limit")
                    temp.write(chunk)
                temp.seek(0)
                pdf_stream = temp
            validate_pdf(pdf_stream, pdf_filename, "application/pdf")
            computed = compute_stream_sha256(pdf_stream)
        finally:
            if temp is not None:
                temp.close()
        if isinstance(pkg, GroupSignaturePackage):
            result = cls._verify_group_package(db, pkg, computed, VerificationMode.INDEPENDENT_DETACHED)
            return cls._finish(db, result)
        if isinstance(pkg, GroupSignaturePackageV2):
            result = cls._verify_group_package_v2(db, pkg, computed, VerificationMode.INDEPENDENT_DETACHED)
            return cls._finish(db, result)
        manifest = pkg.manifest.model_dump()
        dims, warnings, fp, key_id = cls._evaluate_six_dimensions(db, manifest, pkg.signature_b64,
            pkg.public_key_spki_pem, computed, VerificationMode.INDEPENDENT_DETACHED,
            certificate_pem=getattr(pkg, 'certificate_pem', None), roots=getattr(pkg, 'issuer_chain_pem', None), timestamp_token_b64=pkg.timestamp_token_b64)
        result = VerificationResultResponse(verification_id=str(uuid.uuid4()), verification_mode=VerificationMode.INDEPENDENT_DETACHED,
            summary_status=cls._determine_summary_status(dims), results=dims,
            document_version_id=manifest["document_version_id"], document_hash_expected=manifest["document_sha256"],
            document_hash_computed=computed, signer_fingerprint=fp or manifest["signer_fingerprint"],
            key_id=key_id, signature_algorithm=manifest["algorithm"], signature_format=pkg.signature_format,
            warnings=warnings, warning_codes=[w.split(":",1)[0] for w in warnings])
        return cls._finish(db, result)

    @classmethod
    def export_signature_package(cls, db, user_id, document_id, version_id):
        version, sig, key = cls._owned_evidence(db, user_id, document_id, version_id)
        try:
            manifest = cls._consistent_manifest(version, sig, key, user_id)
            certificate_pem, roots = cls._certificate_evidence(db, sig, manifest.model_dump())
        except (ValueError, TypeError, UnicodeError, RecursionError):
            raise HTTPException(409, "EVIDENCE_INCONSISTENT: Cannot export corrupted evidence")
        if manifest.manifest_version == 2:
            return SignaturePackageV2(package_version=2, signature_format='DETACHED_JCS_V2', manifest=manifest,
                signature_b64=sig.signature_b64, public_key_spki_pem=key.spki_pem,
                certificate_pem=certificate_pem, issuer_chain_pem=roots, created_at=datetime.now(timezone.utc),
                timestamp_token_b64=cls._timestamp_evidence(db, sig))
        return SignaturePackage(package_version=1, signature_format="DETACHED_JCS_V1", manifest=manifest,
            signature_b64=sig.signature_b64, public_key_spki_pem=key.spki_pem, created_at=datetime.now(timezone.utc),
            timestamp_token_b64=cls._timestamp_evidence(db, sig))

    @staticmethod
    def _timestamp_evidence(db, sig):
        evidence = db.get(SignatureTimestamp, sig.id)
        return evidence.token_b64 if evidence else None

    @staticmethod
    def generate_verification_report(receipt_id, db=None, user_id=None):
        actor_id, document_id, result = verification_receipts.lookup(receipt_id)
        if actor_id is not None:
            if actor_id != user_id or db is None:
                if db is not None and user_id is not None:
                    log_access_denied(db, user_id, "VERIFICATION", result.verification_id)
                raise HTTPException(404, "Receipt unavailable")
            if result.group_verification is not None:
                group_id = result.group_verification.group_id
                member = db.scalar(select(GroupMember.user_id).where(
                    GroupMember.group_id == group_id, GroupMember.user_id == user_id, GroupMember.left_at.is_(None)))
                active_version = db.scalar(select(DocumentVersion.id).join(Document).join(GroupDocument, GroupDocument.document_id == Document.id)
                    .join(GroupFolder, GroupFolder.id == GroupDocument.folder_id)
                    .where(DocumentVersion.id == result.document_version_id, Document.id == document_id,
                           GroupFolder.group_id == group_id, GroupFolder.deleted_at.is_(None), GroupDocument.deleted_at.is_(None)))
                signed_history = db.scalar(select(GroupSignature.version_id).where(
                    GroupSignature.version_id == result.document_version_id, GroupSignature.group_id == group_id))
                if member is None or (active_version is None and signed_history is None):
                    log_access_denied(db, user_id, "VERSION", result.document_version_id, reason="RESOURCE_UNAVAILABLE")
                    raise HTTPException(404, "Receipt unavailable")
            else:
                version = db.scalar(select(DocumentVersion.id).join(Document).where(
                    DocumentVersion.id == result.document_version_id, Document.id == document_id, personal_document_scope(user_id)))
                if version is None:
                    log_access_denied(db, user_id, "VERSION", result.document_version_id, reason="RESOURCE_UNAVAILABLE")
                    raise HTTPException(404, "Receipt unavailable")
        return VerificationReportResponse(report_id=str(uuid.uuid4()), generated_at=datetime.now(timezone.utc), verification_result=VerificationReportResult.model_validate(result.model_dump()))
