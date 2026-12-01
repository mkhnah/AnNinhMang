import { SignedManifest } from './signature';

export type CryptographicValidity = 'VALID' | 'INVALID' | 'UNVERIFIABLE';
export type DocumentIntegrity = 'UNCHANGED' | 'TAMPERED' | 'UNKNOWN';
export type KeyOwnership = 'VERIFIED_POP' | 'UNVERIFIED' | 'UNKNOWN';
export type CertificateTrust = 'SELF_REGISTERED' | 'TRUSTED_CA' | 'UNKNOWN';
export type KeyRevocationStatus = 'ACTIVE' | 'REVOKED' | 'UNKNOWN';
export type TimestampTrustLevel = 'DECLARED' | 'SERVER_RECORDED' | 'TRUSTED_TSA' | 'UNKNOWN';
export type VerificationMode = 'INTERNAL' | 'INDEPENDENT_DETACHED';
export type VerificationSummaryStatus =
    | 'VERIFIED'
    | 'INTEGRITY_COMPROMISED'
    | 'SIGNATURE_INVALID'
    | 'UNVERIFIABLE'
    | 'REVOKED_KEY';

export interface SixDimensionalResults {
    timestamp_status?: 'ABSENT' | 'VALID' | 'INVALID';
    timestamp_authority?: string | null;
    timestamp_authority_fingerprint?: string | null;
    timestamp_scope?: string | null;
    timestamp_serial?: string | null;
    certificate_binding?: string;
    certificate_chain?: string;
    certificate_validity?: string;
    certificate_revocation?: string;
    identity_binding?: string;
    identity_assurance?: string;
    trust_scope?: string;
    certificate_sha256?: string | null;
    cryptographic_validity: CryptographicValidity;
    document_integrity: DocumentIntegrity;
    key_ownership: KeyOwnership;
    certificate_trust: CertificateTrust;
    key_revocation_status: KeyRevocationStatus;
    revoked_at?: string | null;
    revocation_checked_at?: string | null;
    revocation_source?: string | null;
    declared_timestamp?: string | null;
    server_recorded_at?: string | null;
    server_timestamp?: string | null;
    key_registry_binding?: string;
    verification_time: string;
    trusted_timestamp?: string | null;
    timestamp_trust_level: TimestampTrustLevel;
}

export interface GroupEvidenceCheck {
    status: 'VALID' | 'INVALID' | 'UNVERIFIABLE' | 'ABSENT';
    user_id?: string | null;
    user_name?: string | null;
    key_id?: string | null;
    key_fingerprint?: string | null;
    key_status?: 'ACTIVE' | 'REVOKED' | 'UNKNOWN';
    grant_id?: string | null;
    grant_status?: 'ACTIVE' | 'REVOKED' | 'UNKNOWN' | null;
    signed_at?: string | null;
}

export interface GroupVerificationDetails {
    signing_status: 'PENDING_GROUP_SIGNATURE' | 'SIGNED' | 'INCONSISTENT';
    group_id: string;
    group_name?: string | null;
    group_key_id?: string | null;
    document_id?: string | null;
    document_title?: string | null;
    document_version_id?: string | null;
    certificate_sha256?: string | null;
    certificate_subject?: string | null;
    certificate_group_id?: string | null;
    uploader_id?: string | null;
    uploader_name?: string | null;
    actor_id?: string | null;
    actor_name?: string | null;
    grant_id?: string | null;
    grant_status?: 'ACTIVE' | 'REVOKED' | 'UNKNOWN' | null;
    upload_signature?: GroupEvidenceCheck | null;
    approval_signature?: GroupEvidenceCheck | null;
    group_signature_status: 'VALID' | 'INVALID' | 'UNVERIFIABLE' | 'ABSENT';
    signed_at?: string | null;
}

export interface VerificationResultResponse {
    verification_id: string;
    verification_receipt?: string | null;
    receipt_expires_at?: string | null;
    evidence_consistency?: 'CONSISTENT' | 'INCONSISTENT' | 'NOT_APPLICABLE';
    warning_codes?: string[];
    verification_mode: VerificationMode;
    summary_status: VerificationSummaryStatus;
    results: SixDimensionalResults;
    document_version_id?: string | null;
    document_hash_expected: string;
    document_hash_computed: string;
    signer_fingerprint?: string | null;
    key_id?: string | null;
    signature_algorithm: string;
    signature_format: string;
    warnings: string[];
    group_verification?: GroupVerificationDetails | null;
}

export interface SignaturePackage {
    timestamp_token_b64?: string | null;
    certificate_pem?: string;
    issuer_chain_pem?: string[];
    package_version: number;
    signature_format: string;
    manifest: SignedManifest;
    signature_b64: string;
    public_key_spki_pem?: string | null;
    created_at?: string | null;
}

export interface VerificationReportResponse {
    report_version: number;
    report_id: string;
    generated_at: string;
    verification_result: VerificationResultResponse;
    evidence_source: string;
    disclaimer: string;
}
