import base64
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, field_validator

from backend.app.schemas.group import GroupUploadManifest
from backend.app.schemas.signature import HEX64_REGEX, UUID_REGEX, SignedManifest


def validate_canonical_rsa_signature(value: str) -> str:
    try:
        raw = base64.b64decode(value, validate=True)
    except ValueError:
        raise ValueError('Invalid signature Base64')
    if len(raw) != 384 or base64.b64encode(raw).decode() != value:
        raise ValueError('Expected canonical Base64 of a 3072-bit signature')
    return value


def parse_iso_datetime(value):
    if isinstance(value, str):
        return datetime.fromisoformat(value.replace('Z', '+00:00'))
    return value


class GroupApprovalManifest(SignedManifest):
    manifest_version: Literal[1]
    signing_context: Literal['DOCSIGN_GROUP_SIGNING_APPROVAL_V1']
    challenge_id: str = Field(pattern=UUID_REGEX)
    group_id: str = Field(pattern=UUID_REGEX)
    group_name: str = Field(min_length=1, max_length=100)
    document_id: str = Field(pattern=UUID_REGEX)
    signer_user_id: str = Field(pattern=r'^[A-Za-z0-9_-]{1,36}$')
    grant_id: str = Field(pattern=UUID_REGEX)
    group_key_id: str = Field(pattern=UUID_REGEX)
    certificate_sha256: str = Field(pattern=HEX64_REGEX)
    upload_evidence_sha256: str = Field(pattern=HEX64_REGEX)


class GroupSignPrepare(BaseModel):
    model_config = ConfigDict(extra='forbid')
    key_id: UUID


class GroupSignPrepared(BaseModel):
    challenge_id: str
    manifest: GroupApprovalManifest
    manifest_sha256: str
    expires_at: AwareDatetime


class GroupSignConfirm(BaseModel):
    model_config = ConfigDict(extra='forbid')
    challenge_id: UUID
    approval_signature_b64: str = Field(pattern=r'^[A-Za-z0-9+/]{512}$', strict=True)


class GroupDirectSignRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    confirm: Literal[True] = True


class GroupCredentialResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    group_id: str
    group_name: str
    ca_id: str
    certificate_pem: str
    certificate_sha256: str
    not_after: AwareDatetime
    created_at: AwareDatetime
    retired_at: AwareDatetime | None = None


class GroupSignatureManifest(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    manifest_version: Literal[1]
    signing_context: Literal['DOCSIGN_GROUP_SIGNATURE_V1']
    algorithm: Literal['RSA-PSS-3072']
    group_id: str = Field(pattern=UUID_REGEX)
    group_name: str = Field(min_length=1, max_length=100)
    group_key_id: str = Field(pattern=UUID_REGEX)
    certificate_sha256: str = Field(pattern=HEX64_REGEX)
    document_id: str = Field(pattern=UUID_REGEX)
    document_title: str = Field(max_length=255)
    document_version_id: str = Field(pattern=UUID_REGEX)
    document_sha256: str = Field(pattern=HEX64_REGEX)
    actor_id: str = Field(pattern=r'^[A-Za-z0-9_-]{1,36}$')
    actor_name: str = Field(max_length=255)
    grant_id: str = Field(pattern=UUID_REGEX)
    upload_evidence_sha256: str = Field(pattern=HEX64_REGEX)
    approval_evidence_sha256: str = Field(pattern=HEX64_REGEX)
    signed_at: str

    _validate_signed_at = field_validator('signed_at')(SignedManifest.timestamp)


class GroupSignatureSummary(BaseModel):
    group_id: str
    group_name: str
    group_key_id: str
    certificate_sha256: str
    document_id: str
    document_title: str
    version_id: str
    version_no: int
    uploader_id: str | None = None
    uploader_name: str | None = None
    actor_id: str
    actor_name: str
    actor_key_id: str | None = None
    grant_id: str
    signed_at: AwareDatetime


class GroupUploadEvidencePackage(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    manifest: GroupUploadManifest
    signature_b64: str = Field(min_length=512, max_length=512)
    public_key_spki_pem: str = Field(min_length=64, max_length=4096)
    signed_at: datetime | None = None

    _canonical_sig = field_validator('signature_b64')(validate_canonical_rsa_signature)
    _parse_signed_at = field_validator('signed_at', mode='before')(parse_iso_datetime)


class GroupApprovalEvidencePackage(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    manifest: GroupApprovalManifest
    signature_b64: str = Field(min_length=512, max_length=512)
    public_key_spki_pem: str = Field(min_length=64, max_length=4096)

    _canonical_sig = field_validator('signature_b64')(validate_canonical_rsa_signature)


class GroupCredentialSignaturePackage(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    manifest: GroupSignatureManifest
    signature_b64: str = Field(min_length=512, max_length=512)
    certificate_pem: str = Field(min_length=64, max_length=16384)
    issuer_chain_pem: list[str] = Field(min_length=1, max_length=1)

    _canonical_sig = field_validator('signature_b64')(validate_canonical_rsa_signature)

    @field_validator('issuer_chain_pem')
    @classmethod
    def chain_size(cls, value):
        if any(len(pem.encode()) > 16384 for pem in value):
            raise ValueError('Issuer certificate too large')
        return value


class GroupSignaturePackage(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    package_version: Literal[1]
    signature_format: Literal['DETACHED_GROUP_JCS_V1']
    upload_evidence: GroupUploadEvidencePackage
    approval_evidence: GroupApprovalEvidencePackage | None = None
    group_signature: GroupCredentialSignaturePackage | None = None
    created_at: datetime | None = None

    @field_validator('package_version', mode='before')
    @classmethod
    def version_integer(cls, value):
        if type(value) is not int or value != 1:
            raise ValueError('package_version must be integer 1')
        return value

    _parse_created_at = field_validator('created_at', mode='before')(parse_iso_datetime)


class GroupSignatureManifestV2(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    manifest_version: Literal[2]
    signing_context: Literal['DOCSIGN_GROUP_SIGNATURE_V2']
    algorithm: Literal['RSA-PSS-3072']
    group_id: str = Field(pattern=UUID_REGEX)
    group_name: str = Field(min_length=1, max_length=100)
    group_key_id: str = Field(pattern=UUID_REGEX)
    certificate_sha256: str = Field(pattern=HEX64_REGEX)
    document_id: str = Field(pattern=UUID_REGEX)
    document_title: str = Field(max_length=255)
    document_version_id: str = Field(pattern=UUID_REGEX)
    document_sha256: str = Field(pattern=HEX64_REGEX)
    uploader_id: str | None = Field(default=None, pattern=r'^[A-Za-z0-9_-]{1,36}$')
    actor_id: str = Field(pattern=r'^[A-Za-z0-9_-]{1,36}$')
    actor_name: str = Field(max_length=255)
    grant_id: str = Field(pattern=UUID_REGEX)
    signed_at: str

    _validate_signed_at = field_validator('signed_at')(SignedManifest.timestamp)


class GroupCredentialSignaturePackageV2(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    manifest: GroupSignatureManifestV2
    signature_b64: str = Field(min_length=512, max_length=512)
    certificate_pem: str = Field(min_length=64, max_length=16384)
    issuer_chain_pem: list[str] = Field(min_length=1, max_length=1)
    timestamp_token_b64: str | None = Field(default=None, min_length=4, max_length=87384)

    _canonical_sig = field_validator('signature_b64')(validate_canonical_rsa_signature)

    @field_validator('timestamp_token_b64')
    @classmethod
    def timestamp_encoding(cls, value):
        if value is not None:
            from backend.app.services.timestamp_service import _decode
            _decode(value)
        return value

    @field_validator('issuer_chain_pem')
    @classmethod
    def chain_size(cls, value):
        if any(len(pem.encode()) > 16384 for pem in value):
            raise ValueError('Issuer certificate too large')
        return value


class GroupSignaturePackageV2(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    package_version: Literal[2]
    signature_format: Literal['DETACHED_GROUP_JCS_V2']
    group_signature: GroupCredentialSignaturePackageV2
    created_at: datetime | None = None

    @field_validator('package_version', mode='before')
    @classmethod
    def version_integer(cls, value):
        if type(value) is not int or value != 2:
            raise ValueError('package_version must be integer 2')
        return value

    _parse_created_at = field_validator('created_at', mode='before')(parse_iso_datetime)
