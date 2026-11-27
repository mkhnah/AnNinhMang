"""Schemas for Multi-Party Signing Workflows and Multi-Signature Verification."""
from datetime import datetime
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, field_validator
import re

from backend.app.schemas.signature import SignedManifestV3, UUID_REGEX


SigningMode = Literal["SEQUENTIAL", "PARALLEL"]


class ParticipantInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    email: str = Field(..., min_length=3, max_length=255)
    role: str = Field("Người ký", min_length=1, max_length=64)
    stamp_slot_index: int | None = Field(None, ge=1, le=20)


class WorkflowCreateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    document_id: str = Field(..., min_length=36, max_length=36)
    document_version_id: str = Field(..., min_length=36, max_length=36)
    title: str = Field(..., min_length=1, max_length=255)
    signing_mode: SigningMode = "SEQUENTIAL"
    expires_in_days: int = Field(7, ge=1, le=30)
    require_pki: bool = False
    require_tsa: bool = False
    qr_reservation_id: str | None = Field(None, min_length=36, max_length=36)
    participants: list[ParticipantInput] = Field(..., min_length=1, max_length=20)

    @field_validator("document_id", "document_version_id")
    @classmethod
    def check_uuids(cls, v: str) -> str:
        if not UUID_REGEX.fullmatch(v):
            raise ValueError("Invalid UUID")
        return v


class ParticipantResponse(BaseModel):
    id: str
    user_id: str
    email: str
    full_name: str
    role: str
    sequence_order: int
    status: str
    stamp_slot_index: int | None = None
    invited_at: datetime
    accepted_at: datetime | None = None
    signed_at: datetime | None = None
    declined_at: datetime | None = None
    decline_reason: str | None = None


class WorkflowResponse(BaseModel):
    id: str
    document_id: str
    document_version_id: str
    document_title: str
    document_sha256: str
    original_filename: str
    owner_id: str
    owner_name: str
    title: str
    signing_mode: str
    completion_policy: str
    status: str
    require_pki: bool
    require_tsa: bool
    qr_reservation_id: str | None = None
    created_at: datetime
    expires_at: datetime
    completed_at: datetime | None = None
    cancelled_at: datetime | None = None
    participants: list[ParticipantResponse]


class DeclineWorkflowRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    reason: str = Field(..., min_length=3, max_length=500)


class WorkflowPrepareSignRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    key_id: str = Field(..., min_length=36, max_length=36)
    certificate_id: str | None = Field(None, pattern=r"^[A-Za-z0-9_-]{1,36}$")

    @field_validator("key_id")
    @classmethod
    def check_key(cls, v: str) -> str:
        if not UUID_REGEX.fullmatch(v):
            raise ValueError("Invalid key UUID")
        return v


class WorkflowPrepareSignResponse(BaseModel):
    manifest: SignedManifestV3
    manifest_sha256: str
    expires_at: datetime
    certificate_pem: str | None = None
    issuer_certificate_pem: str | None = None


class WorkflowSubmitSignatureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    key_id: str = Field(..., min_length=36, max_length=36)
    manifest: SignedManifestV3
    signature_b64: str = Field(..., min_length=512, max_length=512)

    @field_validator("signature_b64")
    @classmethod
    def check_b64(cls, v: str) -> str:
        import base64
        raw = base64.b64decode(v, validate=True)
        if len(raw) != 384 or base64.b64encode(raw).decode() != v:
            raise ValueError("Invalid RSA-PSS-3072 signature")
        return v


class SignerVerificationDetail(BaseModel):
    participant_id: str
    signer_user_id: str
    signer_name: str
    signer_email: str
    role: str
    signing_step: int
    key_fingerprint: str
    cryptographic_validity: str
    document_integrity: str
    certificate_trust: str
    certificate_subject: str | None = None
    revocation_status: str
    tsa_status: str
    tsa_time: datetime | None = None
    declared_timestamp: str
    signed_at: datetime


class WorkflowVerificationResponse(BaseModel):
    workflow_id: str
    document_id: str
    document_version_id: str
    document_sha256: str
    signing_mode: str
    workflow_status: str
    overall_status: str
    signed_count: int
    total_participants: int
    signers: list[SignerVerificationDetail]
    checked_at: datetime
