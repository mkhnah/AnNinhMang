from datetime import datetime, timezone
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, StrictBool, StringConstraints, field_validator

from backend.app.schemas.document import DocumentResponse, VersionResponse
from backend.app.schemas.signature import SignedManifest, UUID_REGEX


class NamedResource(BaseModel):
    model_config = ConfigDict(extra='forbid')
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]


class InvitationRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    user_id: UUID


class AdmissionDecision(BaseModel):
    model_config = ConfigDict(extra='forbid')
    accept: StrictBool


class GroupResponse(BaseModel):
    id: str
    name: str
    leader_id: str
    root_folder_id: str
    created_at: datetime


class FolderResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    group_id: str
    parent_id: str | None
    name: str
    created_at: datetime


class MemberResponse(BaseModel):
    user_id: str
    full_name: str
    role: Literal['LEADER', 'MEMBER']
    signing_grant_id: str | None
    joined_at: datetime


class AdmissionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    group_id: str
    group_name: str | None = None
    user_id: str
    user_name: str | None = None
    kind: Literal['INVITATION', 'REQUEST']
    status: Literal['PENDING', 'ACCEPTED', 'REJECTED']
    created_at: datetime
    decided_at: datetime | None


class SigningGrantResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: str
    group_id: str
    user_id: str
    granted_by: str
    granted_at: datetime


class GroupDocumentResponse(DocumentResponse):
    group_id: str
    folder_id: str
    owner_id: str


class GroupUploadManifest(SignedManifest):
    manifest_version: Literal[1]
    signing_context: Literal['DOCSIGN_GROUP_UPLOAD_V1']
    group_id: str = Field(pattern=UUID_REGEX)
    folder_id: str = Field(pattern=UUID_REGEX)
    document_id: str = Field(pattern=UUID_REGEX)
    signer_user_id: str = Field(pattern=r'^[A-Za-z0-9_-]{1,36}$')


class GroupUploadPrepared(BaseModel):
    id: str
    original_filename: str
    file_size_bytes: int
    expires_at: datetime
    manifest: GroupUploadManifest
    manifest_sha256: str


class GroupUploadConfirm(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    signature_b64: str = Field(pattern=r'^[A-Za-z0-9+/]{512}$')


def read_stored_utc(value):
    # SQLite returns stored UTC timestamps without tzinfo.
    return value.replace(tzinfo=timezone.utc) if isinstance(value, datetime) and value.tzinfo is None else value


class UploaderSignatureSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    uploader_id: str
    uploader_name: str | None = None
    key_id: str
    signed_at: AwareDatetime

    _read_utc_time = field_validator('signed_at', mode='before')(read_stored_utc)


class GroupVersionResponse(VersionResponse):
    created_at: AwareDatetime
    locked_at: AwareDatetime | None
    uploaded_by: str | None = None
    uploader_name: str | None = None
    upload_signature: UploaderSignatureSummary | None = None

    _read_utc_time = field_validator('created_at', 'locked_at', mode='before')(read_stored_utc)
