"""Schemas for visual PDF signature stamps and QR reservations."""
from datetime import datetime
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field, model_validator


StampTemplate = Literal["PROFESSIONAL", "CERTIFICATE", "QR_VERIFICATION"]


class StampPlacement(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

    page_number: int = Field(..., ge=1, le=500)
    x_ratio: float = Field(..., ge=0.0, le=0.92)
    y_ratio: float = Field(..., ge=0.0, le=0.95)
    width_ratio: float = Field(..., ge=0.08, le=1.0)
    height_ratio: float = Field(..., ge=0.04, le=1.0)
    template: StampTemplate = "PROFESSIONAL"
    signer_name: str = Field(..., min_length=1, max_length=100)
    signer_role: str = Field("Người ký", min_length=1, max_length=60)
    organization: str = Field("DocSign System", min_length=1, max_length=80)
    certificate_serial: str | None = Field(None, max_length=64)
    certificate_issuer: str | None = Field(None, max_length=100)
    include_qr: bool = False
    slot_index: int | None = Field(None, ge=1, le=20)

    @model_validator(mode="after")
    def validate_bounds(self):
        if self.x_ratio + self.width_ratio > 1.0001:
            raise ValueError("Stamp vượt quá chiều rộng trang PDF")
        if self.y_ratio + self.height_ratio > 1.0001:
            raise ValueError("Stamp vượt quá chiều cao trang PDF")
        return self


class QrReserveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    source_version_id: str = Field(..., min_length=36, max_length=36)
    expires_in_days: int = Field(7, ge=1, le=30)
    label: str | None = Field(None, max_length=100)


class QrReservationResponse(BaseModel):
    id: str
    document_id: str
    source_version_id: str
    target_version_id: str | None = None
    status: str
    reserved_url: str | None = None
    share_token_id: str | None = None
    label: str | None = None
    expires_at: datetime
    created_at: datetime
    activated_at: datetime | None = None
    revoked_at: datetime | None = None


class FinalizeStampRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    source_version_id: str = Field(..., min_length=36, max_length=36)
    stamps: list[StampPlacement] = Field(..., min_length=1, max_length=20)
    qr_reservation_id: str | None = Field(None, min_length=36, max_length=36)
    reserved_qr_url: str | None = Field(None, max_length=512)
    lock_ready_to_sign: bool = True


class FinalizeStampResponse(BaseModel):
    document_id: str
    version_id: str
    version_no: int
    file_sha256: str
    file_size_bytes: int
    state: str
    qr_reservation_id: str | None = None
