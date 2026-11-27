"""API routes for PDF visual signature stamps and QR verification reservations."""
from uuid import UUID
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from backend.app.api.v1.documents import get_storage
from backend.app.auth.dependencies import get_current_user, verify_csrf
from backend.app.core.database import get_db
from backend.app.schemas.visual_stamp import (
    FinalizeStampRequest,
    FinalizeStampResponse,
    QrReservationResponse,
    QrReserveRequest,
)
from backend.app.services import pdf_stamp_service, qr_reservation_service
from backend.app.storage.base import IStorageService

router = APIRouter(prefix="/documents", tags=["Visual Stamps & QR"], dependencies=[Depends(verify_csrf)])


@router.post("/{document_id}/qr-reservations", response_model=QrReservationResponse, status_code=201)
def create_qr_reservation(
    document_id: UUID,
    req: QrReserveRequest,
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return qr_reservation_service.create_reservation(db, user.id, str(document_id), req)


@router.get("/{document_id}/qr-reservations", response_model=list[QrReservationResponse])
def list_qr_reservations(
    document_id: UUID,
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return qr_reservation_service.list_reservations(db, user.id, str(document_id))


@router.post("/qr-reservations/{reservation_id}/activate", response_model=QrReservationResponse)
def activate_qr_reservation(
    reservation_id: UUID,
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return qr_reservation_service.activate_reservation(db, user.id, str(reservation_id))


@router.post("/qr-reservations/{reservation_id}/revoke", response_model=QrReservationResponse)
def revoke_qr_reservation(
    reservation_id: UUID,
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return qr_reservation_service.revoke_reservation(db, user.id, str(reservation_id))


@router.post("/{document_id}/visual-stamp", response_model=FinalizeStampResponse, status_code=201)
def finalize_visual_stamp(
    document_id: UUID,
    req: FinalizeStampRequest,
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: IStorageService = Depends(get_storage),
):
    version = pdf_stamp_service.finalize_visual_stamp(db, storage, user.id, str(document_id), req)
    return FinalizeStampResponse(
        document_id=str(document_id),
        version_id=version.id,
        version_no=version.version_no,
        file_sha256=version.file_sha256,
        file_size_bytes=version.file_size_bytes,
        state=version.state.value if hasattr(version.state, "value") else str(version.state),
        qr_reservation_id=req.qr_reservation_id,
    )
