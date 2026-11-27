"""API routes for Multi-Party Digital Signing & Approval Workflows."""
import json
from uuid import UUID
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from sqlalchemy.orm import Session

from backend.app.api.v1.documents import get_storage
from backend.app.auth.dependencies import get_current_user, verify_csrf
from backend.app.core.database import get_db
from backend.app.models.workflow import SigningWorkflow
from backend.app.schemas.workflow import (
    DeclineWorkflowRequest,
    WorkflowCreateRequest,
    WorkflowPrepareSignRequest,
    WorkflowPrepareSignResponse,
    WorkflowResponse,
    WorkflowSubmitSignatureRequest,
    WorkflowVerificationResponse,
)
from backend.app.services import workflow_service
from backend.app.storage.base import IStorageService

router = APIRouter(prefix="/workflows", tags=["Multi-Party Workflows"], dependencies=[Depends(verify_csrf)])
public_router = APIRouter(prefix="/workflows", tags=["Multi-Party Workflows Verification"])


@router.post("", response_model=WorkflowResponse, status_code=201)
def create_workflow(
    req: WorkflowCreateRequest,
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: IStorageService = Depends(get_storage),
):
    return workflow_service.create_workflow(db, user.id, req, storage)


@router.get("", response_model=list[WorkflowResponse])
def list_workflows(
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return workflow_service.list_workflows(db, user.id)


@router.get("/{workflow_id}", response_model=WorkflowResponse)
def get_workflow(
    workflow_id: UUID,
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return workflow_service.get_workflow_detail(db, user.id, str(workflow_id))


@router.post("/{workflow_id}/accept", response_model=WorkflowResponse)
def accept_invitation(
    workflow_id: UUID,
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return workflow_service.accept_invitation(db, user.id, str(workflow_id))


@router.post("/{workflow_id}/decline", response_model=WorkflowResponse)
def decline_invitation(
    workflow_id: UUID,
    req: DeclineWorkflowRequest,
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return workflow_service.decline_invitation(db, user.id, str(workflow_id), req.reason)


@router.post("/{workflow_id}/cancel", response_model=WorkflowResponse)
def cancel_workflow(
    workflow_id: UUID,
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return workflow_service.cancel_workflow(db, user.id, str(workflow_id))


@router.post("/{workflow_id}/prepare-sign", response_model=WorkflowPrepareSignResponse)
def prepare_sign(
    workflow_id: UUID,
    req: WorkflowPrepareSignRequest,
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: IStorageService = Depends(get_storage),
):
    return workflow_service.prepare_workflow_sign(db, user.id, str(workflow_id), req, storage)


@router.post("/{workflow_id}/submit-signature", response_model=WorkflowResponse)
def submit_signature(
    workflow_id: UUID,
    req: WorkflowSubmitSignatureRequest,
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: IStorageService = Depends(get_storage),
):
    return workflow_service.submit_workflow_signature(db, user.id, str(workflow_id), req, storage)


@router.get("/{workflow_id}/verify", response_model=WorkflowVerificationResponse)
def verify_workflow(
    workflow_id: UUID,
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: IStorageService = Depends(get_storage),
):
    return workflow_service.verify_workflow_signatures(db, str(workflow_id), user.id, storage)


@router.get("/{workflow_id}/package")
def export_workflow_package(
    workflow_id: UUID,
    user=Depends(get_current_user),
    db: Session = Depends(get_db),
    storage: IStorageService = Depends(get_storage),
):
    wf, _ = workflow_service._require_access(db, user.id, str(workflow_id))
    verification = workflow_service.verify_workflow_signatures(db, str(workflow_id), user.id, storage)
    attestations = []
    for p in sorted(wf.participants, key=lambda x: x.sequence_order):
        if p.attestation is not None:
            att = p.attestation
            attestations.append({
                "participant_id": p.id,
                "signing_step": p.sequence_order,
                "role": p.role,
                "public_key_pem": att.key.spki_pem if att.key else None,
                "manifest": json.loads(att.canonical_manifest_json),
                "signature_b64": att.signature_b64,
                "certificate_pem": att.certificate.certificate_pem if att.certificate else None,
                "timestamp_token_b64": att.timestamp_token_b64,
            })
    from backend.app.models.document import DocumentVersion
    version = db.get(DocumentVersion, wf.document_version_id)
    policy, policy_sha256 = workflow_service.compute_workflow_policy(wf, version)
    return {
        "package_version": 3,
        "workflow_id": wf.id,
        "document_version_id": wf.document_version_id,
        "document_sha256": verification.document_sha256,
        "workflow_policy": policy,
        "workflow_policy_sha256": policy_sha256,
        "signing_mode": wf.signing_mode,
        "workflow_status": wf.status,
        "overall_status": verification.overall_status,
        "attestations": attestations,
    }


@public_router.post("/verify-package")
async def verify_package_independent(
    file: UploadFile = File(...),
    package_json: str = Form(...),
    expected_policy_sha256: str | None = Form(None),
):
    """Independent DB-free verification of exported workflow-package-v3.json against PDF bytes."""
    pdf_bytes = await file.read()
    try:
        package = json.loads(package_json)
    except Exception:
        raise HTTPException(422, "JSON gói đa chữ ký không hợp lệ")
    return workflow_service.verify_workflow_package_offline(
        pdf_bytes, package, expected_policy_sha256=expected_policy_sha256
    )
