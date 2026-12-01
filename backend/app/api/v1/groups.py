from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload

from backend.app.api.v1.documents import download_response, get_storage, pdf_response
from backend.app.api.v1.signatures import StrictJSONRoute
from backend.app.auth.dependencies import get_current_user, verify_csrf
from backend.app.core.database import get_db
from backend.app.models.document import Document, DocumentVersion
from backend.app.models.group import Group, GroupAdmission, GroupDocument, GroupFolder, GroupMember, GroupSigningGrant
from backend.app.models.group_signature import GroupSignature
from backend.app.models.user import User
from backend.app.schemas.document import DocumentResponse, VersionResponse
from backend.app.schemas.group import (
    AdmissionDecision, AdmissionResponse, FolderResponse, GroupDocumentResponse, GroupResponse,
    GroupUploadConfirm, GroupVersionResponse, InvitationRequest, MemberResponse,
    NamedResource, SigningGrantResponse, UploaderSignatureSummary,
)
from backend.app.schemas.group_signature import (
    GroupCredentialResponse, GroupDirectSignRequest, GroupSignaturePackage, GroupSignaturePackageV2,
    GroupSignatureSummary, GroupSignConfirm, GroupSignPrepare, GroupSignPrepared,
)
from backend.app.schemas.verify import VerificationResultResponse
from backend.app.services import (
    document_service, group_credentials, group_service, group_signature_service, group_upload_service,
)
from backend.app.services.verification_service import VerificationService
from backend.app.storage.base import IStorageService

router = APIRouter(prefix='/groups', tags=['Groups'], dependencies=[Depends(verify_csrf)])
signature_router = APIRouter(route_class=StrictJSONRoute)

CurrentUser = Annotated[User, Depends(get_current_user)]
Database = Annotated[Session, Depends(get_db)]
Storage = Annotated[IStorageService, Depends(get_storage)]
Limit = Annotated[int, Query(ge=1, le=100)]
Offset = Annotated[int, Query(ge=0, le=2**31 - 1)]
PDF = Annotated[UploadFile, File()]
Title = Annotated[str | None, Form(max_length=255)]


def group_response(group, root_folder_id):
    return GroupResponse(id=group.id, name=group.name, leader_id=group.leader_id,
                         root_folder_id=root_folder_id, created_at=group.created_at)


def admission_responses(db, rows):
    if not rows:
        return []
    group_ids = {row.group_id for row in rows}
    user_ids = {row.user_id for row in rows}
    groups = dict(db.execute(select(Group.id, Group.name).where(Group.id.in_(group_ids))).all())
    users = dict(db.execute(select(User.id, User.full_name).where(User.id.in_(user_ids))).all())
    return [
        AdmissionResponse(
            id=row.id, group_id=row.group_id, group_name=groups.get(row.group_id),
            user_id=row.user_id, user_name=users.get(row.user_id), kind=row.kind,
            status=row.status, created_at=row.created_at, decided_at=row.decided_at,
        )
        for row in rows
    ]


def version_responses(db, versions):
    if not versions:
        return []
    uploader_ids = (
        {v.upload_signature.uploader_id for v in versions if v.upload_signature is not None}
        | {v.uploaded_by for v in versions if v.uploaded_by is not None}
    )
    users = dict(db.execute(select(User.id, User.full_name).where(User.id.in_(uploader_ids))).all()) if uploader_ids else {}
    items = []
    for v in versions:
        item = GroupVersionResponse.model_validate(v)
        resolved_uploader = v.uploaded_by or (v.upload_signature.uploader_id if v.upload_signature is not None else None)
        item.uploaded_by = resolved_uploader
        item.uploader_name = users.get(resolved_uploader) if resolved_uploader else None
        if v.upload_signature is not None:
            item.upload_signature = UploaderSignatureSummary(
                uploader_id=v.upload_signature.uploader_id,
                uploader_name=users.get(v.upload_signature.uploader_id),
                key_id=v.upload_signature.key_id,
                signed_at=v.upload_signature.signed_at,
            )
        else:
            item.upload_signature = None
        items.append(item)
    return items


def history_version(db, group_id, version_id):
    version = db.scalar(
        select(DocumentVersion)
        .join(GroupSignature, GroupSignature.version_id == DocumentVersion.id)
        .options(joinedload(DocumentVersion.upload_signature), joinedload(DocumentVersion.document))
        .where(GroupSignature.group_id == group_id, DocumentVersion.id == version_id)
    )
    if version is None:
        raise HTTPException(404, 'GROUP_SIGNATURE_UNAVAILABLE')
    return version


@router.post('', response_model=GroupResponse, status_code=201)
def create_group(body: NamedResource, user: CurrentUser, db: Database):
    return group_response(*group_service.create_group(db, user.id, body.name))


@router.get('', response_model=list[GroupResponse])
def list_groups(user: CurrentUser, db: Database, limit: Limit = 50, offset: Offset = 0):
    query = group_service.group_summaries(user.id).order_by(Group.created_at.desc(), Group.id)
    return [group_response(*row) for row in db.execute(query.limit(limit).offset(offset))]


@router.get('/admissions', response_model=list[AdmissionResponse])
def my_admissions(user: CurrentUser, db: Database, limit: Limit = 50, offset: Offset = 0):
    query = select(GroupAdmission).where(GroupAdmission.user_id == user.id)
    rows = db.scalars(query.order_by(GroupAdmission.created_at.desc(), GroupAdmission.id).limit(limit).offset(offset)).all()
    return admission_responses(db, rows)


@router.get('/{group_id}', response_model=GroupResponse)
def group_detail(group_id: UUID, user: CurrentUser, db: Database):
    group = group_service.require_member(db, str(group_id), user.id)
    root_id = db.scalar(select(GroupFolder.id).where(GroupFolder.group_id == group.id, GroupFolder.parent_id.is_(None)))
    return group_response(group, root_id)


@router.get('/{group_id}/members', response_model=list[MemberResponse])
def list_members(group_id: UUID, user: CurrentUser, db: Database, limit: Limit = 50, offset: Offset = 0):
    group = group_service.require_member(db, str(group_id), user.id)
    query = (select(GroupMember, User.full_name, GroupSigningGrant.id)
             .join(User, User.id == GroupMember.user_id)
             .outerjoin(GroupSigningGrant, group_service.signing_grants(GroupMember.group_id, GroupMember.user_id))
             .where(GroupMember.group_id == group.id, GroupMember.left_at.is_(None))
             .order_by(GroupMember.joined_at, GroupMember.user_id).limit(limit).offset(offset))
    return [MemberResponse(user_id=member.user_id, full_name=name, joined_at=member.joined_at,
                           role='LEADER' if member.user_id == group.leader_id else 'MEMBER', signing_grant_id=grant_id)
            for member, name, grant_id in db.execute(query)]


@router.get('/{group_id}/admissions', response_model=list[AdmissionResponse])
def group_admissions(group_id: UUID, user: CurrentUser, db: Database, limit: Limit = 50, offset: Offset = 0):
    group = group_service.require_member(db, str(group_id), user.id, leader=True)
    query = select(GroupAdmission).where(GroupAdmission.group_id == group.id)
    rows = db.scalars(query.order_by(GroupAdmission.created_at.desc(), GroupAdmission.id).limit(limit).offset(offset)).all()
    return admission_responses(db, rows)


@router.post('/{group_id}/invitations', response_model=AdmissionResponse)
def invite_member(group_id: UUID, body: InvitationRequest, user: CurrentUser, db: Database):
    row = group_service.create_admission(db, str(group_id), user.id, str(body.user_id), kind='INVITATION')
    return admission_responses(db, [row])[0]


@router.post('/{group_id}/join-requests', response_model=AdmissionResponse)
def request_membership(group_id: UUID, user: CurrentUser, db: Database):
    row = group_service.create_admission(db, str(group_id), user.id, user.id, kind='REQUEST')
    return admission_responses(db, [row])[0]


@router.post('/{group_id}/admissions/{admission_id}', response_model=AdmissionResponse)
def decide_admission(group_id: UUID, admission_id: UUID, body: AdmissionDecision, user: CurrentUser, db: Database):
    row = group_service.decide_admission(db, str(group_id), str(admission_id), user.id, body.accept)
    return admission_responses(db, [row])[0]


@router.delete('/{group_id}/members/{user_id}', status_code=204)
def remove_member(group_id: UUID, user_id: UUID, user: CurrentUser, db: Database):
    group_service.remove_member(db, str(group_id), user.id, str(user_id))


@router.put('/{group_id}/members/{user_id}/signing-grant', response_model=SigningGrantResponse)
def grant_signing(group_id: UUID, user_id: UUID, user: CurrentUser, db: Database):
    return group_service.grant_signing(db, str(group_id), user.id, str(user_id))


@router.delete('/{group_id}/members/{user_id}/signing-grant', status_code=204)
def revoke_signing(group_id: UUID, user_id: UUID, user: CurrentUser, db: Database):
    with group_service.group_write(db, str(group_id)):
        group_service.require_member(db, str(group_id), user.id, leader=True)
        group_service.revoke_signing(db, str(group_id), user.id, str(user_id))


@router.get('/{group_id}/folders/{folder_id}', response_model=FolderResponse)
def folder_detail(group_id: UUID, folder_id: UUID, user: CurrentUser, db: Database):
    group_service.require_member(db, str(group_id), user.id)
    return group_service.require_folder(db, str(group_id), str(folder_id))


@router.get('/{group_id}/folders/{folder_id}/children', response_model=list[FolderResponse])
def list_folders(group_id: UUID, folder_id: UUID, user: CurrentUser, db: Database, limit: Limit = 50, offset: Offset = 0):
    folder_detail(group_id, folder_id, user, db)
    query = select(GroupFolder).where(group_service.active_folders(str(group_id)), GroupFolder.parent_id == str(folder_id))
    return db.scalars(query.order_by(GroupFolder.name, GroupFolder.id).limit(limit).offset(offset)).all()


@router.post('/{group_id}/folders/{folder_id}/children', response_model=FolderResponse, status_code=201)
def create_folder(group_id: UUID, folder_id: UUID, body: NamedResource, user: CurrentUser, db: Database):
    return group_service.create_folder(db, str(group_id), str(folder_id), user.id, body.name)


@router.get('/{group_id}/credential', response_model=GroupCredentialResponse)
def group_credential(group_id: UUID, user: CurrentUser, db: Database):
    group = group_service.require_member(db, str(group_id), user.id)
    return group_credentials.active_credential(db, group, user.id)


@router.get('/{group_id}/credential/download')
def download_group_credential(group_id: UUID, user: CurrentUser, db: Database):
    group = group_service.require_member(db, str(group_id), user.id)
    cred = group_credentials.active_credential(db, group, user.id)
    return Response(
        content=cred.certificate_pem,
        media_type='application/x-pem-file',
        headers={
            'Content-Disposition': f'attachment; filename="group-{group_id}.pem"',
            'X-Content-Type-Options': 'nosniff',
        },
    )


def group_document_response(group_id, document, folder_id):
    return GroupDocumentResponse(**DocumentResponse.model_validate(document).model_dump(),
                                 group_id=group_id, folder_id=folder_id, owner_id=document.owner_id)


@router.get('/{group_id}/folders/{folder_id}/documents', response_model=list[GroupDocumentResponse])
def list_documents(group_id: UUID, folder_id: UUID, user: CurrentUser, db: Database, limit: Limit = 50, offset: Offset = 0):
    folder_detail(group_id, folder_id, user, db)
    query = document_service.group_documents(str(group_id), user.id).where(GroupDocument.folder_id == str(folder_id))
    return [group_document_response(str(group_id), *row) for row in db.execute(
        query.order_by(Document.updated_at.desc(), Document.id).limit(limit).offset(offset))]


@router.post('/{group_id}/folders/{folder_id}/documents', response_model=GroupVersionResponse, status_code=201)
def upload_document(group_id: UUID, folder_id: UUID, file: PDF,
                    user: CurrentUser, db: Database, storage: Storage, title: Title = None):
    try:
        version = document_service.create_group_version(
            db, storage, str(group_id), user.id, file, folder_id=str(folder_id), title=title,
        )
        return version_responses(db, [version])[0]
    finally:
        file.file.close()


@router.get('/{group_id}/documents/{document_id}', response_model=GroupDocumentResponse)
def document_detail(group_id: UUID, document_id: UUID, user: CurrentUser, db: Database):
    return group_document_response(str(group_id), *document_service.group_document(db, str(group_id), user.id, str(document_id)))


@router.get('/{group_id}/documents/{document_id}/versions', response_model=list[GroupVersionResponse])
def list_versions(group_id: UUID, document_id: UUID, user: CurrentUser, db: Database, limit: Limit = 50, offset: Offset = 0):
    document_service.group_document(db, str(group_id), user.id, str(document_id))
    query = document_service.group_versions(str(group_id), user.id, str(document_id))
    rows = db.scalars(query.order_by(DocumentVersion.version_no.desc()).limit(limit).offset(offset)).all()
    return version_responses(db, rows)


@router.post('/{group_id}/documents/{document_id}/versions', response_model=GroupVersionResponse, status_code=201)
def upload_version(group_id: UUID, document_id: UUID, file: PDF, user: CurrentUser, db: Database, storage: Storage):
    try:
        version = document_service.create_group_version(
            db, storage, str(group_id), user.id, file, document_id=str(document_id),
        )
        return version_responses(db, [version])[0]
    finally:
        file.file.close()


@router.get('/{group_id}/documents/{document_id}/versions/{version_id}', response_model=GroupVersionResponse)
def version_detail(group_id: UUID, document_id: UUID, version_id: UUID, user: CurrentUser, db: Database):
    version = document_service.group_version(db, str(group_id), user.id, str(document_id), str(version_id))
    return version_responses(db, [version])[0]


@router.get('/{group_id}/documents/{document_id}/versions/{version_id}/download')
def download(group_id: UUID, document_id: UUID, version_id: UUID, user: CurrentUser, db: Database, storage: Storage):
    version = document_service.group_version(db, str(group_id), user.id, str(document_id), str(version_id))
    return download_response(storage, version)


@router.get('/{group_id}/documents/{document_id}/versions/{version_id}/signature-package', response_model=GroupSignaturePackage | GroupSignaturePackageV2)
def export_group_signature_package(group_id: UUID, document_id: UUID, version_id: UUID, user: CurrentUser, db: Database):
    version = document_service.group_version(db, str(group_id), user.id, str(document_id), str(version_id))
    return group_signature_service.export_group_signature_package(db, str(group_id), version)


@router.get('/{group_id}/documents/{document_id}/versions/{version_id}/verify', response_model=VerificationResultResponse)
def verify_group_version_internal(group_id: UUID, document_id: UUID, version_id: UUID, user: CurrentUser, db: Database, storage: Storage):
    version = document_service.group_version(db, str(group_id), user.id, str(document_id), str(version_id))
    return VerificationService.verify_group_internal(db, user.id, str(group_id), version, storage)


@router.get('/{group_id}/uploads/{upload_id}/preview')
def preview_upload(group_id: UUID, upload_id: UUID, user: CurrentUser, db: Database, storage: Storage):
    upload = group_upload_service.preview_upload(db, str(group_id), user.id, str(upload_id))
    return pdf_response(storage, upload, f'upload-{upload.id}.pdf')


@router.post('/{group_id}/uploads/{upload_id}/confirm', response_model=GroupVersionResponse)
def confirm_upload(group_id: UUID, upload_id: UUID, body: GroupUploadConfirm, user: CurrentUser, db: Database, storage: Storage):
    res = group_upload_service.confirm_upload(db, storage, str(group_id), user.id, str(upload_id), body.signature_b64)
    uploader_name = db.scalar(select(User.full_name).where(User.id == res.upload_signature.uploader_id))
    res.upload_signature.uploader_name = uploader_name
    return res


@router.get('/{group_id}/legacy-uploads', response_model=list[VersionResponse])
def list_legacy_uploads(group_id: UUID, user: CurrentUser, db: Database, limit: Limit = 50, offset: Offset = 0):
    group_service.require_member(db, str(group_id), user.id)
    query = group_upload_service.legacy_uploads(str(group_id), user.id)
    return db.scalars(query.order_by(DocumentVersion.created_at.desc(), DocumentVersion.id).limit(limit).offset(offset)).all()


@router.get('/{group_id}/legacy-uploads/{version_id}/download')
def download_legacy_upload(group_id: UUID, version_id: UUID, user: CurrentUser, db: Database, storage: Storage):
    query = group_upload_service.legacy_uploads(str(group_id), user.id)
    version = db.scalar(query.where(DocumentVersion.id == str(version_id)))
    if version is None:
        raise HTTPException(404, 'Legacy group upload unavailable')
    return download_response(storage, version)


@router.get('/{group_id}/signing-grant', response_model=SigningGrantResponse | None)
def own_signing_grant(group_id: UUID, user: CurrentUser, db: Database):
    group_service.require_member(db, str(group_id), user.id)
    return db.scalar(select(GroupSigningGrant).where(group_service.signing_grants(str(group_id), user.id)))


@signature_router.post('/{group_id}/documents/{document_id}/versions/{version_id}/sign', response_model=GroupSignatureSummary)
def sign_group_version_direct(group_id: UUID, document_id: UUID, version_id: UUID, body: GroupDirectSignRequest,
                              user: CurrentUser, db: Database, storage: Storage):
    return group_signature_service.sign_with_group_key(db, storage, str(group_id), user.id, str(document_id), str(version_id))


@signature_router.post('/{group_id}/documents/{document_id}/versions/{version_id}/prepare-group-sign', response_model=GroupSignPrepared)
def prepare_group_signature(group_id: UUID, document_id: UUID, version_id: UUID, body: GroupSignPrepare,
                            user: CurrentUser, db: Database):
    return group_signature_service.prepare_signature(db, str(group_id), user.id, str(document_id), str(version_id), str(body.key_id))


@signature_router.post('/{group_id}/documents/{document_id}/versions/{version_id}/confirm-group-sign', response_model=GroupSignatureSummary)
def confirm_group_signature(group_id: UUID, document_id: UUID, version_id: UUID, body: GroupSignConfirm,
                            user: CurrentUser, db: Database, storage: Storage):
    return group_signature_service.confirm_signature(db, storage, str(group_id), user.id, str(document_id), str(version_id),
                                                     str(body.challenge_id), body.approval_signature_b64)


@router.get('/{group_id}/signatures', response_model=list[GroupSignatureSummary])
def group_signature_history(group_id: UUID, user: CurrentUser, db: Database, limit: Limit = 50, offset: Offset = 0):
    group_service.require_member(db, str(group_id), user.id)
    query = group_signature_service.history_query(str(group_id)).order_by(GroupSignature.signed_at.desc(), GroupSignature.version_id)
    return [group_signature_service.signature_summary(*row) for row in db.execute(query.limit(limit).offset(offset))]


@router.get('/{group_id}/signatures/{version_id}', response_model=GroupSignatureSummary)
def group_signature_detail(group_id: UUID, version_id: UUID, user: CurrentUser, db: Database):
    group_service.require_member(db, str(group_id), user.id)
    return group_signature_service.history_detail(db, str(group_id), str(version_id))


@router.get('/{group_id}/signatures/{version_id}/download')
def download_group_signature_pdf(group_id: UUID, version_id: UUID, user: CurrentUser, db: Database, storage: Storage):
    group_service.require_member(db, str(group_id), user.id)
    version = history_version(db, str(group_id), str(version_id))
    return download_response(storage, version)


@router.get('/{group_id}/signatures/{version_id}/signature-package', response_model=GroupSignaturePackage | GroupSignaturePackageV2)
def export_group_history_package(group_id: UUID, version_id: UUID, user: CurrentUser, db: Database):
    group_service.require_member(db, str(group_id), user.id)
    version = history_version(db, str(group_id), str(version_id))
    return group_signature_service.export_group_signature_package(db, str(group_id), version)


@router.get('/{group_id}/signatures/{version_id}/verify', response_model=VerificationResultResponse)
def verify_group_history_internal(group_id: UUID, version_id: UUID, user: CurrentUser, db: Database, storage: Storage):
    group_service.require_member(db, str(group_id), user.id)
    version = history_version(db, str(group_id), str(version_id))
    return VerificationService.verify_group_internal(db, user.id, str(group_id), version, storage)


router.include_router(signature_router)
