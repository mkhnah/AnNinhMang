"""Group authorization and membership changes."""
from contextlib import contextmanager
from uuid import uuid4

from fastapi import HTTPException
from sqlalchemy import and_, select, update

from backend.app.core.config import settings
from backend.app.models.enums import UserStatus
from backend.app.models.group import Group, GroupAdmission, GroupFolder, GroupMember, GroupSigningGrant
from backend.app.models.user import User, utc_now
from backend.app.services.audit_service import append_audit


def active_membership(group_id, user_id):
    return and_(GroupMember.group_id == group_id, GroupMember.user_id == user_id, GroupMember.left_at.is_(None))


def require_member(db, group_id, actor_id, *, leader=False):
    group = db.scalar(select(Group).join(GroupMember, active_membership(Group.id, actor_id)).where(Group.id == group_id))
    if group is None:
        raise HTTPException(404, 'Group unavailable')
    if leader and group.leader_id != actor_id:
        raise HTTPException(403, 'Group leader permission required')
    return group


def lock_group(db, group_id):
    # Serialize changes to permissions and resources before checking their current state.
    locked = db.execute(update(Group).where(Group.id == group_id).values(leader_id=Group.leader_id)
                        .execution_options(synchronize_session=False))
    if locked.rowcount != 1:
        raise HTTPException(404, 'Group unavailable')


@contextmanager
def group_write(db, group_id):
    try:
        lock_group(db, group_id)
        yield
        db.commit()
    except Exception:
        db.rollback()
        raise


def group_summaries(actor_id):
    return (select(Group, GroupFolder.id.label('root_folder_id'))
            .join(GroupMember, active_membership(Group.id, actor_id))
            .join(GroupFolder, and_(GroupFolder.group_id == Group.id, GroupFolder.parent_id.is_(None))))


def create_group(db, actor_id, name):
    from backend.app.services.group_credentials import current_credential

    group = Group(id=str(uuid4()), name=name, leader_id=actor_id)
    root = GroupFolder(id=str(uuid4()), group_id=group.id, name='Root')
    grant = GroupSigningGrant(id=str(uuid4()), group_id=group.id, user_id=actor_id, granted_by=actor_id)
    try:
        db.add(group)
        db.flush()
        db.add_all([root, GroupMember(group_id=group.id, user_id=actor_id), grant])
        append_audit(db, 'GROUP_CREATED', actor_id=actor_id, target_type='GROUP', target_id=group.id)
        append_audit(db, 'GROUP_SIGN_GRANTED', actor_id=actor_id, target_type='GROUP', target_id=group.id,
                     details={'user_id': actor_id, 'grant_id': grant.id})
        if settings.PKI_ENABLED and settings.GROUP_SIGNING_KEY_SECRET:
            current_credential(db, group.id, actor_id, utc_now(), group_name=group.name)
        db.commit()
    except Exception:
        db.rollback()
        raise
    return group, root.id


def create_admission(db, group_id, actor_id, user_id, *, kind):
    with group_write(db, group_id):
        if kind == 'INVITATION':
            require_member(db, group_id, actor_id, leader=True)
            user = db.scalar(select(User.id).where(User.id == user_id, User.status == UserStatus.ACTIVE))
            if user is None:
                raise HTTPException(404, 'User unavailable')
        member = db.get(GroupMember, (group_id, user_id))
        if member is not None and member.left_at is None:
            raise HTTPException(409, 'User is already a group member')
        admission = db.scalar(select(GroupAdmission).where(
            GroupAdmission.group_id == group_id, GroupAdmission.user_id == user_id, GroupAdmission.status == 'PENDING',
        ))
        if admission is not None:
            if admission.kind != kind:
                raise HTTPException(409, 'A membership request or invitation is already pending')
            return admission
        admission = GroupAdmission(group_id=group_id, user_id=user_id, created_by=actor_id, kind=kind)
        db.add(admission)
        db.flush()
        append_audit(db, 'GROUP_ADMISSION_CREATED', actor_id=actor_id, target_type='GROUP_ADMISSION', target_id=admission.id,
                     details={'group_id': group_id, 'user_id': user_id})
        return admission


def decide_admission(db, group_id, admission_id, actor_id, accept):
    with group_write(db, group_id):
        admission = db.scalar(select(GroupAdmission).where(GroupAdmission.group_id == group_id, GroupAdmission.id == admission_id))
        if admission is None:
            raise HTTPException(404, 'Invitation or request unavailable')
        if admission.kind == 'REQUEST':
            require_member(db, group_id, actor_id, leader=True)
        elif admission.user_id != actor_id:
            raise HTTPException(404, 'Invitation or request unavailable')
        decision = 'ACCEPTED' if accept else 'REJECTED'
        if admission.status == decision:
            return admission
        if admission.status != 'PENDING':
            raise HTTPException(409, 'Invitation or request already decided')
        now = utc_now()
        if accept:
            active_user = db.scalar(select(User.id).where(User.id == admission.user_id, User.status == UserStatus.ACTIVE))
            if active_user is None:
                raise HTTPException(409, 'Group membership requires an active account')
            member = db.get(GroupMember, (group_id, admission.user_id))
            if member is None:
                db.add(GroupMember(group_id=group_id, user_id=admission.user_id, joined_at=now))
            else:
                member.joined_at = now
                member.left_at = None
        admission.status = decision
        admission.decided_at = now
        admission.decided_by = actor_id
        append_audit(db, 'GROUP_ADMISSION_DECIDED', actor_id=actor_id, target_type='GROUP_ADMISSION', target_id=admission.id,
                     details={'group_id': group_id, 'user_id': admission.user_id, 'decision': decision})
        return admission


def signing_grants(group_id, user_id):
    return and_(GroupSigningGrant.group_id == group_id, GroupSigningGrant.user_id == user_id,
                GroupSigningGrant.revoked_at.is_(None))


def grant_signing(db, group_id, actor_id, user_id):
    with group_write(db, group_id):
        require_member(db, group_id, actor_id, leader=True)
        member = db.get(GroupMember, (group_id, user_id))
        if member is None or member.left_at is not None:
            raise HTTPException(404, 'Group member unavailable')
        grant = db.scalar(select(GroupSigningGrant).where(signing_grants(group_id, user_id)))
        if grant is None:
            grant = GroupSigningGrant(id=str(uuid4()), group_id=group_id, user_id=user_id, granted_by=actor_id)
            db.add(grant)
            append_audit(db, 'GROUP_SIGN_GRANTED', actor_id=actor_id, target_type='GROUP', target_id=group_id,
                         details={'user_id': user_id, 'grant_id': grant.id})
        return grant


def revoke_signing(db, group_id, actor_id, user_id):
    grant = db.scalar(select(GroupSigningGrant).where(signing_grants(group_id, user_id)))
    if grant is not None:
        grant.revoked_at = utc_now()
        grant.revoked_by = actor_id
        append_audit(db, 'GROUP_SIGN_REVOKED', actor_id=actor_id, target_type='GROUP', target_id=group_id,
                     details={'user_id': user_id, 'grant_id': grant.id})


def remove_member(db, group_id, actor_id, user_id):
    with group_write(db, group_id):
        group = require_member(db, group_id, actor_id, leader=actor_id != user_id)
        if group.leader_id == user_id:
            raise HTTPException(409, 'The group leader must remain a member')
        member = db.get(GroupMember, (group_id, user_id))
        if member is None:
            raise HTTPException(404, 'Group member unavailable')
        if member.left_at is None:
            member.left_at = utc_now()
            revoke_signing(db, group_id, actor_id, user_id)
            append_audit(db, 'GROUP_MEMBER_REMOVED', actor_id=actor_id, target_type='GROUP', target_id=group_id,
                         details={'user_id': user_id})


def active_folders(group_id):
    return and_(GroupFolder.group_id == group_id, GroupFolder.deleted_at.is_(None))


def require_folder(db, group_id, folder_id):
    folder = db.scalar(select(GroupFolder).where(active_folders(group_id), GroupFolder.id == folder_id))
    if folder is None:
        raise HTTPException(404, 'Group folder unavailable')
    return folder


def create_folder(db, group_id, parent_id, actor_id, name):
    with group_write(db, group_id):
        require_member(db, group_id, actor_id)
        require_folder(db, group_id, parent_id)
        folder = GroupFolder(group_id=group_id, parent_id=parent_id, name=name)
        db.add(folder)
        return folder
