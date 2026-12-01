from datetime import timedelta
from uuid import uuid4
import hashlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError

from backend.app.auth.jwt import create_access_token
from backend.app.models.document import DocumentVersion
from backend.app.models.enums import UserRole
from backend.app.models.group import GroupDocument, GroupSigningGrant
from backend.app.models.group_upload import GroupUpload
from backend.app.models.key import PublicKey
from backend.app.models.user import User, utc_now
from backend.app.services.audit_service import verify_audit_chain
from backend.app.services.group_upload_service import purge_expired_uploads


@pytest.fixture
def group_api(documents_client, db_session):
    users = {
        name: User(id=str(uuid4()), email=f'{name}@example.test', full_name=name, password_hash='unused', role=role)
        for name, role in [('Lan', UserRole.USER), ('Alice', UserRole.USER), ('Bob', UserRole.USER), ('Eve', UserRole.ADMIN)]
    }
    db_session.add_all(users.values())
    db_session.commit()
    ids = {name: user.id for name, user in users.items()}
    tokens = {name: create_access_token(user.id, user.role.value) for name, user in users.items()}

    def request(actor, method, path, status=200, **kwargs):
        headers = {'Authorization': f'Bearer {tokens[actor]}'} if actor else {}
        response = documents_client.request(method, '/api/v1' + path, headers=headers, **kwargs)
        assert response.status_code == status, response.text
        if status == 204:
            assert response.content == b''
            return None
        if response.headers.get('content-type') == 'application/pdf':
            return response.content
        return response.json()

    return ids, request


def add_key(db, user_id, *, private=None, public_pem=None):
    if public_pem is None:
        private = private or rsa.generate_private_key(public_exponent=65537, key_size=3072)
        public = private.public_key()
        public_pem = public.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    else:
        public = serialization.load_pem_public_key(public_pem.encode())
    der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    key = PublicKey(user_id=user_id, algorithm='RSA-PSS-3072', spki_pem=public_pem, fingerprint=hashlib.sha256(der).hexdigest())
    db.add(key)
    db.commit()
    return key.id, private


def test_membership_and_scoped_signing_grants(group_api, db_session):
    ids, request = group_api
    request(None, 'POST', '/groups', 401, json={'name': 'ABC'})
    group = request('Lan', 'POST', '/groups', 201, json={'name': '  ABC  '})
    assert group['name'] == 'ABC' and group['leader_id'] == ids['Lan']
    path = f"/groups/{group['id']}"
    assert request('Lan', 'GET', '/groups') == [group]
    assert request('Alice', 'GET', '/groups') == []
    assert request('Lan', 'GET', f"{path}/folders/{group['root_folder_id']}")['parent_id'] is None
    lan_members = request('Lan', 'GET', path + '/members')
    lan_grant_id = lan_members[0]['signing_grant_id']
    assert lan_grant_id is not None

    invite = request('Lan', 'POST', path + '/invitations', json={'user_id': ids['Alice']})
    assert request('Lan', 'POST', path + '/invitations', json={'user_id': ids['Alice']}) == invite
    assert request('Alice', 'GET', '/groups/admissions') == [invite]
    request('Alice', 'GET', path, 404)
    invite_path = f"{path}/admissions/{invite['id']}"
    request('Eve', 'POST', invite_path, 404, json={'accept': True})
    assert request('Alice', 'POST', invite_path, json={'accept': True})['status'] == 'ACCEPTED'

    join = request('Bob', 'POST', path + '/join-requests')
    join_path = f"{path}/admissions/{join['id']}"
    request('Alice', 'POST', join_path, 403, json={'accept': True})
    request('Alice', 'POST', path + '/invitations', 403, json={'user_id': ids['Eve']})
    assert request('Lan', 'POST', join_path, json={'accept': False})['status'] == 'REJECTED'
    new_join = request('Bob', 'POST', path + '/join-requests')
    assert new_join['id'] != join['id']
    request('Lan', 'POST', f"{path}/admissions/{new_join['id']}", json={'accept': True})

    grant_path = f"{path}/members/{ids['Alice']}/signing-grant"
    request('Alice', 'PUT', grant_path, 403)
    first = request('Lan', 'PUT', grant_path)
    assert request('Lan', 'PUT', grant_path) == first
    request('Lan', 'DELETE', grant_path, 204)
    second = request('Lan', 'PUT', grant_path)
    assert second['id'] != first['id']
    assert {m['user_id']: m['signing_grant_id'] for m in request('Bob', 'GET', path + '/members')} == {
        ids['Lan']: lan_grant_id, ids['Alice']: second['id'], ids['Bob']: None,
    }

    request('Alice', 'DELETE', f"{path}/members/{ids['Alice']}", 204)
    request('Alice', 'GET', path, 404)
    request('Alice', 'POST', invite_path, json={'accept': True})
    request('Alice', 'GET', path, 404)
    request('Lan', 'DELETE', f"{path}/members/{ids['Lan']}", 409)
    renewed = request('Lan', 'POST', path + '/invitations', json={'user_id': ids['Alice']})
    request('Alice', 'POST', f"{path}/admissions/{renewed['id']}", json={'accept': True})
    members = {member['user_id']: member for member in request('Alice', 'GET', path + '/members')}
    assert members[ids['Alice']]['signing_grant_id'] is None
    alice_grants = db_session.scalars(
        select(GroupSigningGrant)
        .where(GroupSigningGrant.user_id == ids['Alice'])
        .order_by(GroupSigningGrant.granted_at)
    ).all()
    assert [(grant.id, grant.revoked_by) for grant in alice_grants] == [(first['id'], ids['Lan']), (second['id'], ids['Alice'])]
    assert all(grant.revoked_at is not None for grant in alice_grants)
    assert verify_audit_chain(db_session).valid


def test_group_direct_uploads_and_strict_immutability(group_api, pdf, storage, db_session):
    ids, request = group_api
    group = request('Lan', 'POST', '/groups', 201, json={'name': 'ABC'})
    other = request('Lan', 'POST', '/groups', 201, json={'name': 'Other'})
    path = f"/groups/{group['id']}"
    other_path = f"/groups/{other['id']}"
    root = f"{path}/folders/{group['root_folder_id']}"
    invite = request('Lan', 'POST', path + '/invitations', json={'user_id': ids['Alice']})
    request('Alice', 'POST', f"{path}/admissions/{invite['id']}", json={'accept': True})

    folder = request('Alice', 'POST', root + '/children', 201, json={'name': 'Contracts'})
    assert request('Alice', 'GET', root + '/children') == [folder]
    folder_path = f"{path}/folders/{folder['id']}"
    child = request('Alice', 'POST', folder_path + '/children', 201, json={'name': 'Drafts'})
    child_path = f"{path}/folders/{child['id']}"
    request('Lan', 'POST', f"{other_path}/folders/{folder['id']}/children", 404, json={'name': 'Wrong group'})
    files = {'file': ('contract.pdf', pdf, 'application/pdf')}
    request('Lan', 'POST', f"{other_path}/folders/{child['id']}/documents", 404, files=files)
    request('Alice', 'POST', child_path + '/documents', 415, files={'file': ('bad.txt', b'Not a PDF', 'text/plain')})

    # Direct PDF upload without personal key immediately creates READY_TO_SIGN version
    v1 = request('Alice', 'POST', child_path + '/documents', 201, files=files, data={'title': 'Hợp đồng 2026'})
    assert v1['state'] == 'READY_TO_SIGN'
    assert v1['uploaded_by'] == ids['Alice']
    assert v1['uploader_name'] == 'Alice'
    assert v1['upload_signature'] is None
    doc_id, version_id = v1['document_id'], v1['id']
    grouped_doc = f'{path}/documents/{doc_id}'
    version_path = f'{grouped_doc}/versions/{version_id}'

    docs_in_folder = request('Lan', 'GET', child_path + '/documents')
    assert len(docs_in_folder) == 1 and docs_in_folder[0]['title'] == 'Hợp đồng 2026'
    assert request('Lan', 'GET', version_path + '/download') == pdf

    v2 = request('Lan', 'POST', grouped_doc + '/versions', 201, files=files)
    assert v2['version_no'] == 2 and v2['state'] == 'READY_TO_SIGN' and v2['uploaded_by'] == ids['Lan']
    assert [item['id'] for item in request('Alice', 'GET', grouped_doc + '/versions')] == [v2['id'], version_id]

    # Cross-group and personal-scope isolation
    personal_doc = f'/documents/{doc_id}'
    personal_version = f'{personal_doc}/versions/{version_id}'
    request('Eve', 'GET', version_path + '/download', 404)
    request('Lan', 'GET', f'{other_path}/documents/{doc_id}', 404)
    assert request('Alice', 'GET', '/documents')['items'] == []
    request('Alice', 'GET', personal_doc, 404)
    request('Alice', 'GET', personal_version + '/download', 404)
    request('Alice', 'GET', personal_version + '/verify', 404)

    # Deletion endpoints removed (405 Method Not Allowed)
    request('Lan', 'DELETE', grouped_doc, 405)
    request('Alice', 'DELETE', grouped_doc, 405)
    request('Lan', 'DELETE', folder_path, 405)
    request('Lan', 'DELETE', root, 405)

    # SQLite triggers enforce strict immutability (no delete or soft delete)
    with pytest.raises(IntegrityError):
        db_session.execute(text('DELETE FROM groups WHERE id = :id'), {'id': group['id']})
    db_session.rollback()
    with pytest.raises(IntegrityError):
        db_session.execute(text('DELETE FROM group_folders WHERE id = :id'), {'id': folder['id']})
    db_session.rollback()
    with pytest.raises(IntegrityError):
        db_session.execute(text('UPDATE group_folders SET deleted_at = :ts WHERE id = :id'), {'ts': utc_now(), 'id': folder['id']})
    db_session.rollback()
    with pytest.raises(IntegrityError):
        db_session.execute(text('DELETE FROM group_documents WHERE document_id = :id'), {'id': doc_id})
    db_session.rollback()
    with pytest.raises(IntegrityError):
        db_session.execute(text('UPDATE group_documents SET deleted_at = :ts WHERE document_id = :id'), {'ts': utc_now(), 'id': doc_id})
    db_session.rollback()

    for ver in (v1, v2):
        stored = db_session.get(DocumentVersion, ver['id'])
        with storage.get_file(stored.storage_key) as pdf_stream:
            assert pdf_stream.read() == pdf


def test_purge_expired_staged_uploads_and_legacy_drafts(group_api, pdf, storage, db_session):
    ids, request = group_api
    group = request('Lan', 'POST', '/groups', 201, json={'name': 'ABC'})
    path = f"/groups/{group['id']}"
    invite = request('Lan', 'POST', path + '/invitations', json={'user_id': ids['Alice']})
    request('Alice', 'POST', f"{path}/admissions/{invite['id']}", json={'accept': True})

    # Staged legacy GroupUpload rows past TTL can still be purged safely
    alice_key, _ = add_key(db_session, ids['Alice'])
    upload_id = str(uuid4())
    key_name = f"00000000-0000-0000-0000-000000000000/v1_{upload_id}.pdf"
    storage.save_file(key_name, __import__('io').BytesIO(pdf))
    now = utc_now()
    db_session.add(GroupUpload(
        id=upload_id, group_id=group['id'], folder_id=group['root_folder_id'],
        uploader_id=ids['Alice'], membership_joined_at=now, key_id=alice_key,
        signer_fingerprint='0' * 64, signing_nonce='nonce-' + upload_id[:16],
        title='Old', original_filename='old.pdf',
        file_sha256=hashlib.sha256(pdf).hexdigest(), file_size_bytes=len(pdf),
        created_at=now, expires_at=now - timedelta(seconds=1),
    ))
    db_session.commit()
    purge_expired_uploads(db_session, storage)
    assert not storage.exists(key_name)

    # Legacy DRAFT documents remain recoverable only by uploader
    files = {'file': ('old.pdf', pdf, 'application/pdf')}
    legacy = request('Alice', 'POST', '/documents', 201, files=files)
    db_session.add(GroupDocument(document_id=legacy['document_id'], folder_id=group['root_folder_id']))
    db_session.commit()
    assert request('Lan', 'GET', f"{path}/folders/{group['root_folder_id']}/documents") == []
    endpoint = f"{path}/legacy-uploads/{legacy['id']}/download"
    assert [item['id'] for item in request('Alice', 'GET', path + '/legacy-uploads')] == [legacy['id']]
    assert request('Alice', 'GET', endpoint) == pdf
    request('Lan', 'GET', endpoint, 404)
    assert request('Alice', 'GET', '/documents')['items'] == []
