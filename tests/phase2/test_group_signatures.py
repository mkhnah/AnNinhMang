import base64
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from cryptography import x509
from fastapi import HTTPException
from pydantic import SecretStr
from sqlalchemy import select

from backend.app.core.config import settings
from backend.app.crypto.certificates import validate_group_leaf, validate_leaf
from backend.app.crypto.jcs import parse_strict_json
from backend.app.models.certificate import CertificateAuthority
from backend.app.models.document import DocumentVersion, VersionState
from backend.app.models.group import Group
from backend.app.models.group_signature import GroupPrivateKey, GroupSignature, GroupSigningKey
from backend.app.models.user import utc_now
from backend.app.services.audit_service import verify_audit_chain
from backend.app.services.group_signature_service import sign_with_group_key
from backend.app.services.verification_service import verify_rsa_pss
from tests.conftest import TestingSessionLocal
from tests.phase2.test_groups import group_api
from tests.test_pki import ca_files, pki


@pytest.fixture
def signing_group(group_api, pki, monkeypatch):
    monkeypatch.setattr(settings, 'GROUP_SIGNING_KEY_SECRET', SecretStr(base64.b64encode(b'x' * 32).decode()))
    ids, request = group_api
    group = request('Lan', 'POST', '/groups', 201, json={'name': 'Công ty ABC'})
    path = f"/groups/{group['id']}"
    for name in ('Alice', 'Bob'):
        invite = request('Lan', 'POST', path + '/invitations', json={'user_id': ids[name]})
        request(name, 'POST', f"{path}/admissions/{invite['id']}", json={'accept': True})
    return ids, request, group, path


def publish_document(signing_group, pdf, title, actor='Lan'):
    _, request, group, path = signing_group
    version = request(
        actor, 'POST', f"{path}/folders/{group['root_folder_id']}/documents", 201,
        files={'file': (title, pdf, 'application/pdf')},
    )
    return version, f"{path}/documents/{version['document_id']}/versions/{version['id']}"


def test_group_creation_issues_credential_and_direct_sign_preserves_history(signing_group, pdf, db_session, documents_client):
    ids, request, group, path = signing_group

    # Group certificate & private key exist immediately on group creation
    cred = request('Lan', 'GET', path + '/credential')
    assert cred['group_id'] == group['id'] and cred['group_name'] == 'Công ty ABC'
    assert cred['retired_at'] is None
    pem_res = documents_client.get('/api/v1' + path + '/credential/download',
                                   headers={'Authorization': f"Bearer {__import__('backend.app.auth.jwt', fromlist=['create_access_token']).create_access_token(ids['Lan'], 'USER')}"})
    assert pem_res.status_code == 200 and pem_res.text == cred['certificate_pem']
    request('Eve', 'GET', path + '/credential', 404)

    first, first_path = publish_document(signing_group, pdf, 'first.pdf')
    second, second_path = publish_document(signing_group, pdf, 'second.pdf')

    # Un-granted member cannot sign
    request('Alice', 'POST', first_path + '/sign', 403, json={'confirm': True})

    records = []
    for actor, version, version_path in [('Alice', first, first_path), ('Bob', second, second_path)]:
        grant = request('Lan', 'PUT', f"{path}/members/{ids[actor]}/signing-grant")
        assert request(actor, 'GET', path + '/signing-grant') == grant
        signed = request(actor, 'POST', version_path + '/sign', json={'confirm': True})
        assert signed['actor_id'] == ids[actor]
        assert signed['actor_key_id'] is None
        assert signed['uploader_id'] == ids['Lan']
        assert signed['group_name'] == 'Công ty ABC'
        assert signed['group_key_id'] == cred['id']
        assert signed['certificate_sha256'] == cred['certificate_sha256']
        assert request('Lan', 'GET', version_path)['state'] == 'SIGNED'
        # Duplicate signing rejected with 409
        request(actor, 'POST', version_path + '/sign', 409, json={'confirm': True})

        evidence = db_session.get(GroupSignature, version['id'])
        key = db_session.get(GroupSigningKey, evidence.group_key_id)
        issuer = db_session.get(CertificateAuthority, key.ca_id)
        cert = x509.load_pem_x509_certificate(key.certificate_pem.encode())
        root = x509.load_pem_x509_certificate(issuer.certificate_pem.encode())
        assert key.id == cred['id']
        assert db_session.get(GroupPrivateKey, key.id).wrapped_key
        validate_group_leaf(cert, root, issuer.fingerprint, group['id'], cert.public_key())
        assert cert.subject.rfc4514_string() == 'CN=Công ty ABC'
        with pytest.raises(ValueError, match='subject mismatch'):
            validate_leaf(cert, root, issuer.fingerprint, actor, cert.public_key())
        verify_rsa_pss(cert.public_key(), base64.b64decode(evidence.signature_b64), evidence.canonical_manifest_json.encode())
        manifest = parse_strict_json(evidence.canonical_manifest_json)
        assert manifest['signing_context'] == 'DOCSIGN_GROUP_SIGNATURE_V2'
        assert manifest['grant_id'] == grant['id']
        records.append(signed)

    # Leader also has auto-grant from group creation
    third, third_path = publish_document(signing_group, pdf, 'third.pdf', actor='Alice')
    lan_signed = request('Lan', 'POST', third_path + '/sign', json={'confirm': True})
    assert lan_signed['actor_id'] == ids['Lan'] and lan_signed['uploader_id'] == ids['Alice']
    records.append(lan_signed)

    # Renaming group DB column / revoking Alice's grant leaves signed history intact; deletion is 405
    db_session.get(Group, group['id']).name = 'Tên mới'
    db_session.commit()
    request('Lan', 'DELETE', f"{path}/members/{ids['Alice']}/signing-grant", 204)
    request('Lan', 'DELETE', f"{path}/documents/{first['document_id']}", 405)
    assert request('Alice', 'GET', f"{path}/signatures/{first['id']}") == records[0]
    assert [item['version_id'] for item in request('Lan', 'GET', path + '/signatures')] == [r['version_id'] for r in records[::-1]]
    request('Eve', 'GET', path + '/signatures', 404)
    assert verify_audit_chain(db_session).valid


def test_group_signature_rechecks_grant_and_ca(signing_group, pdf, db_session):
    ids, request, _, path = signing_group
    version, version_path = publish_document(signing_group, pdf, 'contract.pdf')
    grant_path = f"{path}/members/{ids['Alice']}/signing-grant"
    request('Lan', 'PUT', grant_path)
    request('Lan', 'DELETE', grant_path, 204)
    request('Alice', 'POST', version_path + '/sign', 403, json={'confirm': True})
    request('Lan', 'PUT', grant_path)

    issuer = db_session.scalar(select(CertificateAuthority))
    issuer.trust_status = 'COMPROMISED'
    issuer.issuance_enabled = False
    issuer.compromised_at = utc_now()
    db_session.commit()
    request('Alice', 'POST', version_path + '/sign', 409, json={'confirm': True})
    assert db_session.get(GroupSignature, version['id']) is None
    assert db_session.get(DocumentVersion, version['id']).state == VersionState.READY_TO_SIGN


def test_group_signature_serializes_concurrent_signers(signing_group, pdf, db_session, storage):
    ids, request, group, path = signing_group
    version, _ = publish_document(signing_group, pdf, 'race.pdf')
    for actor in ('Alice', 'Bob'):
        request('Lan', 'PUT', f"{path}/members/{ids[actor]}/signing-grant")
    barrier = Barrier(2)

    def sign(actor):
        with TestingSessionLocal() as db:
            barrier.wait(timeout=10)
            try:
                sign_with_group_key(db, storage, group['id'], ids[actor], version['document_id'], version['id'])
            except HTTPException as error:
                return error.status_code
            return 200

    with ThreadPoolExecutor(2) as workers:
        assert sorted(workers.map(sign, ('Alice', 'Bob'))) == [200, 409]
    db_session.expire_all()
    assert db_session.get(DocumentVersion, version['id']).state == VersionState.SIGNED
    assert len(request('Lan', 'GET', path + '/signatures')) == 1
