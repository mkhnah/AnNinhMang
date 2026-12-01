import base64
import copy
import json
from uuid import uuid4

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from sqlalchemy import select

from backend.app.auth.jwt import create_access_token
from backend.app.crypto.certificates import issue_leaf, load_ca
from backend.app.models.certificate import CertificateAuthority
from backend.app.models.user import utc_now
from backend.app.services.audit_service import verify_audit_chain
from tests.phase2.conftest import make_pdf
from tests.phase2.test_group_signatures import publish_document, signing_group
from tests.phase2.test_groups import group_api
from tests.test_phase5_verification import create_and_sign_document, register_and_login_user, register_user_key
from tests.test_pki import ca_files, pki


def _make_other_pdf() -> bytes:
    return make_pdf(target_size=1200)


def test_group_v2_package_export_verification_and_pki_endpoints(signing_group, pdf, db_session, documents_client):
    ids, request, group, path = signing_group

    # Alice uploads directly (READY_TO_SIGN without personal key); unsigned version has no package yet
    version, ver_path = publish_document(signing_group, pdf, 'proposal.pdf', actor='Alice')
    request('Eve', 'GET', ver_path + '/signature-package', 404)
    request('Eve', 'GET', ver_path + '/verify', 404)
    request('Bob', 'GET', ver_path + '/signature-package', 409)

    # Lan grants Bob signing permission, Bob signs directly with group certificate
    request('Lan', 'PUT', f"{path}/members/{ids['Bob']}/signing-grant")
    signed_summary = request('Bob', 'POST', ver_path + '/sign', json={'confirm': True})
    assert signed_summary['uploader_name'] == 'Alice'
    assert signed_summary['actor_name'] == 'Bob'
    assert signed_summary['group_name'] == 'Công ty ABC'

    # Export DETACHED_GROUP_JCS_V2 package and ensure no private key leaked
    full_pkg = request('Alice', 'GET', ver_path + '/signature-package')
    serialized = json.dumps(full_pkg)
    assert 'PRIVATE KEY' not in serialized
    assert 'wrapped_key' not in serialized
    assert 'GROUP_SIGNING_KEY_SECRET' not in serialized
    assert full_pkg['package_version'] == 2
    assert full_pkg['signature_format'] == 'DETACHED_GROUP_JCS_V2'
    assert full_pkg['group_signature']['manifest']['actor_id'] == ids['Bob']
    assert full_pkg['group_signature']['manifest']['uploader_id'] == ids['Alice']

    # Cross-system certificate endpoints (/certificates/groups, /admin/pki/group-certificates, /admin/dashboard/stats)
    alice_group_certs = request('Alice', 'GET', '/certificates/groups')
    assert len(alice_group_certs) == 1 and alice_group_certs[0]['group_id'] == group['id']
    request('Alice', 'GET', '/admin/pki/group-certificates', 403)
    admin_group_certs = request('Eve', 'GET', '/admin/pki/group-certificates')
    assert len(admin_group_certs) == 1 and admin_group_certs[0]['group_name'] == 'Công ty ABC'
    dash = request('Eve', 'GET', '/dashboard/stats')
    assert dash['pki_counts']['certificates'] >= 1
    assert dash['pki_counts']['group_certificates'] >= 1
    assert dash['active_keys'] >= 1

    # Internal verification + report generation
    internal = request('Alice', 'GET', ver_path + '/verify')
    assert internal['summary_status'] == 'VERIFIED'
    assert internal['signature_format'] == 'DETACHED_GROUP_JCS_V2'
    assert internal['results']['cryptographic_validity'] == 'VALID'
    assert internal['results']['document_integrity'] == 'UNCHANGED'
    assert internal['results']['certificate_chain'] == 'VALID'
    assert internal['results']['certificate_revocation'] == 'ACTIVE'
    assert internal['results']['identity_assurance'] == 'GROUP_CREDENTIAL'
    gv = internal['group_verification']
    assert gv['signing_status'] == 'SIGNED'
    assert gv['group_name'] == 'Công ty ABC'
    assert gv['uploader_name'] == 'Alice'
    assert gv['actor_name'] == 'Bob'
    assert gv['grant_status'] == 'ACTIVE'
    assert gv['group_signature_status'] == 'VALID'

    report = request('Alice', 'POST', '/verify/report', json={'receipt_id': internal['verification_receipt']})
    assert report['verification_result']['summary_status'] == 'VERIFIED'

    # Independent verification + PKI verify endpoints
    indep = request(
        None, 'POST', '/verify/upload',
        files={'file': ('proposal.pdf', pdf, 'application/pdf')},
        data={'package_json': json.dumps(full_pkg)},
    )
    assert indep['summary_status'] == 'VERIFIED'
    assert indep['signature_format'] == 'DETACHED_GROUP_JCS_V2'
    assert indep['group_verification']['actor_name'] == 'Bob'
    assert indep['group_verification']['uploader_name'] == 'Alice'

    cert_check = request(None, 'POST', '/verify/certificate', json={'certificate_pem': full_pkg['group_signature']['certificate_pem']})
    assert cert_check['verified'] is True
    assert cert_check['group_id'] == group['id']
    assert cert_check['group_name'] == 'Công ty ABC'
    assert cert_check['identity_assurance'] == 'GROUP_CREDENTIAL'

    sig_check = request(None, 'POST', '/verify/signature', json={
        'certificate_pem': full_pkg['group_signature']['certificate_pem'],
        'signature_package': json.dumps(full_pkg),
    })
    assert sig_check['verified'] is True
    assert sig_check['cryptographic_validity'] == 'VALID'
    assert verify_audit_chain(db_session).valid


def test_group_v2_verification_detects_tampering_and_certificate_swapping(signing_group, pdf, db_session):
    ids, request, group, path = signing_group
    request('Lan', 'PUT', f"{path}/members/{ids['Bob']}/signing-grant")
    _, ver_path = publish_document(signing_group, pdf, 'contract.pdf')
    request('Bob', 'POST', ver_path + '/sign', json={'confirm': True})
    pkg = request('Lan', 'GET', ver_path + '/signature-package')

    # 1. Modified PDF -> TAMPERED / INTEGRITY_COMPROMISED
    tampered_pdf = request(
        None, 'POST', '/verify/upload',
        files={'file': ('contract.pdf', _make_other_pdf(), 'application/pdf')},
        data={'package_json': json.dumps(pkg)},
    )
    assert tampered_pdf['results']['document_integrity'] == 'TAMPERED'
    assert tampered_pdf['summary_status'] == 'INTEGRITY_COMPROMISED'

    # 2. Modified manifest -> SIGNATURE_INVALID
    bad_manifest = copy.deepcopy(pkg)
    bad_manifest['group_signature']['manifest']['group_name'] = 'Fake Corp'
    res_bad_manifest = request(
        None, 'POST', '/verify/upload',
        files={'file': ('contract.pdf', pdf, 'application/pdf')},
        data={'package_json': json.dumps(bad_manifest)},
    )
    assert res_bad_manifest['results']['cryptographic_validity'] == 'INVALID'
    assert res_bad_manifest['summary_status'] == 'SIGNATURE_INVALID'

    # 3. Swapped certificate with another group's valid CA-issued certificate
    group2 = request('Lan', 'POST', '/groups', 201, json={'name': 'Group Two'})
    path2 = f"/groups/{group2['id']}"
    ver2, ver2_path = publish_document((ids, request, group2, path2), pdf, 'g2.pdf')
    request('Lan', 'POST', ver2_path + '/sign', json={'confirm': True})
    pkg2 = request('Lan', 'GET', ver2_path + '/signature-package')

    swapped_group_cert = copy.deepcopy(pkg)
    swapped_group_cert['group_signature']['certificate_pem'] = pkg2['group_signature']['certificate_pem']
    res_swapped_cert = request(
        None, 'POST', '/verify/upload',
        files={'file': ('contract.pdf', pdf, 'application/pdf')},
        data={'package_json': json.dumps(swapped_group_cert)},
    )
    assert res_swapped_cert['summary_status'] != 'VERIFIED'
    assert res_swapped_cert['results']['identity_binding'] == 'MISMATCH'
    assert res_swapped_cert['results']['certificate_binding'] == 'MISMATCH'

    # Override via certificate_file on /verify/upload with wrong group cert -> rejected / not verified
    override_res = request(
        None, 'POST', '/verify/upload',
        files={
            'file': ('contract.pdf', pdf, 'application/pdf'),
            'certificate_file': ('g2.pem', pkg2['group_signature']['certificate_pem'].encode(), 'application/x-pem-file'),
        },
        data={'package_json': json.dumps(pkg)},
    )
    assert override_res['summary_status'] != 'VERIFIED'
    assert override_res['results']['identity_binding'] == 'MISMATCH'

    # 4. Swapped certificate with personal CA-issued certificate -> certificate_chain INVALID
    lan_priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    personal_cert_pem = issue_leaf(load_ca(), ids['Lan'], lan_priv.public_key()).public_bytes(
        serialization.Encoding.PEM,
    ).decode()
    swapped_personal = copy.deepcopy(pkg)
    swapped_personal['group_signature']['certificate_pem'] = personal_cert_pem
    res_personal_swap = request(
        None, 'POST', '/verify/upload',
        files={'file': ('contract.pdf', pdf, 'application/pdf')},
        data={'package_json': json.dumps(swapped_personal)},
    )
    assert res_personal_swap['summary_status'] != 'VERIFIED'
    assert res_personal_swap['results']['certificate_chain'] == 'INVALID'

    # 5. Malformed signed_at -> rejected with 422
    bad_signed_at = copy.deepcopy(pkg)
    bad_signed_at['group_signature']['manifest']['signed_at'] = 'not-a-timestamp'
    request(
        None, 'POST', '/verify/upload', 422,
        files={'file': ('contract.pdf', pdf, 'application/pdf')},
        data={'package_json': json.dumps(bad_signed_at)},
    )


def test_group_revocation_states_and_personal_compatibility(signing_group, pdf, db_session, documents_client):
    ids, request, group, path = signing_group
    request('Lan', 'PUT', f"{path}/members/{ids['Bob']}/signing-grant")
    version, ver_path = publish_document(signing_group, pdf, 'archive.pdf')
    request('Bob', 'POST', ver_path + '/sign', json={'confirm': True})
    pkg = request('Alice', 'GET', ver_path + '/signature-package')

    alice_internal = request('Alice', 'GET', ver_path + '/verify')

    # Revoke Bob's grant & remove Alice; document itself cannot be deleted (405)
    request('Lan', 'DELETE', f"{path}/members/{ids['Bob']}/signing-grant", 204)
    request('Lan', 'DELETE', f"{path}/documents/{version['document_id']}", 405)
    request('Lan', 'DELETE', f"{path}/members/{ids['Alice']}", 204)

    # Removed Alice loses access to group verification, export, download, and her receipt
    request('Alice', 'GET', f"{path}/signatures/{version['id']}/verify", 404)
    request('Alice', 'GET', f"{path}/signatures/{version['id']}/signature-package", 404)
    request('Alice', 'GET', f"{path}/signatures/{version['id']}/download", 404)
    request('Alice', 'POST', '/verify/report', 404, json={'receipt_id': alice_internal['verification_receipt']})

    # Leader still verifies history; historical grant shows REVOKED with warning
    assert request('Lan', 'GET', f"{path}/signatures/{version['id']}/download") == pdf
    hist_verify = request('Lan', 'GET', f"{path}/signatures/{version['id']}/verify")
    assert hist_verify['summary_status'] == 'VERIFIED'
    assert hist_verify['group_verification']['grant_status'] == 'REVOKED'
    assert 'SIGNING_GRANT_REVOKED_LATER' in hist_verify['warning_codes']
    hist_report = request('Lan', 'POST', '/verify/report', json={'receipt_id': hist_verify['verification_receipt']})
    assert hist_report['verification_result']['summary_status'] == 'VERIFIED'

    # Personal signing & verification compatibility (v1/v2 personal packages still verify)
    auth = register_and_login_user(documents_client, 'personal-compat@cyber.edu')
    priv_p, _, pem_p, fp_p = _gen_rsa()
    key_p = register_user_key(documents_client, auth, priv_p, pem_p, fp_p)
    doc_p, ver_p, pdf_p, _, _ = create_and_sign_document(documents_client, auth, key_p, priv_p)
    pkg_p = documents_client.get(f'/api/v1/documents/{doc_p}/versions/{ver_p}/signature-package', headers=auth['headers']).json()
    ver_p_res = documents_client.post('/api/v1/verify/upload', files={'file': ('p.pdf', pdf_p, 'application/pdf')},
                                      data={'package_json': json.dumps(pkg_p)})
    assert ver_p_res.status_code == 200 and ver_p_res.json()['summary_status'] == 'VERIFIED'
    assert ver_p_res.json()['group_verification'] is None

    # Compromising CA makes group verification reflect REVOKED
    issuer = db_session.scalar(select(CertificateAuthority))
    issuer.trust_status = 'COMPROMISED'
    issuer.issuance_enabled = False
    issuer.compromised_at = utc_now()
    db_session.commit()

    compromised = request(
        None, 'POST', '/verify/upload',
        files={'file': ('archive.pdf', pdf, 'application/pdf')},
        data={'package_json': json.dumps(pkg)},
    )
    assert compromised['results']['certificate_revocation'] == 'REVOKED'
    assert compromised['summary_status'] == 'REVOKED_KEY'


def _gen_rsa():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    pub = priv.public_key()
    pem = pub.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
    import hashlib
    fp = hashlib.sha256(pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()
    return priv, pub, pem, fp
