"""Security, cryptography, and workflow integration tests for Visual Stamp, QR Reservation, and Multi-Party Signing."""
import hashlib
import json
import os
import selectors
import subprocess
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError

import pytest
from sqlalchemy import text

from tests.phase2.conftest import make_pdf
from tests.test_phase5_verification import client_p5, register_and_login_user


class _WebCryptoSession:
    def __init__(self):
        self.process = subprocess.Popen(
            ["node", "tests/helpers/signing_webcrypto.cjs"],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def call(self, action, payload=None):
        self.process.stdin.write(json.dumps({"action": action, "payload": payload}) + "\n")
        self.process.stdin.flush()
        if os.name == "posix":
            with selectors.DefaultSelector() as selector:
                selector.register(self.process.stdout, selectors.EVENT_READ)
                assert selector.select(20), "Node bridge timed out"
            line = self.process.stdout.readline()
        else:
            with ThreadPoolExecutor(max_workers=1) as pool:
                try:
                    line = pool.submit(self.process.stdout.readline).result(timeout=20)
                except FuturesTimeoutError:
                    raise AssertionError("Node bridge timed out") from None
        assert line, "Node bridge terminated"
        return json.loads(line)

    def close(self):
        self.process.stdin.close()
        try:
            self.process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
        self.process.stdout.close()
        self.process.stderr.close()


@pytest.fixture
def webcrypto_pool():
    sessions = []

    def create():
        s = _WebCryptoSession()
        sessions.append(s)
        return s

    yield create
    for s in sessions:
        s.close()


def _register_webcrypto_key(client, auth, session):
    pub = session.call("keygen")
    chal = client.post(
        "/api/v1/keys/challenge",
        json={"algorithm": "RSA-PSS-3072", "fingerprint": pub["fingerprint"], "purpose": "REGISTER_KEY"},
        headers=auth["headers"],
    )
    assert chal.status_code == 201, chal.text
    c_data = chal.json()
    pop = {
        "algorithm": "RSA-PSS-3072",
        "challenge_id": c_data["challenge_id"],
        "challenge_nonce": c_data["challenge_nonce"],
        "fingerprint": pub["fingerprint"],
        "purpose": "REGISTER_KEY",
        "schema_version": 1,
        "user_id": auth["user_id"],
    }
    proof = session.call("pop", pop)["signature"]
    reg = client.post(
        "/api/v1/keys",
        json={
            "public_key_pem": pub["public_key_pem"],
            "algorithm": "RSA-PSS-3072",
            "challenge_id": c_data["challenge_id"],
            "pop_signature_b64": proof,
        },
        headers=auth["headers"],
    )
    assert reg.status_code == 201, reg.text
    return reg.json(), session


def test_visual_stamp_qr_reservation_and_single_sign(client_p5, webcrypto_pool):
    owner = register_and_login_user(client_p5, "stamp_owner@cyber.edu")
    key, signer = _register_webcrypto_key(client_p5, owner, webcrypto_pool())

    pdf = make_pdf()
    up = client_p5.post("/api/v1/documents", files={"file": ("contract.pdf", pdf, "application/pdf")}, headers=owner["headers"])
    assert up.status_code == 201, up.text
    doc_id = up.json()["document_id"]
    v1_id = up.json()["version_id"]
    v1_hash = up.json()["file_sha256"]

    # 1. Create QR reservation -> must return 404 on public share while RESERVED
    res = client_p5.post(
        f"/api/v1/documents/{doc_id}/qr-reservations",
        json={"source_version_id": v1_id, "expires_in_days": 7, "label": "QR Stamp"},
        headers=owner["headers"],
    )
    assert res.status_code == 201, res.text
    res_data = res.json()
    raw_token = res_data["reserved_url"].rsplit("/", 1)[1]
    assert client_p5.get(f"/api/v1/verify/share/{raw_token}").status_code == 404

    # 2. Cannot activate before signing
    act_early = client_p5.post(f"/api/v1/documents/qr-reservations/{res_data['id']}/activate", headers=owner["headers"])
    assert act_early.status_code == 409

    # 3. Reject out-of-bounds stamp
    bad_stamp = client_p5.post(
        f"/api/v1/documents/{doc_id}/visual-stamp",
        json={
            "source_version_id": v1_id,
            "stamps": [{
                "page_number": 1, "x_ratio": 0.8, "y_ratio": 0.8, "width_ratio": 0.3, "height_ratio": 0.1,
                "template": "PROFESSIONAL", "signer_name": "Owner", "include_qr": False,
            }],
            "lock_ready_to_sign": True,
        },
        headers=owner["headers"],
    )
    assert bad_stamp.status_code == 422

    # 4. Finalize valid visual stamp + embedded reserved QR
    stamped = client_p5.post(
        f"/api/v1/documents/{doc_id}/visual-stamp",
        json={
            "source_version_id": v1_id,
            "stamps": [{
                "page_number": 1, "x_ratio": 0.5, "y_ratio": 0.72, "width_ratio": 0.4, "height_ratio": 0.14,
                "template": "PROFESSIONAL", "signer_name": "Nguyễn Khánh Minh", "signer_role": "Người ký",
                "organization": "DocSign", "include_qr": True,
            }],
            "qr_reservation_id": res_data["id"],
            "reserved_qr_url": res_data["reserved_url"],
            "lock_ready_to_sign": True,
        },
        headers=owner["headers"],
    )
    assert stamped.status_code == 201, stamped.text
    v2_data = stamped.json()
    assert v2_data["version_no"] == 2
    assert v2_data["state"] == "READY_TO_SIGN"
    assert v2_data["file_sha256"] != v1_hash

    # Verify downloaded stamped PDF matches exact SHA-256
    dl = client_p5.get(f"/api/v1/documents/{doc_id}/versions/{v2_data['version_id']}/download", headers=owner["headers"])
    assert dl.status_code == 200
    assert hashlib.sha256(dl.content).hexdigest() == v2_data["file_sha256"]

    # 5. Sign stamped version with WebCrypto -> QR auto-activates
    prep = client_p5.post(
        f"/api/v1/documents/{doc_id}/versions/{v2_data['version_id']}/prepare-sign",
        json={"key_id": key["id"]},
        headers=owner["headers"],
    )
    assert prep.status_code == 200, prep.text
    manifest = prep.json()["manifest"]
    sig_b64 = signer.call("sign", manifest)["signature"]
    sub = client_p5.post(
        "/api/v1/signatures",
        json={"version_id": v2_data["version_id"], "key_id": key["id"], "manifest": manifest, "signature_b64": sig_b64},
        headers=owner["headers"],
    )
    assert sub.status_code == 201, sub.text

    # Public QR share now works!
    pub = client_p5.get(f"/api/v1/verify/share/{raw_token}")
    assert pub.status_code == 200, pub.text
    assert pub.json()["results"]["summary_status"] == "VERIFIED"

    # 6. Revoke QR -> public share returns 404 and cannot reactivate
    rev = client_p5.post(f"/api/v1/documents/qr-reservations/{res_data['id']}/revoke", headers=owner["headers"])
    assert rev.status_code == 200
    assert rev.json()["status"] == "REVOKED"
    assert client_p5.get(f"/api/v1/verify/share/{raw_token}").status_code == 404
    assert client_p5.post(f"/api/v1/documents/qr-reservations/{res_data['id']}/activate", headers=owner["headers"]).status_code == 409


def test_sequential_multiparty_workflow_and_idor(client_p5, webcrypto_pool, db_session, storage_p5):
    owner = register_and_login_user(client_p5, "wf_owner@cyber.edu")
    alice = register_and_login_user(client_p5, "wf_alice@cyber.edu")
    bob = register_and_login_user(client_p5, "wf_bob@cyber.edu")
    outsider = register_and_login_user(client_p5, "wf_outsider@cyber.edu")

    k_alice, s_alice = _register_webcrypto_key(client_p5, alice, webcrypto_pool())
    k_bob, s_bob = _register_webcrypto_key(client_p5, bob, webcrypto_pool())

    up = client_p5.post("/api/v1/documents", files={"file": ("multi.pdf", make_pdf(), "application/pdf")}, headers=owner["headers"])
    doc_id, ver_id = up.json()["document_id"], up.json()["version_id"]

    res = client_p5.post(
        f"/api/v1/documents/{doc_id}/qr-reservations",
        json={"source_version_id": ver_id, "expires_in_days": 7},
        headers=owner["headers"],
    ).json()
    raw_token = res["reserved_url"].rsplit("/", 1)[1]

    wf = client_p5.post(
        "/api/v1/workflows",
        json={
            "document_id": doc_id,
            "document_version_id": ver_id,
            "title": "Hop dong 2 ben",
            "signing_mode": "SEQUENTIAL",
            "expires_in_days": 7,
            "require_pki": False,
            "require_tsa": False,
            "qr_reservation_id": res["id"],
            "participants": [
                {"email": "wf_alice@cyber.edu", "role": "Ben A"},
                {"email": "wf_bob@cyber.edu", "role": "Ben B"},
            ],
        },
        headers=owner["headers"],
    )
    assert wf.status_code == 201, wf.text
    wf_id = wf.json()["id"]

    # Outsider IDOR check
    assert client_p5.get(f"/api/v1/workflows/{wf_id}", headers=outsider["headers"]).status_code == 404
    assert client_p5.get(f"/api/v1/documents/{doc_id}/versions/{ver_id}/download", headers=outsider["headers"]).status_code == 404

    # Invited participant Bob CAN preview PDF, CANNOT sign before Alice
    assert client_p5.get(f"/api/v1/documents/{doc_id}/versions/{ver_id}/download", headers=bob["headers"]).status_code == 200
    bob_early = client_p5.post(f"/api/v1/workflows/{wf_id}/prepare-sign", json={"key_id": k_bob["id"]}, headers=bob["headers"])
    assert bob_early.status_code == 409

    # Alice signs step 1
    p1 = client_p5.post(f"/api/v1/workflows/{wf_id}/prepare-sign", json={"key_id": k_alice["id"]}, headers=alice["headers"])
    assert p1.status_code == 200, p1.text
    m1 = p1.json()["manifest"]
    s1 = s_alice.call("sign_v3", m1)["signature"]
    sub1 = client_p5.post(
        f"/api/v1/workflows/{wf_id}/submit-signature",
        json={"key_id": k_alice["id"], "manifest": m1, "signature_b64": s1},
        headers=alice["headers"],
    )
    assert sub1.status_code == 200, sub1.text
    assert sub1.json()["status"] == "PARTIALLY_SIGNED"

    # Risk 3: Partial signature must NOT complete workflow or activate reserved QR early
    assert client_p5.get(f"/api/v1/verify/share/{raw_token}").status_code == 404

    # Risk 2: Bob cannot submit Alice's signature/manifest/key on Alice's or Bob's behalf
    assert client_p5.post(
        f"/api/v1/workflows/{wf_id}/submit-signature",
        json={"key_id": k_alice["id"], "manifest": m1, "signature_b64": s1},
        headers=bob["headers"],
    ).status_code in (403, 409, 422)

    # Replay Alice nonce rejected
    assert client_p5.post(
        f"/api/v1/workflows/{wf_id}/submit-signature",
        json={"key_id": k_alice["id"], "manifest": m1, "signature_b64": s1},
        headers=alice["headers"],
    ).status_code == 409

    # Bob signs step 2 -> COMPLETED & QR activated (exact same document_sha256, different key)
    p2 = client_p5.post(f"/api/v1/workflows/{wf_id}/prepare-sign", json={"key_id": k_bob["id"]}, headers=bob["headers"])
    assert p2.status_code == 200, p2.text
    m2 = p2.json()["manifest"]
    assert m1["document_sha256"] == m2["document_sha256"]
    assert k_alice["fingerprint"] != k_bob["fingerprint"]
    s2 = s_bob.call("sign_v3", m2)["signature"]
    sub2 = client_p5.post(
        f"/api/v1/workflows/{wf_id}/submit-signature",
        json={"key_id": k_bob["id"], "manifest": m2, "signature_b64": s2},
        headers=bob["headers"],
    )
    assert sub2.status_code == 200, sub2.text
    assert sub2.json()["status"] == "COMPLETED"

    # Multi-signature verification & export
    ver = client_p5.get(f"/api/v1/workflows/{wf_id}/verify", headers=owner["headers"])
    assert ver.status_code == 200
    assert ver.json()["overall_status"] == "ALL_VALID"
    assert ver.json()["signed_count"] == 2

    pkg = client_p5.get(f"/api/v1/workflows/{wf_id}/package", headers=owner["headers"])
    assert pkg.status_code == 200
    assert pkg.json()["package_version"] == 3
    assert len(pkg.json()["attestations"]) == 2

    # QR is active & public verify works
    assert client_p5.get(f"/api/v1/verify/share/{raw_token}").status_code == 200

    # SQLite immutability trigger forbids deleting/mutating attestations
    with pytest.raises(Exception):
        db_session.execute(text("DELETE FROM signature_attestations"))
    db_session.rollback()


def test_parallel_signing_and_decline_preserves_existing_signatures(client_p5, webcrypto_pool):
    owner = register_and_login_user(client_p5, "par_owner@cyber.edu")
    alice = register_and_login_user(client_p5, "par_alice@cyber.edu")
    bob = register_and_login_user(client_p5, "par_bob@cyber.edu")

    k_alice, s_alice = _register_webcrypto_key(client_p5, alice, webcrypto_pool())
    k_bob, _ = _register_webcrypto_key(client_p5, bob, webcrypto_pool())

    up = client_p5.post("/api/v1/documents", files={"file": ("parallel.pdf", make_pdf(), "application/pdf")}, headers=owner["headers"])
    doc_id, ver_id = up.json()["document_id"], up.json()["version_id"]

    wf = client_p5.post(
        "/api/v1/workflows",
        json={
            "document_id": doc_id,
            "document_version_id": ver_id,
            "title": "Song song",
            "signing_mode": "PARALLEL",
            "expires_in_days": 7,
            "participants": [
                {"email": "par_alice@cyber.edu", "role": "Signer 1"},
                {"email": "par_bob@cyber.edu", "role": "Signer 2"},
            ],
        },
        headers=owner["headers"],
    ).json()
    wf_id = wf["id"]

    # Bob (step 2) can prepare-sign immediately in PARALLEL mode
    p_bob = client_p5.post(f"/api/v1/workflows/{wf_id}/prepare-sign", json={"key_id": k_bob["id"]}, headers=bob["headers"])
    assert p_bob.status_code == 200

    # Alice signs
    p_alice = client_p5.post(f"/api/v1/workflows/{wf_id}/prepare-sign", json={"key_id": k_alice["id"]}, headers=alice["headers"])
    m_a = p_alice.json()["manifest"]
    s_a = s_alice.call("sign_v3", m_a)["signature"]
    assert client_p5.post(
        f"/api/v1/workflows/{wf_id}/submit-signature",
        json={"key_id": k_alice["id"], "manifest": m_a, "signature_b64": s_a},
        headers=alice["headers"],
    ).status_code == 200

    # Bob declines -> workflow becomes DECLINED, Alice's attestation remains valid
    dec = client_p5.post(f"/api/v1/workflows/{wf_id}/decline", json={"reason": "Sai dieu khoan"}, headers=bob["headers"])
    assert dec.status_code == 200
    assert dec.json()["status"] == "DECLINED"

    ver = client_p5.get(f"/api/v1/workflows/{wf_id}/verify", headers=owner["headers"]).json()
    assert ver["signed_count"] == 1
    assert ver["signers"][0]["cryptographic_validity"] == "VALID"


def test_offline_v3_package_verification_and_tamper_detection(client_p5, webcrypto_pool):
    owner = register_and_login_user(client_p5, "off_owner@cyber.edu")
    alice = register_and_login_user(client_p5, "off_alice@cyber.edu")
    bob = register_and_login_user(client_p5, "off_bob@cyber.edu")
    k_a, s_a = _register_webcrypto_key(client_p5, alice, webcrypto_pool())
    k_b, s_b = _register_webcrypto_key(client_p5, bob, webcrypto_pool())

    pdf = make_pdf()
    up = client_p5.post("/api/v1/documents", files={"file": ("offline.pdf", pdf, "application/pdf")}, headers=owner["headers"]).json()
    wf = client_p5.post(
        "/api/v1/workflows",
        json={
            "document_id": up["document_id"], "document_version_id": up["version_id"],
            "title": "Offline V3 Verify", "signing_mode": "PARALLEL", "expires_in_days": 7,
            "participants": [{"email": "off_alice@cyber.edu", "role": "A"}, {"email": "off_bob@cyber.edu", "role": "B"}],
        },
        headers=owner["headers"],
    ).json()

    for user, key, signer in [(alice, k_a, s_a), (bob, k_b, s_b)]:
        m = client_p5.post(f"/api/v1/workflows/{wf['id']}/prepare-sign", json={"key_id": key["id"]}, headers=user["headers"]).json()["manifest"]
        sig = signer.call("sign_v3", m)["signature"]
        assert client_p5.post(f"/api/v1/workflows/{wf['id']}/submit-signature", json={"key_id": key["id"], "manifest": m, "signature_b64": sig}, headers=user["headers"]).status_code == 200

    pkg = client_p5.get(f"/api/v1/workflows/{wf['id']}/package", headers=owner["headers"]).json()
    # Independent DB-free verification (no auth headers, no DB access inside verify_workflow_package_offline)
    off_res = client_p5.post(
        "/api/v1/workflows/verify-package",
        files={"file": ("offline.pdf", pdf, "application/pdf")},
        data={"package_json": json.dumps(pkg)},
    )
    assert off_res.status_code == 200, off_res.text
    assert off_res.json()["overall_status"] == "ALL_VALID"
    assert off_res.json()["verified_count"] == 2

    # Tamper 1 byte in PDF -> INTEGRITY_COMPROMISED
    tampered_pdf = pdf[:-1] + bytes([pdf[-1] ^ 1])
    bad_res = client_p5.post(
        "/api/v1/workflows/verify-package",
        files={"file": ("offline.pdf", tampered_pdf, "application/pdf")},
        data={"package_json": json.dumps(pkg)},
    )
    assert bad_res.status_code == 200
    assert bad_res.json()["overall_status"] == "INTEGRITY_COMPROMISED"


def test_qr_activation_failure_preserves_completed_signature_and_recovers(client_p5, webcrypto_pool, monkeypatch):
    from backend.app.services import workflow_service
    owner = register_and_login_user(client_p5, "rec_owner@cyber.edu")
    alice = register_and_login_user(client_p5, "rec_alice@cyber.edu")
    bob = register_and_login_user(client_p5, "rec_bob@cyber.edu")
    k_a, s_a = _register_webcrypto_key(client_p5, alice, webcrypto_pool())
    k_b, s_b = _register_webcrypto_key(client_p5, bob, webcrypto_pool())

    up = client_p5.post("/api/v1/documents", files={"file": ("rec.pdf", make_pdf(), "application/pdf")}, headers=owner["headers"]).json()
    res = client_p5.post(f"/api/v1/documents/{up['document_id']}/qr-reservations", json={"source_version_id": up["version_id"], "expires_in_days": 7}, headers=owner["headers"]).json()
    raw_token = res["reserved_url"].rsplit("/", 1)[1]
    wf = client_p5.post(
        "/api/v1/workflows",
        json={
            "document_id": up["document_id"], "document_version_id": up["version_id"],
            "title": "Recovery", "signing_mode": "SEQUENTIAL", "expires_in_days": 7, "qr_reservation_id": res["id"],
            "participants": [{"email": "rec_alice@cyber.edu", "role": "A"}, {"email": "rec_bob@cyber.edu", "role": "B"}],
        },
        headers=owner["headers"],
    ).json()

    m1 = client_p5.post(f"/api/v1/workflows/{wf['id']}/prepare-sign", json={"key_id": k_a["id"]}, headers=alice["headers"]).json()["manifest"]
    sig1 = s_a.call("sign_v3", m1)["signature"]
    assert client_p5.post(f"/api/v1/workflows/{wf['id']}/submit-signature", json={"key_id": k_a["id"], "manifest": m1, "signature_b64": sig1}, headers=alice["headers"]).status_code == 200

    # Inject simulated failure during post-commit QR activation
    def fail_activate(*args, **kwargs):
        raise RuntimeError("Simulated QR outage")
    monkeypatch.setattr(workflow_service, "activate_reservation", fail_activate)

    m2 = client_p5.post(f"/api/v1/workflows/{wf['id']}/prepare-sign", json={"key_id": k_b["id"]}, headers=bob["headers"]).json()["manifest"]
    sig2 = s_b.call("sign_v3", m2)["signature"]
    sub2 = client_p5.post(f"/api/v1/workflows/{wf['id']}/submit-signature", json={"key_id": k_b["id"], "manifest": m2, "signature_b64": sig2}, headers=bob["headers"])
    assert sub2.status_code == 200
    assert sub2.json()["status"] == "COMPLETED"
    assert client_p5.get(f"/api/v1/verify/share/{raw_token}").status_code == 404

    # Owner retries explicit QR activation -> recovers cleanly
    act = client_p5.post(f"/api/v1/documents/qr-reservations/{res['id']}/activate", headers=owner["headers"])
    assert act.status_code == 200
    assert act.json()["status"] == "ACTIVATED"
    assert client_p5.get(f"/api/v1/verify/share/{raw_token}").status_code == 200


def test_concurrent_parallel_signing_sessions_and_audit_chain(client_p5, webcrypto_pool, db_session, storage_p5):
    from concurrent.futures import ThreadPoolExecutor
    from tests.conftest import TestingSessionLocal
    from backend.app.schemas.workflow import WorkflowSubmitSignatureRequest
    from backend.app.services import workflow_service
    from backend.app.services.audit_service import verify_audit_chain

    owner = register_and_login_user(client_p5, "race_owner@cyber.edu")
    alice = register_and_login_user(client_p5, "race_alice@cyber.edu")
    bob = register_and_login_user(client_p5, "race_bob@cyber.edu")
    k_a, s_a = _register_webcrypto_key(client_p5, alice, webcrypto_pool())
    k_b, s_b = _register_webcrypto_key(client_p5, bob, webcrypto_pool())

    up = client_p5.post("/api/v1/documents", files={"file": ("race.pdf", make_pdf(), "application/pdf")}, headers=owner["headers"]).json()
    wf = client_p5.post(
        "/api/v1/workflows",
        json={
            "document_id": up["document_id"], "document_version_id": up["version_id"],
            "title": "Race Parallel", "signing_mode": "PARALLEL", "expires_in_days": 7,
            "participants": [{"email": "race_alice@cyber.edu", "role": "A"}, {"email": "race_bob@cyber.edu", "role": "B"}],
        },
        headers=owner["headers"],
    ).json()

    m1 = client_p5.post(f"/api/v1/workflows/{wf['id']}/prepare-sign", json={"key_id": k_a["id"]}, headers=alice["headers"]).json()["manifest"]
    sig1 = s_a.call("sign_v3", m1)["signature"]
    m2 = client_p5.post(f"/api/v1/workflows/{wf['id']}/prepare-sign", json={"key_id": k_b["id"]}, headers=bob["headers"]).json()["manifest"]
    sig2 = s_b.call("sign_v3", m2)["signature"]

    def submit_in_own_session(user_id, key_id, manifest, sig):
        s = TestingSessionLocal()
        try:
            req = WorkflowSubmitSignatureRequest(key_id=key_id, manifest=manifest, signature_b64=sig)
            return workflow_service.submit_workflow_signature(s, user_id, wf["id"], req, storage_p5)
        finally:
            s.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(submit_in_own_session, alice["user_id"], k_a["id"], m1, sig1)
        f2 = pool.submit(submit_in_own_session, bob["user_id"], k_b["id"], m2, sig2)
        f1.result()
        f2.result()

    detail = client_p5.get(f"/api/v1/workflows/{wf['id']}", headers=owner["headers"]).json()
    assert detail["status"] == "COMPLETED"
    assert all(p["status"] == "SIGNED" for p in detail["participants"])
    chain = verify_audit_chain(db_session)
    assert chain.valid is True


def test_multipage_rotated_unicode_pdf_stamp_rendering():
    import io
    from pypdf import PdfReader, PdfWriter
    from backend.app.schemas.visual_stamp import StampPlacement
    from backend.app.services.pdf_stamp_service import render_stamped_pdf_bytes

    writer = PdfWriter()
    p1 = writer.add_blank_page(width=595, height=842)
    p2 = writer.add_blank_page(width=595, height=842)
    p2.rotate(90)
    p3 = writer.add_blank_page(width=595, height=842)
    p3.rotate(180)
    buf = io.BytesIO()
    writer.write(buf)
    src = buf.getvalue()

    stamps = [
        StampPlacement(page_number=1, x_ratio=0.5, y_ratio=0.75, width_ratio=0.4, height_ratio=0.12, template="PROFESSIONAL", signer_name="Nguyễn Khánh Minh", signer_role="Giám đốc", include_qr=True),
        StampPlacement(page_number=2, x_ratio=0.1, y_ratio=0.1, width_ratio=0.4, height_ratio=0.15, template="CERTIFICATE", signer_name="Trần Thị Bích", signer_role="Phê duyệt", certificate_serial="AB12CD34"),
        StampPlacement(page_number=3, x_ratio=0.3, y_ratio=0.4, width_ratio=0.35, height_ratio=0.12, template="QR_VERIFICATION", signer_name="DocSign", include_qr=True),
    ]
    rendered = render_stamped_pdf_bytes(src, stamps, qr_url="http://localhost:5173/verify/share/" + ("A" * 43))
    out_reader = PdfReader(io.BytesIO(rendered))
    assert len(out_reader.pages) == 3
    assert out_reader.pages[1].rotation == 90
    assert out_reader.pages[2].rotation == 180
    assert hashlib.sha256(rendered).hexdigest() != hashlib.sha256(src).hexdigest()


def test_v3_policy_tampering_drops_charlie_and_identity_classification(client_p5, webcrypto_pool):
    owner = register_and_login_user(client_p5, "pol_owner@cyber.edu")
    alice = register_and_login_user(client_p5, "pol_alice@cyber.edu")
    bob = register_and_login_user(client_p5, "pol_bob@cyber.edu")
    charlie = register_and_login_user(client_p5, "pol_charlie@cyber.edu")
    k_a, s_a = _register_webcrypto_key(client_p5, alice, webcrypto_pool())
    k_b, s_b = _register_webcrypto_key(client_p5, bob, webcrypto_pool())
    k_c, s_c = _register_webcrypto_key(client_p5, charlie, webcrypto_pool())

    pdf = make_pdf()
    up = client_p5.post("/api/v1/documents", files={"file": ("policy.pdf", pdf, "application/pdf")}, headers=owner["headers"]).json()
    wf = client_p5.post(
        "/api/v1/workflows",
        json={
            "document_id": up["document_id"], "document_version_id": up["version_id"],
            "title": "3-Party Contract", "signing_mode": "PARALLEL", "expires_in_days": 7,
            "participants": [
                {"email": "pol_alice@cyber.edu", "role": "A"},
                {"email": "pol_bob@cyber.edu", "role": "B"},
                {"email": "pol_charlie@cyber.edu", "role": "C"},
            ],
        },
        headers=owner["headers"],
    ).json()

    for user, key, signer in [(alice, k_a, s_a), (bob, k_b, s_b), (charlie, k_c, s_c)]:
        m = client_p5.post(f"/api/v1/workflows/{wf['id']}/prepare-sign", json={"key_id": key["id"]}, headers=user["headers"]).json()["manifest"]
        sig = signer.call("sign_v3", m)["signature"]
        assert client_p5.post(f"/api/v1/workflows/{wf['id']}/submit-signature", json={"key_id": key["id"], "manifest": m, "signature_b64": sig}, headers=user["headers"]).status_code == 200

    pkg = client_p5.get(f"/api/v1/workflows/{wf['id']}/package", headers=owner["headers"]).json()

    # Valid 3/3 package without CA cert -> ALL_VALID mathematically, but identity_verified_by_ca is False!
    ok_res = client_p5.post(
        "/api/v1/workflows/verify-package",
        files={"file": ("policy.pdf", pdf, "application/pdf")},
        data={"package_json": json.dumps(pkg)},
    ).json()
    assert ok_res["overall_status"] == "ALL_VALID"
    assert ok_res["identity_verified_by_ca"] is False
    assert ok_res["signers"][0]["certificate_trust"] == "SELF_DECLARED_KEY_UNVERIFIED_IDENTITY"

    # Attack A: Attacker removes Charlie from BOTH required_signers AND attestations
    import copy
    tampered_policy_pkg = copy.deepcopy(pkg)
    tampered_policy_pkg["workflow_policy"]["required_signers"] = tampered_policy_pkg["workflow_policy"]["required_signers"][:2]
    tampered_policy_pkg["attestations"] = tampered_policy_pkg["attestations"][:2]
    res_a = client_p5.post(
        "/api/v1/workflows/verify-package",
        files={"file": ("policy.pdf", pdf, "application/pdf")},
        data={"package_json": json.dumps(tampered_policy_pkg)},
    ).json()
    assert res_a["overall_status"] == "POLICY_TAMPERED"

    # Attack B: Attacker keeps policy intact (3 required) but deletes Charlie's attestation
    incomplete_pkg = copy.deepcopy(pkg)
    incomplete_pkg["attestations"] = incomplete_pkg["attestations"][:2]
    res_b = client_p5.post(
        "/api/v1/workflows/verify-package",
        files={"file": ("policy.pdf", pdf, "application/pdf")},
        data={"package_json": json.dumps(incomplete_pkg)},
    ).json()
    assert res_b["overall_status"] == "WORKFLOW_INCOMPLETE"


def test_multiprocess_parallel_signing_real_os_processes(client_p5, webcrypto_pool, db_session, storage_p5):
    import os, subprocess, sys
    from tests.conftest import TEST_DB_PATH
    from backend.app.services.audit_service import verify_audit_chain

    owner = register_and_login_user(client_p5, "mp_owner@cyber.edu")
    alice = register_and_login_user(client_p5, "mp_alice@cyber.edu")
    bob = register_and_login_user(client_p5, "mp_bob@cyber.edu")
    k_a, s_a = _register_webcrypto_key(client_p5, alice, webcrypto_pool())
    k_b, s_b = _register_webcrypto_key(client_p5, bob, webcrypto_pool())

    up = client_p5.post("/api/v1/documents", files={"file": ("mp_proc.pdf", make_pdf(), "application/pdf")}, headers=owner["headers"]).json()
    wf = client_p5.post(
        "/api/v1/workflows",
        json={
            "document_id": up["document_id"], "document_version_id": up["version_id"],
            "title": "Multiprocess Race", "signing_mode": "PARALLEL", "expires_in_days": 7,
            "participants": [{"email": "mp_alice@cyber.edu", "role": "A"}, {"email": "mp_bob@cyber.edu", "role": "B"}],
        },
        headers=owner["headers"],
    ).json()

    m1 = client_p5.post(f"/api/v1/workflows/{wf['id']}/prepare-sign", json={"key_id": k_a["id"]}, headers=alice["headers"]).json()["manifest"]
    sig1 = s_a.call("sign_v3", m1)["signature"]
    m2 = client_p5.post(f"/api/v1/workflows/{wf['id']}/prepare-sign", json={"key_id": k_b["id"]}, headers=bob["headers"]).json()["manifest"]
    sig2 = s_b.call("sign_v3", m2)["signature"]

    worker_code = (
        "import json, sys\n"
        "from backend.app.core.database import SessionLocal\n"
        "from backend.app.schemas.workflow import WorkflowSubmitSignatureRequest\n"
        "from backend.app.services import workflow_service\n"
        "from backend.app.storage.local import LocalStorageService\n"
        "payload = json.loads(sys.stdin.read())\n"
        "db = SessionLocal()\n"
        "try:\n"
        "    req = WorkflowSubmitSignatureRequest(key_id=payload['key_id'], manifest=payload['manifest'], signature_b64=payload['sig'])\n"
        "    res = workflow_service.submit_workflow_signature(db, payload['user_id'], payload['wf_id'], req, LocalStorageService(payload['storage_root']))\n"
        "    print(res.status)\n"
        "finally:\n"
        "    db.close()\n"
    )
    env = {
        **os.environ,
        "DATABASE_URL": f"sqlite:///{TEST_DB_PATH}",
        "PKI_ENABLED": "false",
        "TSA_ENABLED": "false",
    }
    p1 = subprocess.Popen([sys.executable, "-c", worker_code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    p2 = subprocess.Popen([sys.executable, "-c", worker_code], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)

    p1.stdin.write(json.dumps({"user_id": alice["user_id"], "key_id": k_a["id"], "manifest": m1, "sig": sig1, "wf_id": wf["id"], "storage_root": str(storage_p5.root)}))
    p1.stdin.close()
    p2.stdin.write(json.dumps({"user_id": bob["user_id"], "key_id": k_b["id"], "manifest": m2, "sig": sig2, "wf_id": wf["id"], "storage_root": str(storage_p5.root)}))
    p2.stdin.close()

    out1, err1 = p1.communicate(timeout=20)
    out2, err2 = p2.communicate(timeout=20)
    assert p1.returncode == 0, err1
    assert p2.returncode == 0, err2

    detail = client_p5.get(f"/api/v1/workflows/{wf['id']}", headers=owner["headers"]).json()
    assert detail["status"] == "COMPLETED"
    assert all(p["status"] == "SIGNED" for p in detail["participants"])
    assert verify_audit_chain(db_session).valid is True
