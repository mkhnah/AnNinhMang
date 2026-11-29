from datetime import datetime, timedelta, timezone
import uuid

from backend.app.models.certificate import Certificate, CertificateAuthority
from backend.app.models.document import Document, DocumentVersion, VersionState, Visibility
from backend.app.models.enums import KeyStatus, UserRole, UserStatus
from backend.app.models.key import PublicKey
from backend.app.models.signature import Signature
from backend.app.models.user import User
from backend.app.models.workflow import SigningWorkflow, WorkflowParticipant
from backend.app.services.audit_service import append_audit
from backend.app.auth.hasher import hash_password


def _make_user(db, email: str, name: str) -> User:
    u = User(
        id=str(uuid.uuid4()),
        email=email,
        full_name=name,
        password_hash=hash_password("Pass@Secure123!"),
        role=UserRole.USER,
        status=UserStatus.ACTIVE,
    )
    db.add(u)
    db.commit()
    return u


def _login(client, email: str, password: str = "Pass@Secure123!"):
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text


def test_personal_dashboard_requires_auth(client):
    res = client.get("/api/v1/dashboard/me")
    assert res.status_code == 401


def test_personal_dashboard_aggregates_pending_certs_and_activity(client, db_session):
    alice = _make_user(db_session, "alice_ov@cyber.edu", "Alice Overview")
    bob = _make_user(db_session, "bob_ov@cyber.edu", "Bob Other")

    now = datetime.now(timezone.utc)

    # Alice owns 1 DRAFT + 1 READY_TO_SIGN + 1 SIGNED doc
    doc1 = Document(id=str(uuid.uuid4()), owner_id=alice.id, title="Hợp đồng chờ ký", visibility=Visibility.PRIVATE)
    doc2 = Document(id=str(uuid.uuid4()), owner_id=alice.id, title="Biên bản đã ký", visibility=Visibility.PRIVATE)
    bob_doc = Document(id=str(uuid.uuid4()), owner_id=bob.id, title="Bí mật của Bob", visibility=Visibility.PRIVATE)
    db_session.add_all([doc1, doc2, bob_doc])
    db_session.flush()

    v_ready = DocumentVersion(
        id=str(uuid.uuid4()), document_id=doc1.id, version_no=1, original_filename="hd.pdf",
        storage_key="k1", file_sha256="a" * 64, file_size_bytes=1200, state=VersionState.READY_TO_SIGN,
        locked_at=now,
    )
    v_draft = DocumentVersion(
        id=str(uuid.uuid4()), document_id=doc1.id, version_no=2, original_filename="hd2.pdf",
        storage_key="k2", file_sha256="b" * 64, file_size_bytes=1300, state=VersionState.DRAFT,
    )
    v_signed = DocumentVersion(
        id=str(uuid.uuid4()), document_id=doc2.id, version_no=1, original_filename="bb.pdf",
        storage_key="k3", file_sha256="c" * 64, file_size_bytes=1400, state=VersionState.SIGNED,
        locked_at=now,
    )
    v_bob = DocumentVersion(
        id=str(uuid.uuid4()), document_id=bob_doc.id, version_no=1, original_filename="bob.pdf",
        storage_key="k4", file_sha256="d" * 64, file_size_bytes=1000, state=VersionState.READY_TO_SIGN,
        locked_at=now,
    )
    db_session.add_all([v_ready, v_draft, v_signed, v_bob])
    db_session.flush()

    # Alice key + single signature today
    key_a = PublicKey(
        id=str(uuid.uuid4()), user_id=alice.id, fingerprint="e" * 64,
        spki_pem="-----BEGIN PUBLIC KEY-----\nTEST\n-----END PUBLIC KEY-----",
        algorithm="RSA-PSS-3072", status=KeyStatus.ACTIVE,
    )
    db_session.add(key_a)
    db_session.flush()

    sig = Signature(
        id=str(uuid.uuid4()), version_id=v_signed.id, signer_id=alice.id, key_id=key_a.id,
        algorithm="RSA-PSS-3072", canonical_manifest_json="{}", manifest_sha256="f" * 64,
        signature_b64="x" * 512, signature_format="DETACHED_JCS_V1", signed_at=now,
    )
    db_session.add(sig)

    # CA + expiring certificate in 12 days for Alice, and non-expiring for Bob
    ca = CertificateAuthority(
        id=str(uuid.uuid4()), fingerprint="1" * 64, certificate_pem="CA",
        subject="CN=DocSign Test CA", not_before=now - timedelta(days=30), not_after=now + timedelta(days=3650),
    )
    db_session.add(ca)
    db_session.flush()

    cert_soon = Certificate(
        id=str(uuid.uuid4()), key_id=key_a.id, user_id=alice.id, ca_id=ca.id,
        serial="AA01", fingerprint="2" * 64, certificate_pem="CERT", subject="CN=Alice Soon",
        not_before=now - timedelta(days=353), not_after=now + timedelta(days=12, hours=2),
    )
    db_session.add(cert_soon)

    # Sequential workflow where Bob invited Alice & it's Alice's turn (#1)
    wf = SigningWorkflow(
        id=str(uuid.uuid4()), document_id=bob_doc.id, document_version_id=v_bob.id,
        owner_id=bob.id, title="Hợp đồng liên phòng ban", signing_mode="SEQUENTIAL",
        completion_policy="ALL_REQUIRED_SIGNERS", status="PENDING",
        expires_at=now + timedelta(days=5),
    )
    db_session.add(wf)
    db_session.flush()
    db_session.add_all([
        WorkflowParticipant(id=str(uuid.uuid4()), workflow_id=wf.id, user_id=alice.id, role="Người phê duyệt", sequence_order=1, status="PENDING"),
        WorkflowParticipant(id=str(uuid.uuid4()), workflow_id=wf.id, user_id=bob.id, role="Người ký 2", sequence_order=2, status="PENDING"),
    ])

    append_audit(db_session, "DOCUMENT_SIGN", actor_id=alice.id, target_type="VERSION", target_id=v_signed.id)
    append_audit(db_session, "DOCUMENT_UPLOAD", actor_id=bob.id, target_type="DOCUMENT", target_id=bob_doc.id)
    db_session.commit()

    _login(client, alice.email)
    res = client.get("/api/v1/dashboard/me")
    assert res.status_code == 200, res.text
    assert "no-store" in res.headers.get("cache-control", "")
    body = res.json()

    assert body["documents_total"] == 2
    assert body["version_counts"] == {"draft": 1, "ready_to_sign": 1, "signed": 1}
    assert body["pending_workflow_turns_count"] == 1
    assert body["pending_ready_versions_count"] == 1
    assert body["pending_to_sign_count"] == 2
    assert len(body["pending_items"]) == 2
    assert body["certificates_active"] == 1
    assert body["certificates_expiring_soon_count"] == 1
    assert body["expiring_certificates"][0]["days_remaining"] in (11, 12)
    assert len(body["daily_activity"]) == 7
    assert body["daily_activity"][-1]["single_signatures"] == 1
    assert body["daily_activity"][-1]["uploads"] == 3
    assert any(ev["action"] == "DOCUMENT_SIGN" for ev in body["recent_activities"])
    assert all(ev["target_id"] != bob_doc.id for ev in body["recent_activities"])
