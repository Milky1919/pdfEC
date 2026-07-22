from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import main


@pytest.fixture
def csrf_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    data = tmp_path / "data"
    secrets = tmp_path / "secrets"
    keyring = secrets / "audit_hmac_keyring"
    keyring.mkdir(parents=True)
    key_id = "audit-20260722-001"
    (keyring / f"{key_id}.key").write_bytes(b"A" * 32)
    (secrets / "audit_active_key_id").write_text(key_id + "\n", encoding="utf-8")
    (secrets / "session_hmac_key").write_bytes(b"S" * 32)
    (secrets / "token_pepper").write_bytes(b"T" * 32)
    (secrets / "bootstrap_admin_password").write_text(
        "Temporary-Bootstrap-Password!\n", encoding="utf-8"
    )

    monkeypatch.setenv("PDFAPP_DATA_ROOT", str(data))
    monkeypatch.setenv("PDFAPP_DATABASE_URL", f"sqlite:///{data / 'db/pdfapp.sqlite3'}")
    monkeypatch.setenv("PDFAPP_AUDIT_HMAC_KEYRING_DIR", str(keyring))
    monkeypatch.setenv("PDFAPP_AUDIT_ACTIVE_KEY_ID_FILE", str(secrets / "audit_active_key_id"))
    monkeypatch.setenv("PDFAPP_SESSION_HMAC_KEY_FILE", str(secrets / "session_hmac_key"))
    monkeypatch.setenv("PDFAPP_TOKEN_PEPPER_FILE", str(secrets / "token_pepper"))
    monkeypatch.setenv("PDFAPP_BOOTSTRAP_PASSWORD_FILE", str(secrets / "bootstrap_admin_password"))
    monkeypatch.setenv("PDFAPP_PUBLIC_BASE_URL", "http://127.0.0.1:8080")
    monkeypatch.setenv("PDFAPP_ENV", "test")
    monkeypatch.setenv("PDFAPP_SESSION_COOKIE_SECURE", "false")
    monkeypatch.setenv("PDFAPP_SESSION_COOKIE_NAME", "pdfapp_test_session")
    monkeypatch.setenv("PDFAPP_REVIEWER_COOKIE_NAME", "pdfapp_test_reviewer")
    monkeypatch.setenv("PDFAPP_DEV_SEED_USERS", "false")
    monkeypatch.setenv("PDFAPP_TRUST_PROXY_HEADERS", "false")
    main.init_db()


def test_session_get_restores_csrf_token_for_a_new_or_restored_tab(csrf_runtime: None) -> None:
    with TestClient(main.app, base_url="http://127.0.0.1:8080") as client:
        login = client.post(
            "/api/internal/auth/login",
            json={"username": "admin", "password": "Temporary-Bootstrap-Password!"},
        )
        assert login.status_code == 200
        login_csrf = login.headers["X-CSRF-Token"]

        # A new/restored tab has the shared session cookie but no sessionStorage token.
        restored = client.get("/api/internal/auth/session")
        assert restored.status_code == 200
        restored_csrf = restored.headers["X-CSRF-Token"]
        assert restored_csrf == login_csrf

        search = client.post(
            "/api/internal/documents/search",
            json={"limit": 1, "sort": "created_at_desc"},
            headers={"Origin": "http://127.0.0.1:8080", "X-CSRF-Token": restored_csrf},
        )
        assert search.status_code == 200


def test_reviewer_csrf_recovery_is_stable_and_context_bound(csrf_runtime: None) -> None:
    with main.db_connect() as conn:
        admin_id = conn.execute("SELECT id FROM internal_users WHERE username='admin'").fetchone()[0]
    document_id, content_id, metadata_id, slot_id = (main.new_id() for _ in range(4))
    raw_pdf = main.make_blank_pdf("reviewer csrf recovery")
    original_path = main.data_root() / "blobs/original" / document_id / f"{content_id}.pdf"
    size, sha = main.atomic_write(original_path, raw_pdf)
    metadata_obj = main.metadata_obj(
        transaction_date=None,
        amount_minor=None,
        currency=None,
        counterparty=None,
        counterparty_normalized=None,
        document_type=None,
        direction=None,
        slip_number=None,
    )
    metadata_json, metadata_sha = main.metadata_digest(metadata_obj)
    snapshot = main.content_metadata_snapshot(document_id, metadata_id, metadata_sha, "internal_document")
    fragment_token = main.b64u(b"R" * 32)
    access_code = "A" * 32
    with main.tx() as conn:
        conn.execute(
            """INSERT INTO documents(id,record_kind,title,lifecycle_status,deadline_at,retention_until,reviewer_count,created_by,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (
                document_id,
                "internal_document",
                "Reviewer CSRF recovery",
                "draft",
                "2099-01-01T00:00:00.000000Z",
                "2099-01-01",
                1,
                admin_id,
                main.now_text(),
                main.now_text(),
            ),
        )
        conn.execute(
            "INSERT INTO metadata_versions(id,document_id,version_no,metadata_json,metadata_sha256,created_at) VALUES(?,?,1,?,?,?)",
            (metadata_id, document_id, metadata_json, metadata_sha, main.now_text()),
        )
        conn.execute(
            """INSERT INTO content_versions(id,document_id,version_no,status,original_path,original_sha256,original_size,page_count,metadata_snapshot_sha256,created_at)
               VALUES(?,?,1,'uploaded',?,?,?,?,?,?)""",
            (content_id, document_id, str(original_path), sha, size, 1, snapshot, main.now_text()),
        )
        conn.execute(
            """UPDATE documents SET current_content_version_id=?,current_metadata_version_id=?,lifecycle_status='reviewing',updated_at=?,row_version=row_version+1
               WHERE id=? AND row_version=1""",
            (content_id, metadata_id, main.now_text(), document_id),
        )
        conn.execute("UPDATE content_versions SET status='reviewing',row_version=row_version+1 WHERE id=? AND row_version=1", (content_id,))
        conn.execute(
            "INSERT INTO reviewer_slots(id,content_version_id,slot_no,token_digest,access_code_hash) VALUES(?,?,1,?,?)",
            (slot_id, content_id, main.token_digest(fragment_token, main.token_pepper()), main.ph.hash(access_code)),
        )

    with TestClient(main.app, base_url="http://127.0.0.1:8080") as client:
        login = client.post(
            "/api/reviewer/auth/login",
            json={"fragment_token": fragment_token, "access_code": access_code, "name": "Reviewer One"},
        )
        assert login.status_code == 200
        login_csrf = login.headers["X-CSRF-Token"]
        restored = client.get("/api/reviewer/auth/session")
        assert restored.status_code == 200
        assert restored.headers["X-CSRF-Token"] == login_csrf
        assert restored.headers["Cache-Control"] == "no-store"

        raw_session = client.cookies.get("pdfapp_test_reviewer")
        wrong_context = main.csrf_token_for_session(raw_session, "internal")
        assert wrong_context != login_csrf
        origin = {"Origin": "http://127.0.0.1:8080"}
        assert client.post(
            "/api/reviewer/auth/logout", headers={**origin, "X-CSRF-Token": wrong_context}
        ).status_code == 403
        assert client.post(
            "/api/reviewer/auth/logout", headers={**origin, "X-CSRF-Token": login_csrf}
        ).status_code == 204
