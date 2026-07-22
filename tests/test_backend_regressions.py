from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Any

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from app import main


class JsonRequest:
    def __init__(self, body: dict[str, Any]):
        self.body = body

    async def json(self) -> dict[str, Any]:
        return self.body


class MemoryUpload:
    def __init__(self, data: bytes):
        self.data = data
        self.read_called = False

    async def read(self) -> bytes:
        self.read_called = True
        return self.data


@pytest.fixture
def backend_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    data = tmp_path / "data"
    secrets = tmp_path / "secrets"
    keyring = secrets / "audit_hmac_keyring"
    keyring.mkdir(parents=True)
    key_id = "audit-20260722-001"
    (keyring / f"{key_id}.key").write_bytes(b"A" * 32)
    (secrets / "audit_active_key_id").write_text(key_id + "\n", encoding="utf-8")
    (secrets / "session_hmac_key").write_bytes(b"S" * 32)
    (secrets / "token_pepper").write_bytes(b"T" * 32)
    (secrets / "bootstrap_admin_password").write_text("Temporary-Bootstrap-Password!\n", encoding="utf-8")

    monkeypatch.setenv("PDFAPP_DATA_ROOT", str(data))
    monkeypatch.setenv("PDFAPP_DATABASE_URL", f"sqlite:///{data / 'db/pdfapp.sqlite3'}")
    monkeypatch.setenv("PDFAPP_AUDIT_HMAC_KEYRING_DIR", str(keyring))
    monkeypatch.setenv("PDFAPP_AUDIT_ACTIVE_KEY_ID_FILE", str(secrets / "audit_active_key_id"))
    monkeypatch.setenv("PDFAPP_SESSION_HMAC_KEY_FILE", str(secrets / "session_hmac_key"))
    monkeypatch.setenv("PDFAPP_TOKEN_PEPPER_FILE", str(secrets / "token_pepper"))
    monkeypatch.setenv("PDFAPP_BOOTSTRAP_PASSWORD_FILE", str(secrets / "bootstrap_admin_password"))
    monkeypatch.setenv("PDFAPP_PUBLIC_BASE_URL", "http://127.0.0.1:8080")
    monkeypatch.setenv("PDFAPP_DEV_SEED_USERS", "false")
    main.init_db()
    with main.db_connect() as conn:
        admin_id = conn.execute("SELECT id FROM internal_users WHERE username='admin'").fetchone()[0]
    return {"data": data, "admin_id": admin_id}


@pytest.mark.parametrize(
    "policy_code",
    ["../ESCAPE", "A/B", r"A\B", "abC", "AA", "A" * 33, "ABC.DE"],
)
def test_policy_code_contract_rejects_traversal_before_writing(
    backend_runtime: dict[str, Any], monkeypatch: pytest.MonkeyPatch, policy_code: str
) -> None:
    monkeypatch.setattr(
        main,
        "current_internal_user",
        lambda _request, _required=None: {"id": backend_runtime["admin_id"], "username": "admin", "roles": ["SYSTEM_ADMIN"]},
    )
    docx = MemoryUpload(b"docx")
    pdf = MemoryUpload(b"%PDF-invalid-is-never-read")
    metadata = json.dumps({"policy_code": policy_code})

    with pytest.raises(HTTPException) as caught:
        asyncio.run(main.policy_create(JsonRequest({}), metadata, docx, pdf))

    assert caught.value.status_code == 422
    assert caught.value.detail["code"] == "INVALID_POLICY_CODE"
    assert not docx.read_called
    assert not pdf.read_called
    assert list((backend_runtime["data"] / "policies").rglob("*")) == []


def test_valid_policy_code_is_stored_under_policy_root(backend_runtime: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        main,
        "current_internal_user",
        lambda _request, _required=None: {"id": backend_runtime["admin_id"], "username": "admin", "roles": ["SYSTEM_ADMIN"]},
    )
    metadata = json.dumps(
        {
            "policy_code": "ETAX_POLICY-01",
            "version": "1.0",
            "approved_at": "2026-07-22T00:00:00+09:00",
            "effective_at": "2026-07-23T00:00:00+09:00",
        }
    )

    result = asyncio.run(main.policy_create(JsonRequest({}), metadata, MemoryUpload(b"docx"), MemoryUpload(b"%PDF-policy")))

    assert result["policy_code"] == "ETAX_POLICY-01"
    policy_root = (backend_runtime["data"] / "policies").resolve()
    with main.db_connect() as conn:
        row = conn.execute("SELECT docx_path,pdf_path FROM policy_documents WHERE id=?", (result["id"],)).fetchone()
    for stored_path in row:
        Path(stored_path).resolve().relative_to(policy_root)


def _insert_reviewer_fixture(backend_runtime: dict[str, Any]) -> tuple[str, str, str]:
    document_id, content_id, metadata_id, slot_id = (main.new_id() for _ in range(4))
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
    pdf_path = backend_runtime["data"] / "blobs/original" / document_id / f"{content_id}.pdf"
    pdf_size, pdf_sha = main.atomic_write(pdf_path, main.make_blank_pdf("reviewer reset"))
    snapshot = main.content_metadata_snapshot(document_id, metadata_id, metadata_sha, "internal_document")
    with main.tx() as conn:
        conn.execute(
            """INSERT INTO documents(id,record_kind,title,lifecycle_status,deadline_at,retention_until,reviewer_count,created_by,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (
                document_id,
                "internal_document",
                "Reviewer reset",
                "draft",
                "2099-01-01T00:00:00.000000Z",
                "2099-01-01",
                1,
                backend_runtime["admin_id"],
                main.now_text(),
                main.now_text(),
            ),
        )
        conn.execute(
            """INSERT INTO metadata_versions(id,document_id,version_no,transaction_date,amount_minor,currency,counterparty,counterparty_normalized,
               document_type,direction,slip_number,metadata_json,metadata_sha256,created_at) VALUES(?,?,1,NULL,NULL,NULL,NULL,NULL,NULL,NULL,NULL,?,?,?)""",
            (metadata_id, document_id, metadata_json, metadata_sha, main.now_text()),
        )
        conn.execute(
            """INSERT INTO content_versions(id,document_id,version_no,status,original_path,original_sha256,original_size,page_count,metadata_snapshot_sha256,created_at)
               VALUES(?,?,1,'uploaded',?,?,?,?,?,?)""",
            (content_id, document_id, str(pdf_path), pdf_sha, pdf_size, 1, snapshot, main.now_text()),
        )
        conn.execute(
            """UPDATE documents SET current_content_version_id=?,current_metadata_version_id=?,lifecycle_status='reviewing',updated_at=?,row_version=row_version+1
               WHERE id=? AND row_version=1""",
            (content_id, metadata_id, main.now_text(), document_id),
        )
        conn.execute("UPDATE content_versions SET status='reviewing',row_version=row_version+1 WHERE id=? AND row_version=1", (content_id,))
        conn.execute(
            "INSERT INTO reviewer_slots(id,content_version_id,slot_no,token_digest,access_code_hash) VALUES(?,?,1,?,?)",
            (slot_id, content_id, "1" * 64, "unused-hash"),
        )
        for suffix in ("1", "2"):
            conn.execute(
                """INSERT INTO sessions(id,subject_type,subject_id,session_digest,csrf_digest,created_at,expires_at,absolute_expires_at)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (
                    main.new_id(),
                    "reviewer",
                    slot_id,
                    suffix * 64,
                    ("a" if suffix == "1" else "b") * 64,
                    main.now_text(),
                    "2099-01-01T00:00:00.000000Z",
                    "2099-01-02T00:00:00.000000Z",
                ),
            )
        internal_session_id = main.new_id()
        conn.execute(
            """INSERT INTO sessions(id,subject_type,subject_id,session_digest,csrf_digest,created_at,expires_at,absolute_expires_at)
               VALUES(?,?,?,?,?,?,?,?)""",
            (
                internal_session_id,
                "internal_user",
                backend_runtime["admin_id"],
                "3" * 64,
                "c" * 64,
                main.now_text(),
                "2099-01-01T00:00:00.000000Z",
                "2099-01-02T00:00:00.000000Z",
            ),
        )
    return document_id, slot_id, internal_session_id


def test_reviewer_credential_rotation_revokes_every_existing_session(
    backend_runtime: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    document_id, slot_id, internal_session_id = _insert_reviewer_fixture(backend_runtime)
    monkeypatch.setattr(
        main,
        "current_internal_user",
        lambda _request, _required=None: {"id": backend_runtime["admin_id"], "username": "admin", "roles": ["SYSTEM_ADMIN"]},
    )

    result = asyncio.run(main.reviewer_credentials_reset(document_id, JsonRequest({"slot_ids": [slot_id]})))

    assert result["credentials"][0]["slot_id"] == slot_id
    with main.db_connect() as conn:
        reviewer_sessions = conn.execute(
            "SELECT revoked_at FROM sessions WHERE subject_type='reviewer' AND subject_id=?", (slot_id,)
        ).fetchall()
        internal_revoked_at = conn.execute("SELECT revoked_at FROM sessions WHERE id=?", (internal_session_id,)).fetchone()[0]
        credential_version = conn.execute("SELECT credential_version FROM reviewer_slots WHERE id=?", (slot_id,)).fetchone()[0]
    assert len(reviewer_sessions) == 2
    assert all(row["revoked_at"] is not None for row in reviewer_sessions)
    assert internal_revoked_at is None
    assert credential_version == 2


def test_users_patch_stale_row_version_cannot_change_roles_or_user(
    backend_runtime: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    user_id = main.new_id()
    with main.tx() as conn:
        conn.execute(
            "INSERT INTO internal_users(id,username,password_hash,created_at) VALUES(?,?,?,?)",
            (user_id, "stale-target", "not-used-by-this-test", main.now_text()),
        )
        conn.execute("INSERT INTO user_roles(user_id,role) VALUES(?,?)", (user_id, "RECORDS_MANAGER"))
    monkeypatch.setattr(
        main,
        "current_internal_user",
        lambda _request, _required=None: {"id": backend_runtime["admin_id"], "username": "admin", "roles": ["SYSTEM_ADMIN"]},
    )

    with pytest.raises(HTTPException) as caught:
        asyncio.run(
            main.users_patch(
                user_id,
                JsonRequest({"active": False, "roles": ["AUDITOR"], "row_version": 2}),
            )
        )

    assert caught.value.status_code == 409
    assert caught.value.detail["code"] == "ROW_VERSION_CONFLICT"
    with main.db_connect() as conn:
        user = conn.execute("SELECT active,row_version FROM internal_users WHERE id=?", (user_id,)).fetchone()
        roles = [row[0] for row in conn.execute("SELECT role FROM user_roles WHERE user_id=? ORDER BY role", (user_id,))]
    assert dict(user) == {"active": 1, "row_version": 1}
    assert roles == ["RECORDS_MANAGER"]


def test_openapi_boundary_and_step_up_password_are_enforced(
    backend_runtime: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("PDFAPP_ENV", "test")
    monkeypatch.setenv("PDFAPP_SESSION_COOKIE_SECURE", "false")
    monkeypatch.setenv("PDFAPP_SESSION_COOKIE_NAME", "pdfapp_test_session")
    monkeypatch.setenv("PDFAPP_REVIEWER_COOKIE_NAME", "pdfapp_test_reviewer")
    monkeypatch.setenv("PDFAPP_TRUST_PROXY_HEADERS", "false")

    with TestClient(main.app, base_url="http://127.0.0.1:8080") as client:
        malformed = client.post(
            "/api/internal/auth/login",
            json={"username": "admin", "password": "Temporary-Bootstrap-Password!", "unexpected": True},
        )
        assert malformed.status_code == 422
        assert malformed.json()["code"] == "VALIDATION_ERROR"

        login = client.post(
            "/api/internal/auth/login",
            json={"username": "admin", "password": "Temporary-Bootstrap-Password!"},
        )
        assert login.status_code == 200
        csrf = login.headers["X-CSRF-Token"]
        user_body = {
            "username": "step-up-user",
            "password": "Step-Up-User-Password!",
            "roles": ["AUDITOR"],
        }
        headers = {"Origin": "http://127.0.0.1:8080", "X-CSRF-Token": csrf}

        missing = client.post("/api/internal/users", json=user_body, headers=headers)
        assert missing.status_code == 428
        assert missing.json()["code"] == "STEP_UP_REQUIRED"

        wrong = client.post(
            "/api/internal/users",
            json=user_body,
            headers={**headers, "X-Step-Up-Password": "wrong-password"},
        )
        assert wrong.status_code == 403
        assert wrong.json()["code"] == "STEP_UP_FAILED"

        created = client.post(
            "/api/internal/users",
            json=user_body,
            headers={**headers, "X-Step-Up-Password": "Temporary-Bootstrap-Password!"},
        )
        assert created.status_code == 201
        assert created.json()["username"] == "step-up-user"


def test_pdf_export_embeds_japanese_text() -> None:
    import fitz

    data = main.generate_pdf_report(
        [{"document_id": "doc-1", "title": "日本語の請求書", "lifecycle_status": "signed"}]
    )
    with fitz.open(stream=data, filetype="pdf") as document:
        text = "\n".join(page.get_text() for page in document)
    assert "日本語の請求書" in text
