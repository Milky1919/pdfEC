from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import pytest
from fastapi.testclient import TestClient

from app import main


@pytest.fixture
def share_runtime(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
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
    monkeypatch.setenv("PDFAPP_ENV", "test")
    monkeypatch.setenv("PDFAPP_SESSION_COOKIE_SECURE", "false")
    monkeypatch.setenv("PDFAPP_SESSION_COOKIE_NAME", "pdfapp_test_session")
    monkeypatch.setenv("PDFAPP_REVIEWER_COOKIE_NAME", "pdfapp_test_reviewer")
    monkeypatch.setenv("PDFAPP_DEV_SEED_USERS", "false")
    monkeypatch.setenv("PDFAPP_TRUST_PROXY_HEADERS", "false")

    migration = main.init_db()
    with main.db_connect() as conn:
        admin_id = conn.execute("SELECT id FROM internal_users WHERE username='admin'").fetchone()[0]
    document_id, content_version_id, signed_path, signed_bytes = _insert_signed_document(data, admin_id)
    integrity = main.run_integrity_checks(document_id, ["signed_pdf"], admin_id)[0]
    assert integrity["outcome"] == "match"
    return {
        "data": data,
        "admin_id": admin_id,
        "document_id": document_id,
        "content_version_id": content_version_id,
        "signed_path": signed_path,
        "signed_bytes": signed_bytes,
        "migration": migration,
    }


def _insert_signed_document(data: Path, admin_id: str) -> tuple[str, str, Path, bytes]:
    document_id, content_id, metadata_id, slot_id = (main.new_id() for _ in range(4))
    original = main.make_blank_pdf("share original")
    signed = main.make_blank_pdf("share signed artifact")
    original_path = data / "blobs/original" / document_id / f"{content_id}.pdf"
    signed_path = data / "blobs/signed" / document_id / f"{content_id}.pdf"
    original_size, original_sha = main.atomic_write(original_path, original)
    _, signed_sha = main.atomic_write(signed_path, signed)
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
    timestamp = main.now_text()
    with main.tx() as conn:
        conn.execute(
            """INSERT INTO documents(id,record_kind,title,lifecycle_status,deadline_at,retention_until,reviewer_count,created_by,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (
                document_id,
                "internal_document",
                "Shared signed document",
                "draft",
                "2099-01-01T00:00:00.000000Z",
                "2099-01-01",
                1,
                admin_id,
                timestamp,
                timestamp,
            ),
        )
        conn.execute(
            """INSERT INTO metadata_versions(id,document_id,version_no,metadata_json,metadata_sha256,created_at)
               VALUES(?,?,1,?,?,?)""",
            (metadata_id, document_id, metadata_json, metadata_sha, timestamp),
        )
        conn.execute(
            """INSERT INTO content_versions(id,document_id,version_no,status,original_path,original_sha256,original_size,page_count,metadata_snapshot_sha256,created_at)
               VALUES(?,?,1,'uploaded',?,?,?,?,?,?)""",
            (content_id, document_id, str(original_path), original_sha, original_size, 1, snapshot, timestamp),
        )
        conn.execute(
            """UPDATE documents SET current_content_version_id=?,current_metadata_version_id=?,lifecycle_status='reviewing',updated_at=?,row_version=row_version+1
               WHERE id=? AND row_version=1""",
            (content_id, metadata_id, timestamp, document_id),
        )
        conn.execute("UPDATE content_versions SET status='reviewing',row_version=row_version+1 WHERE id=? AND row_version=1", (content_id,))
        conn.execute(
            """INSERT INTO reviewer_slots(id,content_version_id,slot_no,token_digest,access_code_hash,ok_at)
               VALUES(?,?,1,?,?,?)""",
            (slot_id, content_id, "f" * 64, "unused-test-hash", timestamp),
        )
        conn.execute("UPDATE content_versions SET status='approved',row_version=row_version+1 WHERE id=? AND row_version=2", (content_id,))
        conn.execute(
            "UPDATE documents SET lifecycle_status='signing',updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=2",
            (timestamp, document_id),
        )
        conn.execute("UPDATE content_versions SET status='signing',row_version=row_version+1 WHERE id=? AND row_version=3", (content_id,))
        conn.execute(
            """UPDATE content_versions SET status='signed',signed_path=?,signed_sha256=?,signed_at=?,row_version=row_version+1
               WHERE id=? AND row_version=4""",
            (str(signed_path), signed_sha, timestamp, content_id),
        )
        conn.execute(
            "UPDATE documents SET lifecycle_status='signed',updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=3",
            (timestamp, document_id),
        )
    return document_id, content_id, signed_path, signed


def _internal_headers(login_response: Any) -> dict[str, str]:
    return {
        "Origin": "http://127.0.0.1:8080",
        "X-CSRF-Token": login_response.headers["X-CSRF-Token"],
        "X-Step-Up-Password": "Temporary-Bootstrap-Password!",
    }


def _issue_share(client: TestClient, document_id: str, headers: dict[str, str]) -> tuple[dict[str, Any], str]:
    response = client.post(
        f"/api/internal/documents/{document_id}/shares",
        json={"expires_at": "2099-01-01T00:00:00+09:00"},
        headers=headers,
    )
    assert response.status_code == 201, response.text
    created = response.json()
    parsed = urlsplit(created["share_url"])
    assert parsed.path == "/share"
    assert parsed.query == ""
    assert parsed.fragment.startswith("token=")
    token = parsed.fragment.removeprefix("token=")
    assert main.SHARE_TOKEN_PATTERN.fullmatch(token)
    return created, token


def test_share_issue_view_download_list_revoke_and_audit(share_runtime: dict[str, Any]) -> None:
    with TestClient(main.app, base_url="http://127.0.0.1:8080") as client:
        login = client.post(
            "/api/internal/auth/login",
            json={"username": "admin", "password": "Temporary-Bootstrap-Password!"},
        )
        assert login.status_code == 200
        internal_headers = _internal_headers(login)
        created, token = _issue_share(client, share_runtime["document_id"], internal_headers)

        with main.db_connect() as conn:
            stored = conn.execute("SELECT token_digest FROM public_share_links WHERE id=?", (created["id"],)).fetchone()[0]
        assert stored == main.share_token_digest(token)
        assert token != stored

        listed = client.get(f"/api/internal/documents/{share_runtime['document_id']}/shares")
        assert listed.status_code == 200
        assert listed.json()["items"][0]["id"] == created["id"]
        assert listed.json()["items"][0]["status"] == "active"
        assert "share_url" not in listed.text
        assert token not in listed.text

        public_headers = {"Authorization": f"Bearer {token}", "User-Agent": "A" * 5000}
        metadata = client.get("/api/public/share", headers=public_headers)
        assert metadata.status_code == 200
        assert metadata.json() == {
            "document_id": share_runtime["document_id"],
            "title": "Shared signed document",
            "expires_at": created["expires_at"],
            "signed_sha256": main.file_sha256(share_runtime["signed_path"]),
        }
        assert metadata.headers["Cache-Control"] == "no-store"

        preview = client.get("/api/public/share/pdf?disposition=inline", headers=public_headers)
        assert preview.status_code == 200
        assert preview.content == share_runtime["signed_bytes"]
        assert preview.headers["Content-Type"].startswith("application/pdf")
        assert preview.headers["Content-Disposition"].startswith("inline")

        partial = client.get(
            "/api/public/share/pdf?disposition=inline",
            headers={**public_headers, "Range": "bytes=0-9"},
        )
        assert partial.status_code == 206
        assert partial.content == share_runtime["signed_bytes"][:10]
        assert partial.headers["Accept-Ranges"] == "bytes"
        assert partial.headers["Content-Range"] == f"bytes 0-9/{len(share_runtime['signed_bytes'])}"

        unsatisfiable = client.get(
            "/api/public/share/pdf",
            headers={**public_headers, "Range": f"bytes={len(share_runtime['signed_bytes'])}-"},
        )
        assert unsatisfiable.status_code == 416
        assert unsatisfiable.headers["Content-Range"] == f"bytes */{len(share_runtime['signed_bytes'])}"

        download = client.get("/api/public/share/pdf?disposition=attachment", headers=public_headers)
        assert download.status_code == 200
        assert download.content == share_runtime["signed_bytes"]
        assert download.headers["Content-Disposition"].startswith("attachment")

        revoked = client.delete(
            f"/api/internal/documents/{share_runtime['document_id']}/shares/{created['id']}",
            headers=internal_headers,
        )
        assert revoked.status_code == 204
        revoked_list = client.get(f"/api/internal/documents/{share_runtime['document_id']}/shares")
        assert revoked_list.json()["items"][0]["status"] == "revoked"
        assert client.get("/api/public/share", headers=public_headers).status_code == 410

    with main.db_connect() as conn:
        audit_rows = conn.execute(
            "SELECT event_type,payload_json FROM audit_events WHERE document_id=?",
            (share_runtime["document_id"],),
        ).fetchall()
        events = {row[0] for row in audit_rows}
        payloads = [row[0] for row in conn.execute("SELECT payload_json FROM audit_events")]
    assert {
        "public_share.issued",
        "public_share.metadata_viewed",
        "public_share.pdf_viewed",
        "public_share.pdf_downloaded",
        "public_share.revoked",
    } <= events
    metadata_payload = next(json.loads(row[1]) for row in audit_rows if row[0] == "public_share.metadata_viewed")
    assert metadata_payload["data"]["user_agent_sha256"] == main.user_agent_sha256("A" * 5000)[0]
    assert metadata_payload["data"]["user_agent_truncated"] is True
    assert all(token not in payload for payload in payloads)


def test_share_rejects_missing_wrong_expired_unavailable_and_mutated_artifact(share_runtime: dict[str, Any]) -> None:
    with TestClient(main.app, base_url="http://127.0.0.1:8080") as client:
        login = client.post(
            "/api/internal/auth/login",
            json={"username": "admin", "password": "Temporary-Bootstrap-Password!"},
        )
        headers = _internal_headers(login)
        created, token = _issue_share(client, share_runtime["document_id"], headers)
        public_headers = {"Authorization": f"Bearer {token}"}

        missing = client.get("/api/public/share")
        wrong = client.get("/api/public/share", headers={"Authorization": "Bearer " + "A" * 43})
        assert missing.status_code == wrong.status_code == 401
        assert missing.headers["WWW-Authenticate"] == "Bearer"

        invalid_body = client.post(
            f"/api/internal/documents/{share_runtime['document_id']}/shares",
            json={"expires_at": "2000-01-01T00:00:00Z", "unexpected": True},
            headers=headers,
        )
        assert invalid_body.status_code == 422

        original = share_runtime["signed_path"].read_bytes()
        mutated = bytearray(original)
        mutated[10] ^= 1
        share_runtime["signed_path"].write_bytes(mutated)
        integrity_failure = client.get("/api/public/share/pdf", headers=public_headers)
        assert integrity_failure.status_code == 409
        assert integrity_failure.json()["code"] == "SHARE_INTEGRITY_FAILED"
        share_runtime["signed_path"].write_bytes(original)

        expired_token = main.b64u(b"E" * 32)
        with main.tx() as conn:
            conn.execute(
                """INSERT INTO public_share_links(id,document_id,content_version_id,token_digest,expires_at,created_by,created_at)
                   VALUES(?,?,?,?,?,?,?)""",
                (
                    main.new_id(),
                    share_runtime["document_id"],
                    share_runtime["content_version_id"],
                    main.share_token_digest(expired_token),
                    "2000-01-02T00:00:00.000000Z",
                    share_runtime["admin_id"],
                    "2000-01-01T00:00:00.000000Z",
                ),
            )
        expired = client.get("/api/public/share", headers={"Authorization": f"Bearer {expired_token}"})
        assert expired.status_code == 410
        assert expired.json()["code"] == "SHARE_EXPIRED"

        with main.tx() as conn:
            doc = conn.execute("SELECT row_version FROM documents WHERE id=?", (share_runtime["document_id"],)).fetchone()
            conn.execute(
                "UPDATE documents SET lifecycle_status='logically_deleted',updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?",
                (main.now_text(), share_runtime["document_id"], doc["row_version"]),
            )
        unavailable = client.get("/api/public/share", headers=public_headers)
        assert unavailable.status_code == 410
        assert unavailable.json()["code"] == "SHARE_DOCUMENT_UNAVAILABLE"
        unsigned_create = client.post(
            f"/api/internal/documents/{share_runtime['document_id']}/shares",
            json={"expires_at": "2099-01-01T00:00:00Z"},
            headers=headers,
        )
        assert unsigned_create.status_code == 409
        assert unsigned_create.json()["code"] == "SHARE_REQUIRES_SIGNED_DOCUMENT"

        # The raw credential is not accepted in path or query locations.
        assert client.get(f"/api/public/share/{token}").status_code == 404
        query_attempt = client.get(f"/api/public/share?token={token}")
        assert query_attempt.status_code == 401

        assert created["share_url"].endswith(f"#token={token}")


def test_incremental_migration_upgrades_existing_database_without_data_loss(
    share_runtime: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    legacy_db = share_runtime["data"] / "db/legacy.sqlite3"
    conn = sqlite3.connect(legacy_db)
    conn.executescript(Path("migrations/0001_canonical_schema.sql").read_text(encoding="utf-8"))
    conn.execute(
        "INSERT INTO system_settings(key,value_json,updated_at) VALUES('legacy-sentinel','{}','2026-07-22T00:00:00.000000Z')"
    )
    conn.commit()
    conn.close()
    monkeypatch.setenv("PDFAPP_DATABASE_URL", f"sqlite:///{legacy_db}")

    first = main.init_db()
    second = main.init_db()

    with main.db_connect() as upgraded:
        assert upgraded.execute("SELECT value_json FROM system_settings WHERE key='legacy-sentinel'").fetchone()[0] == "{}"
        assert upgraded.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='public_share_links'"
        ).fetchone()[0] == "public_share_links"
        versions = [row[0] for row in upgraded.execute("SELECT version FROM schema_migrations ORDER BY version")]
    assert "0001_canonical_schema.sql" in versions
    assert versions.count("0002_public_share_links.sql") == 1
    assert first["fresh"] is False
    assert first["applied_migrations"] == ["0002_public_share_links.sql"]
    assert second["applied_migrations"] == []
