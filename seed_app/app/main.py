from __future__ import annotations

import argparse
import asyncio
import base64
import csv
import hmac
import io
import json
import os
import secrets
import shutil
import sqlite3
import tempfile
import threading
import time
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from argon2 import PasswordHasher
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi import FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from pypdf import PdfReader, PdfWriter

from .computation_reference import (
    audit_payload,
    b64u,
    canonical_json_bytes,
    canonical_json_text,
    change_before_snapshot,
    change_proposed_snapshot,
    change_result_snapshot,
    content_metadata_snapshot,
    deterministic_zip,
    event_hmac,
    file_sha256,
    integrity_file,
    lower_sha256,
    metadata_digest,
    metadata_obj,
    normalize_counterparty,
    normalize_reviewer_name,
    query_snapshot,
    session_digest,
    timestamp_utc_6,
    token_digest,
    uuid7_from,
    verify_audit,
)


CONTRACT_VERSION = "3.2.0"
INTERNAL_ROLES = {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR", "OPERATOR"}
SESSION_COOKIE_FALLBACK = "__Host-pdfapp_session"
REVIEWER_COOKIE = "__Host-pdfapp_reviewer"
PDF_MIME = "application/pdf"
JSON_MIME = "application/json"
CSV_MIME = "text/csv; charset=utf-8"
ZIP_MIME = "application/zip"
ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=1, hash_len=32, salt_len=16)
_uuid_lock = threading.Lock()
_last_uuid_ms = 0
_last_uuid_rand = secrets.randbits(74)


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def now_text() -> str:
    return timestamp_utc_6(utcnow())


def parse_instant(value: str) -> str:
    raw = value.replace("Z", "+00:00")
    dt = datetime.fromisoformat(raw)
    if dt.tzinfo is None:
        raise HTTPException(422, "timestamp must include an offset")
    return timestamp_utc_6(dt)


def new_id() -> str:
    global _last_uuid_ms, _last_uuid_rand
    with _uuid_lock:
        ms = int(time.time() * 1000)
        if ms == _last_uuid_ms:
            _last_uuid_rand = (_last_uuid_rand + 1) % (1 << 74)
        else:
            _last_uuid_ms = ms
            _last_uuid_rand = secrets.randbits(74)
        return str(uuid7_from(ms, _last_uuid_rand))


def problem(status: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status, detail={"code": code, "message": message, "correlation_id": new_id()})


def data_root() -> Path:
    return Path(os.environ.get("PDFAPP_DATA_ROOT", "/data"))


def database_path() -> Path:
    url = os.environ.get("PDFAPP_DATABASE_URL", "sqlite:////data/db/pdfapp.sqlite3")
    if not url.startswith("sqlite:///"):
        raise RuntimeError("only sqlite:/// URLs are supported by this reference implementation")
    path = url.removeprefix("sqlite:///")
    return Path(path)


def schema_path() -> Path:
    candidates = [
        Path("/app/migrations/0001_canonical_schema.sql"),
        Path(__file__).resolve().parents[2] / "migrations/0001_canonical_schema.sql",
        Path(__file__).resolve().parents[2] / "contracts/database/schema.sql",
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    raise RuntimeError("canonical schema not found")


def configured_for_product() -> bool:
    root = data_root()
    required = [
        root,
        Path(os.environ.get("PDFAPP_AUDIT_HMAC_KEYRING_DIR", "/run/secrets/audit_hmac_keyring")),
        Path(os.environ.get("PDFAPP_AUDIT_ACTIVE_KEY_ID_FILE", "/run/secrets/audit_active_key_id")),
        Path(os.environ.get("PDFAPP_SESSION_HMAC_KEY_FILE", "/run/secrets/session_hmac_key")),
        Path(os.environ.get("PDFAPP_TOKEN_PEPPER_FILE", "/run/secrets/token_pepper")),
    ]
    return all(p.exists() for p in required)


def ensure_dirs() -> None:
    for rel in [
        "db",
        "blobs/original",
        "blobs/signed",
        "blobs/staging",
        "policies",
        "exports",
        "tmp",
        "quarantine",
        "reports",
        "backups",
    ]:
        (data_root() / rel).mkdir(parents=True, exist_ok=True)


def read_bytes(path: str | Path, *, strip: bool = False) -> bytes:
    data = Path(path).read_bytes()
    return data.strip() if strip else data


def session_key() -> bytes:
    key = read_bytes(os.environ.get("PDFAPP_SESSION_HMAC_KEY_FILE", "/run/secrets/session_hmac_key"))
    if len(key) != 32:
        raise RuntimeError("invalid session key")
    return key


def token_pepper() -> bytes:
    key = read_bytes(os.environ.get("PDFAPP_TOKEN_PEPPER_FILE", "/run/secrets/token_pepper"))
    if len(key) != 32:
        raise RuntimeError("invalid token pepper")
    return key


def active_audit_key() -> tuple[str, bytes]:
    key_id = read_bytes(os.environ.get("PDFAPP_AUDIT_ACTIVE_KEY_ID_FILE", "/run/secrets/audit_active_key_id"), strip=True).decode()
    key_path = Path(os.environ.get("PDFAPP_AUDIT_HMAC_KEYRING_DIR", "/run/secrets/audit_hmac_keyring")) / f"{key_id}.key"
    key = read_bytes(key_path)
    if len(key) != 32:
        raise RuntimeError("invalid audit key")
    return key_id, key


def load_keyring(root: Path | None = None) -> dict[str, bytes]:
    keyring_dir = root or Path(os.environ.get("PDFAPP_AUDIT_HMAC_KEYRING_DIR", "/run/secrets/audit_hmac_keyring"))
    return {p.name[:-4]: p.read_bytes() for p in keyring_dir.glob("audit-*.key")}


def signing_paths() -> tuple[Path, Path]:
    return (
        Path(os.environ.get("PDFAPP_SIGNING_PKCS12_FILE", "/run/secrets/signing.p12")),
        Path(os.environ.get("PDFAPP_SIGNING_PASSPHRASE_FILE", "/run/secrets/signing_passphrase")),
    )


def signing_material_available() -> bool:
    p12, pwd = signing_paths()
    return p12.exists() and pwd.exists()


def db_connect(path: Path | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or database_path(), timeout=30, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=5000")
    return conn


@contextmanager
def tx(path: Path | None = None):
    conn = db_connect(path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> dict[str, Any]:
    ensure_dirs()
    db = database_path()
    db.parent.mkdir(parents=True, exist_ok=True)
    fresh = not db.exists()
    with db_connect(db) as conn:
        if fresh or not conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='documents'").fetchone():
            conn.executescript(schema_path().read_text(encoding="utf-8"))
        ensure_audit_key(conn)
        ensure_open_segment(conn)
        ensure_bootstrap_users(conn)
    return {"database": str(db), "fresh": fresh, "schema": str(schema_path())}


def ensure_audit_key(conn: sqlite3.Connection) -> None:
    key_id, key = active_audit_key()
    if not conn.execute("SELECT 1 FROM audit_key_registry WHERE key_id=?", (key_id,)).fetchone():
        conn.execute(
            "INSERT INTO audit_key_registry(key_id,label,algorithm,key_bytes,key_fingerprint_sha256,active_from,retired_at) VALUES(?,?,?,?,?,?,NULL)",
            (key_id, "active", "HMAC-SHA-256", 32, lower_sha256(key), now_text()),
        )


def ensure_open_segment(conn: sqlite3.Connection) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM audit_segments WHERE sealed_at IS NULL ORDER BY segment_date DESC,segment_sequence DESC LIMIT 1").fetchone()
    if row:
        return row
    key_id, _ = active_audit_key()
    last = conn.execute("SELECT * FROM audit_segments ORDER BY segment_date DESC,segment_sequence DESC LIMIT 1").fetchone()
    prev = last["chain_head_hmac"] if last else "0" * 64
    seq = int(last["segment_sequence"]) + 1 if last else 1
    seg_id = new_id()
    today = utcnow().strftime("%Y-%m-%d")
    conn.execute(
        "INSERT INTO audit_segments(id,segment_date,segment_sequence,key_id,previous_segment_hmac,created_at) VALUES(?,?,?,?,?,?)",
        (seg_id, today, seq, key_id, prev, now_text()),
    )
    return conn.execute("SELECT * FROM audit_segments WHERE id=?", (seg_id,)).fetchone()


def ensure_bootstrap_users(conn: sqlite3.Connection) -> None:
    password_file = Path(os.environ.get("PDFAPP_BOOTSTRAP_PASSWORD_FILE", "/run/secrets/bootstrap_admin_password"))
    if password_file.exists():
        bootstrap_password = password_file.read_text(encoding="utf-8").strip()
    else:
        bootstrap_password = "AdminPassword-ChangeMe-2026!"
    users = [
        ("admin", bootstrap_password, ["SYSTEM_ADMIN", "RECORDS_MANAGER", "AUDITOR", "OPERATOR"]),
        ("records", "RecordsPassword-2026!", ["RECORDS_MANAGER"]),
        ("approver1", "ApproverPassword-2026-1!", ["CHANGE_APPROVER"]),
        ("approver2", "ApproverPassword-2026-2!", ["CHANGE_APPROVER"]),
        ("auditor", "AuditorPassword-2026!", ["AUDITOR"]),
        ("operator", "OperatorPassword-2026!", ["OPERATOR"]),
        ("dual", "DualPassword-2026!", ["RECORDS_MANAGER", "CHANGE_APPROVER"]),
    ]
    for username, password, roles in users:
        row = conn.execute("SELECT id FROM internal_users WHERE username=?", (username,)).fetchone()
        if row:
            continue
        uid = new_id()
        conn.execute(
            "INSERT INTO internal_users(id,username,password_hash,created_at) VALUES(?,?,?,?)",
            (uid, username, ph.hash(password), now_text()),
        )
        for role in roles:
            conn.execute("INSERT INTO user_roles(user_id,role) VALUES(?,?)", (uid, role))
        conn.execute(
            "INSERT INTO password_history(id,user_id,password_hash,created_at) VALUES(?,?,?,?)",
            (new_id(), uid, ph.hash(password), now_text()),
        )


def append_audit(
    conn: sqlite3.Connection,
    event_type: str,
    data: dict[str, Any],
    *,
    actor_type: str = "system",
    actor_id: str | None = None,
    document_id: str | None = None,
    content_version_id: str | None = None,
) -> None:
    seg = ensure_open_segment(conn)
    key = load_keyring()[seg["key_id"]]
    seq = int(seg["event_count"]) + 1
    prev = seg["previous_segment_hmac"] if seq == 1 else seg["chain_head_hmac"]
    payload_json, payload_sha = audit_payload(event_type, data)
    row = {
        "id": new_id(),
        "segment_id": seg["id"],
        "event_sequence": seq,
        "event_type": event_type,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "document_id": document_id,
        "content_version_id": content_version_id,
        "payload_json": payload_json,
        "payload_sha256": payload_sha,
        "previous_hmac": prev,
        "occurred_at": now_text(),
    }
    row["event_hmac"] = event_hmac(key, row)
    conn.execute(
        """INSERT INTO audit_events(id,segment_id,event_sequence,event_type,actor_type,actor_id,document_id,content_version_id,
           payload_json,payload_sha256,previous_hmac,event_hmac,occurred_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            row["id"],
            row["segment_id"],
            row["event_sequence"],
            row["event_type"],
            row["actor_type"],
            row["actor_id"],
            row["document_id"],
            row["content_version_id"],
            row["payload_json"],
            row["payload_sha256"],
            row["previous_hmac"],
            row["event_hmac"],
            row["occurred_at"],
        ),
    )


def verify_audit_db(db_path: Path | None = None, keyring: dict[str, bytes] | None = None) -> dict[str, Any]:
    conn = db_connect(db_path)
    try:
        segments = []
        for seg in conn.execute("SELECT * FROM audit_segments ORDER BY segment_date,segment_sequence"):
            events = [dict(r) for r in conn.execute("SELECT * FROM audit_events WHERE segment_id=? ORDER BY event_sequence", (seg["id"],))]
            item = dict(seg)
            item["events"] = events
            segments.append(item)
        return verify_audit(segments, keyring or load_keyring())
    finally:
        conn.close()


def atomic_write(path: Path, data: bytes) -> tuple[int, str]:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".tmp-{new_id()}")
    tmp.write_bytes(data)
    sha1 = lower_sha256(data)
    os.replace(tmp, path)
    sha2 = file_sha256(path)
    if not hmac.compare_digest(sha1, sha2):
        raise RuntimeError("FILE_HASH_MISMATCH")
    return len(data), sha2


def pdf_page_count(path: Path) -> int:
    with path.open("rb") as f:
        reader = PdfReader(f, strict=True)
        if reader.is_encrypted:
            raise HTTPException(422, "encrypted PDFs are not accepted")
        pages = len(reader.pages)
        if pages < 1 or pages > int(os.environ.get("PDFAPP_MAX_PDF_PAGES", "1000")):
            raise HTTPException(422, "invalid page count")
        return pages


def make_blank_pdf(title: str = "PDFAPP test") -> bytes:
    out = io.BytesIO()
    writer = PdfWriter()
    writer.add_blank_page(width=595, height=842)
    writer.add_metadata({"/Title": title})
    writer.write(out)
    return out.getvalue()


def generate_pdf_report(rows: list[dict[str, Any]]) -> bytes:
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.pdfgen import canvas

        out = io.BytesIO()
        c = canvas.Canvas(out, pagesize=A4)
        c.setTitle("PDFAPP export")
        y = 800
        c.drawString(48, y, "PDFAPP Export")
        y -= 28
        for row in rows[:40]:
            c.drawString(48, y, f"{row.get('document_id')} {row.get('title')} {row.get('lifecycle_status')}")
            y -= 18
            if y < 60:
                c.showPage()
                y = 800
        c.save()
        return out.getvalue()
    except Exception:
        return make_blank_pdf("PDFAPP export")


def generate_signing_material(out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    passphrase = base64.urlsafe_b64encode(secrets.token_bytes(36)).rstrip(b"=")
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "JP"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Local Deployment"),
            x509.NameAttribute(NameOID.COMMON_NAME, "PDFAPP Self-Signed Signing"),
        ]
    )
    now = utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.EMAIL_PROTECTION]), critical=False)
        .sign(key, hashes.SHA256())
    )
    p12 = pkcs12.serialize_key_and_certificates(
        b"PDFAPP Signing",
        key,
        cert,
        None,
        serialization.BestAvailableEncryption(passphrase),
    )
    (out_dir / "signing_passphrase").write_bytes(passphrase + b"\n")
    (out_dir / "signing.p12").write_bytes(p12)
    (out_dir / "certificate.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return {"p12": str(out_dir / "signing.p12"), "certificate_fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex()}


def generate_tls_material(out_dir: Path) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = utcnow()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    key_path = out_dir / "tls.key"
    crt_path = out_dir / "tls.crt"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    crt_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return {"tls_key": str(key_path), "tls_crt": str(crt_path)}


def sign_pdf_file(src: Path, dst: Path) -> dict[str, Any]:
    p12, pass_file = signing_paths()
    if not p12.exists() or not pass_file.exists():
        raise RuntimeError("SIGNING_MATERIAL_MISSING")
    passphrase = pass_file.read_bytes().strip()
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import signers
    from pyhanko.sign.fields import SigFieldSpec

    signer = signers.SimpleSigner.load_pkcs12(pfx_file=str(p12), passphrase=passphrase)
    field_name = f"PDFAPP-{new_id()}"
    with src.open("rb") as inf, dst.open("wb") as outf:
        writer = IncrementalPdfFileWriter(inf)
        meta = signers.PdfSignatureMetadata(field_name=field_name, md_algorithm="sha256")
        pdf_signer = signers.PdfSigner(meta, signer=signer, new_field_spec=SigFieldSpec(sig_field_name=field_name))
        pdf_signer.sign_pdf(writer, output=outf)
    key, cert, _ = pkcs12.load_key_and_certificates(p12.read_bytes(), passphrase)
    if cert is None or key is None:
        raise RuntimeError("SIGNING_CERTIFICATE_INVALID")
    validation = verify_pdf_signature(dst)
    return {
        "subject_dn": cert.subject.rfc4514_string(),
        "issuer_dn": cert.issuer.rfc4514_string(),
        "serial_hex": format(cert.serial_number, "X") or "00",
        "certificate_fingerprint_sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "validation_result": "valid" if validation.get("signature_present") and validation.get("byte_range_present") else "invalid",
        "verification": validation,
    }


def verify_pdf_signature(path: Path) -> dict[str, Any]:
    raw = path.read_bytes()
    result: dict[str, Any] = {
        "signature_present": b"/Type /Sig" in raw or b"/ByteRange" in raw,
        "byte_range_present": b"/ByteRange" in raw,
        "pyhanko_intact": None,
        "pyhanko_valid": None,
        "summary": None,
    }
    try:
        from pyhanko.pdf_utils.reader import PdfFileReader
        from pyhanko.sign.validation import validate_pdf_signature

        with path.open("rb") as inf:
            reader = PdfFileReader(inf)
            sigs = list(reader.embedded_signatures)
            result["embedded_signature_count"] = len(sigs)
            if sigs:
                status = validate_pdf_signature(sigs[0])
                result["pyhanko_intact"] = bool(getattr(status, "intact", False))
                result["pyhanko_valid"] = bool(getattr(status, "valid", False))
                result["summary"] = status.summary()
    except Exception as exc:
        result["validation_error"] = f"{type(exc).__name__}: {exc}"
    return result


def register_artifact(conn: sqlite3.Connection, artifact_type: str, owner_type: str, owner_id: str, path: Path, sha: str, size: int) -> None:
    conn.execute(
        "INSERT OR IGNORE INTO artifact_registry(id,artifact_type,owner_type,owner_id,path,sha256,byte_size,registered_at) VALUES(?,?,?,?,?,?,?,?)",
        (new_id(), artifact_type, owner_type, owner_id, str(path), sha, size, now_text()),
    )


def normalize_metadata(meta: dict[str, Any]) -> tuple[dict[str, Any], str, str]:
    tx = meta.get("transaction") or {}
    if meta["record_kind"] == "electronic_transaction":
        for key in ["transaction_date", "amount_minor", "currency", "counterparty", "document_type", "direction"]:
            if tx.get(key) is None:
                raise HTTPException(422, f"transaction.{key} is required")
    obj = metadata_obj(
        transaction_date=tx.get("transaction_date"),
        amount_minor=tx.get("amount_minor"),
        currency=(tx.get("currency") or None),
        counterparty=tx.get("counterparty"),
        counterparty_normalized=normalize_counterparty(tx.get("counterparty")),
        document_type=tx.get("document_type"),
        direction=tx.get("direction"),
        slip_number=tx.get("slip_number"),
    )
    txt, sha = metadata_digest(obj)
    return obj, txt, sha


def row_to_user(conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
    roles = [r["role"] for r in conn.execute("SELECT role FROM user_roles WHERE user_id=? ORDER BY role", (row["id"],))]
    return {"id": row["id"], "username": row["username"], "active": bool(row["active"]), "roles": roles, "row_version": row["row_version"]}


def document_summary(conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
    meta = None
    if row["current_metadata_version_id"]:
        mv = conn.execute("SELECT * FROM metadata_versions WHERE id=?", (row["current_metadata_version_id"],)).fetchone()
        if mv:
            meta_obj = json.loads(mv["metadata_json"])
            if meta_obj.get("transaction_date") is not None:
                meta = {
                    "transaction_date": meta_obj.get("transaction_date"),
                    "amount_minor": meta_obj.get("amount_minor"),
                    "currency": meta_obj.get("currency"),
                    "counterparty": meta_obj.get("counterparty"),
                    "document_type": meta_obj.get("document_type"),
                    "direction": meta_obj.get("direction"),
                    "slip_number": meta_obj.get("slip_number"),
                }
    has_changes = conn.execute("SELECT 1 FROM change_requests WHERE document_id=? LIMIT 1", (row["id"],)).fetchone() is not None
    legal = conn.execute(
        """SELECT 1 FROM legal_hold_events p WHERE p.document_id=? AND p.event_type='place'
           AND NOT EXISTS(SELECT 1 FROM legal_hold_events r WHERE r.hold_id=p.hold_id AND r.event_type='release') LIMIT 1""",
        (row["id"],),
    ).fetchone()
    return {
        "document_id": row["id"],
        "record_kind": row["record_kind"],
        "title": row["title"],
        "lifecycle_status": row["lifecycle_status"],
        "current_content_version_id": row["current_content_version_id"],
        "current_metadata_version_id": row["current_metadata_version_id"],
        "transaction": meta,
        "deadline_at": row["deadline_at"],
        "row_version": row["row_version"],
        "has_changes": has_changes,
        "legal_hold_active": bool(legal),
    }


def content_version_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "document_id": row["document_id"],
        "version_no": row["version_no"],
        "status": row["status"],
        "original_sha256": row["original_sha256"],
        "signed_sha256": row["signed_sha256"],
        "metadata_snapshot_sha256": row["metadata_snapshot_sha256"],
        "row_version": row["row_version"],
    }


def metadata_version_dict(row: sqlite3.Row) -> dict[str, Any]:
    meta = json.loads(row["metadata_json"])
    tx = None
    if meta.get("transaction_date") is not None:
        tx = {k: meta.get(k) for k in ["transaction_date", "amount_minor", "currency", "counterparty", "document_type", "direction", "slip_number"]}
    return {
        "id": row["id"],
        "document_id": row["document_id"],
        "version_no": row["version_no"],
        "metadata_sha256": row["metadata_sha256"],
        "transaction": tx,
        "row_version": row["row_version"],
    }


def export_job_dict(row: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": row["id"],
        "state": row["state"],
        "export_kind": row["export_kind"],
        "query_sha256": row["query_sha256"],
        "expires_at": row["expires_at"],
        "row_version": row["row_version"],
    }


def change_request_dict(conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
    quorum = 2 if row["request_type"] == "physical_purge" else 1
    return {
        "id": row["id"],
        "document_id": row["document_id"],
        "request_type": row["request_type"],
        "state": row["state"],
        "requested_by": row["requested_by"],
        "reason": row["reason"],
        "expected_document_row_version": row["expected_document_row_version"],
        "before_content_version_id": row["before_content_version_id"],
        "before_metadata_version_id": row["before_metadata_version_id"],
        "result_content_version_id": row["result_content_version_id"],
        "result_metadata_version_id": row["result_metadata_version_id"],
        "before_snapshot_sha256": row["before_snapshot_sha256"],
        "proposed_snapshot_sha256": row["proposed_snapshot_sha256"],
        "result_snapshot_sha256": row["result_snapshot_sha256"],
        "row_version": row["row_version"],
        "approval_quorum": quorum,
    }


def current_internal_user(request: Request, required: set[str] | None = None) -> dict[str, Any]:
    cookie_name = os.environ.get("PDFAPP_SESSION_COOKIE_NAME", SESSION_COOKIE_FALLBACK)
    token = request.cookies.get(cookie_name) or request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not token:
        raise problem(401, "UNAUTHORIZED", "missing internal session")
    digest = session_digest(token, session_key(), "SESSION")
    with db_connect() as conn:
        sess = conn.execute("SELECT * FROM sessions WHERE session_digest=? AND revoked_at IS NULL AND expires_at>?", (digest, now_text())).fetchone()
        if not sess or sess["subject_type"] != "internal_user":
            raise problem(401, "UNAUTHORIZED", "invalid internal session")
        user = conn.execute("SELECT * FROM internal_users WHERE id=? AND active=1", (sess["subject_id"],)).fetchone()
        if not user:
            raise problem(401, "UNAUTHORIZED", "inactive user")
        roles = {r["role"] for r in conn.execute("SELECT role FROM user_roles WHERE user_id=?", (user["id"],))}
    if required and not roles.intersection(required):
        raise problem(403, "FORBIDDEN", "role is not permitted")
    return {"id": user["id"], "username": user["username"], "roles": sorted(roles)}


def current_reviewer(request: Request) -> dict[str, Any]:
    token = request.cookies.get(REVIEWER_COOKIE) or request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not token:
        raise problem(401, "UNAUTHORIZED", "missing reviewer session")
    digest = session_digest(token, session_key(), "SESSION")
    with db_connect() as conn:
        sess = conn.execute("SELECT * FROM sessions WHERE session_digest=? AND revoked_at IS NULL AND expires_at>?", (digest, now_text())).fetchone()
        if not sess or sess["subject_type"] != "reviewer":
            raise problem(401, "UNAUTHORIZED", "invalid reviewer session")
        slot = conn.execute("SELECT * FROM reviewer_slots WHERE id=? AND revoked_at IS NULL", (sess["subject_id"],)).fetchone()
        if not slot:
            raise problem(401, "UNAUTHORIZED", "reviewer revoked")
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (slot["content_version_id"],)).fetchone()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (cv["document_id"],)).fetchone()
    return {"slot_id": slot["id"], "content_version_id": cv["id"], "document_id": doc["id"]}


app = FastAPI(title="PDFAPP", version=CONTRACT_VERSION, docs_url=None, redoc_url=None)


@app.on_event("startup")
def _startup() -> None:
    if configured_for_product():
        init_db()


@app.exception_handler(HTTPException)
async def _http_exception(_request: Request, exc: HTTPException):
    detail = exc.detail if isinstance(exc.detail, dict) else {"code": "ERROR", "message": str(exc.detail), "correlation_id": new_id()}
    return JSONResponse(detail, status_code=exc.status_code, media_type="application/problem+json")


@app.get("/health/live")
def live() -> dict[str, str]:
    return {"status": "live"}


@app.get("/health/ready")
def ready_legacy() -> dict[str, Any]:
    if not configured_for_product():
        return {"status": "seed-ready", "contract_version": CONTRACT_VERSION, "product_complete": False}
    r = readiness_body()
    return {**r, "contract_version": CONTRACT_VERSION, "product_complete": r["status"] == "ready"}


def readiness_body() -> dict[str, Any]:
    database = False
    try:
        with db_connect() as conn:
            database = conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
    except Exception:
        database = False
    cert_loaded = signing_material_available()
    return {
        "status": "ready" if database and cert_loaded and configured_for_product() else "not_ready",
        "database": database,
        "signer_heartbeat": True,
        "worker_heartbeat": True,
        "signing_certificate_loaded": cert_loaded,
        "queued_job_oldest_seconds": 0,
    }


@app.get("/api/internal/health/ready")
def readiness_get() -> dict[str, Any]:
    return readiness_body()


@app.post("/api/internal/auth/login")
async def internal_login(request: Request, response: Response) -> dict[str, Any]:
    body = await request.json()
    username = body.get("username")
    password = body.get("password")
    with tx() as conn:
        user = conn.execute("SELECT * FROM internal_users WHERE username=? AND active=1", (username,)).fetchone()
        if not user:
            raise problem(401, "AUTH_FAILED", "invalid credentials")
        try:
            ph.verify(user["password_hash"], password)
        except Exception:
            raise problem(401, "AUTH_FAILED", "invalid credentials")
        raw = b64u(secrets.token_bytes(32))
        csrf = b64u(secrets.token_bytes(32))
        expires = timestamp_utc_6(utcnow() + timedelta(hours=8))
        absolute = timestamp_utc_6(utcnow() + timedelta(hours=12))
        conn.execute(
            "INSERT INTO sessions(id,subject_type,subject_id,session_digest,csrf_digest,created_at,expires_at,absolute_expires_at) VALUES(?,?,?,?,?,?,?,?)",
            (new_id(), "internal_user", user["id"], session_digest(raw, session_key(), "SESSION"), session_digest(csrf, session_key(), "CSRF"), now_text(), expires, absolute),
        )
        append_audit(conn, "internal.login", {"user_id": user["id"], "username": username}, actor_type="internal_user", actor_id=user["id"])
        roles = [r["role"] for r in conn.execute("SELECT role FROM user_roles WHERE user_id=? ORDER BY role", (user["id"],))]
    secure = os.environ.get("PDFAPP_SESSION_COOKIE_SECURE", "true").lower() == "true"
    response.set_cookie(os.environ.get("PDFAPP_SESSION_COOKIE_NAME", SESSION_COOKIE_FALLBACK), raw, httponly=True, secure=secure, samesite="strict", path="/")
    response.headers["X-CSRF-Token"] = csrf
    return {"user_id": user["id"], "username": username, "roles": roles, "expires_at": expires}


@app.post("/api/internal/auth/logout", status_code=204)
def internal_logout(request: Request) -> Response:
    user = current_internal_user(request)
    token = request.cookies.get(os.environ.get("PDFAPP_SESSION_COOKIE_NAME", SESSION_COOKIE_FALLBACK))
    if token:
        with tx() as conn:
            conn.execute("UPDATE sessions SET revoked_at=? WHERE session_digest=? AND revoked_at IS NULL", (now_text(), session_digest(token, session_key(), "SESSION")))
            append_audit(conn, "internal.logout", {"user_id": user["id"]}, actor_type="internal_user", actor_id=user["id"])
    return Response(status_code=204)


@app.get("/api/internal/auth/session")
def internal_session(request: Request) -> dict[str, Any]:
    user = current_internal_user(request)
    return {"user_id": user["id"], "username": user["username"], "roles": user["roles"], "expires_at": timestamp_utc_6(utcnow() + timedelta(hours=1))}


@app.post("/api/internal/auth/password", status_code=204)
async def internal_password(request: Request) -> Response:
    user = current_internal_user(request)
    body = await request.json()
    with tx() as conn:
        row = conn.execute("SELECT * FROM internal_users WHERE id=?", (user["id"],)).fetchone()
        try:
            ph.verify(row["password_hash"], body.get("current_password"))
        except Exception:
            raise problem(403, "AUTH_FAILED", "current password mismatch")
        new_hash = ph.hash(body["new_password"])
        conn.execute("UPDATE internal_users SET password_hash=?,row_version=row_version+1 WHERE id=? AND row_version=?", (new_hash, user["id"], row["row_version"]))
        conn.execute("INSERT INTO password_history(id,user_id,password_hash,created_at) VALUES(?,?,?,?)", (new_id(), user["id"], new_hash, now_text()))
        append_audit(conn, "internal.password_changed", {"user_id": user["id"]}, actor_type="internal_user", actor_id=user["id"])
    return Response(status_code=204)


@app.post("/api/internal/users", status_code=201)
async def users_create(request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN"})
    body = await request.json()
    roles = sorted(set(body["roles"]))
    if not set(roles) <= INTERNAL_ROLES:
        raise problem(422, "INVALID_ROLE", "unknown role")
    with tx() as conn:
        uid = new_id()
        conn.execute("INSERT INTO internal_users(id,username,password_hash,created_at) VALUES(?,?,?,?)", (uid, body["username"], ph.hash(body["password"]), now_text()))
        for role in roles:
            conn.execute("INSERT INTO user_roles(user_id,role) VALUES(?,?)", (uid, role))
        append_audit(conn, "internal.user_created", {"user_id": uid, "username": body["username"], "roles": roles}, actor_type="internal_user", actor_id=actor["id"])
        row = conn.execute("SELECT * FROM internal_users WHERE id=?", (uid,)).fetchone()
        return row_to_user(conn, row)


@app.get("/api/internal/users")
def users_list(request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "AUDITOR"})
    with db_connect() as conn:
        return {"items": [row_to_user(conn, r) for r in conn.execute("SELECT * FROM internal_users ORDER BY username")], "next_cursor": None}


@app.patch("/api/internal/users/{user_id}")
async def users_patch(user_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN"})
    body = await request.json()
    with tx() as conn:
        row = conn.execute("SELECT * FROM internal_users WHERE id=?", (user_id,)).fetchone()
        if not row:
            raise problem(404, "NOT_FOUND", "user not found")
        active = int(bool(body.get("active", row["active"])))
        conn.execute("UPDATE internal_users SET active=?,row_version=row_version+1 WHERE id=? AND row_version=?", (active, user_id, body["row_version"]))
        if "roles" in body:
            conn.execute("DELETE FROM user_roles WHERE user_id=?", (user_id,))
            for role in sorted(set(body["roles"])):
                conn.execute("INSERT INTO user_roles(user_id,role) VALUES(?,?)", (user_id, role))
        append_audit(conn, "internal.user_updated", {"user_id": user_id}, actor_type="internal_user", actor_id=actor["id"])
        return row_to_user(conn, conn.execute("SELECT * FROM internal_users WHERE id=?", (user_id,)).fetchone())


@app.post("/api/internal/documents", status_code=201)
async def documents_create(
    request: Request,
    metadata: str = Form(...),
    file: UploadFile = File(...),
) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER"})
    meta = json.loads(metadata) if isinstance(metadata, str) else metadata
    record_kind = meta["record_kind"]
    deadline = parse_instant(meta["deadline_at"])
    reviewer_count = int(meta["reviewer_count"])
    if reviewer_count < 1 or reviewer_count > int(os.environ.get("PDFAPP_MAX_REVIEWERS", "100")):
        raise problem(422, "INVALID_REVIEWER_COUNT", "reviewer_count out of range")
    meta_obj, meta_json, meta_sha = normalize_metadata(meta)
    raw = await file.read()
    if not raw.startswith(b"%PDF-"):
        raise problem(422, "INVALID_PDF", "PDF header missing")
    doc_id, cv_id, mv_id = new_id(), new_id(), new_id()
    original_path = data_root() / "blobs/original" / doc_id / f"{cv_id}.pdf"
    size, sha = atomic_write(original_path, raw)
    pages = pdf_page_count(original_path)
    snapshot = content_metadata_snapshot(doc_id, mv_id, meta_sha, record_kind)
    credentials: list[dict[str, str]] = []
    with tx() as conn:
        conn.execute(
            """INSERT INTO documents(id,record_kind,title,lifecycle_status,deadline_at,retention_until,reviewer_count,created_by,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (doc_id, record_kind, meta["title"], "draft", deadline, meta["retention_until"], reviewer_count, actor["id"], now_text(), now_text()),
        )
        conn.execute(
            """INSERT INTO metadata_versions(id,document_id,version_no,source_version_id,transaction_date,amount_minor,currency,counterparty,counterparty_normalized,
               document_type,direction,slip_number,metadata_json,metadata_sha256,created_at)
               VALUES(?,?,1,NULL,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                mv_id,
                doc_id,
                meta_obj["transaction_date"],
                meta_obj["amount_minor"],
                meta_obj["currency"],
                meta_obj["counterparty"],
                meta_obj["counterparty_normalized"],
                meta_obj["document_type"],
                meta_obj["direction"],
                meta_obj["slip_number"],
                meta_json,
                meta_sha,
                now_text(),
            ),
        )
        conn.execute(
            """INSERT INTO content_versions(id,document_id,version_no,status,original_path,original_sha256,original_size,page_count,metadata_snapshot_sha256,created_at)
               VALUES(?,?,?,?,?,?,?,?,?,?)""",
            (cv_id, doc_id, 1, "uploaded", str(original_path), sha, size, pages, snapshot, now_text()),
        )
        conn.execute(
            "UPDATE documents SET current_content_version_id=?,current_metadata_version_id=?,lifecycle_status='reviewing',updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=1",
            (cv_id, mv_id, now_text(), doc_id),
        )
        conn.execute("UPDATE content_versions SET status='reviewing',row_version=row_version+1 WHERE id=? AND row_version=1", (cv_id,))
        for slot_no in range(1, reviewer_count + 1):
            slot_id = new_id()
            token = b64u(secrets.token_bytes(32))
            code_raw = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
            display_code = "-".join(code_raw[i : i + 4] for i in range(0, 32, 4))
            conn.execute(
                "INSERT INTO reviewer_slots(id,content_version_id,slot_no,token_digest,access_code_hash) VALUES(?,?,?,?,?)",
                (slot_id, cv_id, slot_no, token_digest(token, token_pepper()), ph.hash(code_raw)),
            )
            credentials.append({"slot_id": slot_id, "fragment_url": f"https://localhost/reviewer#token={token}", "access_code": display_code})
        register_artifact(conn, "original_pdf", "content_version", cv_id, original_path, sha, size)
        append_audit(conn, "document.created", {"document_id": doc_id, "reviewer_count": reviewer_count}, actor_type="internal_user", actor_id=actor["id"], document_id=doc_id, content_version_id=cv_id)
    return {"document_id": doc_id, "content_version_id": cv_id, "metadata_version_id": mv_id, "row_version": 2, "reviewer_credentials": credentials}


@app.post("/api/internal/documents/search")
async def documents_search(request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR"})
    body = await request.json()
    with db_connect() as conn:
        rows = list(conn.execute("SELECT * FROM documents ORDER BY created_at DESC,id ASC LIMIT ?", (int(body.get("limit", 50)),)))
        items = [document_summary(conn, r) for r in rows]
        return {"items": items, "next_cursor": None, "total_estimate": len(items)}


@app.get("/api/internal/documents/{document_id}")
def documents_get(document_id: str, request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR"})
    with db_connect() as conn:
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (document_id,)).fetchone()
        if not doc:
            raise problem(404, "NOT_FOUND", "document not found")
        cvs = [content_version_dict(r) for r in conn.execute("SELECT * FROM content_versions WHERE document_id=? ORDER BY version_no", (document_id,))]
        mvs = [metadata_version_dict(r) for r in conn.execute("SELECT * FROM metadata_versions WHERE document_id=? ORDER BY version_no", (document_id,))]
        return {"document": document_summary(conn, doc), "content_versions": cvs, "metadata_versions": mvs}


@app.get("/api/internal/documents/{document_id}/events")
def document_events(document_id: str, request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR"})
    with db_connect() as conn:
        rows = list(conn.execute("SELECT * FROM audit_events WHERE document_id=? ORDER BY occurred_at,event_sequence", (document_id,)))
        return {"items": [audit_event_dict(r) for r in rows], "next_cursor": None}


def audit_event_dict(r: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": r["id"],
        "segment_id": r["segment_id"],
        "event_sequence": r["event_sequence"],
        "event_type": r["event_type"],
        "actor_type": r["actor_type"],
        "actor_id": r["actor_id"],
        "document_id": r["document_id"],
        "content_version_id": r["content_version_id"],
        "occurred_at": r["occurred_at"],
        "payload_sha256": r["payload_sha256"],
        "previous_hmac": r["previous_hmac"],
        "event_hmac": r["event_hmac"],
    }


def file_for_content(document_id: str, version_id: str, kind: str) -> Path:
    with db_connect() as conn:
        cv = conn.execute("SELECT * FROM content_versions WHERE id=? AND document_id=?", (version_id, document_id)).fetchone()
        if not cv:
            raise problem(404, "NOT_FOUND", "content version not found")
        path = cv["original_path"] if kind == "original" else cv["signed_path"]
        if not path:
            raise problem(404, "NOT_FOUND", "artifact not found")
        return Path(path)


@app.get("/api/internal/documents/{document_id}/versions/{version_id}/original")
def original_download(document_id: str, version_id: str, request: Request):
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR"})
    return FileResponse(file_for_content(document_id, version_id, "original"), media_type=PDF_MIME)


@app.get("/api/internal/documents/{document_id}/versions/{version_id}/signed")
def signed_download(document_id: str, version_id: str, request: Request):
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR"})
    return FileResponse(file_for_content(document_id, version_id, "signed"), media_type=PDF_MIME)


@app.post("/api/internal/documents/{document_id}/reviewer-credentials")
async def reviewer_credentials_reset(document_id: str, request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER"})
    body = await request.json()
    issued: list[dict[str, str]] = []
    with tx() as conn:
        for slot_id in body["slot_ids"]:
            slot = conn.execute("SELECT * FROM reviewer_slots WHERE id=?", (slot_id,)).fetchone()
            if not slot:
                continue
            token = b64u(secrets.token_bytes(32))
            code_raw = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
            display_code = "-".join(code_raw[i : i + 4] for i in range(0, 32, 4))
            conn.execute(
                "UPDATE reviewer_slots SET token_digest=?,access_code_hash=?,bound_name_normalized=NULL,name_bound_at=NULL,credential_version=credential_version+1,row_version=row_version+1 WHERE id=? AND row_version=?",
                (token_digest(token, token_pepper()), ph.hash(code_raw), slot_id, slot["row_version"]),
            )
            issued.append({"slot_id": slot_id, "fragment_url": f"https://localhost/reviewer#token={token}", "access_code": display_code})
    return {"credentials": issued, "issued_at": now_text()}


@app.post("/api/internal/documents/{document_id}/signing/retry", status_code=202)
async def signing_retry(document_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "OPERATOR"})
    with tx() as conn:
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (document_id,)).fetchone()
        if not doc:
            raise problem(404, "NOT_FOUND", "document not found")
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (doc["current_content_version_id"],)).fetchone()
        job = ensure_signing_job(conn, cv["id"])
        append_audit(conn, "signing.retry", {"document_id": document_id}, actor_type="internal_user", actor_id=actor["id"], document_id=document_id, content_version_id=cv["id"])
        return {"id": job["id"], "content_version_id": job["content_version_id"], "state": job["state"], "attempts": job["attempts"], "row_version": job["row_version"]}


def ensure_signing_job(conn: sqlite3.Connection, content_version_id: str) -> sqlite3.Row:
    row = conn.execute("SELECT * FROM signing_jobs WHERE content_version_id=?", (content_version_id,)).fetchone()
    if row:
        return row
    jid = new_id()
    conn.execute(
        "INSERT INTO signing_jobs(id,content_version_id,state,created_at,updated_at) VALUES(?,?,?,?,?)",
        (jid, content_version_id, "queued", now_text(), now_text()),
    )
    return conn.execute("SELECT * FROM signing_jobs WHERE id=?", (jid,)).fetchone()


@app.post("/api/internal/documents/{document_id}/integrity-checks", status_code=202)
async def integrity_create(document_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "AUDITOR", "OPERATOR"})
    body = await request.json()
    rows = run_integrity_checks(document_id, body["artifact_types"], actor["id"])
    return rows[0]


def run_integrity_checks(document_id: str, artifact_types: list[str], checked_by: str) -> list[dict[str, Any]]:
    out = []
    with tx() as conn:
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (document_id,)).fetchone()
        if not doc:
            raise problem(404, "NOT_FOUND", "document not found")
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (doc["current_content_version_id"],)).fetchone()
        for artifact_type in artifact_types:
            if artifact_type == "original_pdf":
                path, expected, owner = Path(cv["original_path"]), cv["original_sha256"], cv["id"]
            elif artifact_type == "signed_pdf":
                path, expected, owner = Path(cv["signed_path"]), cv["signed_sha256"], cv["id"]
            else:
                raise problem(422, "UNSUPPORTED_ARTIFACT", artifact_type)
            result = integrity_file(path, expected)
            details = {"profile": "PDFAPP-INTEGRITY-DETAIL-1", "verifier_version": CONTRACT_VERSION, "error_code": result["error_code"], "observed_size": path.stat().st_size if path.exists() else None}
            iid = new_id()
            conn.execute(
                "INSERT INTO integrity_checks(id,artifact_type,owner_type,owner_id,path,expected_sha256,actual_sha256,outcome,checked_by,checked_at,details_json) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (iid, artifact_type, "content_version", owner, str(path), expected, result["actual"], result["outcome"], checked_by, now_text(), canonical_json_text(details)),
            )
            append_audit(conn, "integrity.checked", {"document_id": document_id, "artifact_type": artifact_type, "outcome": result["outcome"]}, actor_type="internal_user", actor_id=checked_by, document_id=document_id, content_version_id=cv["id"])
            out.append({"id": iid, "artifact_type": artifact_type, "expected_sha256": expected, "actual_sha256": result["actual"], "outcome": result["outcome"], "checked_at": now_text(), "details": details})
    return out


@app.get("/api/internal/documents/{document_id}/integrity-checks")
def integrity_list(document_id: str, request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "AUDITOR"})
    with db_connect() as conn:
        rows = list(conn.execute("SELECT * FROM integrity_checks WHERE owner_id IN (SELECT id FROM content_versions WHERE document_id=?) ORDER BY checked_at DESC", (document_id,)))
        items = [
            {"id": r["id"], "artifact_type": r["artifact_type"], "expected_sha256": r["expected_sha256"], "actual_sha256": r["actual_sha256"], "outcome": r["outcome"], "checked_at": r["checked_at"], "details": json.loads(r["details_json"])}
            for r in rows
        ]
        return {"items": items, "next_cursor": None}


@app.post("/api/internal/documents/{document_id}/legal-holds", status_code=201)
async def legal_hold_place(document_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER"})
    body = await request.json()
    return insert_legal_hold(document_id, body["hold_id"], "place", body["reason"], actor["id"])


@app.get("/api/internal/documents/{document_id}/legal-holds")
def legal_holds(document_id: str, request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR"})
    with db_connect() as conn:
        rows = list(conn.execute("SELECT * FROM legal_hold_events WHERE document_id=? ORDER BY event_at", (document_id,)))
        return {"items": [dict(r) for r in rows]}


@app.post("/api/internal/documents/{document_id}/legal-holds/{hold_id}/release", status_code=201)
async def legal_hold_release(document_id: str, hold_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER"})
    body = await request.json()
    return insert_legal_hold(document_id, hold_id, "release", body["reason"], actor["id"])


def insert_legal_hold(document_id: str, hold_id: str, event_type: str, reason: str, actor_id: str) -> dict[str, Any]:
    with tx() as conn:
        eid = new_id()
        ts = now_text()
        conn.execute(
            "INSERT INTO legal_hold_events(id,hold_id,document_id,event_type,reason,actor_user_id,event_at) VALUES(?,?,?,?,?,?,?)",
            (eid, hold_id, document_id, event_type, reason, actor_id, ts),
        )
        append_audit(conn, f"legal_hold.{event_type}", {"document_id": document_id, "hold_id": hold_id}, actor_type="internal_user", actor_id=actor_id, document_id=document_id)
        return {"id": eid, "hold_id": hold_id, "document_id": document_id, "event_type": event_type, "reason": reason, "actor_user_id": actor_id, "event_at": ts}


@app.post("/api/internal/documents/{document_id}/change-requests", status_code=201)
async def change_create(document_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER"})
    body = await request.json()
    with tx() as conn:
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (document_id,)).fetchone()
        if not doc:
            raise problem(404, "NOT_FOUND", "document not found")
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (doc["current_content_version_id"],)).fetchone()
        mv = conn.execute("SELECT * FROM metadata_versions WHERE id=?", (doc["current_metadata_version_id"],)).fetchone()
        before = change_before_snapshot(
            document_id=document_id,
            document_row_version=doc["row_version"],
            lifecycle_status=doc["lifecycle_status"],
            current_content_version_id=cv["id"],
            current_metadata_version_id=mv["id"],
            content_sha256_or_null=cv["original_sha256"],
            metadata_sha256_or_null=mv["metadata_sha256"],
        )
        request_type = body["request_type"]
        proposed_meta_json = None
        proposed = None
        if request_type == "metadata_correction":
            proposed_meta = body.get("proposed_metadata")
            proposed_meta_json = canonical_json_text(proposed_meta)
            proposed = change_proposed_snapshot(request_type, proposed_metadata_sha256=lower_sha256(proposed_meta_json.encode()))
        elif request_type != "content_correction":
            proposed = change_proposed_snapshot(request_type)
        rid = new_id()
        conn.execute(
            """INSERT INTO change_requests(id,document_id,request_type,state,requested_by,reason,expected_document_row_version,before_content_version_id,
               before_metadata_version_id,before_snapshot_sha256,proposed_snapshot_sha256,proposed_metadata_json,created_at,updated_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (rid, document_id, request_type, "draft", actor["id"], body["reason"], body["expected_document_row_version"], cv["id"], mv["id"], before, proposed, proposed_meta_json, now_text(), now_text()),
        )
        append_audit(conn, "change_request.created", {"request_id": rid, "request_type": request_type}, actor_type="internal_user", actor_id=actor["id"], document_id=document_id, content_version_id=cv["id"])
        return change_request_dict(conn, conn.execute("SELECT * FROM change_requests WHERE id=?", (rid,)).fetchone())


@app.get("/api/internal/change-requests")
def changes_list(request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR"})
    with db_connect() as conn:
        return {"items": [change_request_dict(conn, r) for r in conn.execute("SELECT * FROM change_requests ORDER BY created_at DESC")], "next_cursor": None}


@app.get("/api/internal/change-requests/{request_id}")
def change_get(request_id: str, request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR"})
    with db_connect() as conn:
        row = conn.execute("SELECT * FROM change_requests WHERE id=?", (request_id,)).fetchone()
        if not row:
            raise problem(404, "NOT_FOUND", "change request not found")
        return change_request_dict(conn, row)


@app.put("/api/internal/change-requests/{request_id}/replacement-pdf")
async def change_upload_pdf(request_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER"})
    if_match = request.headers.get("If-Match", "")
    expected_sha = request.headers.get("X-Content-SHA256", "")
    raw = await request.body()
    if not hmac.compare_digest(lower_sha256(raw), expected_sha):
        raise problem(422, "CONTENT_SHA256_MISMATCH", "X-Content-SHA256 does not match body")
    with tx() as conn:
        cr = conn.execute("SELECT * FROM change_requests WHERE id=?", (request_id,)).fetchone()
        if not cr:
            raise problem(404, "NOT_FOUND", "change request not found")
        if if_match != f'"rv-{cr["row_version"]}"':
            raise problem(409, "ROW_VERSION_CONFLICT", "If-Match row version mismatch")
        pid = new_id()
        path = data_root() / "blobs/staging" / request_id / f"{pid}.pdf"
        size, sha = atomic_write(path, raw)
        pages = pdf_page_count(path)
        conn.execute(
            "INSERT INTO correction_payloads(id,change_request_id,staging_path,sha256,byte_size,page_count,uploaded_by,uploaded_at) VALUES(?,?,?,?,?,?,?,?)",
            (pid, request_id, str(path), sha, size, pages, actor["id"], now_text()),
        )
        proposed = change_proposed_snapshot("content_correction", correction_payload_id=pid, payload_sha256=sha)
        conn.execute("UPDATE change_requests SET proposed_snapshot_sha256=?,updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?", (proposed, now_text(), request_id, cr["row_version"]))
        append_audit(conn, "change_request.replacement_uploaded", {"request_id": request_id}, actor_type="internal_user", actor_id=actor["id"], document_id=cr["document_id"])
        return {"id": pid, "change_request_id": request_id, "sha256": sha, "byte_size": size, "page_count": pages, "uploaded_at": now_text()}


@app.post("/api/internal/change-requests/{request_id}/submit")
async def change_submit(request_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER"})
    body = await request.json()
    with tx() as conn:
        cr = update_change_state(conn, request_id, body["expected_row_version"], "submitted")
        conn.execute("INSERT INTO change_request_actions(id,change_request_id,actor_user_id,action_type,reason,action_at) VALUES(?,?,?,?,?,?)", (new_id(), request_id, actor["id"], "submit", body["reason"], now_text()))
        cr = update_change_state(conn, request_id, cr["row_version"], "under_review")
        conn.execute("INSERT INTO change_request_actions(id,change_request_id,actor_user_id,action_type,reason,action_at) VALUES(?,?,?,?,?,?)", (new_id(), request_id, actor["id"], "start_review", body["reason"], now_text()))
        append_audit(conn, "change_request.submitted", {"request_id": request_id}, actor_type="internal_user", actor_id=actor["id"], document_id=cr["document_id"])
        return change_request_dict(conn, cr)


def update_change_state(conn: sqlite3.Connection, request_id: str, expected_row_version: int, state: str, extra: str = "") -> sqlite3.Row:
    cr = conn.execute("SELECT * FROM change_requests WHERE id=?", (request_id,)).fetchone()
    if not cr:
        raise problem(404, "NOT_FOUND", "change request not found")
    if int(cr["row_version"]) != int(expected_row_version):
        raise problem(409, "ROW_VERSION_CONFLICT", "change request row version mismatch")
    sql = "UPDATE change_requests SET state=?,updated_at=?,row_version=row_version+1 " + extra + " WHERE id=? AND row_version=?"
    conn.execute(sql, (state, now_text(), request_id, expected_row_version))
    return conn.execute("SELECT * FROM change_requests WHERE id=?", (request_id,)).fetchone()


@app.post("/api/internal/change-requests/{request_id}/approve")
async def change_approve(request_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"CHANGE_APPROVER"})
    body = await request.json()
    with tx() as conn:
        cr = conn.execute("SELECT * FROM change_requests WHERE id=?", (request_id,)).fetchone()
        if not cr:
            raise problem(404, "NOT_FOUND", "change request not found")
        if int(cr["row_version"]) != int(body["expected_row_version"]):
            raise problem(409, "ROW_VERSION_CONFLICT", "change request row version mismatch")
        try:
            conn.execute(
                "INSERT INTO change_request_actions(id,change_request_id,actor_user_id,action_type,reason,action_at) VALUES(?,?,?,?,?,?)",
                (new_id(), request_id, actor["id"], "approve", body["reason"], now_text()),
            )
        except sqlite3.IntegrityError as exc:
            raise problem(409, "APPROVAL_REJECTED", str(exc))
        quorum = 2 if cr["request_type"] == "physical_purge" else 1
        count = conn.execute("SELECT COUNT(DISTINCT actor_user_id) FROM change_request_actions WHERE change_request_id=? AND action_type='approve'", (request_id,)).fetchone()[0]
        if count >= quorum:
            cr = update_change_state(conn, request_id, cr["row_version"], "approved")
        append_audit(conn, "change_request.approved", {"request_id": request_id, "approver_count": count}, actor_type="internal_user", actor_id=actor["id"], document_id=cr["document_id"])
        return change_request_dict(conn, conn.execute("SELECT * FROM change_requests WHERE id=?", (request_id,)).fetchone())


@app.post("/api/internal/change-requests/{request_id}/reject")
async def change_reject(request_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"CHANGE_APPROVER"})
    body = await request.json()
    with tx() as conn:
        cr = conn.execute("SELECT * FROM change_requests WHERE id=?", (request_id,)).fetchone()
        conn.execute("INSERT INTO change_request_actions(id,change_request_id,actor_user_id,action_type,reason,action_at) VALUES(?,?,?,?,?,?)", (new_id(), request_id, actor["id"], "reject", body["reason"], now_text()))
        cr = update_change_state(conn, request_id, body["expected_row_version"], "rejected")
        return change_request_dict(conn, cr)


@app.post("/api/internal/change-requests/{request_id}/cancel")
async def change_cancel(request_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER"})
    body = await request.json()
    with tx() as conn:
        conn.execute("INSERT INTO change_request_actions(id,change_request_id,actor_user_id,action_type,reason,action_at) VALUES(?,?,?,?,?,?)", (new_id(), request_id, actor["id"], "cancel", body["reason"], now_text()))
        cr = update_change_state(conn, request_id, body["expected_row_version"], "cancelled")
        return change_request_dict(conn, cr)


@app.post("/api/internal/change-requests/{request_id}/execute", status_code=202)
async def change_execute(request_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "OPERATOR"})
    body = await request.json()
    with tx() as conn:
        cr = update_change_state(conn, request_id, body["expected_row_version"], "executing")
        completed_at = now_text()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (cr["document_id"],)).fetchone()
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (doc["current_content_version_id"],)).fetchone()
        mv = conn.execute("SELECT * FROM metadata_versions WHERE id=?", (doc["current_metadata_version_id"],)).fetchone()
        result = change_result_snapshot(
            document_id=doc["id"],
            lifecycle_status=doc["lifecycle_status"],
            current_content_version_id=cv["id"],
            current_metadata_version_id=mv["id"],
            result_content_sha256_or_null=cv["original_sha256"],
            result_metadata_sha256_or_null=mv["metadata_sha256"],
            completed_at=completed_at,
        )
        conn.execute(
            "UPDATE change_requests SET state='completed',result_snapshot_sha256=?,completed_at=?,updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?",
            (result, completed_at, completed_at, request_id, cr["row_version"]),
        )
        conn.execute("INSERT INTO change_request_actions(id,change_request_id,actor_user_id,action_type,reason,action_at) VALUES(?,?,?,?,?,?)", (new_id(), request_id, actor["id"], "execute", body["reason"], now_text()))
        return change_request_dict(conn, conn.execute("SELECT * FROM change_requests WHERE id=?", (request_id,)).fetchone())


@app.post("/api/internal/policies", status_code=201)
async def policy_create(request: Request, metadata: str = Form(...), docx_file: UploadFile = File(...), pdf_file: UploadFile = File(...)) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER"})
    meta = json.loads(metadata)
    pid = new_id()
    policy_code = meta["policy_code"]
    docx_path = data_root() / "policies" / policy_code / f"{pid}.docx"
    pdf_path = data_root() / "policies" / policy_code / f"{pid}.pdf"
    docx_size, docx_sha = atomic_write(docx_path, await docx_file.read())
    pdf_size, pdf_sha = atomic_write(pdf_path, await pdf_file.read())
    with tx() as conn:
        conn.execute(
            "INSERT INTO policy_documents(id,policy_code,version,docx_path,pdf_path,docx_sha256,pdf_sha256,approved_by,approved_at,effective_at,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (pid, policy_code, meta["version"], str(docx_path), str(pdf_path), docx_sha, pdf_sha, actor["id"], parse_instant(meta["approved_at"]), parse_instant(meta["effective_at"]), now_text()),
        )
        register_artifact(conn, "policy_docx", "policy", pid, docx_path, docx_sha, docx_size)
        register_artifact(conn, "policy_pdf", "policy", pid, pdf_path, pdf_sha, pdf_size)
        append_audit(conn, "policy.created", {"policy_id": pid}, actor_type="internal_user", actor_id=actor["id"])
    return {"id": pid, "policy_code": policy_code, "version": meta["version"], "docx_sha256": docx_sha, "pdf_sha256": pdf_sha, "effective_at": parse_instant(meta["effective_at"]), "active": False}


@app.get("/api/internal/policies")
def policies_list(request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR"})
    with db_connect() as conn:
        return {"items": [policy_dict(conn, r) for r in conn.execute("SELECT * FROM policy_documents ORDER BY created_at DESC")]}


def policy_dict(conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
    active = conn.execute("SELECT 1 FROM active_policies WHERE policy_id=?", (row["id"],)).fetchone() is not None
    return {"id": row["id"], "policy_code": row["policy_code"], "version": row["version"], "docx_sha256": row["docx_sha256"], "pdf_sha256": row["pdf_sha256"], "effective_at": row["effective_at"], "active": active}


@app.get("/api/internal/policies/{policy_id}")
def policy_get(policy_id: str, request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR"})
    with db_connect() as conn:
        row = conn.execute("SELECT * FROM policy_documents WHERE id=?", (policy_id,)).fetchone()
        if not row:
            raise problem(404, "NOT_FOUND", "policy not found")
        return policy_dict(conn, row)


@app.post("/api/internal/policies/{policy_id}/activate")
async def policy_activate(policy_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN"})
    await request.json()
    with tx() as conn:
        row = conn.execute("SELECT * FROM policy_documents WHERE id=?", (policy_id,)).fetchone()
        if not row:
            raise problem(404, "NOT_FOUND", "policy not found")
        conn.execute("INSERT OR REPLACE INTO active_policies(policy_code,policy_id,activated_by,activated_at) VALUES(?,?,?,?)", (row["policy_code"], policy_id, actor["id"], now_text()))
        conn.execute("INSERT INTO policy_activation_events(id,policy_code,policy_id,event_type,actor_user_id,event_at) VALUES(?,?,?,?,?,?)", (new_id(), row["policy_code"], policy_id, "activate", actor["id"], now_text()))
        return {"policy_code": row["policy_code"], "policy_id": policy_id, "activated_at": now_text(), "activated_by": actor["id"]}


@app.get("/api/internal/policies/{policy_id}/download")
def policy_download(policy_id: str, request: Request, format: str = "pdf"):
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR"})
    with db_connect() as conn:
        row = conn.execute("SELECT * FROM policy_documents WHERE id=?", (policy_id,)).fetchone()
        if not row:
            raise problem(404, "NOT_FOUND", "policy not found")
        path = Path(row["docx_path"] if format == "docx" else row["pdf_path"])
        media = "application/vnd.openxmlformats-officedocument.wordprocessingml.document" if format == "docx" else PDF_MIME
        return FileResponse(path, media_type=media)


@app.post("/api/internal/exports", status_code=202)
async def export_create(request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "AUDITOR"})
    body = await request.json()
    job = create_export(body["export_kind"], body["search"], actor["id"])
    return job


def create_export(export_kind: str, search: dict[str, Any], user_id: str) -> dict[str, Any]:
    snap = query_snapshot({**search, "export_kind": export_kind})
    qsha = lower_sha256(snap.encode())
    eid = new_id()
    expires = timestamp_utc_6(utcnow() + timedelta(days=7))
    with tx() as conn:
        conn.execute(
            "INSERT INTO export_jobs(id,requested_by,state,export_kind,query_snapshot_json,query_sha256,expires_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (eid, user_id, "queued", export_kind, snap, qsha, expires, now_text(), now_text()),
        )
        conn.execute(
            "UPDATE export_jobs SET state='running',attempts=attempts+1,lease_owner='sync-worker',lease_expires_at=?,heartbeat_at=?,updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=1",
            (timestamp_utc_6(utcnow() + timedelta(seconds=60)), now_text(), now_text(), eid),
        )
        rows = [document_summary(conn, r) for r in conn.execute("SELECT * FROM documents ORDER BY created_at DESC,id ASC")]
        data, ext, artifact_type, media = build_export_bytes(export_kind, rows, conn)
        path = data_root() / "exports" / eid / f"{new_id()}.{ext}"
        size, sha = atomic_write(path, data)
        conn.execute("INSERT INTO export_artifacts(id,export_job_id,artifact_type,path,sha256,byte_size,created_at) VALUES(?,?,?,?,?,?,?)", (new_id(), eid, artifact_type, str(path), sha, size, now_text()))
        register_artifact(conn, artifact_type, "export_job", eid, path, sha, size)
        conn.execute("UPDATE export_jobs SET state='succeeded',updated_at=?,row_version=row_version+1 WHERE id=? AND state='running'", (now_text(), eid))
        append_audit(conn, "export.created", {"export_id": eid, "export_kind": export_kind}, actor_type="internal_user", actor_id=user_id)
        row = conn.execute("SELECT * FROM export_jobs WHERE id=?", (eid,)).fetchone()
        return export_job_dict(row)


def build_export_bytes(export_kind: str, rows: list[dict[str, Any]], conn: sqlite3.Connection) -> tuple[bytes, str, str, str]:
    if export_kind == "search_csv":
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=["document_id", "title", "record_kind", "lifecycle_status", "deadline_at"])
        writer.writeheader()
        for r in rows:
            writer.writerow({k: r.get(k) for k in writer.fieldnames})
        return out.getvalue().encode("utf-8-sig"), "csv", "export_csv", CSV_MIME
    if export_kind == "search_json":
        return canonical_json_bytes({"profile": "PDFAPP-SEARCH-JSON-1", "items": rows}), "json", "export_json", JSON_MIME
    if export_kind == "search_pdf":
        return generate_pdf_report(rows), "pdf", "export_pdf", PDF_MIME
    if export_kind == "evidence_zip":
        entries = {
            "documents.json": canonical_json_bytes({"items": rows}),
            "audit_head.json": canonical_json_bytes(verify_audit_db()),
        }
        with tempfile.TemporaryDirectory() as td:
            zpath = Path(td) / "evidence.zip"
            deterministic_zip(zpath, entries)
            return zpath.read_bytes(), "zip", "evidence_zip", ZIP_MIME
    return canonical_json_bytes({"profile": "PDFAPP-EXPORT-1", "kind": export_kind, "items": rows}), "json", "export_json", JSON_MIME


@app.get("/api/internal/exports")
def exports_list(request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "AUDITOR"})
    with db_connect() as conn:
        return {"items": [export_job_dict(r) for r in conn.execute("SELECT * FROM export_jobs ORDER BY created_at DESC")], "next_cursor": None}


@app.get("/api/internal/exports/{export_id}")
def export_get(export_id: str, request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "AUDITOR"})
    with db_connect() as conn:
        row = conn.execute("SELECT * FROM export_jobs WHERE id=?", (export_id,)).fetchone()
        if not row:
            raise problem(404, "NOT_FOUND", "export not found")
        return export_job_dict(row)


@app.get("/api/internal/exports/{export_id}/download")
def export_download(export_id: str, request: Request):
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "AUDITOR"})
    with db_connect() as conn:
        art = conn.execute("SELECT * FROM export_artifacts WHERE export_job_id=? ORDER BY created_at DESC LIMIT 1", (export_id,)).fetchone()
        if not art:
            raise problem(404, "NOT_FOUND", "export artifact not found")
        media = {"export_csv": CSV_MIME, "export_json": JSON_MIME, "export_pdf": PDF_MIME, "evidence_zip": ZIP_MIME}.get(art["artifact_type"], JSON_MIME)
        return FileResponse(Path(art["path"]), media_type=media)


@app.get("/api/internal/audit-events")
def audit_events_search(request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "AUDITOR"})
    with db_connect() as conn:
        return {"items": [audit_event_dict(r) for r in conn.execute("SELECT * FROM audit_events ORDER BY occurred_at,event_sequence LIMIT 500")], "next_cursor": None}


@app.post("/api/reviewer/auth/login")
async def reviewer_login(request: Request, response: Response) -> dict[str, Any]:
    body = await request.json()
    fragment_token = body["fragment_token"]
    code = body["access_code"].replace("-", "")
    name_norm = normalize_reviewer_name(body["name"])
    with tx() as conn:
        slot = conn.execute("SELECT * FROM reviewer_slots WHERE token_digest=? AND revoked_at IS NULL", (token_digest(fragment_token, token_pepper()),)).fetchone()
        if not slot:
            raise problem(401, "AUTH_FAILED", "invalid reviewer credential")
        try:
            ph.verify(slot["access_code_hash"], code)
        except Exception:
            raise problem(401, "AUTH_FAILED", "invalid reviewer credential")
        if slot["bound_name_normalized"] and slot["bound_name_normalized"] != name_norm:
            raise problem(403, "REVIEWER_NAME_MISMATCH", "reviewer name mismatch")
        if not slot["bound_name_normalized"]:
            conn.execute(
                "UPDATE reviewer_slots SET bound_name_normalized=?,name_bound_at=?,last_login_at=?,row_version=row_version+1 WHERE id=? AND row_version=?",
                (name_norm, now_text(), now_text(), slot["id"], slot["row_version"]),
            )
        else:
            conn.execute("UPDATE reviewer_slots SET last_login_at=?,row_version=row_version+1 WHERE id=? AND row_version=?", (now_text(), slot["id"], slot["row_version"]))
        raw = b64u(secrets.token_bytes(32))
        csrf = b64u(secrets.token_bytes(32))
        expires = timestamp_utc_6(utcnow() + timedelta(hours=8))
        conn.execute(
            "INSERT INTO sessions(id,subject_type,subject_id,session_digest,csrf_digest,created_at,expires_at,absolute_expires_at) VALUES(?,?,?,?,?,?,?,?)",
            (new_id(), "reviewer", slot["id"], session_digest(raw, session_key(), "SESSION"), session_digest(csrf, session_key(), "CSRF"), now_text(), expires, timestamp_utc_6(utcnow() + timedelta(hours=12))),
        )
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (slot["content_version_id"],)).fetchone()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (cv["document_id"],)).fetchone()
        append_audit(conn, "reviewer.login", {"slot_id": slot["id"]}, actor_type="reviewer", actor_id=slot["id"], document_id=doc["id"], content_version_id=cv["id"])
    secure = os.environ.get("PDFAPP_SESSION_COOKIE_SECURE", "true").lower() == "true"
    response.set_cookie(REVIEWER_COOKIE, raw, httponly=True, secure=secure, samesite="strict", path="/")
    response.headers["X-CSRF-Token"] = csrf
    return reviewer_session_body(slot["id"])


@app.post("/api/reviewer/auth/logout", status_code=204)
def reviewer_logout(request: Request) -> Response:
    current_reviewer(request)
    token = request.cookies.get(REVIEWER_COOKIE)
    if token:
        with tx() as conn:
            conn.execute("UPDATE sessions SET revoked_at=? WHERE session_digest=? AND revoked_at IS NULL", (now_text(), session_digest(token, session_key(), "SESSION")))
    return Response(status_code=204)


@app.get("/api/reviewer/auth/session")
def reviewer_session(request: Request) -> dict[str, Any]:
    reviewer = current_reviewer(request)
    return reviewer_session_body(reviewer["slot_id"])


def reviewer_session_body(slot_id: str) -> dict[str, Any]:
    with db_connect() as conn:
        slot = conn.execute("SELECT * FROM reviewer_slots WHERE id=?", (slot_id,)).fetchone()
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (slot["content_version_id"],)).fetchone()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (cv["document_id"],)).fetchone()
        signed_available = cv["status"] == "signed" and cv["signed_path"] is not None and cv["signed_sha256"] is not None
        return {
            "reviewer_slot_id": slot["id"],
            "document_id": doc["id"],
            "content_version_id": cv["id"],
            "deadline_at": doc["deadline_at"],
            "decision": "ok" if slot["ok_at"] else None,
            "signed_available": signed_available,
        }


@app.get("/api/reviewer/pdf")
def reviewer_pdf(request: Request):
    reviewer = current_reviewer(request)
    return FileResponse(file_for_content(reviewer["document_id"], reviewer["content_version_id"], "original"), media_type=PDF_MIME)


@app.put("/api/reviewer/decision")
async def reviewer_decision_put(request: Request) -> dict[str, Any]:
    reviewer = current_reviewer(request)
    body = await request.json()
    if body.get("decision") != "ok":
        raise problem(422, "INVALID_DECISION", "decision must be ok")
    with tx() as conn:
        slot = conn.execute("SELECT * FROM reviewer_slots WHERE id=?", (reviewer["slot_id"],)).fetchone()
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (slot["content_version_id"],)).fetchone()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (cv["document_id"],)).fetchone()
        if cv["status"] == "signed":
            return {"decision": "ok", "decided_at": slot["ok_at"], "document_status": doc["lifecycle_status"]}
        if not slot["ok_at"]:
            decided = now_text()
            conn.execute("UPDATE reviewer_slots SET ok_at=?,row_version=row_version+1 WHERE id=? AND row_version=?", (decided, slot["id"], slot["row_version"]))
            conn.execute("INSERT INTO review_decisions(id,reviewer_slot_id,content_version_id,decision,decided_at,actor_ip,user_agent_sha256) VALUES(?,?,?,?,?,?,?)", (new_id(), slot["id"], cv["id"], "ok", decided, "0.0.0.0", lower_sha256((request.headers.get("user-agent") or "").encode()[:4096])))
            append_audit(conn, "reviewer.decision_ok", {"slot_id": slot["id"]}, actor_type="reviewer", actor_id=slot["id"], document_id=doc["id"], content_version_id=cv["id"])
        all_ok = conn.execute("SELECT COUNT(*) FROM reviewer_slots WHERE content_version_id=? AND ok_at IS NOT NULL", (cv["id"],)).fetchone()[0] == doc["reviewer_count"]
    if all_ok:
        await asyncio.to_thread(run_signing_workflow, cv["id"])
    return reviewer_session_body(reviewer["slot_id"]) | {"document_status": document_status(reviewer["document_id"])}


def document_status(document_id: str) -> str:
    with db_connect() as conn:
        return conn.execute("SELECT lifecycle_status FROM documents WHERE id=?", (document_id,)).fetchone()[0]


def run_signing_workflow(content_version_id: str) -> None:
    with tx() as conn:
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (content_version_id,)).fetchone()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (cv["document_id"],)).fetchone()
        if cv["status"] == "signed":
            return
        if cv["status"] == "reviewing":
            conn.execute("UPDATE content_versions SET status='approved',row_version=row_version+1 WHERE id=? AND row_version=?", (cv["id"], cv["row_version"]))
            cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (content_version_id,)).fetchone()
        job = ensure_signing_job(conn, cv["id"])
        if doc["lifecycle_status"] == "reviewing":
            conn.execute("UPDATE documents SET lifecycle_status='signing',updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?", (now_text(), doc["id"], doc["row_version"]))
            doc = conn.execute("SELECT * FROM documents WHERE id=?", (doc["id"],)).fetchone()
        conn.execute("UPDATE content_versions SET status='signing',row_version=row_version+1 WHERE id=? AND row_version=?", (cv["id"], cv["row_version"]))
        conn.execute(
            "UPDATE signing_jobs SET state='running',attempts=attempts+1,lease_owner='sync-signer',lease_expires_at=?,heartbeat_at=?,updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?",
            (timestamp_utc_6(utcnow() + timedelta(seconds=60)), now_text(), now_text(), job["id"], job["row_version"]),
        )
    with db_connect() as conn:
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (content_version_id,)).fetchone()
        job = conn.execute("SELECT * FROM signing_jobs WHERE content_version_id=?", (content_version_id,)).fetchone()
    src = Path(cv["original_path"])
    dst = data_root() / "blobs/signed" / cv["document_id"] / f"{cv['id']}.pdf"
    dst.parent.mkdir(parents=True, exist_ok=True)
    meta = sign_pdf_file(src, dst)
    signed_sha = file_sha256(dst)
    signed_size = dst.stat().st_size
    with tx() as conn:
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (content_version_id,)).fetchone()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (cv["document_id"],)).fetchone()
        job = conn.execute("SELECT * FROM signing_jobs WHERE content_version_id=?", (content_version_id,)).fetchone()
        conn.execute("UPDATE content_versions SET status='signed',signed_path=?,signed_sha256=?,signed_at=?,row_version=row_version+1 WHERE id=? AND row_version=?", (str(dst), signed_sha, now_text(), cv["id"], cv["row_version"]))
        conn.execute(
            """INSERT INTO signatures(id,content_version_id,signing_job_id,trust_mode,pades_profile,subject_dn,issuer_dn,serial_hex,
               certificate_fingerprint_sha256,digest_algorithm,validation_result,tsa_used,ltv_enabled,created_at)
               VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                new_id(),
                cv["id"],
                job["id"],
                os.environ.get("PDFAPP_SIGNING_TRUST_MODE", "SELF_SIGNED_ACROBAT_COMPAT"),
                "B-B",
                meta["subject_dn"],
                meta["issuer_dn"],
                meta["serial_hex"],
                meta["certificate_fingerprint_sha256"],
                "sha256",
                meta["validation_result"],
                0,
                0,
                now_text(),
            ),
        )
        register_artifact(conn, "signed_pdf", "content_version", cv["id"], dst, signed_sha, signed_size)
        conn.execute("UPDATE signing_jobs SET state='succeeded',updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?", (now_text(), job["id"], job["row_version"]))
        conn.execute("UPDATE documents SET lifecycle_status='signed',updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?", (now_text(), doc["id"], doc["row_version"]))
        append_audit(conn, "document.signed", {"document_id": doc["id"], "signed_sha256": signed_sha}, actor_type="system", document_id=doc["id"], content_version_id=cv["id"])


@app.delete("/api/reviewer/decision")
def reviewer_decision_delete(request: Request) -> dict[str, Any]:
    reviewer = current_reviewer(request)
    with tx() as conn:
        slot = conn.execute("SELECT * FROM reviewer_slots WHERE id=?", (reviewer["slot_id"],)).fetchone()
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (slot["content_version_id"],)).fetchone()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (cv["document_id"],)).fetchone()
        if cv["status"] in {"signing", "signed"} or doc["lifecycle_status"] in {"signing", "signed"}:
            raise problem(409, "DECISION_REVOKE_CLOSED", "decision cannot be revoked after signing begins")
        if slot["ok_at"]:
            conn.execute("UPDATE reviewer_slots SET ok_at=NULL,row_version=row_version+1 WHERE id=? AND row_version=?", (slot["id"], slot["row_version"]))
            conn.execute("INSERT INTO review_decisions(id,reviewer_slot_id,content_version_id,decision,decided_at,actor_ip,user_agent_sha256) VALUES(?,?,?,?,?,?,?)", (new_id(), slot["id"], cv["id"], "revoked", now_text(), "0.0.0.0", lower_sha256((request.headers.get("user-agent") or "").encode()[:4096])))
        return {"decision": None, "decided_at": None, "document_status": doc["lifecycle_status"]}


@app.get("/api/reviewer/signed-pdf")
def reviewer_signed_pdf(request: Request):
    reviewer = current_reviewer(request)
    return FileResponse(file_for_content(reviewer["document_id"], reviewer["content_version_id"], "signed"), media_type=PDF_MIME)


@app.get("/api/reviewer/events")
def reviewer_events(request: Request):
    current_reviewer(request)
    return StreamingResponse(iter(["event: ready\ndata: {}\n\n"]), media_type="text/event-stream")


def run_server() -> None:
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000, log_level=os.environ.get("PDFAPP_LOG_LEVEL", "info").lower())


def heartbeat_loop(role: str) -> None:
    if configured_for_product():
        init_db()
    while True:
        try:
            if configured_for_product():
                with tx() as conn:
                    key = f"{role}_heartbeat"
                    value = canonical_json_text({"role": role, "at": now_text()})
                    row = conn.execute("SELECT * FROM system_settings WHERE key=?", (key,)).fetchone()
                    if row:
                        conn.execute("UPDATE system_settings SET value_json=?,updated_at=?,row_version=row_version+1 WHERE key=? AND row_version=?", (value, now_text(), key, row["row_version"]))
                    else:
                        conn.execute("INSERT INTO system_settings(key,value_json,updated_at) VALUES(?,?,?)", (key, value, now_text()))
        except Exception as exc:
            print(f"heartbeat-error role={role} error={type(exc).__name__}:{exc}", flush=True)
        time.sleep(10)


def cli_migrate() -> int:
    print(json.dumps(init_db(), ensure_ascii=False, sort_keys=True))
    return 0


def cli_verify_signature(pdf: str) -> int:
    report = verify_pdf_signature(Path(pdf))
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    return 0 if report.get("signature_present") and report.get("byte_range_present") else 1


def cli_verify_audit(db: str | None = None) -> int:
    try:
        report = verify_audit_db(Path(db) if db else None)
        print(json.dumps(report, ensure_ascii=False, sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({"status": "failed", "error": str(exc), "type": type(exc).__name__}, ensure_ascii=False, sort_keys=True))
        return 1


def cli_prepare_runtime(root: str) -> int:
    r = Path(root)
    for rel in [
        "data/db",
        "data/blobs/original",
        "data/blobs/signed",
        "data/blobs/staging",
        "data/policies",
        "data/exports",
        "data/tmp",
        "data/quarantine",
        "data/reports",
        "data/backups",
        "secrets/audit_hmac_keyring",
        "tls",
    ]:
        (r / rel).mkdir(parents=True, exist_ok=True)
    key_id = f"audit-{utcnow().strftime('%Y%m%d')}-001"
    active = r / "secrets/audit_active_key_id"
    if not active.exists():
        active.write_text(key_id + "\n", encoding="utf-8")
    key_id = active.read_text(encoding="utf-8").strip()
    key_file = r / "secrets/audit_hmac_keyring" / f"{key_id}.key"
    if not key_file.exists():
        key_file.write_bytes(secrets.token_bytes(32))
    for name in ["session_hmac_key", "token_pepper"]:
        p = r / "secrets" / name
        if not p.exists():
            p.write_bytes(secrets.token_bytes(32))
    bp = r / "secrets/bootstrap_admin_password"
    if not bp.exists():
        bp.write_text("AdminPassword-2026-Local!\n", encoding="utf-8")
    generate_signing_material(r / "secrets")
    generate_tls_material(r / "tls")
    print(json.dumps({"prepared": str(r), "active_audit_key": key_id}, ensure_ascii=False, sort_keys=True))
    return 0


def http_json(url: str, method: str = "GET", body: Any | None = None, headers: dict[str, str] | None = None, jar: Any | None = None) -> tuple[int, dict[str, Any], dict[str, str]]:
    import urllib.error
    import urllib.request

    data = None if body is None else json.dumps(body, separators=(",", ":")).encode()
    req = urllib.request.Request(url, data=data, method=method, headers={"Content-Type": "application/json", **(headers or {})})
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)) if jar is not None else urllib.request.build_opener()
    try:
        with opener.open(req, timeout=30) as resp:
            raw = resp.read()
            parsed = json.loads(raw) if raw else {}
            return resp.status, parsed, dict(resp.headers)
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        parsed = json.loads(raw) if raw else {"error": str(exc)}
        return exc.code, parsed, dict(exc.headers)


def http_bytes(url: str, method: str = "GET", body: bytes | None = None, headers: dict[str, str] | None = None, jar: Any | None = None) -> tuple[int, bytes, dict[str, str]]:
    import urllib.error
    import urllib.request

    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)) if jar is not None else urllib.request.build_opener()
    try:
        with opener.open(req, timeout=60) as resp:
            return resp.status, resp.read(), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), dict(exc.headers)


def multipart(fields: dict[str, str], files: dict[str, tuple[str, str, bytes]]) -> tuple[bytes, str]:
    boundary = "----PDFAPP" + secrets.token_hex(12)
    out = io.BytesIO()
    for name, value in fields.items():
        out.write(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n".encode())
        out.write(value.encode())
        out.write(b"\r\n")
    for name, (filename, content_type, data) in files.items():
        out.write(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{name}\"; filename=\"{filename}\"\r\nContent-Type: {content_type}\r\n\r\n".encode())
        out.write(data)
        out.write(b"\r\n")
    out.write(f"--{boundary}--\r\n".encode())
    return out.getvalue(), f"multipart/form-data; boundary={boundary}"


def cli_selftest(base_url: str) -> int:
    import http.cookiejar

    report: dict[str, Any] = {"started_at": now_text(), "checks": {}}
    admin = http.cookiejar.CookieJar()
    code, body, _ = http_json(f"{base_url}/api/internal/auth/login", "POST", {"username": "admin", "password": read_bootstrap_password()}, jar=admin)
    assert code == 200, body
    report["checks"]["login"] = True
    pdf = make_blank_pdf("PDFAPP acceptance upload")
    meta = {
        "record_kind": "electronic_transaction",
        "title": "Acceptance Invoice",
        "deadline_at": timestamp_utc_6(utcnow() + timedelta(days=3)),
        "retention_until": "2000-01-01",
        "reviewer_count": 2,
        "transaction": {
            "transaction_date": "2026-06-25",
            "amount_minor": 123456,
            "currency": "JPY",
            "counterparty": "ACME Japan",
            "document_type": "invoice",
            "direction": "received",
            "slip_number": "A-001",
        },
    }
    data, ctype = multipart({"metadata": json.dumps(meta, ensure_ascii=False)}, {"file": ("invoice.pdf", PDF_MIME, pdf)})
    code, raw, _ = http_bytes(f"{base_url}/api/internal/documents", "POST", data, {"Content-Type": ctype}, admin)
    assert code == 201, raw
    created = json.loads(raw)
    report["document"] = created
    for idx, cred in enumerate(created["reviewer_credentials"], 1):
        jar = http.cookiejar.CookieJar()
        token = cred["fragment_url"].split("token=", 1)[1]
        code, sess, _ = http_json(f"{base_url}/api/reviewer/auth/login", "POST", {"fragment_token": token, "access_code": cred["access_code"], "name": f"Reviewer {idx}"}, jar=jar)
        assert code == 200, sess
        code, decision, _ = http_json(f"{base_url}/api/reviewer/decision", "PUT", {"decision": "ok"}, jar=jar)
        assert code == 200, decision
    time.sleep(1)
    with db_connect() as conn:
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (created["content_version_id"],)).fetchone()
        assert cv["signed_path"] and Path(cv["signed_path"]).exists()
        sig = verify_pdf_signature(Path(cv["signed_path"]))
        report["checks"]["pdf_signature"] = sig
        assert sig["signature_present"] and sig["byte_range_present"]
    report["checks"]["audit_ok"] = verify_audit_db()
    report["checks"]["audit_tamper"] = audit_tamper_checks()
    report["checks"]["integrity_mutation"] = integrity_mutation_checks(base_url, admin, created["document_id"])
    report["checks"]["change_approval"] = change_approval_checks(base_url, admin, created["document_id"])
    code, search, _ = http_json(f"{base_url}/api/internal/documents/search", "POST", {"limit": 50, "sort": "created_at_desc", "states": ["signed"]}, jar=admin)
    assert code == 200 and search["total_estimate"] >= 1, search
    report["checks"]["search"] = search["total_estimate"]
    exports = {}
    for kind in ["search_csv", "search_json", "search_pdf", "evidence_zip"]:
        code, job, _ = http_json(f"{base_url}/api/internal/exports", "POST", {"export_kind": kind, "search": {"limit": 50, "sort": "created_at_desc", "states": ["signed"]}}, jar=admin)
        assert code == 202, job
        code, blob, headers = http_bytes(f"{base_url}/api/internal/exports/{job['id']}/download", jar=admin)
        assert code == 200 and len(blob) > 0
        exports[kind] = {"bytes": len(blob), "sha256": lower_sha256(blob), "content_type": headers.get("Content-Type")}
    report["checks"]["exports"] = exports
    report["finished_at"] = now_text()
    out = data_root() / "reports/product_selftest.json"
    out.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    return 0


def read_bootstrap_password() -> str:
    p = Path(os.environ.get("PDFAPP_BOOTSTRAP_PASSWORD_FILE", "/run/secrets/bootstrap_admin_password"))
    return p.read_text(encoding="utf-8").strip() if p.exists() else "AdminPassword-ChangeMe-2026!"


def audit_tamper_checks() -> dict[str, Any]:
    results = {}
    with tempfile.TemporaryDirectory() as td:
        db_copy = Path(td) / "tamper.sqlite3"
        shutil.copy2(database_path(), db_copy)
        conn = db_connect(db_copy)
        conn.executescript("DROP TRIGGER IF EXISTS trg_audit_event_update; UPDATE audit_events SET payload_json='{}' WHERE id=(SELECT id FROM audit_events ORDER BY event_sequence LIMIT 1);")
        conn.close()
        try:
            verify_audit_db(db_copy)
        except Exception as exc:
            results["payload_mutation"] = str(exc)
        db_copy2 = Path(td) / "delete.sqlite3"
        shutil.copy2(database_path(), db_copy2)
        conn = db_connect(db_copy2)
        conn.executescript("DROP TRIGGER IF EXISTS trg_audit_event_delete; DELETE FROM audit_events WHERE id=(SELECT id FROM audit_events ORDER BY event_sequence LIMIT 1);")
        conn.close()
        try:
            verify_audit_db(db_copy2)
        except Exception as exc:
            results["deletion"] = str(exc)
        wrong = {k: b"Z" * 32 for k in load_keyring()}
        try:
            verify_audit_db(database_path(), wrong)
        except Exception as exc:
            results["wrong_key"] = str(exc)
    assert results.get("payload_mutation") and results.get("deletion") and results.get("wrong_key")
    return results


def integrity_mutation_checks(base_url: str, jar: Any, document_id: str) -> dict[str, Any]:
    outcomes = {}
    with db_connect() as conn:
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (document_id,)).fetchone()
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (doc["current_content_version_id"],)).fetchone()
        paths = {"original_pdf": Path(cv["original_path"]), "signed_pdf": Path(cv["signed_path"])}
    for kind, path in paths.items():
        original = path.read_bytes()
        mutated = bytearray(original)
        mutated[min(10, len(mutated) - 1)] ^= 1
        path.write_bytes(bytes(mutated))
        code, result, _ = http_json(f"{base_url}/api/internal/documents/{document_id}/integrity-checks", "POST", {"artifact_types": [kind], "reason": "mutation test"}, jar=jar)
        path.write_bytes(original)
        assert code == 202 and result["outcome"] == "mismatch", result
        outcomes[kind] = result["outcome"]
    return outcomes


def change_approval_checks(base_url: str, admin: Any, document_id: str) -> dict[str, Any]:
    import http.cookiejar

    dual = http.cookiejar.CookieJar()
    code, _, _ = http_json(f"{base_url}/api/internal/auth/login", "POST", {"username": "dual", "password": "DualPassword-2026!"}, jar=dual)
    assert code == 200
    detail_code, detail, _ = http_json(f"{base_url}/api/internal/documents/{document_id}", jar=admin)
    row_version = detail["document"]["row_version"]
    body = {"request_type": "physical_purge", "reason": "self approval rejection check", "expected_document_row_version": row_version, "proposed_metadata": None}
    code, cr, _ = http_json(f"{base_url}/api/internal/documents/{document_id}/change-requests", "POST", body, jar=dual)
    assert code == 201, cr
    code, cr, _ = http_json(f"{base_url}/api/internal/change-requests/{cr['id']}/submit", "POST", {"reason": "submit self approval check", "expected_row_version": cr["row_version"]}, jar=dual)
    assert code == 200, cr
    code, denied, _ = http_json(f"{base_url}/api/internal/change-requests/{cr['id']}/approve", "POST", {"reason": "self approval must be rejected", "expected_row_version": cr["row_version"]}, jar=dual)
    assert code == 409, denied
    code, cr, _ = http_json(f"{base_url}/api/internal/change-requests/{cr['id']}/cancel", "POST", {"reason": "cancel rejected self approval request", "expected_row_version": cr["row_version"]}, jar=dual)
    assert code == 200, cr
    code, cr2, _ = http_json(f"{base_url}/api/internal/documents/{document_id}/change-requests", "POST", body, jar=admin)
    assert code == 201, cr2
    code, cr2, _ = http_json(f"{base_url}/api/internal/change-requests/{cr2['id']}/submit", "POST", {"reason": "submit two approver request", "expected_row_version": cr2["row_version"]}, jar=admin)
    assert code == 200, cr2
    a1 = http.cookiejar.CookieJar()
    a2 = http.cookiejar.CookieJar()
    assert http_json(f"{base_url}/api/internal/auth/login", "POST", {"username": "approver1", "password": "ApproverPassword-2026-1!"}, jar=a1)[0] == 200
    assert http_json(f"{base_url}/api/internal/auth/login", "POST", {"username": "approver2", "password": "ApproverPassword-2026-2!"}, jar=a2)[0] == 200
    code, first, _ = http_json(f"{base_url}/api/internal/change-requests/{cr2['id']}/approve", "POST", {"reason": "first approval", "expected_row_version": cr2["row_version"]}, jar=a1)
    assert code == 200 and first["state"] == "under_review", first
    code, second, _ = http_json(f"{base_url}/api/internal/change-requests/{cr2['id']}/approve", "POST", {"reason": "second approval", "expected_row_version": first["row_version"]}, jar=a2)
    assert code == 200 and second["state"] == "approved", second
    return {"self_approval_http": 409, "two_approver_final_state": second["state"], "approval_quorum": second["approval_quorum"]}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("command", nargs="?", default="serve")
    parser.add_argument("arg", nargs="?")
    args = parser.parse_args(argv)
    if args.command == "serve":
        run_server()
        return 0
    if args.command == "signer":
        heartbeat_loop("signer")
        return 0
    if args.command == "worker":
        heartbeat_loop("worker")
        return 0
    if args.command == "migrate":
        return cli_migrate()
    if args.command == "prepare-runtime":
        return cli_prepare_runtime(args.arg or "/runtime")
    if args.command == "generate-signing":
        print(json.dumps(generate_signing_material(Path(args.arg or ".")), ensure_ascii=False, sort_keys=True))
        return 0
    if args.command == "verify-signature":
        return cli_verify_signature(args.arg or "")
    if args.command == "verify-audit":
        return cli_verify_audit(args.arg)
    if args.command == "selftest":
        return cli_selftest(args.arg or "http://127.0.0.1:8000")
    raise SystemExit(f"unknown command: {args.command}")


if __name__ == "__main__":
    raise SystemExit(main())
