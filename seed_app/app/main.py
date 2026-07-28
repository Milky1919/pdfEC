from __future__ import annotations

import argparse
import asyncio
import base64
import csv
import hmac
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import tempfile
import threading
import time
import unicodedata
import uuid
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit, urlunsplit
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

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
    csrf_token_for_session as derive_csrf_token_for_session,
    cursor_decode,
    cursor_encode,
    deterministic_zip,
    event_hmac,
    file_sha256,
    integrity_file,
    lower_sha256,
    metadata_digest,
    metadata_obj,
    normalize_counterparty,
    normalize_reviewer_name,
    public_share_status,
    public_share_token_digest,
    query_snapshot,
    session_digest,
    timestamp_utc_6,
    token_digest,
    user_agent_sha256,
    uuid7_from,
    verify_audit,
)
from .ui import install_ui


CONTRACT_VERSION = "3.2.0"
INTERNAL_ROLES = {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR", "OPERATOR"}
SESSION_COOKIE_FALLBACK = "__Host-pdfapp_session"
REVIEWER_COOKIE_FALLBACK = "__Host-pdfapp_reviewer"
PDF_MIME = "application/pdf"
JSON_MIME = "application/json"
CSV_MIME = "text/csv; charset=utf-8"
ZIP_MIME = "application/zip"
POLICY_CODE_PATTERN = re.compile(r"^[A-Z0-9_-]{3,32}$")
SHARE_TOKEN_PATTERN = re.compile(r"^[A-Za-z0-9_-]{43}$")
REVIEWER_ACCESS_CODE_PATTERN = re.compile(r"^[A-Z2-7]{32}$")
ph = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=1, hash_len=32, salt_len=16)
_uuid_lock = threading.Lock()
_last_uuid_ms = 0
_last_uuid_rand = secrets.randbits(74)
_auth_lock = threading.Lock()
_auth_failures: dict[str, list[float]] = {}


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


def env_flag(name: str, default: bool = False) -> bool:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


_KNOWN_PDFAPP_VARIABLES = {
    "PDFAPP_ENV", "PDFAPP_TIMEZONE", "PDFAPP_PUBLIC_BASE_URL", "PDFAPP_DATABASE_URL",
    "PDFAPP_DATA_ROOT", "PDFAPP_MAX_PDF_BYTES", "PDFAPP_MAX_REQUEST_BYTES",
    "PDFAPP_MAX_PDF_PAGES", "PDFAPP_MAX_REVIEWERS", "PDFAPP_SIGNING_TRUST_MODE",
    "PDFAPP_SESSION_COOKIE_NAME", "PDFAPP_REVIEWER_COOKIE_NAME",
    "PDFAPP_SESSION_COOKIE_SECURE", "PDFAPP_TRUST_PROXY_HEADERS", "PDFAPP_DEV_SEED_USERS",
    "PDFAPP_AUDIT_HMAC_KEYRING_DIR", "PDFAPP_AUDIT_ACTIVE_KEY_ID_FILE",
    "PDFAPP_SESSION_HMAC_KEY_FILE", "PDFAPP_TOKEN_PEPPER_FILE", "PDFAPP_SIGNING_PKCS12_FILE",
    "PDFAPP_SIGNING_PASSPHRASE_FILE", "PDFAPP_BOOTSTRAP_USERNAME",
    "PDFAPP_BOOTSTRAP_PASSWORD_FILE", "PDFAPP_SESSION_KEY_ROTATION_MODE",
    "PDFAPP_FORWARDED_ALLOW_IPS", "PDFAPP_INLINE_JOBS", "PDFAPP_LOG_LEVEL",
}


def max_request_bytes() -> int:
    return int(os.environ.get("PDFAPP_MAX_REQUEST_BYTES", "115343360"))


def validate_runtime_config() -> None:
    unknown = sorted(name for name in os.environ if name.startswith("PDFAPP_") and name not in _KNOWN_PDFAPP_VARIABLES)
    if unknown:
        raise RuntimeError(f"unknown PDFAPP configuration variable(s): {', '.join(unknown)}")
    environment = os.environ.get("PDFAPP_ENV", "production")
    if environment not in {"production", "development", "test"}:
        raise RuntimeError("PDFAPP_ENV must be production, development, or test")
    try:
        ZoneInfo(os.environ.get("PDFAPP_TIMEZONE", "Asia/Tokyo"))
    except ZoneInfoNotFoundError as exc:
        raise RuntimeError("PDFAPP_TIMEZONE must be an installed IANA timezone") from exc
    numeric_bounds = {
        "PDFAPP_MAX_PDF_BYTES": (1, 104857600, 104857600),
        "PDFAPP_MAX_REQUEST_BYTES": (104857600, 134217728, 115343360),
        "PDFAPP_MAX_PDF_PAGES": (1, 1000, 1000),
        "PDFAPP_MAX_REVIEWERS": (1, 100, 100),
    }
    for name, (minimum, maximum, default) in numeric_bounds.items():
        try:
            value = int(os.environ.get(name, str(default)))
        except ValueError as exc:
            raise RuntimeError(f"{name} must be an integer") from exc
        if not minimum <= value <= maximum:
            raise RuntimeError(f"{name} must be between {minimum} and {maximum}")
    for name in ("PDFAPP_SESSION_COOKIE_SECURE", "PDFAPP_TRUST_PROXY_HEADERS", "PDFAPP_DEV_SEED_USERS", "PDFAPP_INLINE_JOBS"):
        value = os.environ.get(name)
        if value is not None and value.strip().lower() not in {"0", "1", "true", "false", "yes", "no", "on", "off"}:
            raise RuntimeError(f"{name} must be boolean")
    if os.environ.get("PDFAPP_SIGNING_TRUST_MODE", "SELF_SIGNED_ACROBAT_COMPAT") not in {
        "SELF_SIGNED_ACROBAT_COMPAT", "EXTERNAL_PKCS12_AATL_READY"
    }:
        raise RuntimeError("invalid PDFAPP_SIGNING_TRUST_MODE")
    if os.environ.get("PDFAPP_SESSION_KEY_ROTATION_MODE", "revoke_all") != "revoke_all":
        raise RuntimeError("PDFAPP_SESSION_KEY_ROTATION_MODE must be revoke_all")
    log_level = os.environ.get("PDFAPP_LOG_LEVEL", "info").lower()
    if log_level not in {"critical", "error", "warning", "info", "debug", "trace"}:
        raise RuntimeError("invalid PDFAPP_LOG_LEVEL")
    base = public_base_url()
    if environment == "production" and urlsplit(base).scheme != "https":
        raise RuntimeError("production PDFAPP_PUBLIC_BASE_URL must use https")
    for cookie_name in (session_cookie_name(), reviewer_cookie_name()):
        if cookie_name.startswith("__Host-") and (not cookie_secure() or urlsplit(base).scheme != "https"):
            raise RuntimeError("__Host- cookies require an HTTPS public base URL and Secure cookies")


def public_base_url() -> str:
    """Return the configured, externally reachable origin/base path.

    Reviewer links must never be inferred from an untrusted Host or Forwarded
    header.  A deployment behind a reverse proxy therefore supplies this one
    value and uses the same image in every environment.
    """

    value = os.environ.get("PDFAPP_PUBLIC_BASE_URL", "http://localhost:8080").strip().rstrip("/")
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.query or parsed.fragment:
        raise RuntimeError("PDFAPP_PUBLIC_BASE_URL must be an absolute http(s) URL without query or fragment")
    return urlunsplit((parsed.scheme.lower(), parsed.netloc, parsed.path.rstrip("/"), "", ""))


def reviewer_url(token: str) -> str:
    return f"{public_base_url()}/reviewer#token={token}"


def public_share_url(token: str) -> str:
    # Fragments are not sent in HTTP requests or Referer headers. The browser
    # UI reads this token and forwards it only in an Authorization header.
    return f"{public_base_url()}/share#token={token}"


def session_cookie_name() -> str:
    configured = os.environ.get("PDFAPP_SESSION_COOKIE_NAME", SESSION_COOKIE_FALLBACK).strip()
    if not configured:
        raise RuntimeError("PDFAPP_SESSION_COOKIE_NAME must not be empty")
    return configured


def reviewer_cookie_name() -> str:
    configured = os.environ.get("PDFAPP_REVIEWER_COOKIE_NAME", REVIEWER_COOKIE_FALLBACK).strip()
    if not configured:
        raise RuntimeError("PDFAPP_REVIEWER_COOKIE_NAME must not be empty")
    return configured


def cookie_secure() -> bool:
    return env_flag("PDFAPP_SESSION_COOKIE_SECURE", True)


def inline_jobs() -> bool:
    return env_flag("PDFAPP_INLINE_JOBS", False)


def request_client_ip(request: Request) -> str:
    # Uvicorn rewrites request.client only for PDFAPP_FORWARDED_ALLOW_IPS.
    # Reading X-Forwarded-For directly here would let untrusted clients spoof it.
    return request.client.host if request.client else "unknown"


def request_user_agent_digest(request: Request) -> tuple[str, bool]:
    return user_agent_sha256(request.headers.get("user-agent") or "")


def _auth_rate_limited(key: str, *, window_seconds: int = 300, limit: int = 5) -> bool:
    cutoff = time.monotonic() - window_seconds
    with _auth_lock:
        recent = [stamp for stamp in _auth_failures.get(key, []) if stamp >= cutoff]
        if recent:
            _auth_failures[key] = recent
        else:
            _auth_failures.pop(key, None)
        return len(recent) >= limit


def _record_auth_failure(key: str) -> None:
    with _auth_lock:
        _auth_failures.setdefault(key, []).append(time.monotonic())


def _clear_auth_failures(key: str) -> None:
    with _auth_lock:
        _auth_failures.pop(key, None)


def database_path() -> Path:
    url = os.environ.get("PDFAPP_DATABASE_URL", "sqlite:////data/db/pdfapp.sqlite3")
    if not url.startswith("sqlite:///"):
        raise RuntimeError("only sqlite:/// URLs are supported by this reference implementation")
    path = url.removeprefix("sqlite:///")
    return Path(path)


def schema_path() -> Path:
    candidates = [
        Path(__file__).resolve().parents[2] / "migrations/0001_canonical_schema.sql",
        Path("/app/migrations/0001_canonical_schema.sql"),
        Path(__file__).resolve().parents[2] / "contracts/database/schema.sql",
    ]
    for candidate in candidates:
        if candidate.exists():
            return candidate
    raise RuntimeError("canonical schema not found")


def incremental_migration_paths() -> list[Path]:
    """Return post-canonical migrations in deterministic filename order."""

    canonical = schema_path()
    candidates = [Path(__file__).resolve().parents[2] / "migrations", Path("/app/migrations"), canonical.parent]
    migrations: dict[str, Path] = {}
    for directory in candidates:
        if directory.is_dir():
            for path in directory.glob("[0-9][0-9][0-9][0-9]_*.sql"):
                if path.name != canonical.name:
                    migrations.setdefault(path.name, path)
    return [migrations[name] for name in sorted(migrations)]


def apply_incremental_migrations(conn: sqlite3.Connection) -> list[str]:
    """Apply each additive migration once, including to an existing runtime DB.

    Migration scripts are required to be idempotent. The embedded transaction
    serialises concurrent web/signer/worker startup against the same SQLite DB;
    the history row is committed atomically with the migration body.
    """

    conn.execute(
        "CREATE TABLE IF NOT EXISTS schema_migrations(version TEXT PRIMARY KEY, applied_at TEXT NOT NULL) STRICT"
    )
    conn.execute(
        "INSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES(?,?)",
        (schema_path().name, now_text()),
    )
    applied: list[str] = []
    for migration in incremental_migration_paths():
        if conn.execute("SELECT 1 FROM schema_migrations WHERE version=?", (migration.name,)).fetchone():
            continue
        version_sql = migration.name.replace("'", "''")
        applied_at_sql = now_text().replace("'", "''")
        script = (
            "BEGIN IMMEDIATE;\n"
            + migration.read_text(encoding="utf-8")
            + f"\nINSERT OR IGNORE INTO schema_migrations(version,applied_at) VALUES('{version_sql}','{applied_at_sql}');\n"
            + "COMMIT;\n"
        )
        try:
            conn.executescript(script)
        except Exception:
            conn.rollback()
            raise
        applied.append(migration.name)
    return applied


def openapi_contract_path() -> Path:
    candidates = [
        Path(__file__).resolve().parents[2] / "contracts/openapi.yaml",
        Path("/app/contracts/openapi.yaml"),
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    raise RuntimeError("canonical OpenAPI contract not found")


_request_validator_cache: list[tuple[str, re.Pattern[str], Any]] | None = None
_component_validator_cache: dict[str, Any] = {}


def request_validators() -> list[tuple[str, re.Pattern[str], Any]]:
    global _request_validator_cache
    if _request_validator_cache is not None:
        return _request_validator_cache
    import yaml
    from jsonschema import Draft202012Validator, FormatChecker

    contract = yaml.safe_load(openapi_contract_path().read_text(encoding="utf-8"))
    components = contract.get("components", {})
    validators: list[tuple[str, re.Pattern[str], Any]] = []
    for template, path_item in contract.get("paths", {}).items():
        pattern = re.compile("^" + re.sub(r"\{[^/{}]+\}", r"[^/]+", template) + "$")
        for method, operation in path_item.items():
            if method.upper() not in {"POST", "PUT", "PATCH", "DELETE"} or not isinstance(operation, dict):
                continue
            content = (operation.get("requestBody") or {}).get("content", {})
            schema = (content.get("application/json") or {}).get("schema")
            if schema:
                root_schema = {"$schema": "https://json-schema.org/draft/2020-12/schema", **schema, "components": components}
                validators.append((method.upper(), pattern, Draft202012Validator(root_schema, format_checker=FormatChecker())))
    _request_validator_cache = validators
    return validators


def request_validator(method: str, path: str) -> Any | None:
    return next((validator for expected, pattern, validator in request_validators() if method == expected and pattern.fullmatch(path)), None)


def safe_validation_message(error: Any) -> str:
    """Describe a schema failure without reflecting submitted secrets or regexes."""

    location = ".".join(str(part) for part in error.absolute_path) or "$"
    validator = str(getattr(error, "validator", "") or "")
    if validator == "required" and isinstance(error.instance, dict):
        missing = [str(name) for name in error.validator_value if name not in error.instance]
        if missing:
            location = missing[0]
        reason = "required field is missing"
    else:
        reason = {
            "additionalProperties": "unsupported field was provided",
            "pattern": "value format is invalid",
            "format": "value format is invalid",
            "minLength": "value is shorter than the allowed minimum",
            "maxLength": "value is longer than the allowed maximum",
            "minimum": "value is below the allowed minimum",
            "maximum": "value is above the allowed maximum",
            "exclusiveMinimum": "value is below the allowed range",
            "exclusiveMaximum": "value is above the allowed range",
            "enum": "value is not one of the allowed choices",
            "type": "value has the wrong data type",
            "minItems": "too few items were provided",
            "maxItems": "too many items were provided",
            "uniqueItems": "duplicate items are not allowed",
        }.get(validator, "request value failed validation")
    return f"{location}: {reason}"


_EDGE_WHITESPACE_PATTERN = re.compile(r"^[\s\u200b\ufeff]+|[\s\u200b\ufeff]+$")
_PASSWORD_FIELD_PATTERN = re.compile(r"(?:password|passphrase)", re.IGNORECASE)


def trim_edge_whitespace(value: str) -> str:
    """Remove user-interface whitespace at both edges, including ZWSP and BOM."""

    return _EDGE_WHITESPACE_PATTERN.sub("", value)


def normalize_request_strings(value: Any, field_name: str = "") -> Any:
    """Canonicalize user text without altering password or passphrase values."""

    if isinstance(value, dict):
        return {key: normalize_request_strings(item, str(key)) for key, item in value.items()}
    if isinstance(value, list):
        return [normalize_request_strings(item, field_name) for item in value]
    if not isinstance(value, str) or _PASSWORD_FIELD_PATTERN.search(field_name):
        return value
    normalized = trim_edge_whitespace(value)
    if field_name == "access_code":
        normalized = unicodedata.normalize("NFKC", normalized).upper()
        normalized = re.sub(r"[\s\u200b\ufeff-]+", "", normalized)
    elif field_name in {"currency", "policy_code"}:
        normalized = unicodedata.normalize("NFKC", normalized).upper()
    return normalized


def component_validator(name: str) -> Any:
    if name in _component_validator_cache:
        return _component_validator_cache[name]
    import yaml
    from jsonschema import Draft202012Validator, FormatChecker

    contract = yaml.safe_load(openapi_contract_path().read_text(encoding="utf-8"))
    components = contract.get("components", {})
    schema = {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$ref": f"#/components/schemas/{name}",
        "components": components,
    }
    validator = Draft202012Validator(schema, format_checker=FormatChecker())
    _component_validator_cache[name] = validator
    return validator


def validate_component_payload(name: str, payload: Any) -> None:
    errors = sorted(component_validator(name).iter_errors(payload), key=lambda item: list(item.absolute_path))
    if errors:
        raise problem(422, "VALIDATION_ERROR", safe_validation_message(errors[0]))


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
        "blobs/metadata",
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


def share_token_digest(token: str) -> str:
    """Return the domain-separated digest stored for a public share token."""

    return public_share_token_digest(token, token_pepper())


def csrf_token_for_session(raw_session: str, context: str) -> str:
    """Derive a recoverable CSRF token without exposing the HttpOnly cookie.

    The context binding prevents an internal-session credential from yielding a
    reviewer CSRF token (and vice versa). Existing randomly issued CSRF tokens
    remain valid through the stored digest compatibility check in middleware.
    """

    return derive_csrf_token_for_session(raw_session, session_key(), context)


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
    if not p12.is_file() or not pwd.is_file():
        return False
    try:
        key, cert, _ = pkcs12.load_key_and_certificates(p12.read_bytes(), pwd.read_bytes().strip())
        if key is None or cert is None:
            return False
        now = utcnow()
        not_before = getattr(cert, "not_valid_before_utc", cert.not_valid_before.replace(tzinfo=timezone.utc))
        not_after = getattr(cert, "not_valid_after_utc", cert.not_valid_after.replace(tzinfo=timezone.utc))
        return not_before <= now <= not_after
    except Exception:
        return False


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
        applied_migrations = apply_incremental_migrations(conn)
        ensure_audit_key(conn)
        ensure_open_segment(conn)
        ensure_bootstrap_users(conn)
    return {"database": str(db), "fresh": fresh, "schema": str(schema_path()), "applied_migrations": applied_migrations}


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


def ensure_bootstrap_users(conn: sqlite3.Connection, *, require_bootstrap_secret: bool = False) -> int:
    """Create the one bootstrap administrator and optional explicit dev fixtures.

    The web/signer/worker services do not mount the bootstrap password.  Thus
    normal startup performs migrations but cannot silently create a user with a
    known password.  The isolated ``bootstrap`` command mounts the secret and
    calls this function with ``require_bootstrap_secret=True``.
    """

    password_file = Path(os.environ.get("PDFAPP_BOOTSTRAP_PASSWORD_FILE", "/run/secrets/bootstrap_admin_password"))
    if require_bootstrap_secret and not password_file.is_file():
        raise RuntimeError(f"bootstrap password secret is missing: {password_file}")
    users: list[tuple[str, str, list[str]]] = []
    if password_file.is_file():
        bootstrap_password = password_file.read_text(encoding="utf-8").strip()
        if len(bootstrap_password) < 16:
            raise RuntimeError("bootstrap password must contain at least 16 characters")
        users.append(
            (
                os.environ.get("PDFAPP_BOOTSTRAP_USERNAME", "admin").strip() or "admin",
                bootstrap_password,
                ["SYSTEM_ADMIN", "RECORDS_MANAGER", "AUDITOR", "OPERATOR"],
            )
        )
    if env_flag("PDFAPP_DEV_SEED_USERS", False):
        users.extend(
            [
                ("records", "Development-Records-Only!", ["RECORDS_MANAGER"]),
                ("approver1", "Development-Approver-One!", ["CHANGE_APPROVER"]),
                ("approver2", "Development-Approver-Two!", ["CHANGE_APPROVER"]),
                ("auditor", "Development-Auditor-Only!", ["AUDITOR"]),
                ("operator", "Development-Operator-Only!", ["OPERATOR"]),
                ("dual", "Development-Dual-Role!", ["RECORDS_MANAGER", "CHANGE_APPROVER"]),
            ]
        )
    created = 0
    for username, password, roles in users:
        row = conn.execute("SELECT id FROM internal_users WHERE username=?", (username,)).fetchone()
        if row:
            continue
        uid = new_id()
        password_hash = ph.hash(password)
        conn.execute(
            "INSERT INTO internal_users(id,username,password_hash,created_at) VALUES(?,?,?,?)",
            (uid, username, password_hash, now_text()),
        )
        for role in roles:
            conn.execute("INSERT INTO user_roles(user_id,role) VALUES(?,?)", (uid, role))
        conn.execute(
            "INSERT INTO password_history(id,user_id,password_hash,created_at) VALUES(?,?,?,?)",
            (new_id(), uid, password_hash, now_text()),
        )
        created += 1
        if username == os.environ.get("PDFAPP_BOOTSTRAP_USERNAME", "admin").strip():
            conn.execute(
                "INSERT OR IGNORE INTO bootstrap_state(singleton,completed_at,administrator_user_id) VALUES(1,?,?)",
                (now_text(), uid),
            )
    return created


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
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.cidfonts import UnicodeCIDFont
        from reportlab.pdfbase.ttfonts import TTFont
        from reportlab.pdfgen import canvas

        font_name = "NotoSansCJK"
        font_path = Path("/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc")
        try:
            if font_name not in pdfmetrics.getRegisteredFontNames():
                pdfmetrics.registerFont(TTFont(font_name, font_path, subfontIndex=0))
        except Exception:
            font_name = "HeiseiKakuGo-W5"
            if font_name not in pdfmetrics.getRegisteredFontNames():
                pdfmetrics.registerFont(UnicodeCIDFont(font_name))

        out = io.BytesIO()
        c = canvas.Canvas(out, pagesize=A4)
        c.setTitle("PDFAPP export")
        c.setFont(font_name, 10)
        y = 800
        c.drawString(48, y, "PDFAPP Export")
        y -= 28
        for row in rows:
            c.drawString(48, y, f"{row.get('document_id')} {row.get('title')} {row.get('lifecycle_status')}")
            y -= 18
            if y < 60:
                c.showPage()
                c.setFont(font_name, 10)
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
        "validation_result": "valid" if validation.get("cryptographically_valid") else "invalid",
        "verification": validation,
    }


def verify_pdf_signature(path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {
        "signature_present": False,
        "byte_range_present": False,
        "pyhanko_intact": None,
        "pyhanko_valid": None,
        "pyhanko_trusted": None,
        "cryptographically_valid": False,
        "summary": None,
    }
    try:
        from pyhanko.pdf_utils.reader import PdfFileReader
        from pyhanko.sign.validation import validate_pdf_signature

        with path.open("rb") as inf:
            reader = PdfFileReader(inf)
            sigs = list(reader.embedded_signatures)
            result["embedded_signature_count"] = len(sigs)
            result["signature_present"] = bool(sigs)
            if sigs:
                self_signed_profile = (
                    os.environ.get("PDFAPP_SIGNING_TRUST_MODE", "SELF_SIGNED_ACROBAT_COMPAT")
                    == "SELF_SIGNED_ACROBAT_COMPAT"
                )
                statuses = []
                for sig in sigs:
                    validation_context = None
                    if self_signed_profile:
                        # Trust the embedded key only for CMS/digest validation.
                        # This is intentionally not an organisational/AATL trust
                        # assertion and does not require exposing the PKCS#12 key
                        # outside the isolated signer process.
                        from pyhanko_certvalidator import ValidationContext

                        validation_context = ValidationContext(trust_roots=[sig.signer_cert], allow_fetching=False)
                    statuses.append(validate_pdf_signature(sig, signer_validation_context=validation_context))
                intact = [bool(getattr(status, "intact", False)) for status in statuses]
                valid = [bool(getattr(status, "valid", False)) for status in statuses]
                trusted = [bool(getattr(status, "trusted", False)) for status in statuses]
                result["pyhanko_intact"] = all(intact)
                result["pyhanko_valid"] = all(valid)
                result["pyhanko_trusted"] = all(trusted) if not self_signed_profile else False
                result["trust_basis"] = (
                    "embedded_certificate_for_cryptographic_validation_only"
                    if self_signed_profile
                    else "configured_external_trust_store"
                )
                result["byte_range_present"] = all(getattr(sig, "byte_range", None) is not None for sig in sigs)
                result["cryptographically_valid"] = bool(result["byte_range_present"] and all(intact) and all(valid))
                summaries = [status.summary() for status in statuses]
                if self_signed_profile:
                    summaries = [item.replace("INTACT:TRUSTED", "INTACT:SELF_SIGNED_CRYPTO_ONLY") for item in summaries]
                result["summary"] = summaries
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


def issue_reviewer_slots(conn: sqlite3.Connection, content_version_id: str, reviewer_count: int) -> list[dict[str, str]]:
    credentials: list[dict[str, str]] = []
    for slot_no in range(1, reviewer_count + 1):
        slot_id = new_id()
        token = b64u(secrets.token_bytes(32))
        code_raw = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
        display_code = "-".join(code_raw[i : i + 4] for i in range(0, 32, 4))
        conn.execute(
            "INSERT INTO reviewer_slots(id,content_version_id,slot_no,token_digest,access_code_hash) VALUES(?,?,?,?,?)",
            (slot_id, content_version_id, slot_no, token_digest(token, token_pepper()), ph.hash(code_raw)),
        )
        credentials.append({"slot_id": slot_id, "fragment_url": reviewer_url(token), "access_code": display_code})
    return credentials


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
        """SELECT 1 FROM legal_hold_events e
           WHERE e.document_id=? AND e.event_type='place'
           AND e.id=(SELECT e2.id FROM legal_hold_events e2 WHERE e2.hold_id=e.hold_id ORDER BY e2.event_at DESC,e2.id DESC LIMIT 1)
           LIMIT 1""",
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
        "has_changes": bool(has_changes),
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
    cookie_name = session_cookie_name()
    token = request.cookies.get(cookie_name) or request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not token:
        raise problem(401, "UNAUTHORIZED", "missing internal session")
    digest = session_digest(token, session_key(), "SESSION")
    with db_connect() as conn:
        sess = conn.execute(
            "SELECT * FROM sessions WHERE session_digest=? AND revoked_at IS NULL AND expires_at>? AND absolute_expires_at>?",
            (digest, now_text(), now_text()),
        ).fetchone()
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
    token = request.cookies.get(reviewer_cookie_name()) or request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    if not token:
        raise problem(401, "UNAUTHORIZED", "missing reviewer session")
    digest = session_digest(token, session_key(), "SESSION")
    with db_connect() as conn:
        sess = conn.execute(
            "SELECT * FROM sessions WHERE session_digest=? AND revoked_at IS NULL AND expires_at>? AND absolute_expires_at>?",
            (digest, now_text(), now_text()),
        ).fetchone()
        if not sess or sess["subject_type"] != "reviewer":
            raise problem(401, "UNAUTHORIZED", "invalid reviewer session")
        slot = conn.execute("SELECT * FROM reviewer_slots WHERE id=? AND revoked_at IS NULL", (sess["subject_id"],)).fetchone()
        if not slot:
            raise problem(401, "UNAUTHORIZED", "reviewer revoked")
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (slot["content_version_id"],)).fetchone()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (cv["document_id"],)).fetchone()
        if doc["lifecycle_status"] in {"expired", "logically_deleted", "purged"}:
            raise problem(410, "DOCUMENT_UNAVAILABLE", "document is not currently available to reviewers")
    return {"slot_id": slot["id"], "content_version_id": cv["id"], "document_id": doc["id"]}


@asynccontextmanager
async def app_lifespan(_app: FastAPI):
    validate_runtime_config()
    request_validators()
    if configured_for_product():
        init_db()
    yield


app = FastAPI(title="PDFAPP", version=CONTRACT_VERSION, docs_url=None, redoc_url=None, lifespan=app_lifespan)
install_ui(app)


def _request_origin(request: Request) -> str | None:
    value = request.headers.get("origin")
    if not value:
        return None
    parsed = urlsplit(value)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return ""
    return urlunsplit((parsed.scheme.lower(), parsed.netloc, "", "", ""))


def _public_origin() -> str:
    parsed = urlsplit(public_base_url())
    return urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))


_STEP_UP_ROUTES = [
    ("POST", re.compile(r"^/api/internal/users$")),
    ("PATCH", re.compile(r"^/api/internal/users/[^/]+$")),
    ("POST", re.compile(r"^/api/internal/documents$")),
    ("POST", re.compile(r"^/api/internal/documents/[^/]+/reviewer-credentials$")),
    ("POST", re.compile(r"^/api/internal/documents/[^/]+/signing/retry$")),
    ("POST", re.compile(r"^/api/internal/documents/[^/]+/shares$")),
    ("DELETE", re.compile(r"^/api/internal/documents/[^/]+/shares/[^/]+$")),
    ("POST", re.compile(r"^/api/internal/documents/[^/]+/legal-holds$")),
    ("POST", re.compile(r"^/api/internal/documents/[^/]+/legal-holds/[^/]+/release$")),
    ("POST", re.compile(r"^/api/internal/documents/[^/]+/change-requests$")),
    ("PUT", re.compile(r"^/api/internal/change-requests/[^/]+/replacement-pdf$")),
    ("POST", re.compile(r"^/api/internal/change-requests/[^/]+/(?:submit|approve|reject|cancel|execute)$")),
    ("POST", re.compile(r"^/api/internal/policies$")),
    ("POST", re.compile(r"^/api/internal/policies/[^/]+/activate$")),
]


def _requires_step_up(method: str, path: str) -> bool:
    return any(method == expected and pattern.fullmatch(path) for expected, pattern in _STEP_UP_ROUTES)


@app.middleware("http")
async def security_and_csrf(request: Request, call_next):
    """Enforce synchronizer-token CSRF for cookie-authenticated mutations.

    Bearer-authenticated automation is not vulnerable to ambient-cookie CSRF
    and remains usable without the browser token. Forwarded headers are not
    consulted here; Uvicorn only applies them for explicitly allowed proxies.
    """

    content_length = request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length) > max_request_bytes():
                return JSONResponse(
                    {"code": "REQUEST_TOO_LARGE", "message": "request exceeds configured byte limit", "correlation_id": new_id()},
                    status_code=413,
                    media_type="application/problem+json",
                )
        except ValueError:
            return JSONResponse(
                {"code": "INVALID_CONTENT_LENGTH", "message": "Content-Length must be an integer", "correlation_id": new_id()},
                status_code=400,
                media_type="application/problem+json",
            )
    if request.headers.get("content-type", "").split(";", 1)[0].strip().lower() == "application/json":
        validator = request_validator(request.method, request.url.path)
        if validator is not None:
            try:
                raw_body = await request.body()
                instance = json.loads(raw_body) if raw_body else None
            except (UnicodeDecodeError, json.JSONDecodeError):
                return JSONResponse(
                    {"code": "INVALID_JSON", "message": "request body is not valid JSON", "correlation_id": new_id()},
                    status_code=400,
                    media_type="application/problem+json",
                )
            instance = normalize_request_strings(instance)
            request._json = instance
            request._body = json.dumps(instance, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            errors = sorted(validator.iter_errors(instance), key=lambda item: list(item.absolute_path))
            if errors:
                first = errors[0]
                return JSONResponse(
                    {"code": "VALIDATION_ERROR", "message": safe_validation_message(first), "correlation_id": new_id()},
                    status_code=422,
                    media_type="application/problem+json",
                )
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and request.url.path not in {
        "/api/internal/auth/login",
        "/api/reviewer/auth/login",
    }:
        cookie_token = (
            request.cookies.get(reviewer_cookie_name())
            if request.url.path.startswith("/api/reviewer/")
            else request.cookies.get(session_cookie_name())
        )
        if cookie_token:
            origin = _request_origin(request)
            if origin is not None and not hmac.compare_digest(origin, _public_origin()):
                return JSONResponse(
                    {"code": "CSRF_ORIGIN_MISMATCH", "message": "request origin is not allowed", "correlation_id": new_id()},
                    status_code=403,
                    media_type="application/problem+json",
                )
            if request.headers.get("sec-fetch-site", "").lower() == "cross-site":
                return JSONResponse(
                    {"code": "CSRF_CROSS_SITE", "message": "cross-site request rejected", "correlation_id": new_id()},
                    status_code=403,
                    media_type="application/problem+json",
                )
            csrf = request.headers.get("X-CSRF-Token", "")
            valid = False
            session_row = None
            csrf_context = "reviewer" if request.url.path.startswith("/api/reviewer/") else "internal"
            expected_subject_type = "reviewer" if csrf_context == "reviewer" else "internal_user"
            if csrf:
                try:
                    with db_connect() as conn:
                        session_row = conn.execute(
                            """SELECT s.csrf_digest,s.subject_type,s.subject_id,u.password_hash
                               FROM sessions s
                               LEFT JOIN internal_users u ON u.id=s.subject_id AND s.subject_type='internal_user'
                               WHERE s.session_digest=? AND s.revoked_at IS NULL AND s.expires_at>? AND s.absolute_expires_at>?""",
                            (session_digest(cookie_token, session_key(), "SESSION"), now_text(), now_text()),
                        ).fetchone()
                    stored_token_matches = bool(
                        session_row
                        and hmac.compare_digest(session_row["csrf_digest"], session_digest(csrf, session_key(), "CSRF"))
                    )
                    derived_token_matches = hmac.compare_digest(
                        csrf,
                        csrf_token_for_session(cookie_token, csrf_context),
                    )
                    valid = bool(
                        session_row
                        and session_row["subject_type"] == expected_subject_type
                        and (stored_token_matches or derived_token_matches)
                    )
                except Exception:
                    valid = False
            if not valid:
                return JSONResponse(
                    {"code": "CSRF_FAILED", "message": "valid X-CSRF-Token is required", "correlation_id": new_id()},
                    status_code=403,
                    media_type="application/problem+json",
                )
            if _requires_step_up(request.method, request.url.path):
                supplied_password = request.headers.get("X-Step-Up-Password", "")
                if not supplied_password:
                    return JSONResponse(
                        {"code": "STEP_UP_REQUIRED", "message": "current password is required for this operation", "correlation_id": new_id()},
                        status_code=428,
                        media_type="application/problem+json",
                    )
                try:
                    if not session_row or session_row["subject_type"] != "internal_user" or not session_row["password_hash"]:
                        raise ValueError("internal session required")
                    ph.verify(session_row["password_hash"], supplied_password)
                except Exception:
                    return JSONResponse(
                        {"code": "STEP_UP_FAILED", "message": "current password did not match", "correlation_id": new_id()},
                        status_code=403,
                        media_type="application/problem+json",
                    )
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    return response


@app.exception_handler(HTTPException)
async def _http_exception(_request: Request, exc: HTTPException):
    detail = exc.detail if isinstance(exc.detail, dict) else {"code": "ERROR", "message": str(exc.detail), "correlation_id": new_id()}
    return JSONResponse(detail, status_code=exc.status_code, media_type="application/problem+json", headers=exc.headers)


@app.get("/health/live")
def live() -> dict[str, str]:
    return {"status": "live"}


@app.get("/health/ready")
def ready_legacy() -> Response:
    if not configured_for_product():
        return JSONResponse({"status": "seed-ready", "contract_version": CONTRACT_VERSION, "product_complete": False})
    r = readiness_body()
    payload = {**r, "contract_version": CONTRACT_VERSION, "product_complete": r["status"] == "ready"}
    return JSONResponse(payload, status_code=200 if r["status"] == "ready" else 503)


def readiness_body() -> dict[str, Any]:
    database = False
    data_writable = False
    audit_key_loaded = False
    signer_heartbeat = inline_jobs()
    worker_heartbeat = inline_jobs()
    cert_loaded = signing_material_available() if inline_jobs() else False
    queued_job_oldest_seconds = 0
    try:
        with db_connect() as conn:
            database = conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
            if database:
                for role in ("signer", "worker"):
                    row = conn.execute("SELECT value_json FROM system_settings WHERE key=?", (f"{role}_heartbeat",)).fetchone()
                    healthy = False
                    payload: dict[str, Any] = {}
                    if row:
                        try:
                            payload = json.loads(row["value_json"])
                            at = datetime.fromisoformat(payload["at"].replace("Z", "+00:00"))
                            healthy = 0 <= (utcnow() - at).total_seconds() <= 60
                        except Exception:
                            healthy = False
                    if role == "signer" and not inline_jobs():
                        signer_heartbeat = healthy
                        cert_loaded = healthy and payload.get("signing_certificate_loaded") is True
                    if role == "worker" and not inline_jobs():
                        worker_heartbeat = healthy
                oldest = conn.execute(
                    """SELECT MIN(created_at) FROM (
                         SELECT created_at FROM signing_jobs WHERE state='queued'
                         UNION ALL SELECT created_at FROM export_jobs WHERE state='queued'
                       )"""
                ).fetchone()[0]
                if oldest:
                    queued_at = datetime.fromisoformat(oldest.replace("Z", "+00:00"))
                    queued_job_oldest_seconds = max(0, int((utcnow() - queued_at).total_seconds()))
    except Exception:
        database = False
    try:
        root = data_root()
        root.mkdir(parents=True, exist_ok=True)
        probe = root / "tmp" / f".readiness-{new_id()}"
        probe.parent.mkdir(parents=True, exist_ok=True)
        probe.write_bytes(b"ready")
        probe.unlink()
        data_writable = True
    except Exception:
        data_writable = False
    try:
        key_id, key = active_audit_key()
        audit_key_loaded = bool(key_id and len(key) == 32 and key_id in load_keyring())
    except Exception:
        audit_key_loaded = False
    checks = {
        "database": database and data_writable and audit_key_loaded,
        "data_root_writable": data_writable,
        "audit_key_loaded": audit_key_loaded,
        "signer_heartbeat": signer_heartbeat,
        "worker_heartbeat": worker_heartbeat,
        "signing_certificate_loaded": cert_loaded,
    }
    return {
        "status": "ready" if all(checks.values()) else "not_ready",
        **checks,
        "queued_job_oldest_seconds": queued_job_oldest_seconds,
    }


@app.get("/api/internal/health/ready")
def readiness_get() -> Response:
    payload = readiness_body()
    return JSONResponse(payload, status_code=200 if payload["status"] == "ready" else 503)


@app.post("/api/internal/auth/login")
async def internal_login(request: Request, response: Response) -> dict[str, Any]:
    body = await request.json()
    username = str(body.get("username") or "").strip()
    password = body.get("password")
    rate_key = f"internal:{request_client_ip(request)}:{username.casefold()}"
    if _auth_rate_limited(rate_key):
        raise problem(429, "RATE_LIMITED", "too many failed login attempts; try again later")
    with tx() as conn:
        user = conn.execute("SELECT * FROM internal_users WHERE username=? AND active=1", (username,)).fetchone()
        if not user:
            _record_auth_failure(rate_key)
            raise problem(401, "AUTH_FAILED", "invalid credentials")
        try:
            ph.verify(user["password_hash"], password)
        except Exception:
            _record_auth_failure(rate_key)
            raise problem(401, "AUTH_FAILED", "invalid credentials")
        _clear_auth_failures(rate_key)
        raw = b64u(secrets.token_bytes(32))
        csrf = csrf_token_for_session(raw, "internal")
        expires = timestamp_utc_6(utcnow() + timedelta(hours=8))
        absolute = timestamp_utc_6(utcnow() + timedelta(hours=12))
        conn.execute(
            "INSERT INTO sessions(id,subject_type,subject_id,session_digest,csrf_digest,created_at,expires_at,absolute_expires_at) VALUES(?,?,?,?,?,?,?,?)",
            (new_id(), "internal_user", user["id"], session_digest(raw, session_key(), "SESSION"), session_digest(csrf, session_key(), "CSRF"), now_text(), expires, absolute),
        )
        append_audit(
            conn,
            "internal.login",
            {"user_id": user["id"], "username": username, "client_ip": request_client_ip(request)},
            actor_type="internal_user",
            actor_id=user["id"],
        )
        roles = [r["role"] for r in conn.execute("SELECT role FROM user_roles WHERE user_id=? ORDER BY role", (user["id"],))]
    response.set_cookie(session_cookie_name(), raw, httponly=True, secure=cookie_secure(), samesite="strict", path="/")
    response.headers["X-CSRF-Token"] = csrf
    return {"user_id": user["id"], "username": username, "roles": roles, "expires_at": expires}


@app.post("/api/internal/auth/logout", status_code=204)
def internal_logout(request: Request) -> Response:
    user = current_internal_user(request)
    token = request.cookies.get(session_cookie_name())
    if token:
        with tx() as conn:
            conn.execute("UPDATE sessions SET revoked_at=? WHERE session_digest=? AND revoked_at IS NULL", (now_text(), session_digest(token, session_key(), "SESSION")))
            append_audit(conn, "internal.logout", {"user_id": user["id"]}, actor_type="internal_user", actor_id=user["id"])
    response = Response(status_code=204)
    response.delete_cookie(session_cookie_name(), path="/", secure=cookie_secure(), samesite="strict")
    return response


@app.get("/api/internal/auth/session")
def internal_session(request: Request, response: Response) -> dict[str, Any]:
    user = current_internal_user(request)
    raw = request.cookies.get(session_cookie_name()) or request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    response.headers["X-CSRF-Token"] = csrf_token_for_session(raw, "internal")
    response.headers["Cache-Control"] = "no-store"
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
        new_password = body.get("new_password") or ""
        if len(new_password) < 16:
            raise problem(422, "WEAK_PASSWORD", "new password must contain at least 16 characters")
        for historical in conn.execute("SELECT password_hash FROM password_history WHERE user_id=? ORDER BY created_at DESC LIMIT 12", (user["id"],)):
            try:
                if ph.verify(historical["password_hash"], new_password):
                    raise problem(409, "PASSWORD_REUSED", "a recent password cannot be reused")
            except HTTPException:
                raise
            except Exception:
                pass
        new_hash = ph.hash(new_password)
        conn.execute("UPDATE internal_users SET password_hash=?,row_version=row_version+1 WHERE id=? AND row_version=?", (new_hash, user["id"], row["row_version"]))
        conn.execute("INSERT INTO password_history(id,user_id,password_hash,created_at) VALUES(?,?,?,?)", (new_id(), user["id"], new_hash, now_text()))
        current_digest = session_digest(request.cookies.get(session_cookie_name(), ""), session_key(), "SESSION")
        revoked = conn.execute(
            """UPDATE sessions SET revoked_at=?
               WHERE subject_type='internal_user' AND subject_id=? AND revoked_at IS NULL AND session_digest<>?""",
            (now_text(), user["id"], current_digest),
        ).rowcount
        append_audit(
            conn,
            "internal.password_changed",
            {"user_id": user["id"], "other_sessions_revoked": revoked},
            actor_type="internal_user",
            actor_id=user["id"],
        )
    return Response(status_code=204)


@app.post("/api/internal/users", status_code=201)
async def users_create(request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN"})
    body = await request.json()
    roles = sorted(set(body["roles"]))
    if not set(roles) <= INTERNAL_ROLES:
        raise problem(422, "INVALID_ROLE", "unknown role")
    if len(body.get("password") or "") < 16:
        raise problem(422, "WEAK_PASSWORD", "password must contain at least 16 characters")
    with tx() as conn:
        uid = new_id()
        password_hash = ph.hash(body["password"])
        conn.execute("INSERT INTO internal_users(id,username,password_hash,created_at) VALUES(?,?,?,?)", (uid, body["username"], password_hash, now_text()))
        conn.execute("INSERT INTO password_history(id,user_id,password_hash,created_at) VALUES(?,?,?,?)", (new_id(), uid, password_hash, now_text()))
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
        updated = conn.execute(
            "UPDATE internal_users SET active=?,row_version=row_version+1 WHERE id=? AND row_version=?",
            (active, user_id, body["row_version"]),
        )
        if updated.rowcount != 1:
            raise problem(409, "ROW_VERSION_CONFLICT", "user row version mismatch")
        if "roles" in body:
            if not set(body["roles"]) <= INTERNAL_ROLES:
                raise problem(422, "INVALID_ROLE", "unknown role")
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
    try:
        meta = json.loads(metadata) if isinstance(metadata, str) else metadata
    except (TypeError, json.JSONDecodeError):
        raise problem(400, "INVALID_JSON", "metadata is not valid JSON")
    meta = normalize_request_strings(meta)
    validate_component_payload("DocumentCreateMetadata", meta)
    record_kind = meta["record_kind"]
    deadline = parse_instant(meta["deadline_at"])
    reviewer_count = int(meta["reviewer_count"])
    if reviewer_count < 1 or reviewer_count > int(os.environ.get("PDFAPP_MAX_REVIEWERS", "100")):
        raise problem(422, "INVALID_REVIEWER_COUNT", "reviewer_count out of range")
    meta_obj, meta_json, meta_sha = normalize_metadata(meta)
    raw = await file.read()
    if len(raw) > int(os.environ.get("PDFAPP_MAX_PDF_BYTES", "104857600")):
        raise problem(413, "PDF_TOO_LARGE", "PDF exceeds PDFAPP_MAX_PDF_BYTES")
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
        credentials.extend(issue_reviewer_slots(conn, cv_id, reviewer_count))
        register_artifact(conn, "original_pdf", "content_version", cv_id, original_path, sha, size)
        append_audit(conn, "document.created", {"document_id": doc_id, "reviewer_count": reviewer_count}, actor_type="internal_user", actor_id=actor["id"], document_id=doc_id, content_version_id=cv_id)
    return {"document_id": doc_id, "content_version_id": cv_id, "metadata_version_id": mv_id, "row_version": 2, "reviewer_credentials": credentials}


@app.post("/api/internal/documents/search")
async def documents_search(request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR"})
    body = await request.json()
    with db_connect() as conn:
        return execute_document_search(conn, body, export_kind="search", paginate=True)


def _validate_search(body: dict[str, Any], export_kind: str) -> tuple[dict[str, Any], str, str]:
    allowed_states = {"draft", "reviewing", "signing", "signed", "expired", "logically_deleted", "purged"}
    allowed_sorts = {"transaction_date_asc", "transaction_date_desc", "created_at_asc", "created_at_desc"}
    normalized = {
        "record_kind": body.get("record_kind"),
        "transaction_date_from": body.get("transaction_date_from"),
        "transaction_date_to": body.get("transaction_date_to"),
        "amount_min": body.get("amount_min"),
        "amount_max": body.get("amount_max"),
        "counterparty": body.get("counterparty"),
        "states": sorted(set(body.get("states") or [])),
        "include_superseded": bool(body.get("include_superseded", False)),
        "include_logically_deleted": bool(body.get("include_logically_deleted", False)),
        "sort": body.get("sort", "created_at_desc"),
        "export_kind": export_kind,
    }
    if normalized["record_kind"] not in {None, "electronic_transaction", "internal_document", "other"}:
        raise problem(422, "INVALID_SEARCH", "record_kind is invalid")
    if not set(normalized["states"]) <= allowed_states:
        raise problem(422, "INVALID_SEARCH", "states contains an invalid value")
    if normalized["sort"] not in allowed_sorts:
        raise problem(422, "INVALID_SEARCH", "sort is invalid")
    for key in ("transaction_date_from", "transaction_date_to"):
        if normalized[key] is not None:
            try:
                datetime.strptime(normalized[key], "%Y-%m-%d")
            except (TypeError, ValueError):
                raise problem(422, "INVALID_SEARCH", f"{key} must be YYYY-MM-DD")
    if normalized["transaction_date_from"] and normalized["transaction_date_to"]:
        if normalized["transaction_date_from"] > normalized["transaction_date_to"]:
            raise problem(422, "INVALID_SEARCH", "transaction date range is reversed")
    for key in ("amount_min", "amount_max"):
        if normalized[key] is not None and (not isinstance(normalized[key], int) or isinstance(normalized[key], bool)):
            raise problem(422, "INVALID_SEARCH", f"{key} must be an integer")
    if normalized["amount_min"] is not None and normalized["amount_max"] is not None:
        if normalized["amount_min"] > normalized["amount_max"]:
            raise problem(422, "INVALID_SEARCH", "amount range is reversed")
    if normalized["counterparty"] is not None:
        normalized["counterparty"] = normalize_counterparty(normalized["counterparty"])
    snapshot = query_snapshot(normalized)
    return normalized, snapshot, lower_sha256(snapshot.encode())


def _search_rows(conn: sqlite3.Connection, normalized: dict[str, Any]) -> list[sqlite3.Row]:
    clauses: list[str] = []
    values: list[Any] = []
    if normalized["record_kind"] is not None:
        clauses.append("d.record_kind=?")
        values.append(normalized["record_kind"])
    if normalized["transaction_date_from"] is not None:
        clauses.append("mv.transaction_date>=?")
        values.append(normalized["transaction_date_from"])
    if normalized["transaction_date_to"] is not None:
        clauses.append("mv.transaction_date<=?")
        values.append(normalized["transaction_date_to"])
    if normalized["amount_min"] is not None:
        clauses.append("mv.amount_minor>=?")
        values.append(normalized["amount_min"])
    if normalized["amount_max"] is not None:
        clauses.append("mv.amount_minor<=?")
        values.append(normalized["amount_max"])
    if normalized["counterparty"] is not None:
        escaped = normalized["counterparty"].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        clauses.append("mv.counterparty_normalized LIKE ? ESCAPE '\\'")
        values.append(f"%{escaped}%")
    if normalized["states"]:
        clauses.append("d.lifecycle_status IN (" + ",".join("?" for _ in normalized["states"]) + ")")
        values.extend(normalized["states"])
    if not normalized["include_logically_deleted"]:
        clauses.append("d.lifecycle_status NOT IN ('logically_deleted','purged')")
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    sort = normalized["sort"]
    order = {
        "created_at_asc": "d.created_at ASC,d.id ASC",
        "created_at_desc": "d.created_at DESC,d.id ASC",
        "transaction_date_asc": "(mv.transaction_date IS NULL) ASC,mv.transaction_date ASC,d.id ASC",
        "transaction_date_desc": "(mv.transaction_date IS NULL) ASC,mv.transaction_date DESC,d.id ASC",
    }[sort]
    return list(
        conn.execute(
            "SELECT d.*,mv.transaction_date AS _sort_transaction_date FROM documents d "
            "LEFT JOIN metadata_versions mv ON mv.id=d.current_metadata_version_id" + where + " ORDER BY " + order,
            values,
        )
    )


def execute_document_search(
    conn: sqlite3.Connection,
    body: dict[str, Any],
    *,
    export_kind: str,
    paginate: bool,
) -> dict[str, Any]:
    normalized, _snapshot, filters_sha = _validate_search(body, export_kind)
    rows = _search_rows(conn, normalized)
    total = len(rows)
    start = 0
    cursor = body.get("cursor") if paginate else None
    if cursor:
        try:
            decoded = cursor_decode(cursor, session_key(), filters_sha, normalized["sort"], utcnow())
        except Exception as exc:
            code = "CURSOR_EXPIRED" if "EXPIRED" in str(exc) else "INVALID_CURSOR"
            raise problem(400, code, "pagination cursor is invalid or expired")
        last_values = decoded.get("last_values")
        if not isinstance(last_values, list) or len(last_values) != 2:
            raise problem(400, "INVALID_CURSOR", "pagination cursor payload is invalid")
        for index, row in enumerate(rows):
            sort_value = row["created_at"] if normalized["sort"].startswith("created_at") else row["_sort_transaction_date"]
            if [sort_value, row["id"]] == last_values:
                start = index + 1
                break
        else:
            raise problem(400, "INVALID_CURSOR", "pagination anchor no longer exists")
    if paginate:
        try:
            limit = int(body.get("limit", 50))
        except (TypeError, ValueError):
            raise problem(422, "INVALID_SEARCH", "limit must be an integer")
        if not 1 <= limit <= 200:
            raise problem(422, "INVALID_SEARCH", "limit must be between 1 and 200")
        selected = rows[start : start + limit]
    else:
        selected = rows
    next_cursor = None
    if paginate and start + len(selected) < total and selected:
        last = selected[-1]
        sort_value = last["created_at"] if normalized["sort"].startswith("created_at") else last["_sort_transaction_date"]
        next_cursor = cursor_encode(
            {
                "profile": "PDFAPP-CURSOR-1",
                "sort": normalized["sort"],
                "filters_sha256": filters_sha,
                "last_values": [sort_value, last["id"]],
                "expires_at": timestamp_utc_6(utcnow() + timedelta(minutes=15)),
            },
            session_key(),
        )
    return {
        "items": [document_summary(conn, row) for row in selected],
        "next_cursor": next_cursor,
        "total_estimate": total,
    }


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
        doc = conn.execute("SELECT lifecycle_status FROM documents WHERE id=?", (document_id,)).fetchone()
        if not doc:
            raise problem(404, "NOT_FOUND", "document not found")
        if doc["lifecycle_status"] == "purged":
            raise problem(410, "DOCUMENT_PURGED", "document artifacts were physically purged")
        cv = conn.execute("SELECT * FROM content_versions WHERE id=? AND document_id=?", (version_id, document_id)).fetchone()
        if not cv:
            raise problem(404, "NOT_FOUND", "content version not found")
        path = cv["original_path"] if kind == "original" else cv["signed_path"]
        expected = cv["original_sha256"] if kind == "original" else cv["signed_sha256"]
        if not path:
            raise problem(404, "NOT_FOUND", "artifact not found")
        managed = _safe_managed_file(Path(path))
        if not managed.is_file():
            raise problem(404, "ARTIFACT_MISSING", "artifact file is missing")
        if not expected or not hmac.compare_digest(file_sha256(managed), expected):
            raise problem(409, "ARTIFACT_INTEGRITY_FAILED", "artifact hash does not match the registry")
        return managed


@app.get("/api/internal/documents/{document_id}/versions/{version_id}/original")
def original_download(document_id: str, version_id: str, request: Request):
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR"})
    path = file_for_content(document_id, version_id, "original")
    with tx() as conn:
        append_audit(conn, "document.original_downloaded", {"version_id": version_id}, actor_type="internal_user", actor_id=actor["id"], document_id=document_id, content_version_id=version_id)
    return FileResponse(path, media_type=PDF_MIME)


@app.get("/api/internal/documents/{document_id}/versions/{version_id}/signed")
def signed_download(document_id: str, version_id: str, request: Request):
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR"})
    path = file_for_content(document_id, version_id, "signed")
    with tx() as conn:
        append_audit(conn, "document.signed_downloaded", {"version_id": version_id}, actor_type="internal_user", actor_id=actor["id"], document_id=document_id, content_version_id=version_id)
    return FileResponse(path, media_type=PDF_MIME)


def public_share_link_dict(row: sqlite3.Row) -> dict[str, Any]:
    status = public_share_status(row["revoked_at"], row["expires_at"], now_text())
    return {
        "id": row["id"],
        "document_id": row["document_id"],
        "content_version_id": row["content_version_id"],
        "expires_at": row["expires_at"],
        "created_by": row["created_by"],
        "created_at": row["created_at"],
        "revoked_at": row["revoked_at"],
        "revoked_by": row["revoked_by"],
        "status": status,
        "row_version": row["row_version"],
    }


def _signed_document_for_share(conn: sqlite3.Connection, document_id: str) -> tuple[sqlite3.Row, sqlite3.Row, Path]:
    doc = conn.execute("SELECT * FROM documents WHERE id=?", (document_id,)).fetchone()
    if not doc:
        raise problem(404, "NOT_FOUND", "document not found")
    if doc["lifecycle_status"] != "signed" or not doc["current_content_version_id"]:
        raise problem(409, "SHARE_REQUIRES_SIGNED_DOCUMENT", "only a signed document can be shared")
    cv = conn.execute(
        "SELECT * FROM content_versions WHERE id=? AND document_id=?",
        (doc["current_content_version_id"], document_id),
    ).fetchone()
    if not cv or cv["status"] != "signed" or not cv["signed_path"] or not cv["signed_sha256"]:
        raise problem(409, "SHARE_REQUIRES_SIGNED_DOCUMENT", "the current signed PDF is unavailable")
    path = _safe_managed_file(Path(cv["signed_path"]))
    integrity = integrity_file(path, cv["signed_sha256"])
    if integrity["outcome"] != "match":
        raise problem(409, "SHARE_INTEGRITY_FAILED", "the signed PDF failed its integrity check")
    return doc, cv, path


@app.post("/api/internal/documents/{document_id}/shares", status_code=201)
async def public_share_create(document_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER"})
    body = await request.json()
    if not isinstance(body, dict) or set(body) != {"expires_at"} or not isinstance(body.get("expires_at"), str):
        raise problem(422, "INVALID_SHARE_EXPIRY", "expires_at is required and must be the only request field")
    try:
        expires_at = parse_instant(body["expires_at"])
    except (TypeError, ValueError):
        raise problem(422, "INVALID_SHARE_EXPIRY", "expires_at must be an ISO 8601 timestamp with an offset")
    if expires_at <= now_text():
        raise problem(422, "INVALID_SHARE_EXPIRY", "expires_at must be in the future")

    share_id = new_id()
    raw_token = b64u(secrets.token_bytes(32))
    digest = share_token_digest(raw_token)
    created_at = now_text()
    with tx() as conn:
        doc, cv, _ = _signed_document_for_share(conn, document_id)
        conn.execute(
            """INSERT INTO public_share_links(id,document_id,content_version_id,token_digest,expires_at,created_by,created_at)
               VALUES(?,?,?,?,?,?,?)""",
            (share_id, doc["id"], cv["id"], digest, expires_at, actor["id"], created_at),
        )
        append_audit(
            conn,
            "public_share.issued",
            {"share_id": share_id, "expires_at": expires_at},
            actor_type="internal_user",
            actor_id=actor["id"],
            document_id=doc["id"],
            content_version_id=cv["id"],
        )
        row = conn.execute("SELECT * FROM public_share_links WHERE id=?", (share_id,)).fetchone()
    # This is the sole response containing the raw credential.
    return public_share_link_dict(row) | {"share_url": public_share_url(raw_token)}


@app.get("/api/internal/documents/{document_id}/shares")
def public_shares_list(document_id: str, request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER"})
    with db_connect() as conn:
        if not conn.execute("SELECT 1 FROM documents WHERE id=?", (document_id,)).fetchone():
            raise problem(404, "NOT_FOUND", "document not found")
        rows = conn.execute(
            "SELECT * FROM public_share_links WHERE document_id=? ORDER BY created_at DESC,id DESC",
            (document_id,),
        ).fetchall()
    # Raw tokens and reconstructed share URLs are intentionally unrecoverable.
    return {"items": [public_share_link_dict(row) for row in rows]}


@app.delete("/api/internal/documents/{document_id}/shares/{share_id}")
def public_share_revoke(document_id: str, share_id: str, request: Request) -> Response:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER"})
    with tx() as conn:
        row = conn.execute(
            "SELECT * FROM public_share_links WHERE id=? AND document_id=?",
            (share_id, document_id),
        ).fetchone()
        if not row:
            raise problem(404, "NOT_FOUND", "share link not found")
        if row["revoked_at"] is None:
            revoked_at = now_text()
            conn.execute(
                """UPDATE public_share_links SET revoked_at=?,revoked_by=?,row_version=row_version+1
                   WHERE id=? AND row_version=?""",
                (revoked_at, actor["id"], row["id"], row["row_version"]),
            )
            append_audit(
                conn,
                "public_share.revoked",
                {"share_id": share_id},
                actor_type="internal_user",
                actor_id=actor["id"],
                document_id=document_id,
                content_version_id=row["content_version_id"],
            )
    return Response(status_code=204)


def _public_share_token(request: Request) -> str:
    authorization = request.headers.get("Authorization", "")
    scheme, separator, token = authorization.partition(" ")
    if separator != " " or scheme.lower() != "bearer" or not SHARE_TOKEN_PATTERN.fullmatch(token):
        raise HTTPException(
            status_code=401,
            detail={"code": "SHARE_TOKEN_INVALID", "message": "a valid share bearer token is required", "correlation_id": new_id()},
            headers={"WWW-Authenticate": "Bearer"},
        )
    return token


def _active_public_share(conn: sqlite3.Connection, request: Request) -> dict[str, Any]:
    token = _public_share_token(request)
    digest = share_token_digest(token)
    row = conn.execute(
        """SELECT s.*,d.title,d.lifecycle_status,v.status AS content_status,v.signed_path,v.signed_sha256
           FROM public_share_links s
           JOIN documents d ON d.id=s.document_id
           JOIN content_versions v ON v.id=s.content_version_id AND v.document_id=s.document_id
           WHERE s.token_digest=?""",
        (digest,),
    ).fetchone()
    if not row:
        raise HTTPException(
            status_code=401,
            detail={"code": "SHARE_TOKEN_INVALID", "message": "share credential is invalid", "correlation_id": new_id()},
            headers={"WWW-Authenticate": "Bearer"},
        )
    if row["revoked_at"] is not None:
        raise problem(410, "SHARE_REVOKED", "this share link has been revoked")
    if row["expires_at"] <= now_text():
        raise problem(410, "SHARE_EXPIRED", "this share link has expired")
    if (
        row["lifecycle_status"] != "signed"
        or row["content_status"] != "signed"
        or not row["signed_path"]
        or not row["signed_sha256"]
    ):
        raise problem(410, "SHARE_DOCUMENT_UNAVAILABLE", "the shared document is no longer available")
    return dict(row)


def _public_access_audit_data(request: Request, share_id: str) -> dict[str, Any]:
    user_agent_digest, user_agent_truncated = request_user_agent_digest(request)
    return {
        "share_id": share_id,
        "client_ip": request_client_ip(request),
        "user_agent_sha256": user_agent_digest,
        "user_agent_truncated": user_agent_truncated,
    }


@app.get("/api/public/share")
def public_share_metadata(request: Request) -> Response:
    with tx() as conn:
        row = _active_public_share(conn, request)
        append_audit(
            conn,
            "public_share.metadata_viewed",
            _public_access_audit_data(request, row["id"]),
            actor_type="system",
            actor_id=row["id"],
            document_id=row["document_id"],
            content_version_id=row["content_version_id"],
        )
    return JSONResponse(
        {
            "document_id": row["document_id"],
            "title": row["title"],
            "expires_at": row["expires_at"],
            "signed_sha256": row["signed_sha256"],
        },
        headers={"Cache-Control": "no-store", "Vary": "Authorization"},
    )


@app.get("/api/public/share/pdf")
def public_share_pdf(request: Request, disposition: str = "inline") -> Response:
    if disposition not in {"inline", "attachment"}:
        raise problem(422, "INVALID_DISPOSITION", "disposition must be inline or attachment")
    integrity_failed = False
    path: Path | None = None
    with tx() as conn:
        row = _active_public_share(conn, request)
        path = _safe_managed_file(Path(row["signed_path"]))
        integrity = integrity_file(path, row["signed_sha256"])
        integrity_failed = integrity["outcome"] != "match"
        event_type = "public_share.integrity_failed" if integrity_failed else (
            "public_share.pdf_viewed" if disposition == "inline" else "public_share.pdf_downloaded"
        )
        append_audit(
            conn,
            event_type,
            _public_access_audit_data(request, row["id"]),
            actor_type="system",
            actor_id=row["id"],
            document_id=row["document_id"],
            content_version_id=row["content_version_id"],
        )
    if integrity_failed or path is None:
        raise problem(409, "SHARE_INTEGRITY_FAILED", "the signed PDF failed its integrity check")
    return FileResponse(
        path,
        media_type=PDF_MIME,
        filename=f"{row['document_id']}.pdf",
        content_disposition_type=disposition,
        headers={
            "Cache-Control": "private, no-store",
            "Vary": "Authorization",
            "X-Content-SHA256": row["signed_sha256"],
        },
    )


@app.post("/api/internal/documents/{document_id}/reviewer-credentials")
async def reviewer_credentials_reset(document_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER"})
    body = await request.json()
    reason = str(body.get("reason") or "")
    clear_decision = bool(body.get("clear_decision"))
    if len(reason) < 10:
        raise problem(422, "INVALID_REASON", "reason must contain at least 10 characters")
    issued: list[dict[str, str]] = []
    cleared_slot_ids: list[str] = []
    with tx() as conn:
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (document_id,)).fetchone()
        if not doc:
            raise problem(404, "NOT_FOUND", "document not found")
        if clear_decision and doc["lifecycle_status"] in {"signing", "signed"}:
            raise problem(409, "DECISION_REVOKE_CLOSED", "decision cannot be cleared after signing begins")
        for slot_id in body["slot_ids"]:
            slot = conn.execute(
                """SELECT r.* FROM reviewer_slots r JOIN content_versions v ON v.id=r.content_version_id
                   WHERE r.id=? AND v.document_id=? AND r.content_version_id=?""",
                (slot_id, document_id, doc["current_content_version_id"]),
            ).fetchone()
            if not slot:
                raise problem(404, "NOT_FOUND", "reviewer slot is not part of the current document version")
            token = b64u(secrets.token_bytes(32))
            code_raw = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
            display_code = "-".join(code_raw[i : i + 4] for i in range(0, 32, 4))
            if clear_decision:
                conn.execute(
                    "UPDATE reviewer_slots SET token_digest=?,access_code_hash=?,bound_name_normalized=NULL,name_bound_at=NULL,ok_at=NULL,credential_version=credential_version+1,row_version=row_version+1 WHERE id=? AND row_version=?",
                    (token_digest(token, token_pepper()), ph.hash(code_raw), slot_id, slot["row_version"]),
                )
            else:
                conn.execute(
                    "UPDATE reviewer_slots SET token_digest=?,access_code_hash=?,bound_name_normalized=NULL,name_bound_at=NULL,credential_version=credential_version+1,row_version=row_version+1 WHERE id=? AND row_version=?",
                    (token_digest(token, token_pepper()), ph.hash(code_raw), slot_id, slot["row_version"]),
                )
            if clear_decision and slot["ok_at"]:
                user_agent_digest, _ = request_user_agent_digest(request)
                conn.execute(
                    "INSERT INTO review_decisions(id,reviewer_slot_id,content_version_id,decision,decided_at,actor_ip,user_agent_sha256) VALUES(?,?,?,?,?,?,?)",
                    (new_id(), slot_id, slot["content_version_id"], "revoked", now_text(), request_client_ip(request), user_agent_digest),
                )
                cleared_slot_ids.append(slot_id)
            conn.execute(
                "UPDATE sessions SET revoked_at=? WHERE subject_type='reviewer' AND subject_id=? AND revoked_at IS NULL",
                (now_text(), slot_id),
            )
            issued.append({"slot_id": slot_id, "fragment_url": reviewer_url(token), "access_code": display_code})
        append_audit(
            conn,
            "reviewer.credentials_reissued",
            {
                "slot_ids": [item["slot_id"] for item in issued],
                "reason": reason,
                "clear_decision": clear_decision,
                "cleared_slot_ids": cleared_slot_ids,
            },
            actor_type="internal_user",
            actor_id=actor["id"],
            document_id=document_id,
            content_version_id=doc["current_content_version_id"],
        )
    return {"credentials": issued, "issued_at": now_text()}


@app.post("/api/internal/documents/{document_id}/signing/retry", status_code=202)
async def signing_retry(document_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "OPERATOR"})
    body = await request.json()
    if len((body.get("reason") or "").strip()) < 10:
        raise problem(422, "INVALID_REASON", "reason must contain at least 10 characters")
    content_version_id: str
    with tx() as conn:
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (document_id,)).fetchone()
        if not doc:
            raise problem(404, "NOT_FOUND", "document not found")
        if int(doc["row_version"]) != int(body.get("expected_document_row_version", -1)):
            raise problem(409, "ROW_VERSION_CONFLICT", "document row version mismatch")
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (doc["current_content_version_id"],)).fetchone()
        job = conn.execute("SELECT * FROM signing_jobs WHERE content_version_id=?", (cv["id"],)).fetchone()
        if not job:
            raise problem(409, "SIGNING_NOT_RETRYABLE", "no signing attempt exists")
        expired_running = job["state"] == "running" and job["lease_expires_at"] and job["lease_expires_at"] < now_text()
        if job["state"] == "failed" or expired_running:
            conn.execute(
                """UPDATE signing_jobs SET state='queued',lease_owner=NULL,lease_expires_at=NULL,heartbeat_at=NULL,error_code=NULL,
                   updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?""",
                (now_text(), job["id"], job["row_version"]),
            )
        elif job["state"] != "queued":
            raise problem(409, "SIGNING_NOT_RETRYABLE", f"signing job is {job['state']}")
        append_audit(
            conn,
            "signing.retry",
            {"document_id": document_id, "reason": body["reason"]},
            actor_type="internal_user",
            actor_id=actor["id"],
            document_id=document_id,
            content_version_id=cv["id"],
        )
        content_version_id = cv["id"]
    if inline_jobs():
        await asyncio.to_thread(run_signing_workflow, content_version_id)
    with db_connect() as conn:
        job = conn.execute("SELECT * FROM signing_jobs WHERE content_version_id=?", (content_version_id,)).fetchone()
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
    reason = str(body.get("reason") or "")
    if len(reason) < 3:
        raise problem(422, "INVALID_REASON", "reason must contain at least 3 characters")
    rows = run_integrity_checks(document_id, body["artifact_types"], actor["id"], reason)
    return rows[0]


def run_integrity_checks(
    document_id: str,
    artifact_types: list[str],
    checked_by: str,
    reason: str = "system integrity check",
) -> list[dict[str, Any]]:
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
            append_audit(
                conn,
                "integrity.checked",
                {
                    "document_id": document_id,
                    "artifact_type": artifact_type,
                    "outcome": result["outcome"],
                    "reason": reason,
                },
                actor_type="internal_user",
                actor_id=checked_by,
                document_id=document_id,
                content_version_id=cv["id"],
            )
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
        if int(body.get("expected_document_row_version", -1)) != int(doc["row_version"]):
            raise problem(409, "ROW_VERSION_CONFLICT", "document row version mismatch")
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
        if request_type not in {"content_correction", "metadata_correction", "logical_delete", "restore", "physical_purge"}:
            raise problem(422, "INVALID_REQUEST_TYPE", "unsupported change request type")
        if request_type == "restore" and doc["lifecycle_status"] != "logically_deleted":
            raise problem(409, "RESTORE_NOT_ALLOWED", "only a logically deleted document can be restored")
        if request_type == "logical_delete" and doc["lifecycle_status"] not in {"reviewing", "signed", "expired"}:
            raise problem(409, "LOGICAL_DELETE_NOT_ALLOWED", "document cannot be logically deleted from its current state")
        proposed_meta_json = None
        proposed = None
        if request_type == "metadata_correction":
            proposed_meta = body.get("proposed_metadata")
            if not isinstance(proposed_meta, dict):
                raise problem(422, "PROPOSED_METADATA_REQUIRED", "proposed_metadata is required")
            _obj, proposed_meta_json, _meta_sha = normalize_metadata({"record_kind": doc["record_kind"], "transaction": proposed_meta})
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
    if len(raw) > int(os.environ.get("PDFAPP_MAX_PDF_BYTES", "104857600")):
        raise problem(413, "PDF_TOO_LARGE", "replacement PDF exceeds PDFAPP_MAX_PDF_BYTES")
    if not raw.startswith(b"%PDF-"):
        raise problem(422, "INVALID_PDF", "PDF header missing")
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
        append_audit(conn, "change_request.rejected", {"request_id": request_id}, actor_type="internal_user", actor_id=actor["id"], document_id=cr["document_id"])
        return change_request_dict(conn, cr)


@app.post("/api/internal/change-requests/{request_id}/cancel")
async def change_cancel(request_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER"})
    body = await request.json()
    with tx() as conn:
        conn.execute("INSERT INTO change_request_actions(id,change_request_id,actor_user_id,action_type,reason,action_at) VALUES(?,?,?,?,?,?)", (new_id(), request_id, actor["id"], "cancel", body["reason"], now_text()))
        cr = update_change_state(conn, request_id, body["expected_row_version"], "cancelled")
        append_audit(conn, "change_request.cancelled", {"request_id": request_id}, actor_type="internal_user", actor_id=actor["id"], document_id=cr["document_id"])
        return change_request_dict(conn, cr)


@app.post("/api/internal/change-requests/{request_id}/execute", status_code=202)
async def change_execute(request_id: str, request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "OPERATOR"})
    body = await request.json()
    if len((body.get("reason") or "").strip()) < 3:
        raise problem(422, "INVALID_REASON", "reason must contain at least 3 characters")
    moved_for_purge: list[tuple[Path, Path]] = []
    reviewer_credentials: list[dict[str, str]] = []
    result_response: dict[str, Any]
    try:
        with tx() as conn:
            cr = update_change_state(conn, request_id, body["expected_row_version"], "executing")
            doc = conn.execute("SELECT * FROM documents WHERE id=?", (cr["document_id"],)).fetchone()
            if int(doc["row_version"]) != int(cr["expected_document_row_version"]):
                raise problem(409, "DOCUMENT_CHANGED", "document changed after this request was created")
            cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (doc["current_content_version_id"],)).fetchone()
            mv = conn.execute("SELECT * FROM metadata_versions WHERE id=?", (doc["current_metadata_version_id"],)).fetchone()
            if cv["id"] != cr["before_content_version_id"] or mv["id"] != cr["before_metadata_version_id"]:
                raise problem(409, "DOCUMENT_CHANGED", "document version pointers changed after this request was created")
            _verify_change_proposal(conn, cr)
            result_cv_id = cv["id"]
            result_mv_id = mv["id"]

            if cr["request_type"] == "metadata_correction":
                meta_obj = json.loads(cr["proposed_metadata_json"])
                meta_json, meta_sha = metadata_digest(meta_obj)
                new_mv_id = new_id()
                version_no = int(conn.execute("SELECT COALESCE(MAX(version_no),0)+1 FROM metadata_versions WHERE document_id=?", (doc["id"],)).fetchone()[0])
                conn.execute(
                    """INSERT INTO metadata_versions(id,document_id,version_no,source_version_id,transaction_date,amount_minor,currency,counterparty,
                       counterparty_normalized,document_type,direction,slip_number,metadata_json,metadata_sha256,created_at)
                       VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        new_mv_id, doc["id"], version_no, mv["id"], meta_obj.get("transaction_date"), meta_obj.get("amount_minor"),
                        meta_obj.get("currency"), meta_obj.get("counterparty"), meta_obj.get("counterparty_normalized"), meta_obj.get("document_type"),
                        meta_obj.get("direction"), meta_obj.get("slip_number"), meta_json, meta_sha, now_text(),
                    ),
                )
                conn.execute(
                    "UPDATE documents SET current_metadata_version_id=?,updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?",
                    (new_mv_id, now_text(), doc["id"], doc["row_version"]),
                )
                metadata_path = data_root() / "blobs/metadata" / doc["id"] / f"{new_mv_id}.json"
                metadata_size, metadata_file_sha = atomic_write(metadata_path, meta_json.encode("utf-8"))
                register_artifact(conn, "metadata_snapshot", "metadata_version", new_mv_id, metadata_path, metadata_file_sha, metadata_size)
                result_mv_id = new_mv_id

            elif cr["request_type"] == "content_correction":
                payload = conn.execute("SELECT * FROM correction_payloads WHERE change_request_id=?", (cr["id"],)).fetchone()
                if not payload:
                    raise problem(409, "REPLACEMENT_PDF_REQUIRED", "replacement PDF is missing")
                staging = Path(payload["staging_path"])
                if not staging.is_file() or not hmac.compare_digest(file_sha256(staging), payload["sha256"]):
                    raise problem(409, "REPLACEMENT_INTEGRITY_FAILED", "replacement PDF failed integrity verification")
                if cv["status"] not in {"reviewing", "signed"} or doc["lifecycle_status"] not in {"reviewing", "signed", "expired", "logically_deleted"}:
                    raise problem(409, "CONTENT_CORRECTION_NOT_ALLOWED", "document is busy or cannot enter review")
                new_cv_id = new_id()
                version_no = int(conn.execute("SELECT COALESCE(MAX(version_no),0)+1 FROM content_versions WHERE document_id=?", (doc["id"],)).fetchone()[0])
                original_path = data_root() / "blobs/original" / doc["id"] / f"{new_cv_id}.pdf"
                original_size, original_sha = atomic_write(original_path, staging.read_bytes())
                metadata_snapshot = content_metadata_snapshot(doc["id"], mv["id"], mv["metadata_sha256"], doc["record_kind"])
                conn.execute(
                    """INSERT INTO content_versions(id,document_id,version_no,source_version_id,status,original_path,original_sha256,original_size,
                       page_count,metadata_snapshot_sha256,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        new_cv_id, doc["id"], version_no, cv["id"], "uploaded", str(original_path), original_sha, original_size,
                        payload["page_count"], metadata_snapshot, now_text(),
                    ),
                )
                reviewer_credentials = issue_reviewer_slots(conn, new_cv_id, int(doc["reviewer_count"]))
                conn.execute("UPDATE content_versions SET status='reviewing',row_version=row_version+1 WHERE id=? AND row_version=1", (new_cv_id,))
                if cv["status"] == "signed":
                    conn.execute("UPDATE content_versions SET status='superseded',row_version=row_version+1 WHERE id=? AND row_version=?", (cv["id"], cv["row_version"]))
                elif cv["status"] == "reviewing":
                    conn.execute("UPDATE content_versions SET status='voided',row_version=row_version+1 WHERE id=? AND row_version=?", (cv["id"], cv["row_version"]))
                doc = _transition_document_to_reviewing(conn, doc, new_cv_id)
                register_artifact(conn, "original_pdf", "content_version", new_cv_id, original_path, original_sha, original_size)
                result_cv_id = new_cv_id

            elif cr["request_type"] == "logical_delete":
                if doc["lifecycle_status"] not in {"reviewing", "signed", "expired"}:
                    raise problem(409, "LOGICAL_DELETE_NOT_ALLOWED", "document cannot be logically deleted")
                conn.execute(
                    "UPDATE documents SET lifecycle_status='logically_deleted',updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?",
                    (now_text(), doc["id"], doc["row_version"]),
                )

            elif cr["request_type"] == "restore":
                if doc["lifecycle_status"] != "logically_deleted":
                    raise problem(409, "RESTORE_NOT_ALLOWED", "document is not logically deleted")
                if cv["status"] == "signed":
                    source = _safe_managed_file(Path(cv["original_path"]))
                    if not source.is_file() or not hmac.compare_digest(file_sha256(source), cv["original_sha256"]):
                        raise problem(409, "ORIGINAL_INTEGRITY_FAILED", "original PDF is unavailable for restored review")
                    new_cv_id = new_id()
                    version_no = int(conn.execute("SELECT COALESCE(MAX(version_no),0)+1 FROM content_versions WHERE document_id=?", (doc["id"],)).fetchone()[0])
                    original_path = data_root() / "blobs/original" / doc["id"] / f"{new_cv_id}.pdf"
                    original_size, original_sha = atomic_write(original_path, source.read_bytes())
                    metadata_snapshot = content_metadata_snapshot(doc["id"], mv["id"], mv["metadata_sha256"], doc["record_kind"])
                    conn.execute(
                        """INSERT INTO content_versions(id,document_id,version_no,source_version_id,status,original_path,original_sha256,original_size,
                           page_count,metadata_snapshot_sha256,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                        (
                            new_cv_id, doc["id"], version_no, cv["id"], "uploaded", str(original_path), original_sha, original_size,
                            cv["page_count"], metadata_snapshot, now_text(),
                        ),
                    )
                    reviewer_credentials = issue_reviewer_slots(conn, new_cv_id, int(doc["reviewer_count"]))
                    conn.execute("UPDATE content_versions SET status='reviewing',row_version=row_version+1 WHERE id=? AND row_version=1", (new_cv_id,))
                    conn.execute("UPDATE content_versions SET status='superseded',row_version=row_version+1 WHERE id=? AND row_version=?", (cv["id"], cv["row_version"]))
                    _transition_document_to_reviewing(conn, doc, new_cv_id)
                    register_artifact(conn, "original_pdf", "content_version", new_cv_id, original_path, original_sha, original_size)
                    result_cv_id = new_cv_id
                elif cv["status"] == "reviewing":
                    conn.execute(
                        "UPDATE documents SET lifecycle_status='reviewing',updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?",
                        (now_text(), doc["id"], doc["row_version"]),
                    )
                else:
                    raise problem(409, "RESTORE_NOT_ALLOWED", "current content version cannot be restored")

            elif cr["request_type"] == "physical_purge":
                if doc["lifecycle_status"] not in {"expired", "logically_deleted"}:
                    raise problem(409, "PURGE_NOT_ALLOWED", "document must be expired or logically deleted")
                purge_paths = []
                for item in conn.execute("SELECT original_path,signed_path FROM content_versions WHERE document_id=?", (doc["id"],)):
                    purge_paths.extend([item["original_path"], item["signed_path"]])
                purge_paths.extend(
                    item["staging_path"]
                    for item in conn.execute(
                        "SELECT staging_path FROM correction_payloads WHERE change_request_id IN (SELECT id FROM change_requests WHERE document_id=?)",
                        (doc["id"],),
                    )
                )
                quarantine = data_root() / "quarantine" / "purge" / request_id
                quarantine.mkdir(parents=True, exist_ok=True)
                for raw_path in sorted({p for p in purge_paths if p}):
                    source = _safe_managed_file(Path(raw_path))
                    if source.exists():
                        target = quarantine / f"{new_id()}-{source.name}"
                        os.replace(source, target)
                        moved_for_purge.append((source, target))
                conn.execute(
                    "UPDATE documents SET lifecycle_status='purged',updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?",
                    (now_text(), doc["id"], doc["row_version"]),
                )

            completed_at = now_text()
            doc = conn.execute("SELECT * FROM documents WHERE id=?", (cr["document_id"],)).fetchone()
            cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (result_cv_id,)).fetchone()
            mv = conn.execute("SELECT * FROM metadata_versions WHERE id=?", (result_mv_id,)).fetchone()
            result = change_result_snapshot(
                document_id=doc["id"], lifecycle_status=doc["lifecycle_status"], current_content_version_id=doc["current_content_version_id"],
                current_metadata_version_id=doc["current_metadata_version_id"], result_content_sha256_or_null=cv["original_sha256"],
                result_metadata_sha256_or_null=mv["metadata_sha256"], completed_at=completed_at,
            )
            conn.execute(
                """UPDATE change_requests SET state='completed',result_content_version_id=?,result_metadata_version_id=?,result_snapshot_sha256=?,
                   completed_at=?,updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?""",
                (result_cv_id, result_mv_id, result, completed_at, completed_at, request_id, cr["row_version"]),
            )
            conn.execute(
                "INSERT INTO change_request_actions(id,change_request_id,actor_user_id,action_type,reason,action_at) VALUES(?,?,?,?,?,?)",
                (new_id(), request_id, actor["id"], "execute", body["reason"], completed_at),
            )
            conn.execute(
                "INSERT INTO change_request_actions(id,change_request_id,actor_user_id,action_type,reason,action_at) VALUES(?,?,?,?,?,?)",
                (new_id(), request_id, actor["id"], "complete", body["reason"], completed_at),
            )
            append_audit(
                conn, "change_request.completed", {"request_id": request_id, "request_type": cr["request_type"], "result_snapshot_sha256": result},
                actor_type="internal_user", actor_id=actor["id"], document_id=doc["id"], content_version_id=result_cv_id,
            )
            result_response = change_request_dict(conn, conn.execute("SELECT * FROM change_requests WHERE id=?", (request_id,)).fetchone())
    except Exception:
        for original, staged in reversed(moved_for_purge):
            if staged.exists():
                original.parent.mkdir(parents=True, exist_ok=True)
                os.replace(staged, original)
        raise
    for _original, staged in moved_for_purge:
        staged.unlink(missing_ok=True)
    if reviewer_credentials:
        result_response["reviewer_credentials"] = reviewer_credentials
    return result_response


def _verify_change_proposal(conn: sqlite3.Connection, cr: sqlite3.Row) -> None:
    request_type = cr["request_type"]
    if request_type == "metadata_correction":
        expected = change_proposed_snapshot(request_type, proposed_metadata_sha256=lower_sha256(cr["proposed_metadata_json"].encode()))
    elif request_type == "content_correction":
        payload = conn.execute("SELECT * FROM correction_payloads WHERE change_request_id=?", (cr["id"],)).fetchone()
        if not payload:
            raise problem(409, "PROPOSAL_INCOMPLETE", "replacement PDF is missing")
        expected = change_proposed_snapshot(request_type, correction_payload_id=payload["id"], payload_sha256=payload["sha256"])
    else:
        expected = change_proposed_snapshot(request_type)
    if not cr["proposed_snapshot_sha256"] or not hmac.compare_digest(expected, cr["proposed_snapshot_sha256"]):
        raise problem(409, "PROPOSED_SNAPSHOT_MISMATCH", "change proposal snapshot does not match its payload")


def _transition_document_to_reviewing(conn: sqlite3.Connection, doc: sqlite3.Row, content_version_id: str) -> sqlite3.Row:
    if doc["lifecycle_status"] in {"signed", "expired"}:
        conn.execute(
            "UPDATE documents SET lifecycle_status='logically_deleted',updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?",
            (now_text(), doc["id"], doc["row_version"]),
        )
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (doc["id"],)).fetchone()
    if doc["lifecycle_status"] == "logically_deleted":
        conn.execute(
            """UPDATE documents SET current_content_version_id=?,lifecycle_status='reviewing',updated_at=?,row_version=row_version+1
               WHERE id=? AND row_version=?""",
            (content_version_id, now_text(), doc["id"], doc["row_version"]),
        )
    elif doc["lifecycle_status"] == "reviewing":
        conn.execute(
            "UPDATE documents SET current_content_version_id=?,updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?",
            (content_version_id, now_text(), doc["id"], doc["row_version"]),
        )
    else:
        raise problem(409, "CONTENT_CORRECTION_NOT_ALLOWED", "document cannot transition to reviewing")
    return conn.execute("SELECT * FROM documents WHERE id=?", (doc["id"],)).fetchone()


def _safe_managed_file(path: Path) -> Path:
    resolved = path.resolve()
    root = data_root().resolve()
    try:
        resolved.relative_to(root)
    except ValueError:
        raise problem(500, "UNSAFE_ARTIFACT_PATH", "artifact path is outside the managed data root")
    if resolved == database_path().resolve():
        raise problem(500, "UNSAFE_ARTIFACT_PATH", "database cannot be purged as a document artifact")
    return resolved


@app.post("/api/internal/policies", status_code=201)
async def policy_create(request: Request, metadata: str = Form(...), docx_file: UploadFile = File(...), pdf_file: UploadFile = File(...)) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER"})
    try:
        meta = json.loads(metadata)
    except (TypeError, json.JSONDecodeError):
        raise problem(400, "INVALID_JSON", "metadata is not valid JSON")
    meta = normalize_request_strings(meta)
    validate_component_payload("PolicyMetadata", meta)
    policy_code = meta.get("policy_code")
    if not isinstance(policy_code, str) or POLICY_CODE_PATTERN.fullmatch(policy_code) is None:
        raise problem(422, "INVALID_POLICY_CODE", "policy_code must match ^[A-Z0-9_-]{3,32}$")
    pid = new_id()
    policy_root = (data_root() / "policies").resolve()
    policy_dir = (policy_root / policy_code).resolve()
    try:
        policy_dir.relative_to(policy_root)
    except ValueError:
        raise problem(422, "INVALID_POLICY_CODE", "policy_code resolves outside the policy storage root")
    docx_path = policy_dir / f"{pid}.docx"
    pdf_path = policy_dir / f"{pid}.pdf"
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
    body = await request.json()
    reason = str(body.get("reason") or "")
    if len(reason) < 10:
        raise problem(422, "INVALID_REASON", "reason must contain at least 10 characters")
    with tx() as conn:
        row = conn.execute("SELECT * FROM policy_documents WHERE id=?", (policy_id,)).fetchone()
        if not row:
            raise problem(404, "NOT_FOUND", "policy not found")
        conn.execute("INSERT OR REPLACE INTO active_policies(policy_code,policy_id,activated_by,activated_at) VALUES(?,?,?,?)", (row["policy_code"], policy_id, actor["id"], now_text()))
        conn.execute("INSERT INTO policy_activation_events(id,policy_code,policy_id,event_type,actor_user_id,event_at) VALUES(?,?,?,?,?,?)", (new_id(), row["policy_code"], policy_id, "activate", actor["id"], now_text()))
        append_audit(
            conn,
            "policy.activated",
            {"policy_id": policy_id, "policy_code": row["policy_code"], "reason": reason},
            actor_type="internal_user",
            actor_id=actor["id"],
        )
        return {"policy_code": row["policy_code"], "policy_id": policy_id, "activated_at": now_text(), "activated_by": actor["id"]}


@app.get("/api/internal/policies/{policy_id}/download")
def policy_download(policy_id: str, request: Request, format: str = "pdf"):
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "CHANGE_APPROVER", "AUDITOR"})
    with tx() as conn:
        row = conn.execute("SELECT * FROM policy_documents WHERE id=?", (policy_id,)).fetchone()
        if not row:
            raise problem(404, "NOT_FOUND", "policy not found")
        path = Path(row["docx_path"] if format == "docx" else row["pdf_path"])
        media = "application/vnd.openxmlformats-officedocument.wordprocessingml.document" if format == "docx" else PDF_MIME
        append_audit(conn, "policy.downloaded", {"policy_id": policy_id, "format": format}, actor_type="internal_user", actor_id=actor["id"])
        return FileResponse(path, media_type=media)


@app.post("/api/internal/exports", status_code=202)
async def export_create(request: Request) -> dict[str, Any]:
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "AUDITOR"})
    body = await request.json()
    job = create_export(body["export_kind"], body["search"], actor["id"])
    return job


def create_export(export_kind: str, search: dict[str, Any], user_id: str) -> dict[str, Any]:
    allowed = {"search_csv", "search_json", "search_pdf", "change_history", "integrity_report", "evidence_zip"}
    if export_kind not in allowed:
        raise problem(422, "INVALID_EXPORT_KIND", "unsupported export kind")
    _normalized, snap, _ = _validate_search(search, export_kind)
    qsha = lower_sha256(snap.encode())
    eid = new_id()
    expires = timestamp_utc_6(utcnow() + timedelta(days=7))
    with tx() as conn:
        conn.execute(
            "INSERT INTO export_jobs(id,requested_by,state,export_kind,query_snapshot_json,query_sha256,expires_at,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
            (eid, user_id, "queued", export_kind, snap, qsha, expires, now_text(), now_text()),
        )
    if inline_jobs():
        process_one_export_job(f"inline-worker-{uuid.uuid4()}", eid)
    with db_connect() as conn:
        return export_job_dict(conn.execute("SELECT * FROM export_jobs WHERE id=?", (eid,)).fetchone())


def _start_job_keepalive(table: str, job_id: str, owner: str, role: str) -> tuple[threading.Event, threading.Thread]:
    if table not in {"signing_jobs", "export_jobs"} or role not in {"signer", "worker"}:
        raise ValueError("invalid lease keepalive target")
    stop = threading.Event()

    def pulse() -> None:
        while not stop.wait(10):
            try:
                with tx() as conn:
                    conn.execute(
                        f"""UPDATE {table} SET lease_expires_at=?,heartbeat_at=?,updated_at=?,row_version=row_version+1
                            WHERE id=? AND state='running' AND lease_owner=?""",
                        (timestamp_utc_6(utcnow() + timedelta(seconds=60)), now_text(), now_text(), job_id, owner),
                    )
                    key = f"{role}_heartbeat"
                    heartbeat = {"role": role, "worker_id": owner, "at": now_text()}
                    if role == "signer":
                        heartbeat["signing_certificate_loaded"] = signing_material_available()
                    value = canonical_json_text(heartbeat)
                    row = conn.execute("SELECT row_version FROM system_settings WHERE key=?", (key,)).fetchone()
                    if row:
                        conn.execute(
                            "UPDATE system_settings SET value_json=?,updated_at=?,row_version=row_version+1 WHERE key=? AND row_version=?",
                            (value, now_text(), key, row["row_version"]),
                        )
                    else:
                        conn.execute("INSERT INTO system_settings(key,value_json,updated_at) VALUES(?,?,?)", (key, value, now_text()))
            except Exception as exc:
                print(f"lease-heartbeat-error role={role} job={job_id} error={type(exc).__name__}:{exc}", flush=True)

    thread = threading.Thread(target=pulse, name=f"{role}-lease-{job_id}", daemon=True)
    thread.start()
    return stop, thread


def _stop_job_keepalive(stop: threading.Event | None, thread: threading.Thread | None) -> None:
    if stop is not None:
        stop.set()
    if thread is not None:
        thread.join(timeout=2)


def process_one_export_job(worker_id: str, export_id: str | None = None) -> bool:
    job_id: str | None = None
    lease_stop: threading.Event | None = None
    lease_thread: threading.Thread | None = None
    try:
        with tx() as conn:
            params: list[Any] = [now_text()]
            id_clause = ""
            if export_id:
                id_clause = " AND id=?"
                params.append(export_id)
            job = conn.execute(
                """SELECT * FROM export_jobs WHERE (state='queued' OR (state='running' AND lease_expires_at<?))""" + id_clause + " ORDER BY created_at,id LIMIT 1",
                params,
            ).fetchone()
            if not job:
                return False
            conn.execute(
                """UPDATE export_jobs SET state='running',attempts=attempts+1,lease_owner=?,lease_expires_at=?,heartbeat_at=?,error_code=NULL,
                   updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?""",
                (worker_id, timestamp_utc_6(utcnow() + timedelta(seconds=60)), now_text(), now_text(), job["id"], job["row_version"]),
            )
            job_id = job["id"]
        lease_stop, lease_thread = _start_job_keepalive("export_jobs", job_id, worker_id, "worker")
        with db_connect() as conn:
            job = conn.execute("SELECT * FROM export_jobs WHERE id=?", (job_id,)).fetchone()
            snapshot = job["query_snapshot_json"]
            if not hmac.compare_digest(lower_sha256(snapshot.encode()), job["query_sha256"]):
                raise RuntimeError("QUERY_HASH_MISMATCH")
            search = json.loads(snapshot)
            if query_snapshot(search) != snapshot:
                raise RuntimeError("NON_CANONICAL_QUERY_SNAPSHOT")
            result = execute_document_search(conn, search, export_kind=job["export_kind"], paginate=False)
            rows = result["items"]
            data, ext, artifact_type, _media = build_export_bytes(job["export_kind"], rows, conn, snapshot)
        path = data_root() / "exports" / job_id / f"{new_id()}.{ext}"
        size, sha = atomic_write(path, data)
        with tx() as conn:
            job = conn.execute("SELECT * FROM export_jobs WHERE id=?", (job_id,)).fetchone()
            if not job or job["state"] != "running" or job["lease_owner"] != worker_id:
                raise RuntimeError("EXPORT_LEASE_LOST")
            conn.execute(
                "INSERT INTO export_artifacts(id,export_job_id,artifact_type,path,sha256,byte_size,created_at) VALUES(?,?,?,?,?,?,?)",
                (new_id(), job_id, artifact_type, str(path), sha, size, now_text()),
            )
            register_artifact(conn, artifact_type, "export_job", job_id, path, sha, size)
            conn.execute(
                """UPDATE export_jobs SET state='succeeded',lease_owner=NULL,lease_expires_at=NULL,heartbeat_at=?,updated_at=?,
                   row_version=row_version+1 WHERE id=? AND row_version=? AND lease_owner=?""",
                (now_text(), now_text(), job_id, job["row_version"], worker_id),
            )
            append_audit(
                conn, "export.created", {"export_id": job_id, "export_kind": job["export_kind"], "sha256": sha},
                actor_type="internal_user", actor_id=job["requested_by"],
            )
        return True
    except Exception as exc:
        if job_id:
            try:
                with tx() as conn:
                    job = conn.execute("SELECT * FROM export_jobs WHERE id=?", (job_id,)).fetchone()
                    if job and job["state"] == "running" and job["lease_owner"] == worker_id:
                        conn.execute(
                            """UPDATE export_jobs SET state='failed',lease_owner=NULL,lease_expires_at=NULL,heartbeat_at=?,error_code=?,updated_at=?,
                               row_version=row_version+1 WHERE id=? AND row_version=?""",
                            (now_text(), type(exc).__name__ + ":" + str(exc)[:180], now_text(), job_id, job["row_version"]),
                        )
            except Exception as cleanup_exc:
                print(f"export-failure-cleanup-error {type(cleanup_exc).__name__}:{cleanup_exc}", flush=True)
        print(f"export-error export_id={job_id} error={type(exc).__name__}:{exc}", flush=True)
        return False
    finally:
        _stop_job_keepalive(lease_stop, lease_thread)


def build_export_bytes(
    export_kind: str,
    rows: list[dict[str, Any]],
    conn: sqlite3.Connection,
    query_snapshot_json: str,
) -> tuple[bytes, str, str, str]:
    if export_kind == "search_csv":
        out = io.StringIO()
        fields = [
            "document_id", "title", "record_kind", "lifecycle_status", "transaction_date", "amount_minor", "currency",
            "counterparty", "document_type", "direction", "slip_number", "deadline_at",
        ]
        writer = csv.DictWriter(out, fieldnames=fields)
        writer.writeheader()
        for r in rows:
            flat = {k: r.get(k) for k in fields}
            flat.update(r.get("transaction") or {})
            for key, value in list(flat.items()):
                if isinstance(value, str) and value.startswith(("=", "+", "-", "@", "\t", "\r")):
                    flat[key] = "'" + value
            writer.writerow(flat)
        return out.getvalue().encode("utf-8-sig"), "csv", "export_csv", CSV_MIME
    if export_kind == "search_json":
        return canonical_json_bytes({"profile": "PDFAPP-SEARCH-JSON-1", "items": rows}), "json", "export_json", JSON_MIME
    if export_kind == "search_pdf":
        return generate_pdf_report(rows), "pdf", "export_pdf", PDF_MIME
    if export_kind == "evidence_zip":
        entries = build_evidence_entries(rows, conn, query_snapshot_json)
        with tempfile.TemporaryDirectory() as td:
            zpath = Path(td) / "evidence.zip"
            deterministic_zip(zpath, entries)
            return zpath.read_bytes(), "zip", "evidence_zip", ZIP_MIME
    document_ids = [row["document_id"] for row in rows]
    if export_kind == "change_history":
        changes: list[dict[str, Any]] = []
        for document_id in document_ids:
            for cr in conn.execute("SELECT * FROM change_requests WHERE document_id=? ORDER BY created_at,id", (document_id,)):
                item = change_request_dict(conn, cr)
                item["actions"] = [dict(action) for action in conn.execute("SELECT * FROM change_request_actions WHERE change_request_id=? ORDER BY action_at,id", (cr["id"],))]
                changes.append(item)
        return canonical_json_bytes({"profile": "PDFAPP-CHANGE-HISTORY-1", "items": changes}), "json", "export_json", JSON_MIME
    if export_kind == "integrity_report":
        checks: list[dict[str, Any]] = []
        for document_id in document_ids:
            checks.extend(
                dict(item)
                for item in conn.execute(
                    "SELECT * FROM integrity_checks WHERE owner_id IN (SELECT id FROM content_versions WHERE document_id=?) ORDER BY checked_at,id",
                    (document_id,),
                )
            )
        return canonical_json_bytes({"profile": "PDFAPP-INTEGRITY-REPORT-1", "items": checks}), "json", "export_json", JSON_MIME
    return canonical_json_bytes({"profile": "PDFAPP-EXPORT-1", "kind": export_kind, "items": rows}), "json", "export_json", JSON_MIME


def build_evidence_entries(rows: list[dict[str, Any]], conn: sqlite3.Connection, query_snapshot_json: str) -> dict[str, bytes]:
    entries: dict[str, bytes] = {
        "query.json": query_snapshot_json.encode("utf-8"),
        "documents.json": canonical_json_bytes({"profile": "PDFAPP-EVIDENCE-DOCUMENTS-1", "items": rows}),
    }
    try:
        audit_report: dict[str, Any] = verify_audit_db()
    except Exception as exc:
        audit_report = {"status": "failed", "error": type(exc).__name__ + ":" + str(exc)}
    entries["audit/verification.json"] = canonical_json_bytes(audit_report)
    for summary in rows:
        document_id = summary["document_id"]
        prefix = f"documents/{document_id}"
        content_rows = list(conn.execute("SELECT * FROM content_versions WHERE document_id=? ORDER BY version_no", (document_id,)))
        metadata_rows = list(conn.execute("SELECT * FROM metadata_versions WHERE document_id=? ORDER BY version_no", (document_id,)))
        entries[f"{prefix}/summary.json"] = canonical_json_bytes(summary)
        entries[f"{prefix}/content_versions.json"] = canonical_json_bytes([content_version_dict(item) for item in content_rows])
        entries[f"{prefix}/metadata_versions.json"] = canonical_json_bytes([metadata_version_dict(item) for item in metadata_rows])
        entries[f"{prefix}/audit_events.json"] = canonical_json_bytes(
            [audit_event_dict(item) | {"payload": json.loads(item["payload_json"])} for item in conn.execute("SELECT * FROM audit_events WHERE document_id=? ORDER BY occurred_at,event_sequence", (document_id,))]
        )
        entries[f"{prefix}/change_requests.json"] = canonical_json_bytes(
            [change_request_dict(conn, item) for item in conn.execute("SELECT * FROM change_requests WHERE document_id=? ORDER BY created_at,id", (document_id,))]
        )
        entries[f"{prefix}/legal_holds.json"] = canonical_json_bytes(
            [dict(item) for item in conn.execute("SELECT * FROM legal_hold_events WHERE document_id=? ORDER BY event_at,id", (document_id,))]
        )
        entries[f"{prefix}/integrity_checks.json"] = canonical_json_bytes(
            [
                dict(item)
                for item in conn.execute(
                    "SELECT * FROM integrity_checks WHERE owner_id IN (SELECT id FROM content_versions WHERE document_id=?) ORDER BY checked_at,id",
                    (document_id,),
                )
            ]
        )
        for item in content_rows:
            for kind, path_key, hash_key in (("original", "original_path", "original_sha256"), ("signed", "signed_path", "signed_sha256")):
                if not item[path_key] or not item[hash_key]:
                    continue
                path = _safe_managed_file(Path(item[path_key]))
                entry_name = f"{prefix}/pdf/v{item['version_no']}-{kind}.pdf"
                if path.is_file() and hmac.compare_digest(file_sha256(path), item[hash_key]):
                    entries[entry_name] = path.read_bytes()
                else:
                    entries[entry_name + ".missing.json"] = canonical_json_bytes({"expected_sha256": item[hash_key], "status": "missing_or_mismatch"})
    entries["audit/events.json"] = canonical_json_bytes(
        [audit_event_dict(item) | {"payload": json.loads(item["payload_json"])} for item in conn.execute("SELECT * FROM audit_events ORDER BY occurred_at,event_sequence")]
    )
    return entries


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
    actor = current_internal_user(request, {"SYSTEM_ADMIN", "RECORDS_MANAGER", "AUDITOR"})
    with tx() as conn:
        job = conn.execute("SELECT * FROM export_jobs WHERE id=?", (export_id,)).fetchone()
        if not job:
            raise problem(404, "NOT_FOUND", "export not found")
        if job["expires_at"] <= now_text():
            raise problem(410, "EXPORT_EXPIRED", "export has expired")
        if job["state"] != "succeeded":
            raise problem(409, "EXPORT_NOT_READY", f"export is {job['state']}")
        if not hmac.compare_digest(lower_sha256(job["query_snapshot_json"].encode()), job["query_sha256"]):
            raise problem(500, "QUERY_HASH_MISMATCH", "stored export query failed verification")
        art = conn.execute("SELECT * FROM export_artifacts WHERE export_job_id=? ORDER BY created_at DESC LIMIT 1", (export_id,)).fetchone()
        if not art:
            raise problem(404, "NOT_FOUND", "export artifact not found")
        path = _safe_managed_file(Path(art["path"]))
        if not path.is_file() or not hmac.compare_digest(file_sha256(path), art["sha256"]):
            raise problem(500, "EXPORT_INTEGRITY_FAILED", "export artifact failed integrity verification")
        media = {"export_csv": CSV_MIME, "export_json": JSON_MIME, "export_pdf": PDF_MIME, "evidence_zip": ZIP_MIME}.get(art["artifact_type"], JSON_MIME)
        append_audit(conn, "export.downloaded", {"export_id": export_id, "artifact_sha256": art["sha256"]}, actor_type="internal_user", actor_id=actor["id"])
        return FileResponse(path, media_type=media, filename=f"pdfapp-{job['export_kind']}-{export_id}.{path.suffix.lstrip('.')}")


@app.get("/api/internal/audit-events")
def audit_events_search(request: Request) -> dict[str, Any]:
    current_internal_user(request, {"SYSTEM_ADMIN", "AUDITOR"})
    with db_connect() as conn:
        return {"items": [audit_event_dict(r) for r in conn.execute("SELECT * FROM audit_events ORDER BY occurred_at,event_sequence LIMIT 500")], "next_cursor": None}


@app.post("/api/reviewer/auth/login")
async def reviewer_login(request: Request, response: Response) -> dict[str, Any]:
    body = await request.json()
    fragment_token = str(body.get("fragment_token") or "")
    code = str(body.get("access_code") or "")
    if not REVIEWER_ACCESS_CODE_PATTERN.fullmatch(code):
        raise problem(422, "INVALID_ACCESS_CODE", "access code format is invalid")
    name_norm = normalize_reviewer_name(str(body.get("name") or ""))
    credential_key = lower_sha256(fragment_token.encode())[:16]
    rate_key = f"reviewer:{request_client_ip(request)}:{credential_key}"
    if _auth_rate_limited(rate_key):
        raise problem(429, "RATE_LIMITED", "too many failed login attempts; try again later")
    with tx() as conn:
        slot = conn.execute("SELECT * FROM reviewer_slots WHERE token_digest=? AND revoked_at IS NULL", (token_digest(fragment_token, token_pepper()),)).fetchone()
        if not slot:
            _record_auth_failure(rate_key)
            raise problem(401, "AUTH_FAILED", "invalid reviewer credential")
        try:
            ph.verify(slot["access_code_hash"], code)
        except Exception:
            _record_auth_failure(rate_key)
            raise problem(401, "AUTH_FAILED", "invalid reviewer credential")
        if slot["bound_name_normalized"] and slot["bound_name_normalized"] != name_norm:
            _record_auth_failure(rate_key)
            raise problem(403, "REVIEWER_NAME_MISMATCH", "reviewer name mismatch")
        _clear_auth_failures(rate_key)
        if not slot["bound_name_normalized"]:
            conn.execute(
                "UPDATE reviewer_slots SET bound_name_normalized=?,name_bound_at=?,last_login_at=?,row_version=row_version+1 WHERE id=? AND row_version=?",
                (name_norm, now_text(), now_text(), slot["id"], slot["row_version"]),
            )
        else:
            conn.execute("UPDATE reviewer_slots SET last_login_at=?,row_version=row_version+1 WHERE id=? AND row_version=?", (now_text(), slot["id"], slot["row_version"]))
        raw = b64u(secrets.token_bytes(32))
        csrf = csrf_token_for_session(raw, "reviewer")
        expires = timestamp_utc_6(utcnow() + timedelta(hours=8))
        conn.execute(
            "INSERT INTO sessions(id,subject_type,subject_id,session_digest,csrf_digest,created_at,expires_at,absolute_expires_at) VALUES(?,?,?,?,?,?,?,?)",
            (new_id(), "reviewer", slot["id"], session_digest(raw, session_key(), "SESSION"), session_digest(csrf, session_key(), "CSRF"), now_text(), expires, timestamp_utc_6(utcnow() + timedelta(hours=12))),
        )
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (slot["content_version_id"],)).fetchone()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (cv["document_id"],)).fetchone()
        append_audit(conn, "reviewer.login", {"slot_id": slot["id"], "client_ip": request_client_ip(request)}, actor_type="reviewer", actor_id=slot["id"], document_id=doc["id"], content_version_id=cv["id"])
    response.set_cookie(reviewer_cookie_name(), raw, httponly=True, secure=cookie_secure(), samesite="strict", path="/")
    response.headers["X-CSRF-Token"] = csrf
    return reviewer_session_body(slot["id"])


@app.post("/api/reviewer/auth/logout", status_code=204)
def reviewer_logout(request: Request) -> Response:
    reviewer = current_reviewer(request)
    token = request.cookies.get(reviewer_cookie_name())
    if token:
        with tx() as conn:
            conn.execute("UPDATE sessions SET revoked_at=? WHERE session_digest=? AND revoked_at IS NULL", (now_text(), session_digest(token, session_key(), "SESSION")))
            append_audit(conn, "reviewer.logout", {"slot_id": reviewer["slot_id"]}, actor_type="reviewer", actor_id=reviewer["slot_id"], document_id=reviewer["document_id"], content_version_id=reviewer["content_version_id"])
    response = Response(status_code=204)
    response.delete_cookie(reviewer_cookie_name(), path="/", secure=cookie_secure(), samesite="strict")
    return response


@app.get("/api/reviewer/auth/session")
def reviewer_session(request: Request, response: Response) -> dict[str, Any]:
    reviewer = current_reviewer(request)
    raw = request.cookies.get(reviewer_cookie_name()) or request.headers.get("Authorization", "").removeprefix("Bearer ").strip()
    response.headers["X-CSRF-Token"] = csrf_token_for_session(raw, "reviewer")
    response.headers["Cache-Control"] = "no-store"
    return reviewer_session_body(reviewer["slot_id"])


def reviewer_session_body(slot_id: str) -> dict[str, Any]:
    with db_connect() as conn:
        slot = conn.execute("SELECT * FROM reviewer_slots WHERE id=?", (slot_id,)).fetchone()
        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (slot["content_version_id"],)).fetchone()
        doc = conn.execute("SELECT * FROM documents WHERE id=?", (cv["document_id"],)).fetchone()
        latest_integrity = conn.execute(
            "SELECT outcome FROM integrity_checks WHERE artifact_type='signed_pdf' AND owner_type='content_version' AND owner_id=? ORDER BY checked_at DESC,id DESC LIMIT 1",
            (cv["id"],),
        ).fetchone()
        signed_available = bool(
            cv["status"] == "signed"
            and cv["signed_path"] is not None
            and cv["signed_sha256"] is not None
            and latest_integrity
            and latest_integrity["outcome"] == "match"
        )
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
    path = file_for_content(reviewer["document_id"], reviewer["content_version_id"], "original")
    with tx() as conn:
        append_audit(conn, "reviewer.pdf_viewed", {"slot_id": reviewer["slot_id"]}, actor_type="reviewer", actor_id=reviewer["slot_id"], document_id=reviewer["document_id"], content_version_id=reviewer["content_version_id"])
    return FileResponse(path, media_type=PDF_MIME)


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
            user_agent_digest, user_agent_truncated = request_user_agent_digest(request)
            conn.execute("UPDATE reviewer_slots SET ok_at=?,row_version=row_version+1 WHERE id=? AND row_version=?", (decided, slot["id"], slot["row_version"]))
            conn.execute("INSERT INTO review_decisions(id,reviewer_slot_id,content_version_id,decision,decided_at,actor_ip,user_agent_sha256) VALUES(?,?,?,?,?,?,?)", (new_id(), slot["id"], cv["id"], "ok", decided, request_client_ip(request), user_agent_digest))
            append_audit(conn, "reviewer.decision_ok", {"slot_id": slot["id"], "user_agent_truncated": user_agent_truncated}, actor_type="reviewer", actor_id=slot["id"], document_id=doc["id"], content_version_id=cv["id"])
        all_ok = conn.execute("SELECT COUNT(*) FROM reviewer_slots WHERE content_version_id=? AND ok_at IS NOT NULL", (cv["id"],)).fetchone()[0] == doc["reviewer_count"]
        if all_ok:
            ensure_signing_job(conn, cv["id"])
    if all_ok:
        if inline_jobs():
            await asyncio.to_thread(run_signing_workflow, cv["id"])
    return reviewer_session_body(reviewer["slot_id"]) | {"document_status": document_status(reviewer["document_id"])}


def document_status(document_id: str) -> str:
    with db_connect() as conn:
        return conn.execute("SELECT lifecycle_status FROM documents WHERE id=?", (document_id,)).fetchone()[0]


def run_signing_workflow(content_version_id: str, worker_id: str | None = None) -> bool:
    """Claim and execute one signing job with a recoverable 60-second lease."""

    owner = worker_id or f"inline-signer-{uuid.uuid4()}"
    job_id: str | None = None
    temp_path: Path | None = None
    lease_stop: threading.Event | None = None
    lease_thread: threading.Thread | None = None
    try:
        with tx() as conn:
            cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (content_version_id,)).fetchone()
            if not cv:
                return False
            doc = conn.execute("SELECT * FROM documents WHERE id=?", (cv["document_id"],)).fetchone()
            if cv["status"] == "signed":
                return True
            job = ensure_signing_job(conn, cv["id"])
            if job["state"] == "succeeded":
                return cv["status"] == "signed"
            if job["state"] == "failed":
                return False
            if job["state"] == "running" and job["lease_expires_at"] and job["lease_expires_at"] >= now_text():
                return False
            slot_count, ok_count = conn.execute(
                "SELECT COUNT(*),SUM(CASE WHEN ok_at IS NOT NULL THEN 1 ELSE 0 END) FROM reviewer_slots WHERE content_version_id=?",
                (cv["id"],),
            ).fetchone()
            if int(slot_count) != int(doc["reviewer_count"]) or int(ok_count or 0) != int(doc["reviewer_count"]):
                return False
            if cv["status"] == "reviewing":
                conn.execute(
                    "UPDATE content_versions SET status='approved',row_version=row_version+1 WHERE id=? AND row_version=?",
                    (cv["id"], cv["row_version"]),
                )
                cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (content_version_id,)).fetchone()
            if cv["status"] not in {"approved", "signing"}:
                return False
            if doc["lifecycle_status"] == "reviewing":
                conn.execute(
                    "UPDATE documents SET lifecycle_status='signing',updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?",
                    (now_text(), doc["id"], doc["row_version"]),
                )
            elif doc["lifecycle_status"] != "signing":
                return False
            if cv["status"] == "approved":
                conn.execute(
                    "UPDATE content_versions SET status='signing',row_version=row_version+1 WHERE id=? AND row_version=?",
                    (cv["id"], cv["row_version"]),
                )
            job = conn.execute("SELECT * FROM signing_jobs WHERE id=?", (job["id"],)).fetchone()
            conn.execute(
                """UPDATE signing_jobs SET state='running',attempts=attempts+1,lease_owner=?,lease_expires_at=?,heartbeat_at=?,error_code=NULL,
                   updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?""",
                (owner, timestamp_utc_6(utcnow() + timedelta(seconds=60)), now_text(), now_text(), job["id"], job["row_version"]),
            )
            job_id = job["id"]
        lease_stop, lease_thread = _start_job_keepalive("signing_jobs", job_id, owner, "signer")
        with db_connect() as conn:
            cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (content_version_id,)).fetchone()
        src = Path(cv["original_path"])
        if not src.is_file() or not hmac.compare_digest(file_sha256(src), cv["original_sha256"]):
            raise RuntimeError("ORIGINAL_INTEGRITY_FAILED")
        dst = data_root() / "blobs/signed" / cv["document_id"] / f"{cv['id']}.pdf"
        dst.parent.mkdir(parents=True, exist_ok=True)
        temp_path = dst.with_name(f".signing-{new_id()}.pdf")
        meta = sign_pdf_file(src, temp_path)
        if meta["validation_result"] != "valid":
            raise RuntimeError("SIGNATURE_CRYPTOGRAPHIC_VALIDATION_FAILED")
        signed_sha = file_sha256(temp_path)
        signed_size = temp_path.stat().st_size
        with tx() as conn:
            cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (content_version_id,)).fetchone()
            doc = conn.execute("SELECT * FROM documents WHERE id=?", (cv["document_id"],)).fetchone()
            job = conn.execute("SELECT * FROM signing_jobs WHERE id=?", (job_id,)).fetchone()
            if not job or job["state"] != "running" or job["lease_owner"] != owner:
                raise RuntimeError("SIGNING_LEASE_LOST")
            os.replace(temp_path, dst)
            temp_path = None
            conn.execute(
                "UPDATE content_versions SET status='signed',signed_path=?,signed_sha256=?,signed_at=?,row_version=row_version+1 WHERE id=? AND row_version=?",
                (str(dst), signed_sha, now_text(), cv["id"], cv["row_version"]),
            )
            conn.execute(
                """INSERT INTO signatures(id,content_version_id,signing_job_id,trust_mode,pades_profile,subject_dn,issuer_dn,serial_hex,
                   certificate_fingerprint_sha256,digest_algorithm,validation_result,tsa_used,ltv_enabled,created_at)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    new_id(), cv["id"], job["id"], os.environ.get("PDFAPP_SIGNING_TRUST_MODE", "SELF_SIGNED_ACROBAT_COMPAT"),
                    "B-B", meta["subject_dn"], meta["issuer_dn"], meta["serial_hex"], meta["certificate_fingerprint_sha256"],
                    "sha256", "valid", 0, 0, now_text(),
                ),
            )
            register_artifact(conn, "signed_pdf", "content_version", cv["id"], dst, signed_sha, signed_size)
            conn.execute(
                """INSERT INTO integrity_checks(id,artifact_type,owner_type,owner_id,path,expected_sha256,actual_sha256,outcome,checked_by,checked_at,details_json)
                   VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    new_id(), "signed_pdf", "content_version", cv["id"], str(dst), signed_sha, signed_sha, "match", "system:signer", now_text(),
                    canonical_json_text({"profile": "PDFAPP-INTEGRITY-DETAIL-1", "verifier_version": CONTRACT_VERSION, "error_code": None, "observed_size": signed_size}),
                ),
            )
            conn.execute(
                """UPDATE signing_jobs SET state='succeeded',lease_owner=NULL,lease_expires_at=NULL,heartbeat_at=?,updated_at=?,
                   row_version=row_version+1 WHERE id=? AND row_version=? AND lease_owner=?""",
                (now_text(), now_text(), job["id"], job["row_version"], owner),
            )
            conn.execute(
                "UPDATE documents SET lifecycle_status='signed',updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?",
                (now_text(), doc["id"], doc["row_version"]),
            )
            append_audit(conn, "document.signed", {"document_id": doc["id"], "signed_sha256": signed_sha}, actor_type="system", document_id=doc["id"], content_version_id=cv["id"])
        return True
    except Exception as exc:
        if temp_path and temp_path.exists():
            temp_path.unlink(missing_ok=True)
        if job_id:
            try:
                with tx() as conn:
                    job = conn.execute("SELECT * FROM signing_jobs WHERE id=?", (job_id,)).fetchone()
                    if job and job["state"] == "running" and job["lease_owner"] == owner:
                        conn.execute(
                            """UPDATE signing_jobs SET state='failed',lease_owner=NULL,lease_expires_at=NULL,heartbeat_at=?,error_code=?,updated_at=?,
                               row_version=row_version+1 WHERE id=? AND row_version=?""",
                            (now_text(), type(exc).__name__ + ":" + str(exc)[:180], now_text(), job["id"], job["row_version"]),
                        )
                        cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (content_version_id,)).fetchone()
                        doc = conn.execute("SELECT * FROM documents WHERE id=?", (cv["document_id"],)).fetchone()
                        if cv["status"] == "signing":
                            conn.execute("UPDATE content_versions SET status='reviewing',row_version=row_version+1 WHERE id=? AND row_version=?", (cv["id"], cv["row_version"]))
                        if doc["lifecycle_status"] == "signing":
                            conn.execute(
                                "UPDATE documents SET lifecycle_status='reviewing',updated_at=?,row_version=row_version+1 WHERE id=? AND row_version=?",
                                (now_text(), doc["id"], doc["row_version"]),
                            )
                        append_audit(
                            conn, "signing.failed", {"document_id": doc["id"], "error_code": type(exc).__name__},
                            actor_type="system", document_id=doc["id"], content_version_id=cv["id"],
                        )
            except Exception as cleanup_exc:
                print(f"signing-failure-cleanup-error {type(cleanup_exc).__name__}:{cleanup_exc}", flush=True)
        print(f"signing-error content_version={content_version_id} error={type(exc).__name__}:{exc}", flush=True)
        return False
    finally:
        _stop_job_keepalive(lease_stop, lease_thread)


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
            user_agent_digest, user_agent_truncated = request_user_agent_digest(request)
            conn.execute("UPDATE reviewer_slots SET ok_at=NULL,row_version=row_version+1 WHERE id=? AND row_version=?", (slot["id"], slot["row_version"]))
            conn.execute("INSERT INTO review_decisions(id,reviewer_slot_id,content_version_id,decision,decided_at,actor_ip,user_agent_sha256) VALUES(?,?,?,?,?,?,?)", (new_id(), slot["id"], cv["id"], "revoked", now_text(), request_client_ip(request), user_agent_digest))
            append_audit(conn, "reviewer.decision_revoked", {"slot_id": slot["id"], "user_agent_truncated": user_agent_truncated}, actor_type="reviewer", actor_id=slot["id"], document_id=doc["id"], content_version_id=cv["id"])
        return {"decision": None, "decided_at": None, "document_status": doc["lifecycle_status"]}


@app.get("/api/reviewer/signed-pdf")
def reviewer_signed_pdf(request: Request):
    reviewer = current_reviewer(request)
    path = file_for_content(reviewer["document_id"], reviewer["content_version_id"], "signed")
    with tx() as conn:
        append_audit(conn, "reviewer.signed_pdf_downloaded", {"slot_id": reviewer["slot_id"]}, actor_type="reviewer", actor_id=reviewer["slot_id"], document_id=reviewer["document_id"], content_version_id=reviewer["content_version_id"])
    return FileResponse(path, media_type=PDF_MIME)


@app.get("/api/reviewer/events")
def reviewer_events(request: Request):
    current_reviewer(request)
    return StreamingResponse(iter(["event: ready\ndata: {}\n\n"]), media_type="text/event-stream")


def run_server() -> None:
    import uvicorn

    trust_proxy_headers = env_flag("PDFAPP_TRUST_PROXY_HEADERS", False)
    uvicorn.run(
        app,
        host="0.0.0.0",
        port=8000,
        log_level=os.environ.get("PDFAPP_LOG_LEVEL", "info").lower(),
        proxy_headers=trust_proxy_headers,
        forwarded_allow_ips=os.environ.get("PDFAPP_FORWARDED_ALLOW_IPS", "127.0.0.1") if trust_proxy_headers else "",
    )


def heartbeat_loop(role: str) -> None:
    validate_runtime_config()
    worker_id = f"{role}-{uuid.uuid4()}"
    initialized = False
    last_heartbeat = 0.0
    while True:
        try:
            if not initialized:
                init_db()
                initialized = True
            if time.monotonic() - last_heartbeat >= 10:
                with tx() as conn:
                    key = f"{role}_heartbeat"
                    heartbeat = {"role": role, "worker_id": worker_id, "at": now_text()}
                    if role == "signer":
                        heartbeat["signing_certificate_loaded"] = signing_material_available()
                    value = canonical_json_text(heartbeat)
                    row = conn.execute("SELECT * FROM system_settings WHERE key=?", (key,)).fetchone()
                    if row:
                        conn.execute("UPDATE system_settings SET value_json=?,updated_at=?,row_version=row_version+1 WHERE key=? AND row_version=?", (value, now_text(), key, row["row_version"]))
                    else:
                        conn.execute("INSERT INTO system_settings(key,value_json,updated_at) VALUES(?,?,?)", (key, value, now_text()))
                last_heartbeat = time.monotonic()
            if role == "signer":
                with db_connect() as conn:
                    row = conn.execute(
                        """SELECT content_version_id FROM signing_jobs
                           WHERE state='queued' OR (state='running' AND lease_expires_at<?)
                           ORDER BY created_at,id LIMIT 1""",
                        (now_text(),),
                    ).fetchone()
                if row:
                    run_signing_workflow(row["content_version_id"], worker_id)
            elif role == "worker":
                process_one_export_job(worker_id)
        except Exception as exc:
            print(f"heartbeat-error role={role} error={type(exc).__name__}:{exc}", flush=True)
            initialized = False
        time.sleep(1)


def cli_migrate() -> int:
    print(json.dumps(init_db(), ensure_ascii=False, sort_keys=True))
    return 0


def cli_bootstrap() -> int:
    migration = init_db()
    with tx() as conn:
        created = ensure_bootstrap_users(conn, require_bootstrap_secret=True)
        username = os.environ.get("PDFAPP_BOOTSTRAP_USERNAME", "admin").strip() or "admin"
        user = conn.execute("SELECT id FROM internal_users WHERE username=?", (username,)).fetchone()
        if not user:
            raise RuntimeError("bootstrap administrator was not created")
        append_audit(conn, "bootstrap.completed", {"administrator_user_id": user["id"]}, actor_type="system")
    print(json.dumps({**migration, "bootstrap_user": username, "users_created": created}, ensure_ascii=False, sort_keys=True))
    return 0


def cli_verify_signature(pdf: str) -> int:
    report = verify_pdf_signature(Path(pdf))
    print(json.dumps(report, ensure_ascii=False, sort_keys=True))
    return 0 if report.get("cryptographically_valid") else 1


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
        "data/blobs/metadata",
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
        bp.write_text(b64u(secrets.token_bytes(36)) + "\n", encoding="utf-8")
    signing_p12 = r / "secrets/signing.p12"
    signing_password = r / "secrets/signing_passphrase"
    if signing_p12.exists() != signing_password.exists():
        raise RuntimeError("incomplete signing material; refusing to overwrite the existing signing identity")
    if not signing_p12.exists():
        generate_signing_material(r / "secrets")
    tls_key = r / "tls/tls.key"
    tls_cert = r / "tls/tls.crt"
    if tls_key.exists() != tls_cert.exists():
        raise RuntimeError("incomplete TLS material; refusing to overwrite the existing TLS identity")
    if not tls_key.exists():
        generate_tls_material(r / "tls")
    print(
        json.dumps(
            {"prepared": str(r), "active_audit_key": key_id, "bootstrap_password_file": str(bp), "existing_material_preserved": True},
            ensure_ascii=False,
            sort_keys=True,
        )
    )
    return 0


def http_json(url: str, method: str = "GET", body: Any | None = None, headers: dict[str, str] | None = None, jar: Any | None = None) -> tuple[int, dict[str, Any], dict[str, str]]:
    import urllib.error
    import urllib.request

    data = None if body is None else json.dumps(body, separators=(",", ":")).encode()
    request_headers = {"Content-Type": "application/json", **(headers or {})}
    if jar is not None and method in {"POST", "PUT", "PATCH", "DELETE"} and getattr(jar, "_pdfapp_csrf", None):
        request_headers.setdefault("X-CSRF-Token", jar._pdfapp_csrf)
        if getattr(jar, "_pdfapp_password", None):
            request_headers.setdefault("X-Step-Up-Password", jar._pdfapp_password)
    req = urllib.request.Request(url, data=data, method=method, headers=request_headers)
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)) if jar is not None else urllib.request.build_opener()
    try:
        with opener.open(req, timeout=30) as resp:
            raw = resp.read()
            parsed = json.loads(raw) if raw else {}
            if jar is not None and resp.headers.get("X-CSRF-Token"):
                jar._pdfapp_csrf = resp.headers["X-CSRF-Token"]
            if jar is not None and method == "POST" and url.endswith("/api/internal/auth/login") and isinstance(body, dict):
                jar._pdfapp_password = body.get("password")
            return resp.status, parsed, dict(resp.headers)
    except urllib.error.HTTPError as exc:
        raw = exc.read()
        parsed = json.loads(raw) if raw else {"error": str(exc)}
        return exc.code, parsed, dict(exc.headers)


def http_bytes(url: str, method: str = "GET", body: bytes | None = None, headers: dict[str, str] | None = None, jar: Any | None = None) -> tuple[int, bytes, dict[str, str]]:
    import urllib.error
    import urllib.request

    request_headers = dict(headers or {})
    if jar is not None and method in {"POST", "PUT", "PATCH", "DELETE"} and getattr(jar, "_pdfapp_csrf", None):
        request_headers.setdefault("X-CSRF-Token", jar._pdfapp_csrf)
        if getattr(jar, "_pdfapp_password", None):
            request_headers.setdefault("X-Step-Up-Password", jar._pdfapp_password)
    req = urllib.request.Request(url, data=body, method=method, headers=request_headers)
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar)) if jar is not None else urllib.request.build_opener()
    try:
        with opener.open(req, timeout=60) as resp:
            if jar is not None and resp.headers.get("X-CSRF-Token"):
                jar._pdfapp_csrf = resp.headers["X-CSRF-Token"]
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
    # Reviewer credentials are deliberately one-time secrets.  Keep them in
    # memory only for the acceptance flow and never persist them in the report.
    report["document"] = {
        "document_id": created["document_id"],
        "content_version_id": created["content_version_id"],
        "reviewer_count": len(created["reviewer_credentials"]),
    }
    for idx, cred in enumerate(created["reviewer_credentials"], 1):
        jar = http.cookiejar.CookieJar()
        token = cred["fragment_url"].split("token=", 1)[1]
        code, sess, _ = http_json(f"{base_url}/api/reviewer/auth/login", "POST", {"fragment_token": token, "access_code": cred["access_code"], "name": f"Reviewer {idx}"}, jar=jar)
        assert code == 200, sess
        code, decision, _ = http_json(f"{base_url}/api/reviewer/decision", "PUT", {"decision": "ok"}, jar=jar)
        assert code == 200, decision
    deadline = time.monotonic() + 90
    cv = None
    while time.monotonic() < deadline:
        with db_connect() as conn:
            cv = conn.execute("SELECT * FROM content_versions WHERE id=?", (created["content_version_id"],)).fetchone()
        if cv and cv["signed_path"] and Path(cv["signed_path"]).exists():
            break
        time.sleep(0.5)
    assert cv and cv["signed_path"] and Path(cv["signed_path"]).exists(), "signer did not complete within 90 seconds"
    sig = verify_pdf_signature(Path(cv["signed_path"]))
    report["checks"]["pdf_signature"] = sig
    assert sig["cryptographically_valid"], sig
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
        export_deadline = time.monotonic() + 60
        while job["state"] in {"queued", "running"} and time.monotonic() < export_deadline:
            time.sleep(0.25)
            code, job, _ = http_json(f"{base_url}/api/internal/exports/{job['id']}", jar=admin)
            assert code == 200, job
        assert job["state"] == "succeeded", job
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
    if not p.is_file():
        raise RuntimeError(f"bootstrap password file is missing: {p}")
    return p.read_text(encoding="utf-8").strip()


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

    suffix = secrets.token_hex(5)
    dual_username, dual_password = f"selftest-dual-{suffix}", b64u(secrets.token_bytes(24))
    approver1_username, approver1_password = f"selftest-approver1-{suffix}", b64u(secrets.token_bytes(24))
    approver2_username, approver2_password = f"selftest-approver2-{suffix}", b64u(secrets.token_bytes(24))
    for username, password, roles in [
        (dual_username, dual_password, ["RECORDS_MANAGER", "CHANGE_APPROVER"]),
        (approver1_username, approver1_password, ["CHANGE_APPROVER"]),
        (approver2_username, approver2_password, ["CHANGE_APPROVER"]),
    ]:
        code, created, _ = http_json(
            f"{base_url}/api/internal/users", "POST", {"username": username, "password": password, "roles": roles}, jar=admin
        )
        assert code == 201, created
    dual = http.cookiejar.CookieJar()
    code, _, _ = http_json(f"{base_url}/api/internal/auth/login", "POST", {"username": dual_username, "password": dual_password}, jar=dual)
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
    assert http_json(f"{base_url}/api/internal/auth/login", "POST", {"username": approver1_username, "password": approver1_password}, jar=a1)[0] == 200
    assert http_json(f"{base_url}/api/internal/auth/login", "POST", {"username": approver2_username, "password": approver2_password}, jar=a2)[0] == 200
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
    if args.command == "bootstrap":
        return cli_bootstrap()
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
