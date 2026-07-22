from __future__ import annotations

import re

import pytest
from fastapi import FastAPI, HTTPException

from app.ui import STATIC_ROOT, admin_portal, index_redirect, install_ui, public_share_portal, reviewer_portal, static_asset


def test_admin_and_reviewer_pages_are_served_with_restrictive_headers() -> None:
    admin = admin_portal()
    reviewer = reviewer_portal()
    share = public_share_portal()
    admin_html = (STATIC_ROOT / "admin.html").read_text(encoding="utf-8")
    reviewer_html = (STATIC_ROOT / "reviewer.html").read_text(encoding="utf-8")

    assert admin.status_code == 200
    assert reviewer.status_code == 200
    assert share.status_code == 200
    assert share.headers["cache-control"] == "no-store"
    assert "default-src 'self'" in share.headers["content-security-policy"]
    assert admin.headers["cache-control"] == "no-store"
    assert "default-src 'self'" in admin.headers["content-security-policy"]
    assert "unsafe-inline" not in admin.headers["content-security-policy"]
    assert "unsafe-eval" not in admin.headers["content-security-policy"]
    assert admin.headers["x-content-type-options"] == "nosniff"
    assert 'id="login-form"' in admin_html
    assert 'id="search-form"' in admin_html
    assert 'id="upload-form"' in admin_html
    assert 'id="password-form"' in admin_html
    assert 'id="view-operations"' in admin_html
    assert 'id="reviewer-login-form"' in reviewer_html
    assert 'id="pdf-frame"' in reviewer_html
    assert '<html lang="ja">' in admin_html
    assert '<html lang="ja">' in reviewer_html


def test_static_assets_are_allowlisted_and_same_origin_only() -> None:
    for name in ["app.css", "common.js", "admin.js", "reviewer.js", "share.js"]:
        response = static_asset(name)
        assert response.status_code == 200
        assert response.headers["x-content-type-options"] == "nosniff"

    with pytest.raises(HTTPException) as unknown:
        static_asset("unknown.js")
    assert unknown.value.status_code == 404
    with pytest.raises(HTTPException) as traversal:
        static_asset("../main.py")
    assert traversal.value.status_code == 404

    for path in STATIC_ROOT.iterdir():
        if path.suffix in {".html", ".css", ".js"}:
            text = path.read_text(encoding="utf-8")
            assert not re.search(r"(?:src|href)=[\"']https?://", text, re.IGNORECASE), path.name


def test_all_static_references_use_the_same_cache_buster() -> None:
    expected_version = "3.2.0-20260722-share1"
    expected_assets = {
        "admin.html": {"app.css", "common.js", "admin.js"},
        "reviewer.html": {"app.css", "common.js", "reviewer.js"},
        "share.html": {"app.css", "share.js"},
    }

    for html_name, asset_names in expected_assets.items():
        html = (STATIC_ROOT / html_name).read_text(encoding="utf-8")
        references = re.findall(r"(?:src|href)=[\"']/static/([^?\"']+)\?v=([^\"']+)", html)
        assert {asset for asset, _version in references} == asset_names
        assert {version for _asset, version in references} == {expected_version}


def test_ui_uses_current_api_contract_and_fragment_token() -> None:
    admin_js = (STATIC_ROOT / "admin.js").read_text(encoding="utf-8")
    reviewer_js = (STATIC_ROOT / "reviewer.js").read_text(encoding="utf-8")

    required_internal_paths = [
        "/api/internal/auth/login",
        "/api/internal/documents/search",
        "/api/internal/documents",
        "/api/internal/change-requests",
        "/api/internal/exports",
        "/api/internal/policies",
        "/api/internal/users",
        "/api/internal/audit-events",
    ]
    for path in required_internal_paths:
        assert path in admin_js

    required_reviewer_paths = [
        "/api/reviewer/auth/login",
        "/api/reviewer/auth/session",
        "/api/reviewer/pdf",
        "/api/reviewer/decision",
        "/api/reviewer/signed-pdf",
    ]
    for path in required_reviewer_paths:
        assert path in reviewer_js or path in (STATIC_ROOT / "reviewer.html").read_text(encoding="utf-8")

    assert 'params.get("token")' in reviewer_js
    assert "history.replaceState" in reviewer_js
    assert "localStorage" not in reviewer_js
    assert "fragment_token" in reviewer_js


def test_html_has_no_inline_script_or_event_handlers() -> None:
    for name in ["admin.html", "reviewer.html", "share.html"]:
        html = (STATIC_ROOT / name).read_text(encoding="utf-8")
        assert not re.search(r"<script(?![^>]*\bsrc=)", html, re.IGNORECASE)
        assert not re.search(r"\son[a-z]+\s*=", html, re.IGNORECASE)


def test_index_redirects_to_portal() -> None:
    response = index_redirect()
    assert response.status_code == 308
    assert response.headers["location"] == "/"


def test_install_is_idempotent() -> None:
    app = FastAPI()
    install_ui(app)
    route_count = len(app.routes)
    install_ui(app)
    assert len(app.routes) == route_count
    assert app.state.pdfapp_ui_installed is True


def test_step_up_authentication_is_accessible_ephemeral_and_single_retry() -> None:
    common_js = (STATIC_ROOT / "common.js").read_text(encoding="utf-8")

    assert 'response.status === 428 && code === "STEP_UP_REQUIRED" && !retriedWithStepUp' in common_js
    assert 'attemptHeaders.set("X-Step-Up-Password", stepUpPassword)' in common_js
    assert "retriedWithStepUp = true" in common_js
    assert 'type = "password"' in common_js
    assert 'autocomplete = "current-password"' in common_js
    assert 'setAttribute("aria-labelledby", "step-up-title")' in common_js
    assert 'setAttribute("aria-describedby", "step-up-description")' in common_js
    assert 'password.value = ""' in common_js
    assert '"STEP_UP_CANCELLED"' in common_js
    assert "localStorage" not in common_js
    assert not re.search(r"sessionStorage\.setItem\([^\n]*(?:password|step.?up)", common_js, re.IGNORECASE)


def test_csrf_failure_refreshes_the_matching_session_and_retries_only_once() -> None:
    common_js = (STATIC_ROOT / "common.js").read_text(encoding="utf-8")

    assert 'internal: "/api/internal/auth/session"' in common_js
    assert 'reviewer: "/api/reviewer/auth/session"' in common_js
    assert "async function refreshCsrf(kind, signal)" in common_js
    assert 'method: "GET"' in common_js
    assert 'if (!response.ok) return "";' in common_js
    assert "return rememberCsrf(kind, response);" in common_js
    assert 'response.status === 403 && code === "CSRF_FAILED" && isMutation && !retriedAfterCsrfRefresh' in common_js
    assert "const refreshedToken = await refreshCsrf(kind, signal);" in common_js
    assert 'requestHeaders.set("X-CSRF-Token", refreshedToken)' in common_js
    assert common_js.count("retriedAfterCsrfRefresh = true") == 1
    assert common_js.index('code === "CSRF_FAILED"') < common_js.index('code === "STEP_UP_REQUIRED" && !retriedWithStepUp')


def test_password_change_and_operator_workflows_are_reachable() -> None:
    admin_html = (STATIC_ROOT / "admin.html").read_text(encoding="utf-8")
    admin_js = (STATIC_ROOT / "admin.js").read_text(encoding="utf-8")

    assert 'data-view="account"' in admin_html
    assert 'name="current_password"' in admin_html
    assert 'name="new_password"' in admin_html
    assert 'name="confirm_password"' in admin_html
    assert admin_html.count('minlength="16"') >= 3
    assert 'api("/api/internal/auth/password"' in admin_js
    assert "newPassword !== confirmation" in admin_js

    assert 'data-view="operations" data-roles="SYSTEM_ADMIN,RECORDS_MANAGER,OPERATOR"' in admin_html
    assert 'id="signing-retry-form"' in admin_html
    assert 'name="document_row_version"' in admin_html
    assert 'id="retry-signing-reason"' in admin_html
    assert 'id="integrity-operation-form"' in admin_html
    assert 'id="execute-change-form"' in admin_html
    assert '? "documents"' in admin_js
    assert 'hasRole("OPERATOR") ? "operations" : "account"' in admin_js
    assert "/signing/retry" in admin_js
    assert "expected_document_row_version" in admin_js
    assert "/integrity-checks" in admin_js
    assert "/execute" in admin_js


def test_signed_pdf_sharing_ui_keeps_public_token_out_of_urls_and_storage() -> None:
    admin_js = (STATIC_ROOT / "admin.js").read_text(encoding="utf-8")
    share_js = (STATIC_ROOT / "share.js").read_text(encoding="utf-8")
    share_html = (STATIC_ROOT / "share.html").read_text(encoding="utf-8")

    assert "/shares`" in admin_js
    assert 'method: "POST", body: { expires_at: expiresAt }' in admin_js
    assert 'method: "DELETE"' in admin_js
    assert "share_url" in admin_js
    assert "shareUrlsById" in admin_js
    assert "URLは発行直後だけ表示・コピーできます。" in admin_js
    assert "URL再表示不可" in admin_js
    assert 'sharePath.endsWith("/share")' in admin_js

    assert '<html lang="ja">' in share_html
    assert 'id="share-pdf-frame"' in share_html
    assert 'id="share-download"' in share_html
    assert '.get("token")' in share_js
    assert "history.replaceState" in share_js
    assert 'Authorization: `Bearer ${state.token}`' in share_js
    assert 'credentials: "omit"' in share_js
    assert 'referrerPolicy: "no-referrer"' in share_js
    assert 'publicFetch("/api/public/share", "json")' in share_js
    assert 'publicFetch("/api/public/share/pdf?disposition=inline", "blob")' in share_js
    assert 'publicFetch("/api/public/share/pdf?disposition=attachment", "blob")' in share_js
    assert "URL.createObjectURL" in share_js
    assert "response.status === 401 || response.status === 404" in share_js
    assert "/api/public/shares/${" not in share_js
    assert "localStorage" not in share_js
    assert "sessionStorage" not in share_js
