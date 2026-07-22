"""Same-origin, dependency-free browser UI for PDFAPP.

The UI deliberately lives in the application package so the exact same assets are
served by the local Docker Desktop deployment and by a reverse-proxied server
deployment.  Call :func:`install_ui` after creating the FastAPI application.
"""

from __future__ import annotations

from pathlib import Path
from typing import Final

from fastapi import APIRouter, FastAPI, HTTPException
from fastapi.responses import FileResponse, RedirectResponse


STATIC_ROOT: Final[Path] = Path(__file__).resolve().parent / "static"
_ASSETS: Final[dict[str, tuple[str, str]]] = {
    "app.css": ("text/css; charset=utf-8", "public, max-age=3600"),
    "common.js": ("text/javascript; charset=utf-8", "public, max-age=3600"),
    "admin.js": ("text/javascript; charset=utf-8", "public, max-age=3600"),
    "reviewer.js": ("text/javascript; charset=utf-8", "public, max-age=3600"),
    "share.js": ("text/javascript; charset=utf-8", "public, max-age=3600"),
}

HTML_HEADERS: Final[dict[str, str]] = {
    "Cache-Control": "no-store",
    "Content-Security-Policy": (
        "default-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'self'; "
        "object-src 'self' blob:; frame-src 'self' blob:; img-src 'self' data:; "
        "script-src 'self'; style-src 'self'; connect-src 'self'"
    ),
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "SAMEORIGIN",
}

router = APIRouter(include_in_schema=False)


def _html(name: str) -> FileResponse:
    path = STATIC_ROOT / name
    if not path.is_file():
        raise HTTPException(status_code=404, detail="UI asset not found")
    return FileResponse(path, media_type="text/html; charset=utf-8", headers=HTML_HEADERS)


@router.get("/")
def admin_portal() -> FileResponse:
    """Serve the internal administration portal."""

    return _html("admin.html")


@router.get("/reviewer")
@router.get("/reviewer/")
def reviewer_portal() -> FileResponse:
    """Serve the reviewer portal; credentials remain in the URL fragment."""

    return _html("reviewer.html")


@router.get("/share")
@router.get("/share/")
def public_share_portal() -> FileResponse:
    """Serve the anonymous signed-PDF sharing portal."""

    return _html("share.html")


@router.get("/static/{asset_name}")
def static_asset(asset_name: str) -> FileResponse:
    """Serve only allow-listed, non-user-controlled UI assets."""

    asset = _ASSETS.get(asset_name)
    if asset is None:
        raise HTTPException(status_code=404, detail="UI asset not found")
    media_type, cache_control = asset
    return FileResponse(
        STATIC_ROOT / asset_name,
        media_type=media_type,
        headers={"Cache-Control": cache_control, "X-Content-Type-Options": "nosniff"},
    )


@router.get("/index.html")
def index_redirect() -> RedirectResponse:
    return RedirectResponse(url="/", status_code=308)


def install_ui(app: FastAPI) -> None:
    """Attach UI routes to a PDFAPP FastAPI instance exactly once."""

    if getattr(app.state, "pdfapp_ui_installed", False):
        return
    app.include_router(router)
    app.state.pdfapp_ui_installed = True
