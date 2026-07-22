from __future__ import annotations

from pathlib import Path

import yaml


ROOT = Path(__file__).resolve().parents[1]


def env_file(path: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw in (ROOT / path).read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if line and not line.startswith("#") and "=" in line:
            key, value = line.split("=", 1)
            result[key] = value
    return result


def test_local_and_server_profiles_have_explicit_public_origins() -> None:
    local = env_file("docker/.env.example")
    server = env_file("docker/.env.server.example")
    assert local["HOST_BIND_ADDRESS"] == "0.0.0.0"
    assert local["PDFAPP_PUBLIC_BASE_URL"].startswith("http://")
    assert local["PDFAPP_SESSION_COOKIE_SECURE"] == "false"
    assert not local["PDFAPP_REVIEWER_COOKIE_NAME"].startswith("__Host-")
    assert server["HOST_BIND_ADDRESS"] == "127.0.0.1"
    assert server["PDFAPP_PUBLIC_BASE_URL"].startswith("https://")
    assert server["PDFAPP_SESSION_COOKIE_SECURE"] == "true"
    assert server["PDFAPP_REVIEWER_COOKIE_NAME"].startswith("__Host-")


def test_compose_exposes_only_the_hardened_proxy() -> None:
    compose = yaml.safe_load((ROOT / "docker/compose.yaml").read_text(encoding="utf-8"))
    services = compose["services"]
    assert services["proxy"].get("ports")
    assert not services["web"].get("ports")
    assert not services["signer"].get("ports")
    assert not services["worker"].get("ports")
    assert services["signer"]["healthcheck"]["disable"] is True
    assert services["worker"]["healthcheck"]["disable"] is True
    assert services["cloudflared"]["profiles"] == ["tunnel"]
    assert "@sha256:" in services["cloudflared"]["image"]


def test_image_build_is_not_hard_wired_to_x86_downloads() -> None:
    dockerfile = (ROOT / "docker/Dockerfile").read_text(encoding="utf-8")
    test_dockerfile = (ROOT / "docker/Dockerfile.test").read_text(encoding="utf-8")
    assert "downloadarchive.documentfoundation.org" not in dockerfile
    assert "x86_64" not in dockerfile
    assert "libreoffice-writer" not in dockerfile
    assert "libreoffice-writer" in test_dockerfile


def test_public_reviewer_links_and_credentials_are_not_hard_coded() -> None:
    source = (ROOT / "seed_app/app/main.py").read_text(encoding="utf-8")
    assert "https://localhost/reviewer#token=" not in source
    for known_test_password in (
        "AdminPassword-ChangeMe",
        "RecordsPassword-2026",
        "ApproverPassword-2026",
        "AuditorPassword-2026",
        "OperatorPassword-2026",
    ):
        assert known_test_password not in source


def test_reverse_proxy_forwards_public_request_context() -> None:
    nginx = (ROOT / "docker/nginx/nginx.dev.conf").read_text(encoding="utf-8")
    assert "X-Forwarded-Host" in nginx
    assert "X-Forwarded-Proto" in nginx
    assert "proxy_request_buffering off" in nginx
