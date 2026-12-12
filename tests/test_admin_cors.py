"""Тесты динамического формирования и валидации CORS-ориджинов admin_server."""

from __future__ import annotations

import importlib
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from fastapi.testclient import TestClient


@contextmanager
def _reimported_admin_server() -> Iterator[Any]:
    """Временно переимпортирует ``src.admin_server.fastapi.server`` и восстанавливает ссылки."""
    module_name = "src.admin_server.fastapi.server"
    package_name = "src.admin_server.fastapi"
    sentinel = object()

    saved_pkg_mod = sys.modules.get(module_name, sentinel)
    saved_plain_mod = sys.modules.get("server", sentinel)
    package_obj = sys.modules.get(package_name)
    saved_pkg_attr = getattr(package_obj, "server", sentinel) if package_obj is not None else sentinel
    saved_overrides = (
        dict(saved_pkg_mod.app.dependency_overrides)
        if saved_pkg_mod is not sentinel and hasattr(saved_pkg_mod, "app")
        else None
    )
    saved_plain_overrides = (
        dict(saved_plain_mod.app.dependency_overrides)
        if saved_plain_mod is not sentinel and hasattr(saved_plain_mod, "app")
        else None
    )

    sys.modules.pop(module_name, None)
    if package_obj is not None and hasattr(package_obj, "server"):
        delattr(package_obj, "server")

    try:
        reloaded = importlib.import_module(module_name)
        yield reloaded
    finally:
        if saved_pkg_mod is sentinel:
            sys.modules.pop(module_name, None)
        else:
            sys.modules[module_name] = saved_pkg_mod
            if saved_overrides is not None and hasattr(saved_pkg_mod, "app"):
                saved_pkg_mod.app.dependency_overrides = saved_overrides

        if package_obj is None:
            package_obj = sys.modules.get(package_name)
        if package_obj is not None:
            if saved_pkg_attr is sentinel:
                if hasattr(package_obj, "server"):
                    delattr(package_obj, "server")
            else:
                setattr(package_obj, "server", saved_pkg_attr)

        if saved_plain_mod is sentinel:
            sys.modules.pop("server", None)
        else:
            sys.modules["server"] = saved_plain_mod
            if saved_plain_overrides is not None and hasattr(saved_plain_mod, "app"):
                saved_plain_mod.app.dependency_overrides = saved_plain_overrides


def test_build_cors_allowed_origins_defaults_when_unset_and_empty(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет сборку CORS-ориджинов по умолчанию при отсутствующих и пустых переменных."""
    from src.admin_server.fastapi.server import (
        ADMIN_WEBVIEW_ORIGINS,
        DEFAULT_ADMIN_DOMAIN,
        DEFAULT_ADMIN_LOCAL_DOMAIN,
        build_cors_allowed_origins,
    )

    expected = [
        *ADMIN_WEBVIEW_ORIGINS,
        f"https://{DEFAULT_ADMIN_DOMAIN}",
        f"https://{DEFAULT_ADMIN_LOCAL_DOMAIN}",
    ]
    assert len(ADMIN_WEBVIEW_ORIGINS) == 6

    monkeypatch.delenv("ADMIN_DOMAIN", raising=False)
    monkeypatch.delenv("ADMIN_LOCAL_DOMAIN", raising=False)
    monkeypatch.delenv("CORS_ALLOWED_ORIGINS", raising=False)
    assert build_cors_allowed_origins() == expected

    monkeypatch.setenv("ADMIN_DOMAIN", "   ")
    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", "")
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "  ")
    assert build_cors_allowed_origins() == expected


def test_build_cors_allowed_origins_custom_domains_and_deduplication(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверяет подстановку кастомных доменов и дедупликацию при их совпадении."""
    from src.admin_server.fastapi.server import ADMIN_WEBVIEW_ORIGINS, build_cors_allowed_origins

    monkeypatch.setenv("ADMIN_DOMAIN", " Admin.Finance-AI.Site ")
    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", "local.finance-ai.site")
    monkeypatch.delenv("CORS_ALLOWED_ORIGINS", raising=False)

    assert build_cors_allowed_origins() == [
        *ADMIN_WEBVIEW_ORIGINS,
        "https://admin.finance-ai.site",
        "https://local.finance-ai.site",
    ]

    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", "admin.finance-ai.site")
    assert build_cors_allowed_origins() == [
        *ADMIN_WEBVIEW_ORIGINS,
        "https://admin.finance-ai.site",
    ]


def test_build_cors_allowed_origins_merges_valid_extra_origins(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет добавление валидных CORS_ALLOWED_ORIGINS без потери WebView и доменов админки."""
    from src.admin_server.fastapi.server import ADMIN_WEBVIEW_ORIGINS, build_cors_allowed_origins

    monkeypatch.setenv("ADMIN_DOMAIN", "admin.finance-ai.site")
    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", "local.finance-ai.site")
    monkeypatch.setenv(
        "CORS_ALLOWED_ORIGINS",
        (
            " https://Console.Finance-AI.Site:8443 , "
            "https://localhost:8443, "
            "https://admin.finance-ai.site, "
            "http://localhost:5173, "
            "http://127.0.0.1:8080, "
            "http://[::1]:5173, "
            "tauri://localhost "
        ),
    )

    result = build_cors_allowed_origins()
    assert result == [
        *ADMIN_WEBVIEW_ORIGINS,
        "https://admin.finance-ai.site",
        "https://local.finance-ai.site",
        "https://console.finance-ai.site:8443",
        "https://localhost:8443",
        "http://127.0.0.1:8080",
        "http://[::1]:5173",
    ]
    assert "http://localhost:5173" in result
    assert "tauri://localhost" in result


def test_cors_default_ports_match_serialized_browser_origins(monkeypatch: pytest.MonkeyPatch) -> None:
    """Удаляет стандартные порты у DNS, IPv4 и IPv6 и сохраняет нестандартные порты."""
    from src.admin_server.fastapi.server import build_cors_allowed_origins

    monkeypatch.setenv("ADMIN_DOMAIN", "admin.finance-ai.site")
    monkeypatch.delenv("ADMIN_LOCAL_DOMAIN", raising=False)
    monkeypatch.setenv(
        "CORS_ALLOWED_ORIGINS",
        "https://admin.finance-ai.site:443,https://console.finance-ai.site:443,"
        "https://console.finance-ai.site,http://127.0.0.1:80,http://127.0.0.1,"
        "http://[0:0:0:0:0:0:0:1]:80,http://[::1],https://[2001:db8::1]:443,"
        "https://console.finance-ai.site:8443",
    )
    origins = build_cors_allowed_origins()
    for origin in (
        "https://admin.finance-ai.site", "https://console.finance-ai.site", "http://127.0.0.1",
        "http://[::1]", "https://[2001:db8::1]", "https://console.finance-ai.site:8443",
    ):
        assert origins.count(origin) == 1
    assert not any(origin.endswith((":443", ":80")) for origin in origins)


@pytest.mark.parametrize(
    "invalid_domain",
    [
        "localhost",
        "intranet",
        "админ.рф",
        "https://admin.site",
        "*.finance-ai.site",
        "admin.site/path",
        "admin.site?foo=1",
        "admin.site#frag",
        "user@admin.site",
        "admin.site:8443",
        "admin site",
        "127.0.0.1",
        "-bad.finance-ai.site",
        "a" * 53 + ".finance-ai.site",
    ],
)
def test_build_cors_allowed_origins_rejects_invalid_admin_domain(
    monkeypatch: pytest.MonkeyPatch,
    invalid_domain: str,
) -> None:
    """Проверяет отклонение невалидного ADMIN_DOMAIN через ValueError."""
    from src.admin_server.fastapi.server import build_cors_allowed_origins

    monkeypatch.setenv("ADMIN_DOMAIN", invalid_domain)
    monkeypatch.delenv("ADMIN_LOCAL_DOMAIN", raising=False)
    monkeypatch.delenv("CORS_ALLOWED_ORIGINS", raising=False)

    with pytest.raises(ValueError):
        build_cors_allowed_origins()


@pytest.mark.parametrize(
    "invalid_local_domain",
    [
        "localhost",
        "intranet",
        "админ.рф",
        "https://local.site",
        "*.local.site",
        "local.site/path",
        "local.site:8443",
        "user@local.site",
    ],
)
def test_build_cors_allowed_origins_rejects_invalid_local_admin_domain(
    monkeypatch: pytest.MonkeyPatch,
    invalid_local_domain: str,
) -> None:
    """Проверяет отклонение невалидного ADMIN_LOCAL_DOMAIN через ValueError."""
    from src.admin_server.fastapi.server import build_cors_allowed_origins

    monkeypatch.delenv("ADMIN_DOMAIN", raising=False)
    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", invalid_local_domain)
    monkeypatch.delenv("CORS_ALLOWED_ORIGINS", raising=False)

    with pytest.raises(ValueError):
        build_cors_allowed_origins()


@pytest.mark.parametrize(
    "unsafe_origin",
    [
        "*",
        "https://*.finance-ai.site",
        "http://admin.finance-ai.site",
        "http://[2001:db8::1]",
        "https://[::ffff:127.0.0.1]",
        "https://[::]",
        "https://0.0.0.0",
        "https://a.site,,https://b.site",
        "https://a.site,",
        "https://intranet",
        "javascript:alert(1)",
        "data:text/html,test",
        "file:///etc/passwd",
        "https://admin.site/path",
        "https://admin.site/",
        "https://admin.site?a=1",
        "https://admin.site#hash",
        "https://user@admin.site",
        "http://tauri.localhost:8080",
        "https://admin.site:",
        ",",
    ],
)
def test_build_cors_allowed_origins_rejects_unsafe_extra_origins(
    monkeypatch: pytest.MonkeyPatch,
    unsafe_origin: str,
) -> None:
    """Проверяет отклонение wildcard, путей, параметров и небезопасных схем в CORS_ALLOWED_ORIGINS."""
    from src.admin_server.fastapi.server import build_cors_allowed_origins

    monkeypatch.delenv("ADMIN_DOMAIN", raising=False)
    monkeypatch.delenv("ADMIN_LOCAL_DOMAIN", raising=False)
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", unsafe_origin)

    with pytest.raises(ValueError):
        build_cors_allowed_origins()


def test_admin_server_cors_preflight_with_custom_domains(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет CORS preflight на переимпортированном admin_server с кастомными доменами."""
    monkeypatch.setenv("ADMIN_DOMAIN", "admin.finance-ai.site")
    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", "local.finance-ai.site")
    monkeypatch.delenv("CORS_ALLOWED_ORIGINS", raising=False)

    with _reimported_admin_server() as reloaded_server:
        client = TestClient(reloaded_server.app)

        for allowed_origin in (
            "https://admin.finance-ai.site",
            "https://local.finance-ai.site",
            "http://localhost:5173",
        ):
            response = client.options(
                "/health",
                headers={
                    "Origin": allowed_origin,
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "x-agent-cert,x-enclave-cert,content-type",
                },
            )
            assert response.status_code == 200
            assert response.headers.get("access-control-allow-origin") == allowed_origin
            assert response.headers.get("access-control-allow-credentials") == "true"
            allow_headers = [
                header.strip().lower()
                for header in response.headers.get("access-control-allow-headers", "").split(",")
                if header.strip()
            ]
            assert "x-agent-cert" in allow_headers
            assert "x-enclave-cert" in allow_headers

        disallowed_response = client.options(
            "/health",
            headers={
                "Origin": "https://evil.example",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "x-agent-cert,x-enclave-cert",
            },
        )
        assert "access-control-allow-origin" not in disallowed_response.headers
