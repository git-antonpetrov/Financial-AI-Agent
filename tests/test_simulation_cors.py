"""Тесты динамического формирования и валидации CORS-ориджинов шлюза симуляций."""

from __future__ import annotations

import importlib
import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

import pytest
from fastapi.testclient import TestClient
from src.simulations.api.main import (
    DEFAULT_ADMIN_DOMAIN,
    DEFAULT_ADMIN_LOCAL_DOMAIN,
    SIMULATION_WEBVIEW_ORIGINS,
    app,
    build_cors_allowed_origins,
)


@contextmanager
def _reimported_simulation_api() -> Iterator[Any]:
    """Временно переимпортирует ``src.simulations.api.main`` и восстанавливает ссылки."""
    module_name = "src.simulations.api.main"
    package_name = "src.simulations.api"
    sentinel = object()

    saved_mod = sys.modules.get(module_name, sentinel)
    package_obj = sys.modules.get(package_name)
    saved_pkg_attr = getattr(package_obj, "main", sentinel) if package_obj is not None else sentinel
    saved_overrides = (
        dict(saved_mod.app.dependency_overrides)
        if saved_mod is not sentinel and hasattr(saved_mod, "app")
        else None
    )

    sys.modules.pop(module_name, None)
    if package_obj is not None and hasattr(package_obj, "main"):
        delattr(package_obj, "main")

    try:
        reloaded = importlib.import_module(module_name)
        yield reloaded
    finally:
        if saved_mod is sentinel:
            sys.modules.pop(module_name, None)
        else:
            sys.modules[module_name] = saved_mod
            if saved_overrides is not None and hasattr(saved_mod, "app"):
                saved_mod.app.dependency_overrides = saved_overrides

        if package_obj is None:
            package_obj = sys.modules.get(package_name)
        if package_obj is not None:
            if saved_pkg_attr is sentinel:
                if hasattr(package_obj, "main"):
                    delattr(package_obj, "main")
            else:
                setattr(package_obj, "main", saved_pkg_attr)


def _with_proxy(headers: dict[str, str]) -> dict[str, str]:
    """Добавляет верный секрет прокси к заголовкам запроса."""
    merged = {"X-Proxy-Secret": os.environ["PROXY_INTERNAL_SECRET"]}
    merged.update(headers)
    return merged


def test_cors_preflight_allowed_origin():
    client = TestClient(app)
    headers = _with_proxy({
        "Origin": "http://localhost:5173",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "X-Bootstrap-Token,Content-Type",
    })
    response = client.options("/health", headers=headers)
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "http://localhost:5173"
    assert response.headers.get("access-control-allow-credentials") == "true"
    # Проверяет отсутствие универсального подстановочного источника wildcard (*)
    assert response.headers.get("access-control-allow-origin") != "*"


def test_cors_preflight_tauri_origin():
    client = TestClient(app)
    headers = _with_proxy({
        "Origin": "tauri://localhost",
        "Access-Control-Request-Method": "GET",
    })
    response = client.options("/health", headers=headers)
    assert response.status_code == 200
    assert response.headers.get("access-control-allow-origin") == "tauri://localhost"
    assert response.headers.get("access-control-allow-credentials") == "true"


def test_cors_preflight_disallowed_origin():
    client = TestClient(app)
    headers = _with_proxy({
        "Origin": "http://malicious-attacker-website.com",
        "Access-Control-Request-Method": "POST",
    })
    response = client.options("/health", headers=headers)
    # При запрещенном Origin CORS middleware не возвращает allow-origin
    assert "access-control-allow-origin" not in response.headers


def test_cors_simple_request_disallowed_origin():
    client = TestClient(app)
    headers = _with_proxy({"Origin": "http://evil-phishing.com"})
    response = client.get("/health", headers=headers)
    assert response.status_code == 200
    assert "access-control-allow-origin" not in response.headers


def test_simulation_build_cors_allowed_origins_defaults(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет сборку CORS-ориджинов по умолчанию в simulation-api."""
    expected = [
        *SIMULATION_WEBVIEW_ORIGINS,
        f"https://{DEFAULT_ADMIN_DOMAIN}",
        f"https://{DEFAULT_ADMIN_LOCAL_DOMAIN}",
    ]
    assert len(SIMULATION_WEBVIEW_ORIGINS) == 7

    monkeypatch.delenv("ADMIN_DOMAIN", raising=False)
    monkeypatch.delenv("ADMIN_LOCAL_DOMAIN", raising=False)
    monkeypatch.delenv("CORS_ALLOWED_ORIGINS", raising=False)
    assert build_cors_allowed_origins() == expected

    monkeypatch.setenv("ADMIN_DOMAIN", "")
    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", "  ")
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "")
    assert build_cors_allowed_origins() == expected


def test_simulation_build_cors_allowed_origins_custom_domains(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет формирование origin из кастомных ADMIN_DOMAIN и ADMIN_LOCAL_DOMAIN."""
    monkeypatch.setenv("ADMIN_DOMAIN", "admin.finance-ai.site")
    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", "local.finance-ai.site")
    monkeypatch.delenv("CORS_ALLOWED_ORIGINS", raising=False)

    assert build_cors_allowed_origins() == [
        *SIMULATION_WEBVIEW_ORIGINS,
        "https://admin.finance-ai.site",
        "https://local.finance-ai.site",
    ]

    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", "admin.finance-ai.site")
    assert build_cors_allowed_origins() == [
        *SIMULATION_WEBVIEW_ORIGINS,
        "https://admin.finance-ai.site",
    ]


def test_simulation_build_cors_allowed_origins_explicit_env_and_validation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверяет добавление валидных CORS_ALLOWED_ORIGINS с сохранением WebView и доменов админки."""
    monkeypatch.delenv("ADMIN_DOMAIN", raising=False)
    monkeypatch.delenv("ADMIN_LOCAL_DOMAIN", raising=False)
    monkeypatch.setenv(
        "CORS_ALLOWED_ORIGINS",
        (
            " https://Console.Finance-AI.Site:8443 , "
            "https://localhost:8443 , "
            "http://localhost:5173 , "
            "tauri://localhost "
        ),
    )

    default_merged = build_cors_allowed_origins()
    assert default_merged == [
        *SIMULATION_WEBVIEW_ORIGINS,
        f"https://{DEFAULT_ADMIN_DOMAIN}",
        f"https://{DEFAULT_ADMIN_LOCAL_DOMAIN}",
        "https://console.finance-ai.site:8443",
        "https://localhost:8443",
    ]
    assert "http://localhost:5173" in default_merged
    assert "tauri://localhost" in default_merged

    monkeypatch.setenv("ADMIN_DOMAIN", "admin.finance-ai.site")
    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", "local.finance-ai.site")
    monkeypatch.setenv(
        "CORS_ALLOWED_ORIGINS",
        (
            " https://Console.Finance-AI.Site:8443 , "
            "https://localhost:8443, "
            "https://admin.finance-ai.site, "
            "http://127.0.0.1:8080, "
            "http://[::1]:5173, "
            "http://localhost:5173, "
            "tauri://localhost "
        ),
    )

    assert build_cors_allowed_origins() == [
        *SIMULATION_WEBVIEW_ORIGINS,
        "https://admin.finance-ai.site",
        "https://local.finance-ai.site",
        "https://console.finance-ai.site:8443",
        "https://localhost:8443",
        "http://127.0.0.1:8080",
        "http://[::1]:5173",
    ]


@pytest.mark.parametrize(
    "unsafe_origin",
    [
        "*",
        "https://*.finance-ai.site",
        "http://external.example",
        "http://[2001:db8::1]",
        "https://[::ffff:127.0.0.1]",
        "https://[::]",
        "https://0.0.0.0",
        "https://a.site,,https://b.site",
        "https://a.site,",
        "https://intranet",
        "javascript:alert(1)",
        "https://admin.site/path",
        "https://user@admin.site",
        ",",
    ],
)
def test_simulation_build_cors_allowed_origins_rejects_unsafe_values(
    monkeypatch: pytest.MonkeyPatch,
    unsafe_origin: str,
) -> None:
    """Проверяет отклонение wildcard и небезопасных схем/хостов в CORS_ALLOWED_ORIGINS."""
    monkeypatch.delenv("ADMIN_DOMAIN", raising=False)
    monkeypatch.delenv("ADMIN_LOCAL_DOMAIN", raising=False)
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", unsafe_origin)

    with pytest.raises(ValueError):
        build_cors_allowed_origins()


@pytest.mark.parametrize(
    "invalid_domain",
    [
        "localhost",
        "intranet",
        "админ.рф",
        "https://admin.site",
        "*.finance-ai.site",
        "admin.site/path",
        "a" * 53 + ".finance-ai.site",
    ],
)
def test_simulation_build_cors_allowed_origins_rejects_invalid_admin_domain(
    monkeypatch: pytest.MonkeyPatch,
    invalid_domain: str,
) -> None:
    """Проверяет отклонение невалидного ADMIN_DOMAIN как с CORS_ALLOWED_ORIGINS, так и без неё."""
    monkeypatch.delenv("ADMIN_LOCAL_DOMAIN", raising=False)
    monkeypatch.delenv("CORS_ALLOWED_ORIGINS", raising=False)
    monkeypatch.setenv("ADMIN_DOMAIN", invalid_domain)

    with pytest.raises(ValueError):
        build_cors_allowed_origins()

    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "https://console.finance-ai.site:8443")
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
def test_simulation_build_cors_allowed_origins_rejects_invalid_local_admin_domain(
    monkeypatch: pytest.MonkeyPatch,
    invalid_local_domain: str,
) -> None:
    """Проверяет отклонение невалидного ADMIN_LOCAL_DOMAIN как с CORS_ALLOWED_ORIGINS, так и без неё."""
    monkeypatch.delenv("ADMIN_DOMAIN", raising=False)
    monkeypatch.delenv("CORS_ALLOWED_ORIGINS", raising=False)
    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", invalid_local_domain)

    with pytest.raises(ValueError):
        build_cors_allowed_origins()

    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "https://console.finance-ai.site:8443")
    with pytest.raises(ValueError):
        build_cors_allowed_origins()


def test_simulation_api_cors_preflight_with_custom_domains(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет CORS preflight на переимпортированном simulation-api с кастомными доменами."""
    monkeypatch.setenv("ADMIN_DOMAIN", "admin.finance-ai.site")
    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", "local.finance-ai.site")
    monkeypatch.setenv("CORS_ALLOWED_ORIGINS", "https://localhost:8443")

    with _reimported_simulation_api() as reloaded_main:
        client = TestClient(reloaded_main.app)

        for allowed_origin in (
            "https://admin.finance-ai.site",
            "https://local.finance-ai.site",
            "https://localhost:8443",
            "http://localhost:5173",
            "tauri://localhost",
        ):
            response = client.options(
                "/health",
                headers=_with_proxy(
                    {
                        "Origin": allowed_origin,
                        "Access-Control-Request-Method": "POST",
                        "Access-Control-Request-Headers": (
                            "X-Bootstrap-Token,X-Agent-Cert,X-Enclave-Cert,X-Signature,Content-Type"
                        ),
                    }
                ),
            )
            assert response.status_code == 200
            assert response.headers.get("access-control-allow-origin") == allowed_origin
            assert response.headers.get("access-control-allow-credentials") == "true"
            allow_headers = [
                header.strip().lower()
                for header in response.headers.get("access-control-allow-headers", "").split(",")
                if header.strip()
            ]
            assert "x-bootstrap-token" in allow_headers
            assert "x-agent-cert" in allow_headers
            assert "x-enclave-cert" in allow_headers
            assert "x-signature" in allow_headers

        disallowed_response = client.options(
            "/health",
            headers=_with_proxy(
                {
                    "Origin": "https://evil.example",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "X-Bootstrap-Token,X-Agent-Cert,X-Enclave-Cert,X-Signature",
                }
            ),
        )
        assert "access-control-allow-origin" not in disallowed_response.headers
