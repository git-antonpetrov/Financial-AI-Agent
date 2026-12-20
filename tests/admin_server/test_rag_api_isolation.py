"""Проверяет изоляцию самостоятельного сервиса rag-api, разделение маршрутов и секретов прокси."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from src.admin.servers.app.app import app as admin_app
from src.admin.servers.rag.api.app import app as rag_app
from src.admin.servers.shared.security.mtls import resolve_proxy_secret


def _iter_routes(route_list):
    """Рекурсивно обходит маршруты FastAPI, включая вложенные _IncludedRouter."""
    for route in route_list:
        subroutes = getattr(route, "routes", None)
        if subroutes is None:
            orig = getattr(route, "original_router", None)
            subroutes = getattr(orig, "routes", None) if orig is not None else None
        if subroutes is not None:
            yield from _iter_routes(subroutes)
        else:
            yield route


def _route_set(target_app) -> set[tuple[str, str]]:
    """Возвращает множество пар (путь, HTTP-метод) для переданного FastAPI-приложения."""
    return {
        (route.path, method)
        for route in _iter_routes(target_app.routes)
        for method in getattr(route, "methods", ())
    }


def test_rag_redis_username() -> None:
    """Проверяет, что клиент Redis выбирает выделенную учётную запись RAG."""
    from src.admin.servers.rag.api import app as module

    with patch.object(module, "REDIS_SSL", False), patch.object(module.redis, "Redis") as factory:
        assert module._open_redis_blacklist() is factory.return_value
        assert factory.call_args.kwargs["username"] == "rag_api_app"
        factory.return_value.ping.assert_called_once_with()


def test_strict_rag_startup_requires_redis(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет отказ запуска при сбое PING и готовность после повторной инициализации."""
    from src.admin.servers.rag.api import app as module

    monkeypatch.setenv("PROXY_RAG_SECRET", "rag-test-only")
    monkeypatch.setattr(module, "_strict_security_enabled", lambda: True)
    monkeypatch.setattr(module, "validate_database_env", lambda: None)
    monkeypatch.setattr(module, "REDIS_SSL", False)
    with patch.object(module.redis, "Redis") as factory, patch.object(module, "run_revocation_listener"):
        factory.return_value.ping.side_effect = [ConnectionError("offline"), True]
        monkeypatch.setattr(module, "redis_blacklist", module._open_redis_blacklist())
        with pytest.raises(RuntimeError, match="STRICT_SECURITY: Redis"):
            with TestClient(module.app):
                pytest.fail("Сервис запустился без Redis")

        client = module._open_redis_blacklist()
        monkeypatch.setattr(module, "redis_blacklist", client)
        monkeypatch.setattr(module.app.state, "redis", client)
        with TestClient(module.app) as api:
            assert api.get("/health").status_code == 200
        assert factory.return_value.ping.call_count == 2


def test_rag_api_imports_without_jwt_private_key_or_app_security() -> None:
    """Подтверждает автономный импорт rag-api без JWT_PRIVATE_KEY и без загрузки app.security.auth."""
    repo_root = Path(__file__).resolve().parents[2]
    clean_env = {
        key: value
        for key, value in os.environ.items()
        if key not in ("JWT_PRIVATE_KEY", "JWT_PUBLIC_KEY", "JWT_PRIVATE_KEY_PATH", "JWT_PUBLIC_KEY_PATH")
    }
    clean_env.update(
        {
            "POSTGRES_PASSWORD": "test-rag-only-password",
            "POSTGRES_SSLMODE": "disable",
            "STRICT_SECURITY": "false",
            "REDIS_SSL": "false",
            "PYTHONPATH": str(repo_root),
            "PYTHONIOENCODING": "utf-8",
        }
    )
    script = (
        "import sys; "
        "from src.admin.servers.rag.api.app import app; "
        "assert 'src.admin.servers.app.security.auth' not in sys.modules; "
        "assert 'src.admin.servers.app.app' not in sys.modules; "
        "assert app.title == 'Financial MAS - RAG API'"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(repo_root),
        env=clean_env,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    assert result.returncode == 0, f"stderr: {result.stderr}"


def test_rag_api_exposes_only_system_rag_and_health_routes() -> None:
    """Проверяет, что rag-api обслуживает только системные маршруты RAG и /health."""
    routes = _route_set(rag_app)
    expected_present = {
        ("/health", "GET"),
        ("/api/v1/rag/search", "POST"),
        ("/api/v1/rag/sources/{document_id}/{version}", "GET"),
        ("/api/v1/rag/runtime-report", "POST"),
        ("/api/v1/rag/requests", "POST"),
    }
    assert expected_present <= routes
    assert ("/login", "POST") not in routes
    assert ("/api/certificates/revoke", "POST") not in routes
    assert not any(path.startswith("/api/auth/") for path, _ in routes)


def test_admin_server_does_not_expose_system_rag_routes() -> None:
    """Проверяет, что app-server больше не содержит системных маршрутов rag-api."""
    routes = _route_set(admin_app)
    removed_routes = {
        ("/api/v1/rag/search", "POST"),
        ("/api/v1/rag/sources/{document_id}/{version}", "GET"),
        ("/api/v1/rag/runtime-report", "POST"),
        ("/api/v1/rag/requests", "POST"),
    }
    assert routes.isdisjoint(removed_routes)


def test_proxy_app_and_rag_secrets_are_isolated_without_internal_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет разделение PROXY_APP_SECRET и PROXY_RAG_SECRET без перехода на PROXY_INTERNAL_SECRET."""
    monkeypatch.setenv("PROXY_INTERNAL_SECRET", "shared-legacy-secret")
    monkeypatch.delenv("PROXY_APP_SECRET", raising=False)
    monkeypatch.delenv("PROXY_RAG_SECRET", raising=False)
    assert resolve_proxy_secret("PROXY_APP_SECRET") == ""
    assert resolve_proxy_secret("PROXY_RAG_SECRET") == ""

    monkeypatch.setenv("PROXY_APP_SECRET", "app-only-secret")
    monkeypatch.setenv("PROXY_RAG_SECRET", "rag-only-secret")
    assert resolve_proxy_secret("PROXY_APP_SECRET") == "app-only-secret"
    assert resolve_proxy_secret("PROXY_RAG_SECRET") == "rag-only-secret"

    client = TestClient(rag_app)
    assert client.get("/health").status_code == 200
    assert client.post("/api/v1/rag/search", content=b"{}", headers={"X-Proxy-Secret": "app-only-secret"}).status_code == 403
