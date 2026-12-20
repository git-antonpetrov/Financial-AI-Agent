"""Проверяет извлечение внешних клиентов MinIO и Redis из модуля приложения."""

from unittest.mock import MagicMock

import pytest

from src.admin.servers.app import app as server_module
from src.admin.servers.app.routers.rag_documents import _get_external_services


def test_get_external_services_returns_app_clients(monkeypatch: pytest.MonkeyPatch) -> None:
    """Возвращает реальные ссылки на minio_client и redis_client из src.admin.servers.app.app."""
    expected_minio = MagicMock(name="minio_client")
    expected_redis = MagicMock(name="redis_client")

    monkeypatch.setattr(server_module, "minio_client", expected_minio)
    monkeypatch.setattr(server_module, "redis_client", expected_redis)

    minio_client, redis_client = _get_external_services()

    assert minio_client is expected_minio
    assert redis_client is expected_redis
