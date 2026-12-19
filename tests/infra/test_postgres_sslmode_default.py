"""Проверяет, что пустой POSTGRES_SSLMODE включает verify-full."""

import os
from unittest.mock import AsyncMock

import pytest

from src.common.storage.asyncpg_ssl import build_asyncpg_ssl, libpq_sslmode


def test_empty_postgres_sslmode_is_verify_full():
    """Пустое значение включает проверку сертификата, disable оставляет канал без TLS."""
    ca_file = os.environ["SSL_CERT_FILE"]
    context = build_asyncpg_ssl("", ca_file=ca_file)
    assert context is not None
    assert context.check_hostname is True
    assert libpq_sslmode("") == "verify-full"
    assert libpq_sslmode(None) == "verify-full"
    assert build_asyncpg_ssl("disable") is None
    assert libpq_sslmode("disable") is None


@pytest.mark.anyio
async def test_vector_access_granted_only_by_managed_owner(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет ограниченный набор полей и отказ транзакции при ошибке выдачи прав."""
    from src.admin.server.fastapi.db import database

    connection = AsyncMock()
    monkeypatch.setattr(database, "POSTGRES_USER", "custom")
    await database.grant_vector_access(connection)
    connection.exec_driver_sql.assert_not_awaited()
    monkeypatch.setattr(database, "POSTGRES_USER", "admin_app")
    await database.grant_vector_access(connection)
    connection.exec_driver_sql.assert_awaited_once_with(
        "GRANT SELECT (file_hash, agent_name, status, short_name), UPDATE (status, message) "
        "ON TABLE public.documents TO vector_app"
    )
    connection.exec_driver_sql.side_effect = PermissionError
    with pytest.raises(PermissionError):
        await database.grant_vector_access(connection)
