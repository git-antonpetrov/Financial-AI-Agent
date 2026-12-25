"""Проверяет, что пустой POSTGRES_SSLMODE включает verify-full."""

import os
from unittest.mock import AsyncMock

import pytest

from src.common.storage.asyncpg_ssl import build_asyncpg_ssl


def test_empty_postgres_sslmode_is_verify_full():
    """Пустое значение включает проверку сертификата, disable оставляет канал без TLS."""
    ca_file = os.environ["SSL_CERT_FILE"]
    context = build_asyncpg_ssl("", ca_file=ca_file)
    assert context is not None
    assert context.check_hostname is True
    assert build_asyncpg_ssl("disable") is None


@pytest.mark.anyio
async def test_vector_access_granted_only_by_managed_owner(monkeypatch: pytest.MonkeyPatch) -> None:
    """Не выдаёт права на public.documents и не обращается к таблице после её удаления."""
    from src.admin.servers.app.db import database

    connection = AsyncMock()
    monkeypatch.setattr(database, "POSTGRES_USER", "custom")
    await database.grant_vector_access(connection)
    connection.exec_driver_sql.assert_not_awaited()
    monkeypatch.setattr(database, "POSTGRES_USER", "admin_app")
    await database.grant_vector_access(connection)
    await database.grant_vector_access(connection)
    connection.exec_driver_sql.assert_not_awaited()
    await database.grant_rag_api_access(connection)
    granted = connection.exec_driver_sql.await_args.args[0]
    assert "public.documents" not in granted
    assert "public.agent_requests" in granted
