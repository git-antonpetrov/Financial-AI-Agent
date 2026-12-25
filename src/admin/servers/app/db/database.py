"""Публикует подключение к БД и выдаёт права на таблицы административного сервера."""

from sqlalchemy.ext.asyncio import AsyncConnection

from src.admin.servers.shared.db.database import (
    DATABASE_URL,
    DB_HOST,
    POSTGRES_DB,
    POSTGRES_PASSWORD,
    POSTGRES_SSLMODE,
    POSTGRES_USER,
    Base,
    async_session,
    connect_sync,
    engine,
    get_db,
    validate_database_env,
)

__all__ = [
    "DATABASE_URL",
    "DB_HOST",
    "POSTGRES_DB",
    "POSTGRES_PASSWORD",
    "POSTGRES_SSLMODE",
    "POSTGRES_USER",
    "Base",
    "async_session",
    "connect_sync",
    "engine",
    "get_db",
    "grant_rag_api_access",
    "grant_vector_access",
    "validate_database_env",
]


async def grant_vector_access(conn: AsyncConnection) -> None:
    """Оставляет права индексатора схеме document_registry и не выдаёт доступ к public.documents.

    Аргумент ``conn`` сохраняет прежнюю сигнатуру вызова при старте app-server.
    Права ``vector_app`` на реестр задаёт ``document_registry.sql``.
    """
    return


async def grant_rag_api_access(conn: AsyncConnection) -> None:
    """Выдаёт роли rag_api_app права регистрации заявок без доступа к public.documents.

    Выполняется безопасно только при наличии роли ``rag_api_app`` в кластере PostgreSQL.
    """
    if POSTGRES_USER != "admin_app":
        return
    await conn.exec_driver_sql(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rag_api_app') THEN
                GRANT SELECT, INSERT ON TABLE public.agent_requests TO rag_api_app;
                GRANT USAGE, SELECT ON SEQUENCE public.agent_requests_id_seq TO rag_api_app;
            END IF;
        END
        $$;
        """
    )
