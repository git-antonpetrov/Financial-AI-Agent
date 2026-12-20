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
    "engine",
    "get_db",
    "grant_rag_api_access",
    "grant_vector_access",
    "validate_database_env",
]


async def grant_vector_access(conn: AsyncConnection) -> None:
    """Даёт индексатору доступ к полям статуса в той же транзакции, что и создание таблиц.

    Ограничивает выдачу стандартной ролью развёртывания. Для собственной пары ролей
    вне Compose права настраивает владелец БД. Ошибка выдачи отменяет транзакцию.
    """
    if POSTGRES_USER == "admin_app":
        await conn.exec_driver_sql(
            "GRANT SELECT (file_hash, agent_name, status, short_name), UPDATE (status, message) "
            "ON TABLE public.documents TO vector_app"
        )


async def grant_rag_api_access(conn: AsyncConnection) -> None:
    """Выдаёт роли rag_api_app минимальные права чтения корпуса и записи заявок/аудита.

    Выполняется безопасно только при наличии роли ``rag_api_app`` в кластере PostgreSQL.
    """
    if POSTGRES_USER != "admin_app":
        return
    await conn.exec_driver_sql(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'rag_api_app') THEN
                GRANT SELECT (id, agent_name) ON TABLE public.documents TO rag_api_app;
                GRANT SELECT, INSERT ON TABLE public.agent_requests TO rag_api_app;
                GRANT INSERT ON TABLE public.audit_logs TO rag_api_app;
                GRANT USAGE, SELECT ON SEQUENCE public.agent_requests_id_seq, public.audit_logs_id_seq TO rag_api_app;
            END IF;
        END
        $$;
        """
    )
