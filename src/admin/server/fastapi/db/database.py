"""Открывает соединения с БД администратора и ограничивает полномочия индексатора."""

import os
from urllib.parse import quote_plus

from sqlalchemy.ext.asyncio import AsyncConnection, AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import declarative_base

try:
    from src.common.storage.asyncpg_ssl import build_asyncpg_ssl, database_url_without_ssl_query
except ImportError:
    from common.storage.asyncpg_ssl import build_asyncpg_ssl, database_url_without_ssl_query

POSTGRES_USER = os.getenv("POSTGRES_USER", "admin_app")
POSTGRES_PASSWORD = os.getenv("POSTGRES_PASSWORD", "")
POSTGRES_DB = os.getenv("POSTGRES_DB", "admin_db")
DB_HOST = os.getenv("DB_HOST", "postgres-db")
POSTGRES_SSLMODE = os.getenv("POSTGRES_SSLMODE", "").strip()


def validate_database_env() -> None:
    """Проверяет наличие обязательных параметров подключения к базе данных PostgreSQL."""
    if not POSTGRES_PASSWORD:
        raise ValueError(
            "Критическая ошибка конфигурации: переменная окружения POSTGRES_PASSWORD обязательна, но не задана."
        )


encoded_password = quote_plus(POSTGRES_PASSWORD) if POSTGRES_PASSWORD else ""
DATABASE_URL = database_url_without_ssl_query(
    f"postgresql+asyncpg://{POSTGRES_USER}:{encoded_password}@{DB_HOST}:5432/{POSTGRES_DB}"
)
_ssl_arg = build_asyncpg_ssl(POSTGRES_SSLMODE)
_connect_args = {"ssl": _ssl_arg} if _ssl_arg is not None else {}

engine = create_async_engine(
    DATABASE_URL,
    echo=False,
    hide_parameters=True,
    pool_pre_ping=True,
    pool_size=10,
    max_overflow=20,
    pool_recycle=3600,
    pool_timeout=30.0,
    connect_args=_connect_args,
)
async_session = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)

Base = declarative_base()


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


async def get_db():
    """Создает и возвращает асинхронную сессию базы данных PostgreSQL."""
    async with async_session() as session:
        yield session
