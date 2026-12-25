"""Открывает соединения с БД администратора для серверов приложения и поиска."""

import os
from urllib.parse import quote_plus

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import declarative_base

from src.common.storage.asyncpg_ssl import build_asyncpg_ssl, database_url_without_ssl_query
from src.common.storage.pg_sync import connect_sync as _connect_sync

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


async def get_db():
    """Создает и возвращает асинхронную сессию базы данных PostgreSQL."""
    async with async_session() as session:
        yield session


def connect_sync(
    *,
    host: str | None = None,
    dbname: str | None = None,
    user: str | None = None,
    password: str | None = None,
    connect_timeout: int = 5,
    statement_timeout_ms: int | None = 15000,
    tcp_user_timeout_ms: int | None = 10000,
    sslrootcert: str | None = None,
):
    """Открывает синхронное соединение psycopg2 с проверкой имени сервера PostgreSQL (TLS verify-full)."""
    return _connect_sync(
        host=host if host is not None else os.getenv("DB_HOST", DB_HOST),
        dbname=dbname if dbname is not None else os.getenv("POSTGRES_DB", POSTGRES_DB),
        user=user if user is not None else os.getenv("POSTGRES_USER", POSTGRES_USER),
        password=password if password is not None else os.getenv("POSTGRES_PASSWORD", POSTGRES_PASSWORD),
        connect_timeout=connect_timeout,
        statement_timeout_ms=statement_timeout_ms,
        tcp_user_timeout_ms=tcp_user_timeout_ms,
        sslrootcert=sslrootcert,
    )
