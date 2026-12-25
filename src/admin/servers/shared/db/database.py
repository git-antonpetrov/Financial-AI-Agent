"""Открывает соединения с БД администратора для серверов приложения и поиска."""

import os
from typing import Any
from urllib.parse import quote_plus

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import declarative_base

from src.common.storage.asyncpg_ssl import build_asyncpg_ssl, database_url_without_ssl_query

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
    """Открывает синхронное соединение psycopg2 с проверкой имени сервера PostgreSQL (TLS verify-full).

    Аргументы:
        host: Имя узла PostgreSQL (по умолчанию ``DB_HOST``).
        dbname: Имя базы данных (по умолчанию ``POSTGRES_DB``).
        user: Роль PostgreSQL (по умолчанию ``POSTGRES_USER``).
        password: Пароль роли (по умолчанию ``POSTGRES_PASSWORD``).
        connect_timeout: Таймаут установки TCP-соединения в секундах.
        statement_timeout_ms: Ограничение времени выполнения одного SQL-запроса в миллисекундах.
        tcp_user_timeout_ms: Таймаут подтверждения TCP-пакетов в миллисекундах.
        sslrootcert: Путь к доверенному корневому сертификату (по умолчанию ``SSL_CERT_FILE``).

    Возвращает:
        Открытое соединение ``psycopg2.extensions.connection``.
    """
    import psycopg2

    params: dict[str, Any] = {
        "host": host if host is not None else os.getenv("DB_HOST", DB_HOST),
        "dbname": dbname if dbname is not None else os.getenv("POSTGRES_DB", POSTGRES_DB),
        "user": user if user is not None else os.getenv("POSTGRES_USER", POSTGRES_USER),
        "password": password if password is not None else os.getenv("POSTGRES_PASSWORD", POSTGRES_PASSWORD),
        "sslmode": "verify-full",
        "sslrootcert": sslrootcert if sslrootcert is not None else os.getenv("SSL_CERT_FILE", "/certs/ca.crt"),
        "connect_timeout": connect_timeout,
    }
    if tcp_user_timeout_ms is not None:
        params["tcp_user_timeout"] = tcp_user_timeout_ms
    if statement_timeout_ms is not None:
        params["options"] = f"-c statement_timeout={statement_timeout_ms}"
    return psycopg2.connect(**params)
