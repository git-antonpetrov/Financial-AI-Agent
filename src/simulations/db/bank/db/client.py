"""Настраивает соединения и инициализирует схему банковской базы."""

import importlib
import os
from functools import lru_cache

from sqlalchemy import inspect as sa_inspect
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from src.common.db.asyncpg_ssl import build_asyncpg_ssl, database_url_without_ssl_query
from src.simulations.core.utils.console_logger import log_error, log_info, log_warning

# Импортирует Base, чтобы при init_db все модели были привязаны к нему
from src.simulations.db.bank.db.database import Base

_SCHEMA_LOCK_ID = 84921001


def _scalar_default_sql(column, dialect_name: str) -> str:
    """Формирует безопасное SQL-значение по умолчанию для новой скалярной колонки."""
    default = getattr(column, "default", None)
    if default is None or not getattr(default, "is_scalar", False):
        return ""
    value = default.arg
    if isinstance(value, bool):
        literal = ("1" if value else "0") if dialect_name == "sqlite" else ("true" if value else "false")
        return f" DEFAULT {literal}"
    if isinstance(value, (int, float)):
        return f" DEFAULT {value}"
    if isinstance(value, str):
        escaped = value.replace("'", "''")
        return f" DEFAULT '{escaped}'"
    return ""


def sync_bank_schema(sync_conn) -> None:
    """Создаёт отсутствующие таблицы и добавляет недостающие колонки и индексы банковской БД.

    Аргументы:
        sync_conn: Синхронное соединение SQLAlchemy внутри транзакции инициализации.
    """
    importlib.import_module("src.simulations.db.bank.db.models")
    dialect_name = sync_conn.dialect.name
    if dialect_name == "postgresql":
        sync_conn.execute(text("SELECT pg_advisory_xact_lock(:lock_id)"), {"lock_id": _SCHEMA_LOCK_ID})
    Base.metadata.create_all(bind=sync_conn)

    inspector = sa_inspect(sync_conn)
    preparer = sync_conn.dialect.identifier_preparer
    existing_tables = set(inspector.get_table_names())
    for table in Base.metadata.sorted_tables:
        if table.name not in existing_tables:
            continue
        quoted_table = preparer.quote(table.name)
        existing_cols = {col["name"]: col for col in inspector.get_columns(table.name)}
        for column in table.columns:
            quoted_col = preparer.quote(column.name)
            if column.name not in existing_cols:
                col_type = column.type.compile(dialect=sync_conn.dialect)
                default_sql = _scalar_default_sql(column, dialect_name)
                null_sql = " NOT NULL" if (not column.nullable and default_sql) else ""
                ddl = f"ALTER TABLE {quoted_table} ADD COLUMN {quoted_col} {col_type}{default_sql}{null_sql}"
                sync_conn.execute(text(ddl))
            elif (
                dialect_name == "postgresql"
                and column.nullable
                and existing_cols[column.name].get("nullable") is False
            ):
                sync_conn.execute(text(f"ALTER TABLE {quoted_table} ALTER COLUMN {quoted_col} DROP NOT NULL"))

        existing_indexes = {idx["name"] for idx in inspector.get_indexes(table.name) if idx.get("name")}
        for idx in table.indexes:
            if idx.name and idx.name not in existing_indexes:
                idx.create(bind=sync_conn, checkfirst=True)


@lru_cache
def get_async_engine():
    """
    Создает и возвращает асинхронный движок SQLAlchemy для базы данных банка.
    """
    DATABASE_URL = os.getenv("BANK_DATABASE_URL")
    if not DATABASE_URL or not DATABASE_URL.strip():
        raise ValueError(
            "Критическая ошибка конфигурации: переменная окружения BANK_DATABASE_URL "
            "обязательна, но не задана. Использование значений по умолчанию с открытыми паролями запрещено."
        )
    database_url = database_url_without_ssl_query(DATABASE_URL.strip())
    ssl_arg = build_asyncpg_ssl(os.getenv("POSTGRES_SSLMODE", ""))
    connect_args = {"ssl": ssl_arg} if ssl_arg is not None else {}
    return create_async_engine(database_url, echo=False, connect_args=connect_args)


def get_async_session_maker():
    """
    Ленивая инициализация фабрики сессий.
    """
    engine = get_async_engine()
    return async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False, autoflush=False)


async def ensure_schema() -> None:
    """Безопасно создаёт недостающие таблицы, колонки и индексы без удаления данных и сидинга.

    Вызывает:
        Exception: Ошибка подключения или миграции схемы банковской БД.
    """
    engine = get_async_engine()
    try:
        async with engine.begin() as conn:
            await conn.run_sync(sync_bank_schema)
        log_info("Bank DB", "Схема банковской БД актуальна.")
    except Exception as e:
        log_error("Bank DB", f"Ошибка миграции схемы БД: {e}")
        raise


async def init_db(reset: bool = False) -> None:
    """Создаёт и обновляет таблицы банковской базы.

    Удаляет таблицы при явном флаге ``reset=True`` или переменной окружения
    ``DROP_EXISTING_TABLES=true``.
    """
    should_drop = reset or os.getenv("DROP_EXISTING_TABLES", "false").lower() in ("true", "1")
    engine = get_async_engine()
    try:
        async with engine.begin() as conn:
            if should_drop:
                log_warning("Database", "Внимание: Выполняется пересоздание всех таблиц базы данных!")
                await conn.run_sync(Base.metadata.drop_all)
            await conn.run_sync(sync_bank_schema)
        log_info("Bank DB", "Таблицы успешно инициализированы.")
    except Exception as e:
        log_error("Bank DB", f"Ошибка инициализации БД: {e}")
        raise
