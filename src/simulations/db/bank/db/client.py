"""Настраивает соединения и инициализирует схему банковской базы."""

import os
from functools import lru_cache

from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from src.common.db.asyncpg_ssl import build_asyncpg_ssl, database_url_without_ssl_query
from src.simulations.core.utils.console_logger import log_error, log_info, log_warning

# Импортирует Base, чтобы при init_db все модели были привязаны к нему
from src.simulations.db.bank.db.database import Base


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


async def init_db(reset: bool = False) -> None:
    """Создаёт и обновляет таблицы банковской базы.

    Удаляет таблицы при явном флаге ``reset=True`` или переменной окружения
    ``DROP_EXISTING_TABLES=true``. Сохраняет прежние автоплатежи без исходной
    даты, поскольку текущая дата могла измениться при закрытии дня.
    """
    should_drop = reset or os.getenv("DROP_EXISTING_TABLES", "false").lower() in ("true", "1")
    engine = get_async_engine()
    try:
        async with engine.begin() as conn:
            if should_drop:
                log_warning("Database", "Внимание: Выполняется пересоздание всех таблиц базы данных!")
                await conn.run_sync(Base.metadata.drop_all)
            await conn.run_sync(Base.metadata.create_all)
            await conn.execute(
                text(
                    "ALTER TABLE IF EXISTS auto_payments "
                    "ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR"
                )
            )
            await conn.execute(
                text("ALTER TABLE IF EXISTS auto_payments ADD COLUMN IF NOT EXISTS first_payment_date DATE")
            )
            await conn.execute(
                text(
                    "CREATE UNIQUE INDEX IF NOT EXISTS ix_auto_payments_idempotency_key "
                    "ON auto_payments (idempotency_key)"
                )
            )
        log_info("Bank DB", "Таблицы успешно инициализированы.")
    except Exception as e:
        log_error("Bank DB", f"Ошибка инициализации БД: {e}")
        raise
