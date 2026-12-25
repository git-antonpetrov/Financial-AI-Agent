"""Открывает синхронные соединения PostgreSQL (psycopg2) с проверкой TLS verify-full."""

import os
from typing import Any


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
        "host": host if host is not None else os.getenv("DB_HOST", "postgres-db"),
        "dbname": dbname if dbname is not None else os.getenv("POSTGRES_DB", "admin_db"),
        "user": user if user is not None else os.getenv("POSTGRES_USER", "admin_app"),
        "password": password if password is not None else os.getenv("POSTGRES_PASSWORD", ""),
        "sslmode": "verify-full",
        "sslrootcert": sslrootcert if sslrootcert is not None else os.getenv("SSL_CERT_FILE", "/certs/ca.crt"),
        "connect_timeout": connect_timeout,
    }
    if tcp_user_timeout_ms is not None:
        params["tcp_user_timeout"] = tcp_user_timeout_ms
    if statement_timeout_ms is not None:
        params["options"] = f"-c statement_timeout={statement_timeout_ms}"
    return psycopg2.connect(**params)
