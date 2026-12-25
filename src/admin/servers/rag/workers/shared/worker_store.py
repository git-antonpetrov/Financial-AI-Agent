"""Соединяет воркеры с тем же реестром и шифрованием MinIO, что и загрузка v2."""

import os

from minio import Minio
from psycopg2.extensions import connection

from src.common.storage.pg_sync import connect_sync
from src.admin.servers.shared.documents.registry import Registry
from src.admin.servers.shared.documents.store import DocumentStore
from src.admin.servers.shared.security.encryption import resolve_encryption_key


def connect() -> connection:
    """Открывает выделенное синхронное соединение PostgreSQL для блокировок воркера."""
    return connect_sync(
        user=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
        statement_timeout_ms=15000,
        tcp_user_timeout_ms=10000,
    )


def open_store(db: connection, client: Minio) -> DocumentStore:
    """Открывает хранилище документов с ключом реестра и режимом SSE из окружения."""
    key = resolve_encryption_key(os.environ["DATA_ENCRYPTION_KEY"])
    sse = None
    if os.getenv("MINIO_SSE_TYPE", "s3") == "ssec":
        sse = resolve_encryption_key(os.getenv("MINIO_SSE_C_KEY") or os.environ["DATA_ENCRYPTION_KEY"])
    return DocumentStore(Registry(db, key), client, "document-registry", sse)
