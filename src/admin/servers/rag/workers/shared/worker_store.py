"""Соединяет воркеры с тем же реестром и SSE-C, что и загрузка v2."""

import base64
from hashlib import sha256
import os

from minio import Minio
import psycopg2
from psycopg2.extensions import connection

from src.admin.servers.shared.documents.registry import Registry
from src.admin.servers.shared.documents.store import DocumentStore


def connect() -> connection:
    """Сеанс блокировки не возвращается в пул."""
    return psycopg2.connect(
        host=os.getenv("DB_HOST", "postgres-db"),
        dbname=os.getenv("POSTGRES_DB", "admin_db"),
        user=os.environ["POSTGRES_USER"],
        password=os.environ["POSTGRES_PASSWORD"],
        sslmode="verify-full",
        sslrootcert=os.getenv("SSL_CERT_FILE", "/certs/ca.crt"),
        connect_timeout=5,
        tcp_user_timeout=10000,
        options="-c statement_timeout=15000",
    )


def _key(raw: str) -> bytes:
    if not raw:
        raise ValueError("Не задан ключ реестра")
    for decode in (bytes.fromhex, base64.b64decode, str.encode):
        try:
            decoded = decode(raw)
        except ValueError:
            continue
        if len(decoded) == 32:
            return decoded
    if os.getenv("KEY_DERIVATION_METHOD", "sha256").lower() not in ("legacy", "sha256"):
        raise ValueError("Нужен готовый ключ реестра")
    return sha256(raw.encode()).digest()


def open_store(db: connection, client: Minio) -> DocumentStore:
    """Запрещает переход на ключ другого хранилища."""
    key = _key(os.environ["DATA_ENCRYPTION_KEY"])
    sse = None
    if os.getenv("MINIO_SSE_TYPE", "ssec") == "ssec":
        sse = _key(os.getenv("MINIO_SSE_C_KEY") or os.environ["DATA_ENCRYPTION_KEY"])
    return DocumentStore(Registry(db, key), client, "document-registry", sse)
