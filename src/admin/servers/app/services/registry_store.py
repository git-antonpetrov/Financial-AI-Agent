"""Открывает синхронные соединения с реестром документов и хранилище MinIO для app-server."""

from contextlib import closing, contextmanager

from src.admin.servers.app.db import database
from src.admin.servers.app.security import resolve_encryption_key, settings
from src.admin.servers.shared.db.database import connect_sync
from src.admin.servers.shared.documents.registry import Registry
from src.admin.servers.shared.documents.store import DocumentStore

UPLOAD_BUCKET = "document-registry"


@contextmanager
def registry_connection():
    """Открывает синхронный сеанс реестра PostgreSQL с проверкой имени сервера (TLS verify-full)."""
    with closing(
        connect_sync(
            host=database.DB_HOST,
            dbname=database.POSTGRES_DB,
            user=database.POSTGRES_USER,
            password=database.POSTGRES_PASSWORD,
        )
    ) as db:
        yield db


def open_registry_store(db, *, bucket: str = UPLOAD_BUCKET) -> DocumentStore:
    """Создаёт хранилище документов с единым ключом шифрования для загрузки и чтения оригинала."""
    from src.admin.servers.app.app import minio_client as client

    if client is None:
        raise RuntimeError("Хранилище недоступно")
    sse = None
    if settings.MINIO_SSE_TYPE == "ssec":
        sse = resolve_encryption_key(settings.MINIO_SSE_C_KEY or settings.DATA_ENCRYPTION_KEY)
    return DocumentStore(Registry(db, resolve_encryption_key()), client, bucket, sse)
