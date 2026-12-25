"""Открывает синхронные соединения с реестром документов и хранилище MinIO для app-server."""

from contextlib import closing, contextmanager
import os

from minio import Minio

from src.admin.servers.app.db import database
from src.admin.servers.app.security import resolve_encryption_key, settings
from src.admin.servers.shared.db.database import connect_sync
from src.admin.servers.shared.documents.minio_client import create_minio_client
from src.admin.servers.shared.documents.registry import Registry
from src.admin.servers.shared.documents.store import DocumentStore

UPLOAD_BUCKET = "document-registry"

_minio_client: Minio | None = None


def set_minio_client(client: Minio | None) -> None:
    """Устанавливает экземпляр клиента MinIO для операций реестра документов."""
    global _minio_client
    _minio_client = client


def get_minio_client() -> Minio:
    """Возвращает настроенный клиент MinIO или лениво создаёт его по параметрам среды."""
    global _minio_client
    if _minio_client is None:
        _minio_client = create_minio_client(
            secure=settings.MINIO_SECURE,
            ca_certs=os.getenv("MINIO_SSL_CA_CERTS", "/certs/ca.crt"),
        )
    return _minio_client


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
    client = get_minio_client()
    if client is None:
        raise RuntimeError("Хранилище недоступно")
    sse = None
    if settings.MINIO_SSE_TYPE == "ssec":
        sse = resolve_encryption_key(settings.MINIO_SSE_C_KEY or settings.DATA_ENCRYPTION_KEY)
    return DocumentStore(Registry(db, resolve_encryption_key()), client, bucket, sse)
