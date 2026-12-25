"""Индексирует результаты обработки из очереди PostgreSQL."""

import os
import sys
import time
from contextlib import closing
from pathlib import Path

import chromadb
import urllib3
from minio import Minio

from src.common.llm import default_llm_client
from src.common.llm.client import sanitize_llm_error_text
from src.common.logging import log_error, log_info, log_success
from src.common.security.production_secrets import reject_known_placeholder_secrets

_strict_sec = os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes")
# MinIO
MINIO_URL = os.getenv("MINIO_URL", "minio:9000")
MINIO_ACCESS_KEY = os.getenv("MINIO_ACCESS_KEY", "")
MINIO_SECRET_KEY = os.getenv("MINIO_SECRET_KEY", "")
MINIO_SECURE = os.getenv("MINIO_SECURE", "true" if _strict_sec else "false").lower() in ("true", "1", "yes")

# ChromaDB
CHROMA_HOST = os.getenv("CHROMA_HOST", "chromadb")
CHROMA_PORT = int(os.getenv("CHROMA_PORT", "8000"))
CHROMA_AUTH_TOKEN = os.getenv("CHROMA_AUTH_TOKEN", "")

# Google Vertex AI
EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL_NAME", "vertex_ai/gemini-embedding-2")


def _open_minio() -> Minio:
    """Открывает хранилище результатов с проверкой доверенного центра TLS."""
    minio_http_client = None
    MINIO_SSL_CA = os.getenv("MINIO_SSL_CA_CERTS", "/certs/ca.crt")
    if MINIO_SECURE:
        if not MINIO_SSL_CA or not os.path.isfile(MINIO_SSL_CA):
            raise RuntimeError(f"TLS MinIO включён, но файл CA не найден: {MINIO_SSL_CA}")
        minio_http_client = urllib3.PoolManager(
            ca_certs=MINIO_SSL_CA,
            cert_reqs="CERT_REQUIRED",
        )

    return Minio(
        MINIO_URL,
        access_key=MINIO_ACCESS_KEY,
        secret_key=MINIO_SECRET_KEY,
        secure=MINIO_SECURE,
        http_client=minio_http_client,
    )


def get_chroma_client():
    """Возвращает или инициализирует клиент ChromaDB."""
    global chroma_client
    if chroma_client is not None:
        return chroma_client

    if hasattr(chromadb, "auth") and hasattr(chromadb.auth, "token_authn"):
        auth_provider = "chromadb.auth.token_authn.TokenAuthClientProvider"
    else:
        auth_provider = "chromadb.auth.token.TokenAuthClientProvider"

    try:
        chroma_client = chromadb.HttpClient(
            host=CHROMA_HOST,
            port=CHROMA_PORT,
            settings=chromadb.config.Settings(
                chroma_client_auth_provider=auth_provider,
                chroma_client_auth_credentials=CHROMA_AUTH_TOKEN,
                chroma_auth_token_transport_header="Authorization",
            ),
        )
    except Exception as e:
        log_error("ChromaDB", f"Не удалось подключиться к ChromaDB: {e}")
        raise
    return chroma_client


chroma_client = None


def init_resources(max_attempts: int = 30) -> None:
    """Ожидает готовности ChromaDB при запуске процесса воркера."""
    reject_known_placeholder_secrets()
    log_info("Инициализация воркера", "Ожидание ChromaDB...")
    client = get_chroma_client()
    for attempt in range(max_attempts):
        try:
            client.heartbeat()
            log_success("Инициализация воркера", "ChromaDB доступна.")
            break
        except Exception:
            time.sleep(2)
    else:
        log_error(
            "Инициализация воркера",
            f"ChromaDB не отвечает после {max_attempts} попыток. Завершение работы.",
        )
        sys.exit(1)


def _record_progress() -> None:
    """Обновляет время опроса очереди или обработки пакета в tmpfs контейнера."""
    try:
        Path("/run/vector-health/progress").touch()
    except OSError:
        # При недоступности метки Docker покажет сбой. Взятую задачу надо обработать.
        pass


def get_embeddings_google(texts: list[str]) -> list[list[float]]:
    """
    Отправляет батч текстов к Vertex AI (через прокси) для получения эмбеддингов.
    Использует централизованный LLMClient с автоматическими повторными попытками при ошибках 429 (Resource Exhausted).
    """
    return default_llm_client.get_embeddings_batch(model=EMBEDDING_MODEL, texts=texts)


def _next_task(minio_client: Minio) -> None:
    """Публикует поколение один раз, включая повтор после сбоя подтверждения."""
    from src.admin.servers.rag.workers.shared.document_slots import claim, finish, supervise
    from src.admin.servers.rag.workers.shared.worker_store import connect, open_store
    from src.admin.servers.rag.workers.vectors.reindex import reindex

    with closing(connect()) as session:
        job = claim(session)
        if not job:
            time.sleep(1)
            return
        try:
            with supervise(session, job, _record_progress), closing(connect()) as db:
                store = open_store(db, minio_client)
                with db, db.cursor() as cur:
                    cur.execute(
                        """SELECT g.result_id, pr_pub.ordinal, pr_job.ordinal
                           FROM document_registry.publications p
                           JOIN document_registry.index_generations g USING (generation_id, revision_id)
                           JOIN document_registry.processing_results pr_pub
                             ON pr_pub.revision_id = g.revision_id AND pr_pub.result_id = g.result_id
                           LEFT JOIN document_registry.processing_results pr_job
                             ON pr_job.revision_id = p.revision_id AND pr_job.result_id = %s
                           WHERE p.revision_id = %s AND g.status = 'ready'
                           ORDER BY g.ordinal DESC LIMIT 1""",
                        (job.result, job.revision),
                    )
                    row = cur.fetchone()
                published = row is not None and (
                    str(row[0]) == job.result or (row[2] is not None and row[1] >= row[2])
                )
                if not published:
                    reindex(get_chroma_client(), store, job.revision, get_embeddings_google, result_id=job.result)
        except Exception as error:
            log_error("Индексация редакции", type(error).__name__)
            finish(session, job, "retry")
        else:
            finish(session, job, "completed")


def main() -> None:
    """Запускает индексатор и отмечает успешные опросы очереди."""
    init_resources()
    minio_client = _open_minio()
    while True:
        try:
            _next_task(minio_client)
            _record_progress()
        except Exception as error:
            log_error("Ошибка воркера", sanitize_llm_error_text(error))
            time.sleep(5)


if __name__ == "__main__":
    main()
