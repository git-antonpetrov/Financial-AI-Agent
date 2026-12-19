"""Индексирует документы из отдельной очереди Redis и обновляет их статус в PostgreSQL."""

import datetime
import hashlib
import json
import os
import re
import sys
import time
from contextlib import closing
from pathlib import Path

import chromadb
import urllib3
import yaml
from minio import Minio

try:
    from src.common.llm import default_llm_client
    from src.common.llm.client import sanitize_llm_error_text
    from src.common.logging import log_error, log_info, log_success, log_warning
    from src.common.security.production_secrets import reject_known_placeholder_secrets, strict_security_enabled
except ImportError:
    from common.llm import default_llm_client
    from common.llm.client import sanitize_llm_error_text
    from common.logging import log_error, log_info, log_success, log_warning
    from common.security.production_secrets import reject_known_placeholder_secrets, strict_security_enabled
from psycopg2.pool import SimpleConnectionPool
from redis import Redis
from redis.exceptions import ResponseError

try:
    from chroma_envelope import (
        encrypt_batch,
        is_envelope_encryption_enabled,
    )
except ImportError:
    try:
        from .chroma_envelope import (
            encrypt_batch,
            is_envelope_encryption_enabled,
        )
    except ImportError:
        from src.admin.server.vectors.chroma_envelope import (
            encrypt_batch,
            is_envelope_encryption_enabled,
        )

_strict_sec = os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes")
# Redis
REDIS_HOST = os.getenv("REDIS_HOST", "redis")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
REDIS_PASSWORD = os.getenv("REDIS_PASSWORD", "")
REDIS_SSL = os.getenv("REDIS_SSL", "true" if _strict_sec else "false").lower() in ("true", "1", "yes")
QUEUE_NAME = "document_tasks"
PROCESSING_QUEUE_NAME = "document_tasks_processing"
_QUEUE_WAIT_SECONDS = 5
_QUEUE_REPLY_MARGIN_SECONDS = 2

# MinIO
MINIO_URL = os.getenv("MINIO_URL", "minio:9000")
MINIO_ACCESS_KEY = os.getenv("MINIO_ACCESS_KEY", "")
MINIO_SECRET_KEY = os.getenv("MINIO_SECRET_KEY", "")
MINIO_SECURE = os.getenv("MINIO_SECURE", "true" if _strict_sec else "false").lower() in ("true", "1", "yes")
MINIO_SSE_C_KEY = os.getenv("MINIO_SSE_C_KEY", "")


def get_minio_ssec():
    """
    Возвращает объект ServerSideEncryptionCustomerKey (SSE-C) для MinIO, если настроен ключ шифрования.
    При использовании SSE-S3 MinIO расшифровывает объекты автоматически на стороне сервера.
    """
    key_source = MINIO_SSE_C_KEY or os.getenv("MINIO_SSE_C_KEY", "")
    if not key_source:
        return None
    try:
        from minio.sse import SseCustomerKey

        key_raw = key_source.strip()
        if len(key_raw) == 64:
            try:
                key_bytes = bytes.fromhex(key_raw)
            except ValueError:
                key_bytes = key_raw.encode("utf-8")
        else:
            try:
                import base64

                key_bytes = base64.b64decode(key_raw)
                if len(key_bytes) != 32:
                    key_bytes = key_raw.encode("utf-8")
            except Exception:
                key_bytes = key_raw.encode("utf-8")
        if len(key_bytes) != 32:
            import hashlib

            key_bytes = hashlib.sha256(key_bytes).digest()
        return SseCustomerKey(key_bytes)
    except Exception as e:
        log_warning("MinIO SSE", f"Не удалось инициализировать SSE-C ключ: {e}")
        return None


# ChromaDB
CHROMA_HOST = os.getenv("CHROMA_HOST", "chromadb")
CHROMA_PORT = int(os.getenv("CHROMA_PORT", "8000"))
CHROMA_AUTH_TOKEN = os.getenv("CHROMA_AUTH_TOKEN", "")

# Google Vertex AI
EMBEDDING_MODEL = os.getenv("EMBEDDING_MODEL_NAME", "vertex_ai/gemini-embedding-2")


# База данных
DB_HOST = os.getenv("DB_HOST", "postgres-db")
POSTGRES_USER = os.getenv("POSTGRES_USER", "vector_app")
POSTGRES_PASSWORD = os.getenv("POSTGRES_PASSWORD")
if not POSTGRES_PASSWORD:
    log_error(
        "Инициализация воркера",
        "Критическая ошибка конфигурации: переменная окружения POSTGRES_PASSWORD обязательна, но не задана.",
    )
    sys.exit(1)
POSTGRES_DB = os.getenv("POSTGRES_DB", "admin_db")
POSTGRES_SSLMODE = os.getenv("POSTGRES_SSLMODE", "").strip()

# Лимиты и Чанкинг
CHUNK_BATCH_SIZE = int(os.getenv("CHUNK_BATCH_SIZE", "10"))
CHUNK_SLEEP_SECONDS = int(os.getenv("CHUNK_SLEEP_SECONDS", "10"))

# --- Инициализация клиентов ---
log_info("Worker Init", "Инициализация клиентов...")

REDIS_SSL_CA = os.getenv("REDIS_SSL_CA_CERTS", "/certs/ca.crt")
try:
    from src.common.storage.redis_factory import open_redis_or_none, redis_connection_kwargs
except ImportError:
    from common.storage.redis_factory import open_redis_or_none, redis_connection_kwargs

def _open_queue_client() -> Redis | None:
    """Открывает очередь от имени индексатора без перехода на учётную запись администратора."""
    if not REDIS_PASSWORD:
        return None
    options = redis_connection_kwargs(
        REDIS_HOST,
        REDIS_PORT,
        REDIS_PASSWORD,
        use_ssl=REDIS_SSL,
        ca_file=REDIS_SSL_CA,
    )
    options["username"] = "vector_app"
    options["socket_timeout"] = _QUEUE_WAIT_SECONDS + _QUEUE_REPLY_MARGIN_SECONDS
    return open_redis_or_none(**options)


redis_client = _open_queue_client()


minio_http_client = None
MINIO_SSL_CA = os.getenv("MINIO_SSL_CA_CERTS", "/certs/ca.crt")
if MINIO_SECURE:
    if not MINIO_SSL_CA or not os.path.isfile(MINIO_SSL_CA):
        raise RuntimeError(f"TLS MinIO включён, но файл CA не найден: {MINIO_SSL_CA}")
    minio_http_client = urllib3.PoolManager(
        ca_certs=MINIO_SSL_CA,
        cert_reqs="CERT_REQUIRED",
    )

minio_client = Minio(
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
try:
    if hasattr(chromadb, "auth") and hasattr(chromadb.auth, "token_authn"):
        auth_provider = "chromadb.auth.token_authn.TokenAuthClientProvider"
    else:
        auth_provider = "chromadb.auth.token.TokenAuthClientProvider"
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
    log_warning("ChromaDB", f"Отложенная инициализация клиента ChromaDB: {e}")

db_pool: SimpleConnectionPool | None = None


def get_db_pool() -> SimpleConnectionPool:
    """Возвращает или лениво инициализирует пул соединений PostgreSQL."""
    global db_pool
    if db_pool is not None:
        return db_pool

    pool_kwargs = {
        "minconn": 1,
        "maxconn": 10,
        "host": DB_HOST,
        "user": POSTGRES_USER,
        "password": POSTGRES_PASSWORD,
        "dbname": POSTGRES_DB,
    }
    try:
        from src.common.storage.asyncpg_ssl import libpq_sslmode
    except ImportError:
        from common.storage.asyncpg_ssl import libpq_sslmode

    ca_cert_path = os.getenv("SSL_CERT_FILE", "/certs/ca.crt")
    resolved_mode = libpq_sslmode(POSTGRES_SSLMODE, ca_cert_path)
    if resolved_mode:
        pool_kwargs["sslmode"] = resolved_mode
        if os.path.exists(ca_cert_path):
            pool_kwargs["sslrootcert"] = ca_cert_path
    db_pool = SimpleConnectionPool(**pool_kwargs)
    return db_pool


def _validate_worker_security() -> None:
    """Отклоняет плейсхолдеры секретов и открытое хранение ChromaDB в строгом режиме."""
    reject_known_placeholder_secrets()
    if strict_security_enabled() and not is_envelope_encryption_enabled():
        raise RuntimeError("CHROMA_ENVELOPE_ENCRYPTION_ENABLED не может быть отключён при STRICT_SECURITY=true.")


def init_resources(max_attempts: int = 30) -> None:
    """Ожидает готовности ChromaDB и инициализирует пул соединений при запуске процесса воркера."""
    _validate_worker_security()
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

    try:
        get_db_pool()
    except Exception as e:
        log_error(
            "Инициализация воркера",
            f"Не удалось инициализировать пул соединений с базой данных: {e}",
        )
        sys.exit(1)


def update_document_status(file_hash: str, agent_name: str, new_status: str, message: str = ""):
    """Обновляет статус документа в Postgres через пул соединений."""
    if not file_hash or not agent_name:
        return
    pool = get_db_pool()
    try:
        conn = pool.getconn()
        cur = conn.cursor()
        cur.execute(
            """
            UPDATE documents
            SET status = %s, message = %s
            WHERE file_hash = %s AND agent_name = %s AND status IN ('processing', 'checking')
            """,
            (new_status, message, file_hash, agent_name),
        )
        conn.commit()
        cur.close()
        pool.putconn(conn)
        log_info(
            "Обновление БД",
            f"Статус документа {file_hash} ({agent_name}) изменен на '{new_status}'",
        )
    except Exception as e:
        log_error("Обновление БД", f"Не удалось обновить статус документа в БД: {e}")
        if "conn" in locals():
            pool.putconn(conn, close=True)


def mark_document_repealed(short_name: str, agent_name: str, message: str = ""):
    """Переводит отмененный документ в статус 'repealed' в таблице documents Postgres."""
    if not short_name or not agent_name:
        return
    pool = get_db_pool()
    try:
        conn = pool.getconn()
        cur = conn.cursor()
        cur.execute(
            """
            UPDATE documents
            SET status = 'repealed', message = %s
            WHERE short_name = %s AND agent_name = %s AND status != 'repealed'
            """,
            (message, short_name, agent_name),
        )
        updated_rows = cur.rowcount
        conn.commit()
        cur.close()
        pool.putconn(conn)
        if updated_rows > 0:
            log_info(
                "Обновление БД",
                f"Документ '{short_name}' ({agent_name}) помечен как 'repealed' (обновлено записей: {updated_rows})",
            )
    except Exception as e:
        log_error(
            "Обновление БД",
            f"Ошибка обновления статуса 'repealed' для {short_name}: {e}",
        )
        if "conn" in locals():
            pool.putconn(conn, close=True)


def _record_progress() -> None:
    """Обновляет время ответа Redis или обработки пакета в tmpfs контейнера."""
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


def extract_metadata_from_markdown(markdown_text: str) -> dict:
    """
    Безопасно извлекает метаданные из YAML frontmatter в начале Markdown файла
    с использованием yaml.safe_load.
    """
    if not markdown_text:
        return {}

    text = markdown_text.lstrip("\ufeff")
    # Ищет блок между первым и закрывающим разделителем ---.
    match = re.match(r"^---\s*\r?\n(.*?)\r?\n---\s*(?:\r?\n|$)", text, flags=re.DOTALL)
    if not match:
        return {}

    frontmatter_raw = match.group(1)
    try:
        data = yaml.safe_load(frontmatter_raw)
        if isinstance(data, dict):
            return data
        return {}
    except Exception as e:
        log_error("YAML", f"Ошибка безопасного парсинга frontmatter: {e}")
        return {}


def sanitize_chroma_metadata(metadata: dict) -> dict:
    """
    Санитизирует словарь метаданных для ChromaDB.
    ChromaDB поддерживает только базовые скалярные типы: str, int, float, bool.
    Значения None удаляются, сложные структуры (list, dict) сериализуются в JSON-строки,
    даты конвертируются в ISO-строки.
    """
    if not isinstance(metadata, dict):
        return {}

    sanitized = {}
    for k, v in metadata.items():
        if v is None:
            continue
        key_str = str(k)
        if isinstance(v, bool) or isinstance(v, (int, float, str)):
            sanitized[key_str] = v
        elif isinstance(v, (datetime.date, datetime.datetime)):
            sanitized[key_str] = v.isoformat()
        elif isinstance(v, (list, tuple, dict)):
            sanitized[key_str] = json.dumps(v, ensure_ascii=False)
        else:
            sanitized[key_str] = str(v)

    return sanitized


def process_task(task: dict):
    """
    Обрабатывает задачу векторизации или удаления документа из очереди.
    Загружает файл из MinIO, генерирует эмбеддинги, обновляет ChromaDB и статус в PostgreSQL.
    """
    agent = task.get("agent")
    action = task.get("action")
    file_path = task.get("file_path")
    bucket = task.get("bucket")
    file_hash = task.get("file_hash")
    task_success = False

    log_info(
        "Обработка задачи",
        f"Новая задача: [{action}] Агент: {agent}, Файл: {file_path}",
    )

    try:
        # 1. Скачивает файл из MinIO
        markdown_text = None
        try:
            get_kwargs = {"bucket_name": bucket, "object_name": file_path}
            if (os.getenv("MINIO_SSE_TYPE") or "").lower().strip() == "ssec":
                ssec_obj = get_minio_ssec()
                if ssec_obj is not None:
                    get_kwargs["ssec"] = ssec_obj
            response = minio_client.get_object(**get_kwargs)
            markdown_text = response.read().decode("utf-8")
        except Exception as e:
            log_error("MinIO", f"Ошибка скачивания файла {file_path} из MinIO: {e}")
            if task.get("content"):
                markdown_text = task.get("content")
                log_info("Fallback", f"Использован резервный content из задачи для файла {file_path}")
            else:
                update_document_status(file_hash, agent, "error", f"MinIO error: {e}")
                return
        finally:
            if "response" in locals() and response is not None:
                try:
                    response.close()
                except Exception:
                    pass

        if not markdown_text:
            err_msg = f"Содержимое файла {file_path} пустое или не было прочитано."
            log_error("Целостность данных", err_msg)
            update_document_status(file_hash, agent, "error", err_msg)
            return

        # 1.1. Проверка криптографической целостности SHA-256 (Zero-Trust verification)
        if file_hash:
            computed_sha256 = hashlib.sha256(markdown_text.encode("utf-8")).hexdigest()
            if len(file_hash) == 64 and all(c in "0123456789abcdefABCDEF" for c in file_hash):
                if computed_sha256.lower() != file_hash.lower():
                    err_msg = (
                        f"Нарушение целостности файла {file_path}: ожидаемый SHA-256={file_hash}, "
                        f"фактический SHA-256={computed_sha256}. Задача отклонена."
                    )
                    log_error("Целостность данных", err_msg)
                    update_document_status(file_hash, agent, "error", err_msg)
                    return
            elif len(file_hash) == 32 and all(c in "0123456789abcdefABCDEF" for c in file_hash):
                computed_md5 = hashlib.md5(markdown_text.encode("utf-8")).hexdigest()
                if computed_md5.lower() != file_hash.lower() and computed_sha256.lower() != file_hash.lower():
                    err_msg = (
                        f"Нарушение целостности файла {file_path}: ожидаемый MD5={file_hash}, "
                        f"фактический MD5={computed_md5}. Задача отклонена."
                    )
                    log_error("Целостность данных", err_msg)
                    update_document_status(file_hash, agent, "error", err_msg)
                    return

        # Получает/создаёт коллекцию для конкретного агента
        collection_name = f"knowledge-{agent}"
        client = get_chroma_client()
        collection = client.get_or_create_collection(name=collection_name)

        if action == "delete":
            # Для action=delete ожидает файл, где каждая строка - это short_name документа для удаления
            lines = markdown_text.split("\n")
            deleted_count = 0
            for line in lines:
                target_short_name = line.strip()
                if target_short_name:
                    try:
                        collection.delete(where={"short_name": target_short_name})
                        log_info(
                            "ChromaDB",
                            f"Удалены вектора с short_name='{target_short_name}' из коллекции {collection_name}",
                        )
                        deleted_count += 1
                        mark_document_repealed(
                            short_name=target_short_name,
                            agent_name=agent,
                            message=f"Документ отменен и удален из векторного индекса ({collection_name})",
                        )
                    except Exception as e:
                        log_warning(
                            "ChromaDB",
                            f"Предупреждение при удалении '{target_short_name}': {e}",
                        )

            log_success(
                "Обработка задачи",
                f"Задача delete выполнена. Обработано имен для удаления: {deleted_count}",
            )
            update_document_status(
                file_hash,
                agent,
                "completed",
                f"Успешно удалено {deleted_count} документов",
            )
            task_success = True

        elif action == "upsert":
            if __package__:
                from ..core.categories import validate_public
                from ..core.structure import markdown
            else:
                from core.categories import validate_public
                from core.structure import markdown

            try:
                validate_public(markdown_text)
            except ValueError:
                update_document_status(file_hash, agent, "error", "Материал не допускается в общий корпус")
                return

            # 2. Парсинг и санитизация метаданных для ChromaDB
            raw_metadata = extract_metadata_from_markdown(markdown_text)
            if task.get("metadata") and isinstance(task.get("metadata"), dict):
                for k, v in task["metadata"].items():
                    if k not in raw_metadata or not raw_metadata[k]:
                        raw_metadata[k] = v

            short_name = raw_metadata.get("short_name") or task.get("short_name")

            if not short_name:
                log_error(
                    "Метаданные",
                    "Не удалось найти 'short_name' в метаданных (YAML frontmatter) документа.",
                )
                update_document_status(file_hash, agent, "error", "Отсутствует short_name в метаданных")
                return

            short_name = str(short_name).strip()
            log_info("Метаданные", f"Документ распознан. short_name: '{short_name}'")
            metadata = sanitize_chroma_metadata(raw_metadata)
            metadata["short_name"] = short_name
            if "system_name" not in metadata and task.get("system_name"):
                metadata["system_name"] = str(task["system_name"])

            # 3. Нарезка на чанки
            clean_text = markdown_text
            if clean_text.startswith("---"):
                parts = clean_text.split("---", 2)
                if len(parts) >= 3:
                    clean_text = parts[2].strip()

            chunks = markdown(clean_text)
            log_info("Разбивка текста", f"Текст разбит на {len(chunks)} чанков.")
            if not chunks or len(chunks) == 0:
                log_warning(
                    "Векторизация",
                    f"Документ '{short_name}' не содержит текстовых чанков для векторизации.",
                )
                update_document_status(
                    file_hash,
                    agent,
                    "completed",
                    "Документ не содержит текстовых данных",
                )
                return

            # 4. Очистка старых векторов перед записью новых
            try:
                collection.delete(where={"short_name": short_name})
                log_info(
                    "ChromaDB",
                    f"Удалены старые записи с short_name='{short_name}' из коллекции {collection_name} перед upsert",
                )
            except Exception as e:
                log_warning("ChromaDB", f"Предупреждение при удалении старых векторов: {e}")

            # 5. Батчинг и векторизация с откатом при ошибках
            try:
                for i in range(0, len(chunks), CHUNK_BATCH_SIZE):
                    batch_chunks = chunks[i : i + CHUNK_BATCH_SIZE]
                    log_info(
                        "Батчинг",
                        f"Обработка батча {i // CHUNK_BATCH_SIZE + 1} (чанки {i + 1} - {i + len(batch_chunks)})...",
                    )

                    embeddings = get_embeddings_google(batch_chunks)
                    _record_progress()
                    ids = [f"{short_name}_chunk_{i + j}" for j in range(len(batch_chunks))]
                    metadatas = [metadata.copy() for _ in batch_chunks]

                    if is_envelope_encryption_enabled():
                        docs_to_store, metadatas_to_store = encrypt_batch(batch_chunks, metadatas)
                    else:
                        if strict_security_enabled():
                            raise RuntimeError(
                                "Конвертное шифрование ChromaDB обязательно при STRICT_SECURITY=true."
                            )
                        docs_to_store, metadatas_to_store = batch_chunks, metadatas

                    collection.add(
                        ids=ids,
                        embeddings=embeddings,
                        metadatas=metadatas_to_store,
                        documents=docs_to_store,
                    )

                    if i + CHUNK_BATCH_SIZE < len(chunks):
                        log_info(
                            "Лимит запросов",
                            f"Ожидание {CHUNK_SLEEP_SECONDS} сек. для сброса лимитов Google...",
                        )
                        time.sleep(CHUNK_SLEEP_SECONDS)
            except Exception as e:
                safe_error = sanitize_llm_error_text(e)
                log_error("Векторизация", f"Ошибка векторизации для '{short_name}': {safe_error}")
                # Транзакционный откат: удаляет все добавленные частичные вектора данного документа
                try:
                    collection.delete(where={"short_name": short_name})
                    log_warning(
                        "Откат ChromaDB",
                        f"Откат: удалены частичные вектора для short_name='{short_name}'",
                    )
                except Exception as rollback_err:
                    log_error("Откат ChromaDB", f"Ошибка при откате векторов: {sanitize_llm_error_text(rollback_err)}")
                update_document_status(file_hash, agent, "error", f"Vectorization error: {safe_error}")
                return

            log_success(
                "ChromaDB",
                f"Успешно записано {len(chunks)} векторов для '{short_name}' в {collection_name}",
            )
            update_document_status(file_hash, agent, "completed", "Успешно обработано воркером")
            task_success = True
        else:
            log_error("Обработка задачи", f"Неизвестное действие: '{action}'")
            update_document_status(file_hash, agent, "error", f"Unknown action: {action}")

        # Удаление файла из MinIO выполняется ТОЛЬКО после успешной векторизации и фиксации статуса
        if task_success and bucket and file_path:
            try:
                minio_client.remove_object(bucket, file_path)
                log_info(
                    "MinIO",
                    f"Оригинальный файл {file_path} удален из MinIO после успешной обработки.",
                )
            except Exception as e:
                log_warning("MinIO", f"Предупреждение при удалении из MinIO {file_path}: {e}")
    finally:
        # Если задача завершилась с ошибкой, файл сохраняется в MinIO
        # для возможности восстановления и повторной обработки
        if not task_success and file_path:
            log_warning(
                "MinIO",
                f"Исходный файл {file_path} сохранен в MinIO для возможности повторной обработки.",
            )


def recover_abandoned_tasks():
    """
    При старте воркера возвращает задачи, оставшиеся в очереди обработки
    после неожиданного перезапуска или сбоя воркера, обратно в основную очередь.
    """
    recovered = 0
    try:
        while True:
            # Атомарно перемещает хвост очереди обработки в голову основной очереди
            task_data = redis_client.rpoplpush(PROCESSING_QUEUE_NAME, QUEUE_NAME)
            if not task_data:
                break
            recovered += 1
        if recovered > 0:
            log_warning(
                "Восстановление",
                f"Восстановлено {recovered} незавершенных задач из {PROCESSING_QUEUE_NAME} обратно в {QUEUE_NAME}",
            )
    except Exception as e:
        log_error("Восстановление", f"Ошибка при восстановлении незавершенных задач: {e}")


def fetch_task_reliable() -> str | None:
    """Атомарно перемещает задачу в очередь обработки или возвращает None после ожидания."""
    try:
        return redis_client.blmove(
            QUEUE_NAME,
            PROCESSING_QUEUE_NAME,
            timeout=_QUEUE_WAIT_SECONDS,
            src="RIGHT",
            dest="LEFT",
        )
    except ResponseError as error:
        if not str(error).lower().startswith("unknown command 'blmove'"):
            raise
    # Старый Redis явно отклонил BLMOVE, поэтому резервная команда не дублирует перемещение.
    return redis_client.brpoplpush(QUEUE_NAME, PROCESSING_QUEUE_NAME, timeout=_QUEUE_WAIT_SECONDS)


def _next_task(pending: str | None, owner) -> str | None:
    """Завершает индексацию v2 прежде, чем запросить место для очереди первого поколения."""
    if __package__ == "src.admin.server.vectors":
        from ..core.document_slots import claim, finish, legacy_slot, supervise
        from ..core.worker_store import connect, open_store
        from .reindex import reindex
    else:
        from core.document_slots import claim, finish, legacy_slot, supervise
        from core.worker_store import connect, open_store
        from reindex import reindex

    with closing(connect()) as session:
        job = claim(session)
        if job:
            try:
                with supervise(session, job, _record_progress), closing(connect()) as db:
                    store = open_store(db, minio_client)
                    with db, db.cursor() as cur:
                        cur.execute(
                            """SELECT 1 FROM document_registry.publications p
                               JOIN document_registry.index_generations g USING (generation_id, revision_id)
                               WHERE p.revision_id=%s AND g.result_id=%s""",
                            (job.revision, job.result),
                        )
                        published = cur.fetchone()
                    if not published:
                        reindex(get_chroma_client(), store, job.revision, get_embeddings_google)
            except Exception as error:
                log_error("Индексация редакции", type(error).__name__)
                finish(session, job, "retry")
            else:
                finish(session, job, "completed")
            return pending
        if owner is None:
            time.sleep(1)
            return None
        if pending is not None:
            with legacy_slot(session) as acquired:
                if acquired:
                    with supervise(owner, None, _record_progress):
                        _process_message(pending)
                    return None
            time.sleep(1)
            return pending
    return fetch_task_reliable()


def main() -> None:
    """Запускает обработку документов только при успешной аутентификации индексатора в Redis."""
    if redis_client is None:
        raise RuntimeError("Нет доступа к очереди Redis от имени vector_app.")
    init_resources()
    log_success("Запуск воркера", f"Воркер запущен и слушает Redis ({QUEUE_NAME})...")
    if __package__ == "src.admin.server.vectors":
        from ..core.worker_store import connect
    else:
        from core.worker_store import connect

    with closing(connect()) as owner:
        active = False
        pending = None
        while True:
            with owner, owner.cursor() as cur:
                if active:
                    cur.execute("SELECT 1")
                else:
                    cur.execute("SELECT pg_try_advisory_lock(127040764,1)")
                    if cur.fetchone()[0]:
                        recover_abandoned_tasks()
                        active = True
            try:
                pending = _next_task(pending,owner if active else None)
                _record_progress()
            except Exception as e:
                log_error("Ошибка воркера", f"Ошибка в главном цикле воркера: {sanitize_llm_error_text(e)}")
                time.sleep(5)


def _process_message(message_json: str) -> None:
    """Подтверждает исходное сообщение после завершения обработки."""
    try:
        task = json.loads(message_json)
        process_task(task)
    except json.JSONDecodeError as e:
        log_error("Ошибка воркера", f"Некорректный JSON задачи: {e}")
    except Exception as e:
        safe_error = sanitize_llm_error_text(e)
        log_error(
            "Ошибка воркера",
            f"Необработанная ошибка при выполнении задачи: {safe_error}",
        )
        if "task" in locals() and isinstance(task, dict):
            update_document_status(
                task.get("file_hash"),
                task.get("agent"),
                "error",
                f"Unhandled worker error: {safe_error}",
            )
    finally:
        # Удаляет задачу из очереди только после завершения process_task.
        try:
            redis_client.lrem(PROCESSING_QUEUE_NAME, 1, message_json)
        except Exception as e:
            log_error(
                "Redis",
                f"Не удалось удалить задачу из {PROCESSING_QUEUE_NAME}: {e}",
            )


if __name__ == "__main__":
    main()
