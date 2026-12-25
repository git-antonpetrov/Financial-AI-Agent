"""Исполняет задания реестра без доступа к API моделей и к Chroma."""

from contextlib import closing
import logging
import os
from pathlib import Path
import shutil
import time
from uuid import UUID

from minio import Minio
import psutil
from redis import Redis
import urllib3

from src.common.security.production_secrets import reject_known_placeholder_secrets
from src.common.storage.redis_factory import redis_connection_kwargs

from src.admin.document_processing.correction.models import QWEN_MODELS, ModelSpec, identify
from src.admin.servers.rag.workers.documents.processor import ResourcesUnavailable, process
from src.admin.servers.rag.workers.shared.document_slots import candidate, claim, finish, supervise
from src.admin.servers.rag.workers.shared.worker_store import connect, open_store
from src.admin.servers.shared.documents.minio_client import create_minio_client

_QUEUE = "document_jobs"
_LOG = logging.getLogger(__name__)
_GIB = 1 << 30
_FALLBACK_MODEL = "qwen3-vl-4b"
_IDENTIFIED: ModelSpec | None = None


def _headroom(group: Path, memory: int) -> int:
    """Учитывает вытесняемые страницы файлов без повторного учёта общей памяти tmpfs."""
    if not (group / "memory.max").exists():
        return memory
    maximum = (group / "memory.max").read_text().strip()
    if maximum == "max":
        return memory
    current = int((group / "memory.current").read_text())
    stats = dict(line.split() for line in (group / "memory.stat").read_text().splitlines())
    cache = max(0, int(stats["file"]) - int(stats["shmem"]))
    reclaimable = min(cache, int(stats["inactive_file"]), current)
    return min(memory, int(maximum) - current + reclaimable)


def _installed_model() -> ModelSpec:
    """Возвращает установленную модель Qwen или запасной пакет 4B.

    Успешный ``identify`` кэшируется на время жизни процесса: каталог коррекции
    смонтирован только для чтения, а сверка SHA-256 всех весов слишком дорога
    для каждого цикла очереди. Ошибка определения модели не прерывает проверку
    ресурсов и не кэшируется.
    """
    global _IDENTIFIED
    if _IDENTIFIED is not None:
        return _IDENTIFIED
    directory = Path(os.getenv("DOCUMENT_CORRECTION_DIR", "/models/correction"))
    try:
        spec = identify(directory)
    except (OSError, ValueError):
        return QWEN_MODELS[_FALLBACK_MODEL]
    _IDENTIFIED = spec
    return spec


def _required_memory() -> int:
    """Возвращает порог ОЗУ: размер пакета Qwen с проектором и запас 0,5 ГиБ."""
    return _installed_model().package_size + _GIB // 2


def available(work: Path) -> bool:
    """Проверяет запас ОЗУ установленной модели, cgroup v2 и свободное место.

    Порог совпадает с ноутбучным: размер пакета установленной Qwen плюс 0,5 ГиБ.
    Без модели или при ошибке ``identify`` используется пакет ``qwen3-vl-4b``.
    """
    memory = _headroom(Path("/sys/fs/cgroup"), psutil.virtual_memory().available)
    return memory >= _required_memory() and shutil.disk_usage(work).free >= int(
        os.getenv("DOCUMENT_MIN_FREE_BYTES", str(128 << 20))
    )


def run_once(queue: Redis, client: Minio, root: Path) -> bool:
    """БД восстанавливает потерянные сообщения, Redis передаёт только идентификаторы."""
    if not available(root):
        return False
    with closing(connect()) as db:
        if not queue.llen(_QUEUE):
            upload = candidate(db)
            if upload:
                queue.lpush(_QUEUE, upload)
        hint = queue.rpop(_QUEUE)
        if not hint:
            return False
        job = claim(db, str(UUID(hint)))
        if not job:
            return False
        work = root / job.upload
        try:
            work.mkdir(mode=0o700, exist_ok=True)
            with supervise(db, job), closing(connect()) as storage:
                def progress(stage: str) -> None:
                    """Фиксирует этап только для действующей аренды."""
                    with storage, storage.cursor() as cur:
                        cur.execute(
                            "UPDATE document_registry.uploads SET progress=%s WHERE upload_id=%s AND lease_token=%s",
                            (stage, job.upload, job.token),
                        )
                        if cur.rowcount != 1:
                            raise RuntimeError("Задание передано")

                result = process(
                    open_store(storage, client), job.revision, job.result, work,
                    job_id=job.generation, progress=progress,
                )
        except (ResourcesUnavailable, MemoryError):
            finish(db, job, "wait")
            return False
        except Exception as exc:
            _LOG.warning("Сбой обработки документа (%s)", type(exc).__name__)
            finish(db, job, "retry")
        else:
            finish(db, job, "index", result)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        return True


def main() -> None:
    """Запускает последовательный обработчик с общим ограничением числа процессов."""
    reject_known_placeholder_secrets()
    ca = os.getenv("SSL_CERT_FILE", "/certs/ca.crt")
    queue = Redis(
        username="document_app",
        **redis_connection_kwargs(
            os.getenv("REDIS_HOST", "redis"),
            int(os.getenv("REDIS_PORT", "6379")),
            os.environ["REDIS_PASSWORD"],
            use_ssl=True,
            ca_file=os.getenv("REDIS_SSL_CA_CERTS", ca),
        ),
    )
    client = create_minio_client(
        endpoint=os.getenv("MINIO_URL") or os.environ["MINIO_ENDPOINT"],
        access_key=os.environ["MINIO_ACCESS_KEY"],
        secret_key=os.environ["MINIO_SECRET_KEY"],
        secure=True,
        ca_certs=ca,
        timeout=urllib3.Timeout(connect=5, read=60),
    )
    root = Path(os.getenv("DOCUMENT_WORK_DIR", "/tmp")) / "registry"
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    while True:
        try:
            if run_once(queue, client, root):
                continue
        except Exception as exc:
            _LOG.warning("Очередь документов недоступна (%s)", type(exc).__name__)
        time.sleep(3)


if __name__ == "__main__":
    main()
