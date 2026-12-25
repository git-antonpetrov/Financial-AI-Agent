"""Общий допуск к обработке и индексации на отдельных сеансах PostgreSQL."""

from contextlib import contextmanager
from dataclasses import dataclass
import os
from threading import Thread, Event
from time import monotonic
from uuid import uuid4

from psycopg2.extensions import connection

# Два int4 отличают блокировки мест от bigint-блокировок редакций.
_NAMESPACE = 127040763


@dataclass(frozen=True)
class Job:
    upload: str
    revision: str
    result: str | None
    token: str
    generation: str


@contextmanager
def supervise(db: connection, job: Job, progress=None):
    """Останавливает однозадачный контейнер при отмене, потере сеанса или превышении времени."""
    stop = Event()
    deadline = monotonic() + int(os.getenv("DOCUMENT_TIMEOUT_SECONDS", "1800"))

    def watch():
        try:
            while not stop.wait(3):
                if monotonic() >= deadline:
                    break
                with db, db.cursor() as cur:
                    cur.execute(
                        """UPDATE document_registry.uploads SET lease_until=now()+interval '30 seconds'
                                WHERE upload_id=%s AND status='running' AND lease_token=%s""",
                        (job.upload, job.token),
                    )
                    if cur.rowcount != 1:
                        break
                if progress:
                    progress()
            else:
                return
        except Exception:
            pass
        # Сеанс удерживает место вплоть до выхода процесса. Docker завершит дочерние процессы.
        os._exit(75)

    thread = Thread(target=watch, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join()


def _admit(cur) -> int | None:
    """Считает также места старого индексатора и места выше уменьшенного лимита."""
    cur.execute("SELECT file_limit FROM document_registry.worker_settings")
    limit = cur.fetchone()[0]
    cur.execute(
        """SELECT slot FROM document_registry.uploads WHERE status='running' AND slot IS NOT NULL
           UNION SELECT objid::int FROM pg_locks WHERE locktype='advisory' AND granted
           AND classid=%s AND objid<>0 AND objsubid=2
           AND database=(SELECT oid FROM pg_database WHERE datname=current_database())""",
        (_NAMESPACE,),
    )
    used = {row[0] for row in cur}
    if len(used) >= limit:
        return None
    return next(i for i in range(1, limit + 1) if i not in used)


def _take(cur, slot: int) -> bool:
    cur.execute("SELECT pg_try_advisory_lock(%s,%s)", (_NAMESPACE, slot))
    return cur.fetchone()[0]


def candidate(db: connection) -> str | None:
    """Возвращает подсказку для очереди Redis, включая прерванное задание."""
    with db, db.cursor() as cur:
        cur.execute(
            """SELECT upload_id FROM document_registry.uploads WHERE index_result IS NULL
               AND (status='queued' OR (status='running' AND lease_until<=now()))
               AND (retry_at IS NULL OR retry_at<=now())
               ORDER BY slot NULLS LAST,queued_at,upload_id LIMIT 1"""
        )
        row = cur.fetchone()
        return str(row[0]) if row else None


def claim(db: connection, upload: str | None = None) -> Job | None:
    """Без ID берёт готовую индексацию. Сеанс остаётся открыт до конца работы."""
    indexing = upload is None
    maximum = int(os.getenv("DOCUMENT_MAX_ATTEMPTS", "3"))
    with db, db.cursor() as cur:
        cur.execute("SELECT pg_advisory_xact_lock(%s,0)", (_NAMESPACE,))
        cur.execute(
            """SELECT upload_id,revision_id,COALESCE(index_result,result_id,pending_result),queued_at,slot,attempts
               FROM document_registry.uploads WHERE (retry_at IS NULL OR retry_at<=now()) AND
               ((%s AND index_result IS NOT NULL AND status='running' AND lease_until<=now())
                OR (upload_id=%s AND index_result IS NULL
                    AND (status='queued' OR (status='running' AND lease_until<=now()))))
               ORDER BY queued_at,upload_id LIMIT 1 FOR UPDATE SKIP LOCKED""",
            (indexing, upload),
        )
        row = cur.fetchone()
        if not row:
            return None
        identifier, revision, result, queued, slot, attempts = row
        slot = slot or _admit(cur)
        if not slot or not _take(cur, slot):
            return None
        if attempts >= maximum:
            status = "failed"
            if indexing:
                cur.execute(
                    """SELECT 1 FROM document_registry.publications p
                               JOIN document_registry.index_generations g USING (generation_id, revision_id)
                               WHERE p.revision_id=%s AND g.result_id=%s""",
                    (revision, result),
                )
                if cur.fetchone():
                    status = "completed"
            else:
                cur.execute(
                    "UPDATE document_registry.upload_chunks SET encrypted_data=NULL WHERE upload_id=%s", (identifier,)
                )
            cur.execute(
                """UPDATE document_registry.uploads SET status=%s,slot=NULL,lease_token=NULL,
                        lease_until=NULL WHERE upload_id=%s""",
                (status, identifier),
            )
            return None
        token = str(uuid4())
        cur.execute(
            """UPDATE document_registry.uploads SET status='running',slot=%s,lease_token=%s,
               attempts=attempts+1,lease_until=now()+interval '30 seconds'
               WHERE upload_id=%s""",
            (slot, token, identifier),
        )
        return Job(str(identifier), str(revision), str(result) if result else None, token, str(queued.timestamp()))


def finish(db: connection, job: Job, outcome: str, result: str | None = None) -> None:
    """Меняет этап без освобождения места. Повтор после ошибки ограничен счётчиком."""
    with db, db.cursor() as cur:
        if outcome == "index" and result:
            cur.execute(
                """UPDATE document_registry.uploads SET index_result=%s,attempts=0,retry_at=NULL,
                   lease_until=now() WHERE upload_id=%s AND lease_token=%s AND status='running'""",
                (result, job.upload, job.token),
            )
        elif outcome == "completed":
            cur.execute(
                """UPDATE document_registry.uploads SET status='completed',slot=NULL,lease_until=NULL,
                   lease_token=NULL,retry_at=NULL WHERE upload_id=%s AND lease_token=%s AND status='running'""",
                (job.upload, job.token),
            )
        elif outcome == "needs_review":
            cur.execute(
                """UPDATE document_registry.uploads
                   SET status='needs_review', result_id=COALESCE(%s, result_id),
                       pending_result=NULL, index_result=NULL, slot=NULL,
                       lease_until=NULL, lease_token=NULL, retry_at=NULL, progress=NULL
                   WHERE upload_id=%s AND lease_token=%s AND status='running'""",
                (result, job.upload, job.token),
            )
        elif outcome == "wait":
            cur.execute(
                """UPDATE document_registry.uploads SET attempts=attempts-1,status='queued',slot=NULL,
                   retry_at=now()+interval '15 seconds',lease_until=NULL,lease_token=NULL
                   WHERE upload_id=%s AND lease_token=%s AND status='running' AND index_result IS NULL""",
                (job.upload, job.token),
            )
        elif outcome == "retry":
            cur.execute(
                """UPDATE document_registry.uploads SET
                   status=CASE WHEN index_result IS NULL THEN 'queued' ELSE status END,
                   slot=CASE WHEN index_result IS NULL THEN NULL ELSE slot END,
                   lease_token=CASE WHEN index_result IS NULL THEN NULL ELSE lease_token END,
                   lease_until=CASE WHEN index_result IS NULL THEN NULL ELSE now() END,
                   retry_at=now()+interval '15 seconds'
                   WHERE upload_id=%s AND lease_token=%s AND status='running'""",
                (job.upload, job.token),
            )
        else:
            raise ValueError("Неизвестный исход обработки")
        if cur.rowcount != 1:
            raise RuntimeError("Задание отменено или передано")
