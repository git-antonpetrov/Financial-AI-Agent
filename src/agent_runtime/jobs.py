"""Хранит диалоги и ограниченную очередь запросов одного экземпляра внутреннего API."""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
import hmac
import json
import os
from pathlib import Path
import stat
from threading import Condition, Event, Thread
import time
from typing import Any, Iterator
from uuid import uuid4

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.common.wire.rag import SUBGRAPHS

from . import jobs_worker
from .privacy import sanitize_log_text
from .shared import postgres


class JobError(Exception):
    """Содержит безопасный для API код отказа и статус HTTP."""

    def __init__(self, status_code: int, code: str) -> None:
        """Сохраняет код без входных данных и внутреннего текста ошибки."""
        super().__init__(code)
        self.status_code = status_code
        self.code = code


def _load_key(path: Path, *, first_start: bool) -> bytes:
    """Создаёт ключ только при первом запуске, отклоняет подмену обычного файла ссылкой."""
    if first_start and not path.exists():
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0), 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(os.urandom(32))
            stream.flush()
            os.fsync(stream.fileno())
    if not stat.S_ISREG(path.lstat().st_mode):
        raise ValueError("Некорректный файл ключа очереди.")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    with os.fdopen(os.open(path, flags), "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size != 32:
            raise ValueError("Некорректный файл ключа очереди.")
        if os.name == "posix" and (info.st_mode & 0o077 or info.st_uid != os.geteuid()):
            raise PermissionError("Ключ очереди должен быть доступен только владельцу процесса.")
        key = stream.read(33)
        if len(key) != 32:
            raise ValueError("Изменился размер ключа очереди.")
        return key


def _json(value: Any) -> bytes:
    """Кодирует входные параметры однозначно для сравнения повторов и шифрования."""
    return json.dumps(value, ensure_ascii=False, sort_keys=True, allow_nan=False).encode()


@dataclass
class _Totals:
    """Накапливает число и длительность завершённых заданий текущего процесса."""

    processed: int = 0
    errors: int = 0
    seconds: float = 0

    def record(self, status: str, duration: float) -> None:
        """Учитывает результат после фиксации в очереди."""
        self.processed += 1
        self.errors += int(status != "succeeded")
        self.seconds += duration

    def snapshot(self) -> dict[str, int | float | None]:
        """Оставляет среднее время неизвестным до первого результата."""
        return dict(processed=self.processed, errors=self.errors,
                    average_ms=round(self.seconds * 1000 / self.processed, 2) if self.processed else None)


class Jobs:
    """Сериализует доступ к очереди, сохраняя параллелизм между диалогами."""

    def __init__(
        self,
        path: str,
        execute: jobs_worker.Execute,
        *,
        key_path: str | Path | None = None,
        workers: int = 2,
        capacity: int = 64,
        timeout: float = 300,
        enabled: bool = True,
        process: jobs_worker.GramineWorker | None = None,
    ) -> None:
        """Задаёт базовый путь ключей, обработчик, лимиты активных задач и таймаут в секундах."""
        target = Path(path)
        if not path or path == ":memory:" or workers < 1 or capacity < 1 or not 0 < timeout < float("inf"):
            raise ValueError("Очередь требует идентификатор состояния и положительные лимиты.")
        self._path = target
        self._key_path = Path(key_path) if key_path is not None else Path(f"{target}.jobs.key")
        self._execute = execute
        if process is not None and workers != 1:
            raise ValueError("Обработчик Gramine требует единственного владельца канала.")
        self._process = process
        self._timeout = timeout
        self._capacity = capacity
        self._condition = Condition()
        self._started_at = datetime.now(UTC).isoformat()
        self._total = _Totals()
        self._routes = {name: _Totals() for name in SUBGRAPHS}
        self._stop = Event()
        self._failed = Event()
        self._threads = [Thread(target=self._worker, name=f"jobs-{i}") for i in range(workers)] if enabled else []
        self._started = False

    def start(self) -> None:
        """Захватывает блокировку экземпляра, восстанавливает очередь и запускает обработчики.

        Вызывает:
            postgres.PostgresError: Состояние недоступно или другой процесс уже обслуживает очередь.
            OSError, ValueError: Не удалось загрузить или проверить ключ.
        """
        with self._condition:
            if self._started or self._stop.is_set():
                raise RuntimeError("Экземпляр очереди допускает только один запуск.")
            self._db = postgres.open_postgres(self._path)
            try:
                lease = self._db.execute(
                    "SELECT pg_try_advisory_lock(hashtextextended(current_schema() || ':jobs', 0))"
                ).fetchone()
                if not lease[0]:
                    raise postgres.OperationalError("Очередь уже запущена.")
                with self._db:
                    self._setup()
                self._started = True
                for thread in self._threads:
                    thread.start()
            except BaseException:
                self._stop.set()
                self._started = False
                self._db.close()
                raise

    def _setup(self) -> None:
        """Восстанавливает только не начатые задачи, требуя сверки после обрыва в ходе исполнения."""
        saved = self._db.execute("SELECT verifier FROM job_keys WHERE id=1").fetchone()
        key = _load_key(self._key_path, first_start=saved is None)
        self._cipher = AESGCM(hmac.digest(key, b"jobs-encryption-v1", "sha256"))
        self._mac = hmac.digest(key, b"jobs-index-v1", "sha256")
        verifier = self._digest("verify")
        if saved is None:
            self._db.execute("INSERT INTO job_keys (id, verifier) VALUES (1, %s)", (verifier,))
        elif not hmac.compare_digest(verifier, saved[0]):
            raise ValueError("Ключ очереди не соответствует базе.")
        self._db.execute(
            "UPDATE job_tasks SET status='interrupted', error='reconciliation_required' WHERE status='running'"
        )

    def close(self) -> None:
        """Прекращает приём запросов, прерывает процессы и оставляет очередь до следующего старта."""
        with self._condition:
            self._stop.set()
            self._condition.notify_all()
        for thread in self._threads:
            if thread.ident is not None:
                thread.join()
        with self._condition:
            if self._started:
                self._started = False
                self._db.close()

    @property
    def failed(self) -> bool:
        """Сообщает серверу об аварийном завершении обработчика без блокировки HTTP-цикла."""
        return self._failed.is_set()

    def _fail(self) -> None:
        """Прерывает исполнение и будит ожидающие потоки после утраты сессии или сбоя записи."""
        with self._condition:
            self._failed.set()
            self._stop.set()
            self._condition.notify_all()

    def _process_ready(self) -> bool:
        """Переводит очередь в аварийный режим под блокировкой при потере дочернего PAL."""
        if self._process is not None and not self._process.alive():
            self._fail()
            return False
        return True

    def metrics(self) -> dict[str, Any]:
        """Считает активными диалоги с ожидающими или выполняемыми заданиями."""
        with self._condition:
            healthy = self.healthy()
            row = self._db.execute(
                """SELECT count(distinct thread_id), count(*) FILTER (WHERE status='running'),
                          count(*) FILTER (WHERE status='queued')
                   FROM job_tasks WHERE status IN ('queued', 'running')"""
            ).fetchone()
            return dict(
                started_at=self._started_at, healthy=healthy, authorized_api=bool(self._threads),
                active_dialogs=row[0], running=row[1], queued=row[2], **self._total.snapshot(),
                subgraphs=[dict(name=name, **counts.snapshot()) for name, counts in self._routes.items()],
            )

    def healthy(self) -> bool:
        """Проверяет обработчики и доступность таблиц сервиса."""
        with self._condition:
            if not self._started or self._stop.is_set():
                return False
            if not self._process_ready():
                return False
            if not all(t.is_alive() for t in self._threads):
                self._fail()
                return False
            try:
                self._db.execute("SELECT task_id FROM job_tasks LIMIT 1").fetchone()
                return True
            except postgres.PostgresError:
                self._fail()
                return False

    @contextmanager
    def _access(self) -> Iterator[postgres.Connection]:
        """Сериализует операции одного соединения и скрывает детали внутренних сбоев."""
        with self._condition:
            if not self._started or self._stop.is_set() or not self._threads or not self._process_ready():
                raise JobError(503, "unavailable")
            try:
                if self._db.in_transaction:
                    yield self._db
                else:
                    with self._db:
                        yield self._db
            except postgres.PostgresError as exc:
                self._fail()
                raise JobError(503, "unavailable") from exc
            except InvalidTag as exc:
                raise JobError(503, "unavailable") from exc

    def _digest(self, *values: Any) -> bytes:
        """Индексирует данные без сохранения идентификатора клиента или исходного сообщения."""
        return hmac.digest(self._mac, _json(values), "sha256")

    def _seal(self, data: bytes, aad: bytes) -> bytes:
        """Привязывает шифротекст к владельцу, диалогу, задаче и направлению обработки."""
        nonce = os.urandom(12)
        return nonce + self._cipher.encrypt(nonce, data, aad)

    def _open(self, row: postgres.Row, phase: bytes) -> bytes:
        """Отклоняет подмену или перемещение шифротекста между запросами и ответами."""
        encrypted = row["payload"]
        if not isinstance(encrypted, bytes) or len(encrypted) < 12 + 16:
            raise InvalidTag
        aad = phase + row["owner"] + row["request_id"] + _json([row["thread_id"], row["task_id"]])
        return self._cipher.decrypt(encrypted[:12], encrypted[12:], aad)

    def create(self, client_id: str, request_id: str) -> dict[str, str]:
        """Создаёт диалог или возвращает существующий по ключу повтора клиента."""
        request = self._digest("request", client_id, request_id)
        with self._access() as db:
            if db.execute("SELECT 1 FROM job_tasks WHERE request_id=%s", (request,)).fetchone():
                raise JobError(409, "idempotency_conflict")
            row = db.execute("SELECT thread_id FROM job_threads WHERE request_id=%s", (request,)).fetchone()
            if row:
                return {"thread_id": row["thread_id"]}
            thread_id = str(uuid4())
            db.execute(
                "INSERT INTO job_threads (thread_id, owner, request_id) VALUES (%s, %s, %s)",
                (thread_id, self._digest("owner", client_id), request),
            )
            return {"thread_id": thread_id}

    def submit(
        self,
        client_id: str,
        request_id: str,
        thread_id: str,
        *,
        message: str | None = None,
        approved: bool | None = None,
        operation_id: str | None = None,
        draft_hash: str | None = None,
    ) -> dict[str, Any]:
        """Ставит сообщение или решение в очередь после проверки владельца и ключа повтора.

        Возвращает:
            Идентификаторы и статус новой или ранее принятой задачи.

        Вызывает:
            JobError: Запрос конфликтует с повтором или активной задачей, диалог не принадлежит
                клиенту, очередь переполнена либо недоступна.
        """
        if approved is None:
            if not message or not message.strip() or operation_id is not None or draft_hash is not None:
                raise JobError(422, "invalid_request")
        elif not isinstance(approved, bool) or message is not None or not (operation_id or draft_hash):
            raise JobError(422, "invalid_request")
        owner = self._digest("owner", client_id)
        request = self._digest("request", client_id, request_id)
        params = dict(
            client_id=client_id,
            thread_id=thread_id,
            message=message,
            approved=approved,
            operation_id=operation_id,
            draft_hash=draft_hash,
        )
        fingerprint = self._digest("params", params)
        with self._access() as db:
            if not db.execute(
                "SELECT 1 FROM job_threads WHERE thread_id=%s AND owner=%s", (thread_id, owner)
            ).fetchone():
                raise JobError(404, "not_found")
            if db.execute("SELECT 1 FROM job_threads WHERE request_id=%s", (request,)).fetchone():
                raise JobError(409, "idempotency_conflict")
            existing = db.execute("SELECT * FROM job_tasks WHERE request_id=%s", (request,)).fetchone()
            if existing:
                if not hmac.compare_digest(fingerprint, existing["fingerprint"]):
                    raise JobError(409, "idempotency_conflict")
                return self._view(existing)
            active = "FROM job_tasks WHERE status IN ('queued','running')"
            if db.execute(f"SELECT 1 {active} AND thread_id=%s", (thread_id,)).fetchone():
                raise JobError(409, "thread_busy")
            if db.execute(f"SELECT count(*) {active}").fetchone()[0] >= self._capacity:
                raise JobError(429, "queue_full")
            task_id = str(uuid4())
            payload = self._seal(_json(params), b"in" + owner + request + _json([thread_id, task_id]))
            db.execute(
                """INSERT INTO job_tasks (task_id, thread_id, owner, request_id, fingerprint, status, payload)
                   VALUES (%s, %s, %s, %s, %s, 'queued', %s)""",
                (task_id, thread_id, owner, request, fingerprint, payload),
            )
            self._condition.notify()
            return self.get(client_id, task_id)

    def _view(self, row: postgres.Row) -> dict[str, Any]:
        """Возвращает статус и безопасные выходные данные задачи без ПДн и секретов в ошибке."""
        result = None
        if row["status"] in ("succeeded", "failed") and row["payload"] is not None:
            result = json.loads(self._open(row, b"out"))
        raw_error = row["error"]
        safe_error = sanitize_log_text(raw_error) if isinstance(raw_error, str) else raw_error
        return dict(
            task_id=row["task_id"],
            thread_id=row["thread_id"],
            status=row["status"],
            error=safe_error,
            result=result,
        )

    def get(self, client_id: str, task_id: str) -> dict[str, Any]:
        """Ограничивает чтение задачи её владельцем, не раскрывая наличие чужих записей."""
        with self._access() as db:
            row = db.execute(
                "SELECT * FROM job_tasks WHERE task_id=%s AND owner=%s", (task_id, self._digest("owner", client_id))
            ).fetchone()
            if not row:
                raise JobError(404, "not_found")
            return self._view(row)

    def cancel(self, client_id: str, task_id: str) -> dict[str, Any]:
        """Идемпотентно отменяет только задачу владельца, ещё не взятую в работу."""
        with self._access() as db:
            current = self.get(client_id, task_id)
            if current["status"] == "cancelled":
                return current
            if current["status"] != "queued":
                raise JobError(409, "not_cancellable")
            db.execute("UPDATE job_tasks SET status='cancelled', payload=NULL WHERE task_id=%s", (task_id,))
            return self.get(client_id, task_id)

    def _worker(self) -> None:
        """Отделяет захват задания от выполнения, не удерживая БД при ожидании модели."""
        try:
            while not self._stop.is_set():
                with self._condition:
                    if self._stop.is_set() or not self._process_ready():
                        return
                    row = self._db.execute(
                        """WITH queued AS (
                               SELECT * FROM job_tasks WHERE status='queued'
                               ORDER BY queue_seq LIMIT 1 FOR UPDATE
                           )
                           UPDATE job_tasks AS tasks SET status='running', payload=NULL
                           FROM queued WHERE queued.task_id=tasks.task_id RETURNING queued.*"""
                    ).fetchone()
                    if not row:
                        self._condition.wait()
                        continue
                start = time.monotonic()
                try:
                    params = json.loads(self._open(row, b"in"))
                    if self._process is None:
                        status, error, raw = jobs_worker.run(self._execute, params, self._timeout, self._stop)
                    else:
                        status, error, raw = self._process.run(params, self._timeout, self._stop)
                except InvalidTag:
                    status, error, raw = "failed", "invalid_payload", None
                duration = time.monotonic() - start
                route = json.loads(raw).get("route") if raw is not None else None
                safe_error = sanitize_log_text(error) if isinstance(error, str) else error
                aad = b"out" + row["owner"] + row["request_id"] + _json([row["thread_id"], row["task_id"]])
                result = self._seal(raw, aad) if raw is not None else None
                with self._condition:
                    self._db.execute(
                        "UPDATE job_tasks SET status=%s, error=%s, payload=%s WHERE task_id=%s",
                        (status, safe_error, result, row["task_id"]),
                    )
                    self._total.record(status, duration)
                    if isinstance(route, str) and route in self._routes:
                        self._routes[route].record(status, duration)
                    if self._stop.is_set() or not self._process_ready():
                        return
        except Exception:
            # Без записи окончательного статуса дальнейшее исполнение небезопасно.
            self._fail()
