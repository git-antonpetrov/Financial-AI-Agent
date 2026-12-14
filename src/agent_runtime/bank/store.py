"""Реализует потокобезопасный журнал банковских операций в памяти и в SQLite."""

from __future__ import annotations

import copy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import secrets
import threading
import time
from types import TracebackType
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from ..shared import sqlite_utils
from .models import BankEnvironment, BankOperationRecord, BankOperationStatus, sanitize_card_text

if TYPE_CHECKING:
    from ..privacy.store import StateCipher

_PENDING_REQUEST_WINDOW = timedelta(seconds=305)

_DEFAULT_REJECTABLE_STATUSES: tuple[BankOperationStatus, ...] = (
    "draft",
    "executing",
    "reconciling",
    "uncertain",
)

_OPERATION_COLUMNS = (
    "operation_id, thread_id, client_id, action, connection_id, environment, "
    "idempotency_key, draft_hash, execution_params_json, display_json, confirmation_json, "
    "supports_idempotency, supports_reconcile, status, attempt_count, created_at, "
    "expires_at, updated_at, external_id, result_payload_json, error_message, pending_request_until"
)


@runtime_checkable
class BankOperationStore(Protocol):
    """Определяет контракт журнала банковских операций и защиты от параллельной отправки."""

    def claim_thread_owner(self, thread_id: str, client_id: str | None) -> bool:
        """Атомарно закрепляет первого владельца ``thread_id`` и отклоняет чужой доступ.

        Аргументы:
            thread_id: Идентификатор потока диалога.
            client_id: Идентификатор клиента-владельца или ``None``.

        Возвращает:
            ``True``, если поток закреплён впервые или уже принадлежит этому владельцу.
        """

    def record_sent_nonce(
        self,
        tracking_key: str,
        nonce: str,
        *,
        is_retry: bool,
        max_nonces: int = 128,
    ) -> frozenset[str] | None:
        """Фиксирует отправленный ``request_nonce`` и возвращает допустимый набор при повторе.

        Аргументы:
            tracking_key: Идентификатор цепочки запроса и ключа идемпотентности.
            nonce: Значение ``request_nonce`` текущей попытки.
            is_retry: Признак повторной отправки операции.
            max_nonces: Ограничение числа хранимых ``nonce`` для одного ключа.

        Возвращает:
            Множество допустимых ``nonce`` при наличии первичного вызова либо ``None``.
        """

    def has_primary_nonce(self, tracking_key: str) -> bool:
        """Сообщает, сохранялся ли первичный вызов для ключа отслеживания.

        Аргументы:
            tracking_key: Идентификатор цепочки запроса и ключа идемпотентности.

        Возвращает:
            ``True``, если первичный вызов ранее фиксировался.
        """

    def save_draft(self, record: BankOperationRecord) -> None:
        """Сохраняет новый проект банковской операции в статусе ``draft``.

        Аргументы:
            record: Запись черновика операции.
        """

    def get(self, operation_id: str) -> BankOperationRecord | None:
        """Возвращает запись операции по её идентификатору или ``None``.

        Аргументы:
            operation_id: Идентификатор банковской операции.

        Возвращает:
            Копию записи ``BankOperationRecord`` или ``None``.
        """

    def get_by_thread(self, thread_id: str) -> BankOperationRecord | None:
        """Возвращает последнюю операцию указанного потока или ``None``.

        Аргументы:
            thread_id: Идентификатор потока диалога.

        Возвращает:
            Копию последней записи ``BankOperationRecord`` или ``None``.
        """

    def try_begin_execution(
        self,
        operation_id: str,
        *,
        client_id: str,
        draft_hash: str,
        connection_id: str,
    ) -> tuple[bool, BankOperationRecord | None]:
        """Атомарно захватывает единственное право отправки из состояния ``draft`` в ``executing``.

        Аргументы:
            operation_id: Идентификатор операции.
            client_id: Идентификатор владельца операции.
            draft_hash: Контрольный SHA-256 хэш проекта.
            connection_id: Идентификатор текущего подключения к банку.

        Возвращает:
            Кортеж ``(успех_захвата, актуальная_запись)``.
        """

    def try_begin_reconcile(
        self,
        operation_id: str,
        *,
        client_id: str,
        connection_id: str,
        stale_after_seconds: float = 310.0,
    ) -> tuple[bool, BankOperationRecord | None]:
        """Атомарно переводит ``uncertain`` или зависшую ``executing``/``reconciling`` операцию в ``reconciling``.

        Аргументы:
            operation_id: Идентификатор операции.
            client_id: Идентификатор владельца операции.
            connection_id: Идентификатор исходного подключения к банку.
            stale_after_seconds: Время в секундах, после которого ``executing``/``reconciling`` считается зависшей.

        Возвращает:
            Кортеж ``(успех_захвата, актуальная_запись)``.
        """

    def try_record_post(self, operation_id: str, *, expected_attempt: int) -> bool:
        """Фиксирует окно возможного исполнения POST до его отправки при действующей аренде."""

    def mark_completed(
        self,
        operation_id: str,
        *,
        external_id: str | None = None,
        result_payload: dict[str, Any] | None = None,
        expected_attempt: int | None = None,
    ) -> BankOperationRecord | None:
        """Фиксирует подтверждённое завершение операции и будит ожидающие потоки.

        Аргументы:
            operation_id: Идентификатор операции.
            external_id: Внешний идентификатор транзакции или объекта банка.
            result_payload: Санитизированный JSON-результат операции.
            expected_attempt: Необязательный fencing-токен ``attempt_count`` захватившего воркера.

        Возвращает:
            Актуальную запись или ``None``, если операция не найдена.
        """

    def mark_rejected(
        self,
        operation_id: str,
        *,
        reason: str,
        expected_statuses: tuple[BankOperationStatus, ...] | None = None,
        expected_attempt: int | None = None,
    ) -> BankOperationRecord | None:
        """Фиксирует отказ или отмену операции при допустимом текущем статусе и будит ожидающие потоки.

        Аргументы:
            operation_id: Идентификатор операции.
            reason: Безопасная причина отказа или отмены.
            expected_statuses: Допустимые исходные статусы; по умолчанию
                ``("draft", "executing", "reconciling", "uncertain")``.
            expected_attempt: Необязательный fencing-токен ``attempt_count`` захватившего воркера.

        Возвращает:
            Актуальную запись или ``None``, если операция не найдена.
        """

    def mark_uncertain(
        self,
        operation_id: str,
        *,
        reason: str,
        expected_attempt: int | None = None,
        previous_pending_request_until: str | None = None,
    ) -> BankOperationRecord | None:
        """Фиксирует неопределённый итог после сбоя транспорта и будит ожидающие потоки.

        Аргументы:
            operation_id: Идентификатор операции.
            reason: Безопасное пояснение состояния неопределённости.
            expected_attempt: Необязательный fencing-токен ``attempt_count`` захватившего воркера.
            previous_pending_request_until: Прежняя граница окна для однозначно отклонённого POST.

        Возвращает:
            Актуальную запись или ``None``, если операция не найдена.
        """

    def wait_until_settled(self, operation_id: str, timeout: float = 5.0) -> BankOperationRecord | None:
        """Ожидает завершения активной отправки или сверки конкурентным исполнителем.

        Аргументы:
            operation_id: Идентификатор ожидаемой операции.
            timeout: Максимальное время ожидания в секундах.

        Возвращает:
            Текущую запись операции по выходу из ожидания или ``None``.
        """


class InMemoryBankOperationStore:
    """Хранит банковские операции в памяти процесса с блокировкой и уведомлением потоков."""

    def __init__(self) -> None:
        """Инициализирует потокобезопасные словари операций и условную переменную."""
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._records: dict[str, BankOperationRecord] = {}
        self._thread_ops: dict[str, list[str]] = {}
        self._thread_owners: dict[str, str | None] = {}
        self._sent_nonces: dict[str, tuple[bool, list[str]]] = {}

    def record_sent_nonce(
        self,
        tracking_key: str,
        nonce: str,
        *,
        is_retry: bool,
        max_nonces: int = 128,
    ) -> frozenset[str] | None:
        """Фиксирует отправленный ``request_nonce`` и возвращает разрешённое множество при повторе."""
        with self._lock:
            prev_primary, prev_bucket = self._sent_nonces.get(tracking_key, (False, []))
            primary_seen = prev_primary or (not is_retry)
            bucket = list(prev_bucket)
            if nonce not in bucket:
                bucket.append(nonce)
                if len(bucket) > max_nonces:
                    bucket = bucket[-max_nonces:]
            self._sent_nonces[tracking_key] = (primary_seen, bucket)
            return frozenset(bucket) if prev_primary else None

    def has_primary_nonce(self, tracking_key: str) -> bool:
        """Сообщает, был ли зафиксирован первичный вызов для ключа отслеживания."""
        with self._lock:
            return self._sent_nonces.get(tracking_key, (False, []))[0]

    def claim_thread_owner(self, thread_id: str, client_id: str | None) -> bool:
        """Атомарно закрепляет первого владельца ``thread_id`` в памяти процесса.

        Аргументы:
            thread_id: Идентификатор потока диалога.
            client_id: Идентификатор клиента-владельца или ``None``.

        Возвращает:
            ``True``, если поток закреплён за этим владельцем, иначе ``False``.
        """
        with self._lock:
            if thread_id in self._thread_owners:
                return self._thread_owners[thread_id] == client_id
            self._thread_owners[thread_id] = client_id
            return True

    def save_draft(self, record: BankOperationRecord) -> None:
        """Сохраняет новый черновик операции без перезаписи существующего идентификатора.

        Аргументы:
            record: Запись черновика операции в статусе ``draft``.

        Вызывает:
            ValueError: Статус отличен от ``draft`` или ``operation_id`` уже существует.
        """
        if record.status != "draft":
            raise ValueError("Черновик операции должен сохраняться в статусе draft.")
        with self._cond:
            if record.operation_id in self._records:
                raise ValueError("Операция с таким идентификатором уже существует.")
            self._records[record.operation_id] = _clone_record(record)
            self._thread_ops.setdefault(record.thread_id, []).append(record.operation_id)

    def get(self, operation_id: str) -> BankOperationRecord | None:
        """Возвращает копию записи операции по её идентификатору.

        Аргументы:
            operation_id: Идентификатор операции.

        Возвращает:
            Копию записи ``BankOperationRecord`` или ``None``.
        """
        with self._lock:
            rec = self._records.get(operation_id)
            return _clone_record(rec) if rec is not None else None

    def get_by_thread(self, thread_id: str) -> BankOperationRecord | None:
        """Возвращает последнюю операцию, зарегистрированную в указанном потоке.

        Аргументы:
            thread_id: Идентификатор потока диалога.

        Возвращает:
            Копию последней записи ``BankOperationRecord`` или ``None``.
        """
        with self._lock:
            op_ids = self._thread_ops.get(thread_id)
            if not op_ids:
                return None
            rec = self._records.get(op_ids[-1])
            return _clone_record(rec) if rec is not None else None

    def try_begin_execution(
        self,
        operation_id: str,
        *,
        client_id: str,
        draft_hash: str,
        connection_id: str,
    ) -> tuple[bool, BankOperationRecord | None]:
        """Атомарно переводит черновик в ``executing`` при совпадении владельца, хэша и подключения.

        Аргументы:
            operation_id: Идентификатор операции.
            client_id: Идентификатор клиента-владельца.
            draft_hash: Ожидаемый SHA-256 хэш черновика.
            connection_id: Идентификатор активного банковского подключения.

        Возвращает:
            Кортеж ``(успех_захвата, актуальная_запись)``.
        """
        with self._cond:
            rec = self._records.get(operation_id)
            if rec is None:
                return False, None
            if (
                rec.status != "draft"
                or rec.client_id != client_id
                or not secrets.compare_digest(rec.draft_hash, draft_hash)
                or rec.connection_id != connection_id
            ):
                return False, _clone_record(rec)
            updated = replace(
                rec,
                status="executing",
                attempt_count=rec.attempt_count + 1,
                updated_at=sqlite_utils._now_iso(),
            )
            self._records[operation_id] = updated
            return True, _clone_record(updated)

    def try_begin_reconcile(
        self,
        operation_id: str,
        *,
        client_id: str,
        connection_id: str,
        stale_after_seconds: float = 310.0,
    ) -> tuple[bool, BankOperationRecord | None]:
        """Атомарно захватывает сверку операции из ``uncertain`` или зависшего состояния.

        Аргументы:
            operation_id: Идентификатор операции.
            client_id: Идентификатор клиента-владельца.
            connection_id: Идентификатор исходного банковского подключения.
            stale_after_seconds: Порог истечения аренды для зависших ``executing``/``reconciling``.

        Возвращает:
            Кортеж ``(успех_захвата, актуальная_запись)``.
        """
        with self._cond:
            rec = self._records.get(operation_id)
            if rec is None:
                return False, None
            now = datetime.now(UTC)
            if not _can_capture_reconcile(
                rec,
                client_id=client_id,
                connection_id=connection_id,
                stale_after_seconds=stale_after_seconds,
                now=now,
            ):
                return False, _clone_record(rec)
            deadline = _pending_request_deadline(rec, now=now)
            next_attempts = rec.attempt_count + 1
            updated = replace(
                rec,
                status="reconciling",
                attempt_count=next_attempts,
                updated_at=now.isoformat(),
                pending_request_until=deadline,
            )
            self._records[operation_id] = updated
            return True, _clone_record(updated)

    def try_record_post(self, operation_id: str, *, expected_attempt: int) -> bool:
        """Фиксирует окно отправки только для текущего захвата операции в памяти."""
        with self._cond:
            rec = self._records.get(operation_id)
            if rec is None or rec.attempt_count != expected_attempt or rec.status not in ("executing", "reconciling"):
                return False
            self._records[operation_id] = replace(rec, pending_request_until=_new_post_deadline(rec))
            return True

    def mark_completed(
        self,
        operation_id: str,
        *,
        external_id: str | None = None,
        result_payload: dict[str, Any] | None = None,
        expected_attempt: int | None = None,
    ) -> BankOperationRecord | None:
        """Переводит операцию в ``completed`` и оповещает ожидающие потоки.

        Аргументы:
            operation_id: Идентификатор операции.
            external_id: Внешний идентификатор операции в банке.
            result_payload: Безопасные данные результата.
            expected_attempt: Необязательный fencing-токен ``attempt_count`` захватившего воркера.

        Возвращает:
            Копию актуальной записи или ``None``, если операция не найдена.
        """
        with self._cond:
            rec = self._records.get(operation_id)
            if rec is None:
                return None
            if rec.status not in ("executing", "reconciling", "uncertain"):
                return _clone_record(rec)
            if expected_attempt is not None and rec.attempt_count != expected_attempt:
                return _clone_record(rec)
            sanitized_params = _sanitize_execution_params_pans(rec.execution_params)
            updated = replace(
                rec,
                status="completed",
                execution_params=sanitized_params,
                external_id=external_id,
                result_payload=copy.deepcopy(result_payload),
                error_message=None,
                updated_at=sqlite_utils._now_iso(),
            )
            self._records[operation_id] = updated
            self._cond.notify_all()
            return _clone_record(updated)

    def mark_rejected(
        self,
        operation_id: str,
        *,
        reason: str,
        expected_statuses: tuple[BankOperationStatus, ...] | None = None,
        expected_attempt: int | None = None,
    ) -> BankOperationRecord | None:
        """Переводит операцию из разрешённого статуса в ``rejected`` и оповещает ожидающие потоки.

        Аргументы:
            operation_id: Идентификатор операции.
            reason: Безопасная причина отказа.
            expected_statuses: Допустимые исходные статусы; по умолчанию
                ``("draft", "executing", "reconciling", "uncertain")``.
            expected_attempt: Необязательный fencing-токен ``attempt_count`` захватившего воркера.

        Возвращает:
            Копию актуальной записи или ``None``, если операция не найдена.

        Побочные эффекты:
            При несовпадении статуса или ``expected_attempt`` запись не изменяется и ``notify_all()`` не вызывается.
        """
        allowed = _DEFAULT_REJECTABLE_STATUSES if expected_statuses is None else expected_statuses
        with self._cond:
            rec = self._records.get(operation_id)
            if rec is None:
                return None
            if rec.status in ("completed", "rejected") or rec.status not in allowed:
                return _clone_record(rec)
            if expected_attempt is not None and rec.attempt_count != expected_attempt:
                return _clone_record(rec)
            sanitized_params = _sanitize_execution_params_pans(rec.execution_params)
            updated = replace(
                rec,
                status="rejected",
                execution_params=sanitized_params,
                error_message=reason,
                updated_at=sqlite_utils._now_iso(),
            )
            self._records[operation_id] = updated
            self._cond.notify_all()
            return _clone_record(updated)

    def mark_uncertain(
        self,
        operation_id: str,
        *,
        reason: str,
        expected_attempt: int | None = None,
        previous_pending_request_until: str | None = None,
    ) -> BankOperationRecord | None:
        """Переводит операцию в ``uncertain`` и оповещает ожидающие потоки.

        Аргументы:
            operation_id: Идентификатор операции.
            reason: Пояснение причины неопределённого итога.
            expected_attempt: Необязательный fencing-токен ``attempt_count`` захватившего воркера.
            previous_pending_request_until: Прежняя граница окна для однозначно отклонённого POST.

        Возвращает:
            Копию актуальной записи или ``None``, если операция не найдена.
        """
        with self._cond:
            rec = self._records.get(operation_id)
            if rec is None:
                return None
            if rec.status not in ("executing", "reconciling"):
                return _clone_record(rec)
            if expected_attempt is not None and rec.attempt_count != expected_attempt:
                return _clone_record(rec)
            updated = replace(
                rec,
                status="uncertain",
                error_message=reason,
                updated_at=sqlite_utils._now_iso(),
                pending_request_until=previous_pending_request_until or rec.pending_request_until,
            )
            self._records[operation_id] = updated
            self._cond.notify_all()
            return _clone_record(updated)

    def wait_until_settled(self, operation_id: str, timeout: float = 5.0) -> BankOperationRecord | None:
        """Блокируется до выхода операции из переходного состояния или истечения тайм-аута.

        Аргументы:
            operation_id: Идентификатор ожидаемой операции.
            timeout: Максимальное время ожидания в секундах.

        Возвращает:
            Копию актуальной записи или ``None``, если операция отсутствует.
        """
        deadline = time.monotonic() + max(0.0, timeout)
        with self._cond:
            while True:
                rec = self._records.get(operation_id)
                if rec is None or rec.status not in ("executing", "reconciling"):
                    return _clone_record(rec) if rec is not None else None
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return _clone_record(rec)
                self._cond.wait(timeout=remaining)


class SqliteBankOperationStore:
    """Хранит журнал банковских операций и владельцев потоков в SQLite с транзакциями ``BEGIN IMMEDIATE``."""

    def __init__(
        self,
        path: str | Path = ":memory:",
        *,
        state_cipher: StateCipher | None = None,
    ) -> None:
        """Открывает соединение SQLite, инициализирует шифрование состояния и создаёт таблицы.

        Аргументы:
            path: Путь к файлу SQLite или ``:memory:`` для базы в памяти.
            state_cipher: Необязательный шифратор ``StateCipher`` для колонок ``bank_operations``.

        Побочные эффекты:
            Создаёт файл и каталог БД (с ограничением прав ``0o700``/``0o600``) и таблицы SQLite.
        """
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._db_path = sqlite_utils._resolve_file_db_path(path)
        self._state_cipher = (
            state_cipher if state_cipher is not None else sqlite_utils.resolve_state_cipher(path)
        )
        self._conn = sqlite_utils._open_sqlite(path)
        self._closed = False
        try:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS bank_operations (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    operation_id TEXT NOT NULL UNIQUE,
                    thread_id TEXT NOT NULL,
                    client_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    connection_id TEXT NOT NULL,
                    environment TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL,
                    draft_hash TEXT NOT NULL,
                    execution_params_json TEXT NOT NULL,
                    display_json TEXT NOT NULL,
                    confirmation_json TEXT NOT NULL,
                    supports_idempotency INTEGER NOT NULL,
                    supports_reconcile INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    attempt_count INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    external_id TEXT,
                    result_payload_json TEXT,
                    error_message TEXT,
                    pending_request_until TEXT
                )
                """
            )
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                columns = {row[1] for row in self._conn.execute("PRAGMA table_info(bank_operations)")}
                if "pending_request_until" not in columns:
                    self._conn.execute("ALTER TABLE bank_operations ADD COLUMN pending_request_until TEXT")
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
            except Exception:
                sqlite_utils._rollback_if_active(self._conn)
                raise
            self._conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_bank_operations_thread ON bank_operations (thread_id, seq DESC)"
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS thread_owners (
                    thread_id TEXT PRIMARY KEY,
                    client_id TEXT,
                    created_at TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS bank_sent_nonces (
                    tracking_key TEXT PRIMARY KEY,
                    primary_seen INTEGER NOT NULL,
                    nonces_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            sqlite_utils._restrict_sqlite_files(self._db_path)
        except BaseException:
            self._conn.close()
            raise

    @property
    def db_path(self) -> Path | None:
        """Возвращает канонический путь к файлу SQLite либо ``None`` для БД в памяти."""
        return self._db_path

    def __enter__(self) -> "SqliteBankOperationStore":
        """Поддерживает контекстный менеджер для гарантированного закрытия соединения.

        Возвращает:
            Текущий экземпляр ``SqliteBankOperationStore``.
        """
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        """Закрывает соединение SQLite при выходе из блока ``with``.

        Аргументы:
            exc_type: Класс возникшего исключения или ``None``.
            exc_value: Экземпляр исключения или ``None``.
            traceback: Трассировка исключения или ``None``.
        """
        self.close()

    def close(self) -> None:
        """Закрывает соединение SQLite, если оно ещё открыто."""
        with self._lock:
            if not self._closed:
                try:
                    sqlite_utils._restrict_sqlite_files(self._db_path)
                finally:
                    self._conn.close()
                    self._closed = True

    def claim_thread_owner(self, thread_id: str, client_id: str | None) -> bool:
        """Атомарно закрепляет первого владельца ``thread_id`` в таблице ``thread_owners``.

        Аргументы:
            thread_id: Идентификатор потока диалога.
            client_id: Идентификатор клиента-владельца или ``None``.

        Возвращает:
            ``True``, если поток закреплён за этим владельцем, иначе ``False``.
        """
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT client_id FROM thread_owners WHERE thread_id = ?",
                    (thread_id,),
                ).fetchone()
                if row is not None:
                    self._conn.execute("COMMIT")
                    return row[0] == client_id
                self._conn.execute(
                    "INSERT INTO thread_owners (thread_id, client_id, created_at) VALUES (?, ?, ?)",
                    (thread_id, client_id, sqlite_utils._now_iso()),
                )
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
                return True
            except Exception:
                sqlite_utils._rollback_if_active(self._conn)
                raise

    def record_sent_nonce(
        self,
        tracking_key: str,
        nonce: str,
        *,
        is_retry: bool,
        max_nonces: int = 128,
    ) -> frozenset[str] | None:
        """Персистентно сохраняет отправленный ``request_nonce`` в SQLite для сверки после рестарта."""
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT primary_seen, nonces_json FROM bank_sent_nonces WHERE tracking_key = ?",
                    (tracking_key,),
                ).fetchone()
                if row is not None:
                    prev_primary = bool(row[0])
                    raw_bucket = json.loads(row[1])
                    bucket = [str(item) for item in raw_bucket] if isinstance(raw_bucket, list) else []
                else:
                    prev_primary = False
                    bucket = []
                primary_seen = prev_primary or (not is_retry)
                if nonce not in bucket:
                    bucket.append(nonce)
                    if len(bucket) > max_nonces:
                        bucket = bucket[-max_nonces:]
                self._conn.execute(
                    """
                    INSERT INTO bank_sent_nonces (tracking_key, primary_seen, nonces_json, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(tracking_key) DO UPDATE SET
                        primary_seen = excluded.primary_seen,
                        nonces_json = excluded.nonces_json,
                        updated_at = excluded.updated_at
                    """,
                    (tracking_key, 1 if primary_seen else 0, json.dumps(bucket), sqlite_utils._now_iso()),
                )
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
                sqlite_utils._restrict_sqlite_files(self._db_path)
                return frozenset(bucket) if prev_primary else None
            except Exception:
                sqlite_utils._rollback_if_active(self._conn)
                raise

    def has_primary_nonce(self, tracking_key: str) -> bool:
        """Сообщает, сохранялся ли первичный вызов для ключа отслеживания в SQLite."""
        with self._lock:
            row = self._conn.execute(
                "SELECT primary_seen FROM bank_sent_nonces WHERE tracking_key = ?",
                (tracking_key,),
            ).fetchone()
            return bool(row and row[0])

    def save_draft(self, record: BankOperationRecord) -> None:
        """Сохраняет новый черновик банковской операции в таблице SQLite.

        Аргументы:
            record: Запись операции в статусе ``draft``.

        Вызывает:
            ValueError: Статус записи отличен от ``draft`` или ``operation_id`` уже существует.
        """
        if record.status != "draft":
            raise ValueError("Черновик операции должен сохраняться в статусе draft.")
        with self._cond:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                existing = self._conn.execute(
                    "SELECT 1 FROM bank_operations WHERE operation_id = ?",
                    (record.operation_id,),
                ).fetchone()
                if existing is not None:
                    raise ValueError("Операция с таким идентификатором уже существует.")
                enc_params = self._state_cipher.encrypt_json(
                    record.execution_params,
                    table="bank_operations.execution_params_json",
                    row_key=record.operation_id,
                    client_id=record.client_id,
                )
                enc_display = self._state_cipher.encrypt_json(
                    record.display,
                    table="bank_operations.display_json",
                    row_key=record.operation_id,
                    client_id=record.client_id,
                )
                enc_confirmation = self._state_cipher.encrypt_json(
                    record.confirmation,
                    table="bank_operations.confirmation_json",
                    row_key=record.operation_id,
                    client_id=record.client_id,
                )
                enc_result = (
                    self._state_cipher.encrypt_json(
                        record.result_payload,
                        table="bank_operations.result_payload_json",
                        row_key=record.operation_id,
                        client_id=record.client_id,
                    )
                    if record.result_payload is not None
                    else None
                )
                self._conn.execute(
                    """
                    INSERT INTO bank_operations (
                        operation_id, thread_id, client_id, action, connection_id,
                        environment, idempotency_key, draft_hash, execution_params_json,
                        display_json, confirmation_json, supports_idempotency,
                        supports_reconcile, status, attempt_count, created_at,
                        expires_at, updated_at, external_id, result_payload_json, error_message
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.operation_id,
                        record.thread_id,
                        record.client_id,
                        record.action,
                        record.connection_id,
                        record.environment,
                        record.idempotency_key,
                        record.draft_hash,
                        enc_params,
                        enc_display,
                        enc_confirmation,
                        1 if record.supports_idempotency else 0,
                        1 if record.supports_reconcile else 0,
                        record.status,
                        record.attempt_count,
                        record.created_at,
                        record.expires_at,
                        record.updated_at,
                        record.external_id,
                        enc_result,
                        record.error_message,
                    ),
                )
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
            except Exception:
                sqlite_utils._rollback_if_active(self._conn)
                raise

    def get(self, operation_id: str) -> BankOperationRecord | None:
        """Читает запись операции по её идентификатору.

        Аргументы:
            operation_id: Идентификатор банковской операции.

        Возвращает:
            Объект ``BankOperationRecord`` или ``None``, если запись не найдена.
        """
        with self._lock:
            row = self._conn.execute(
                f"SELECT {_OPERATION_COLUMNS} FROM bank_operations WHERE operation_id = ?",
                (operation_id,),
            ).fetchone()
            return _row_to_record(row, state_cipher=self._state_cipher) if row is not None else None

    def get_by_thread(self, thread_id: str) -> BankOperationRecord | None:
        """Возвращает последнюю операцию указанного потока.

        Аргументы:
            thread_id: Идентификатор потока диалога.

        Возвращает:
            Последнюю запись ``BankOperationRecord`` в потоке или ``None``.
        """
        with self._lock:
            row = self._conn.execute(
                f"SELECT {_OPERATION_COLUMNS} FROM bank_operations WHERE thread_id = ? ORDER BY seq DESC LIMIT 1",
                (thread_id,),
            ).fetchone()
            return _row_to_record(row, state_cipher=self._state_cipher) if row is not None else None

    def try_begin_execution(
        self,
        operation_id: str,
        *,
        client_id: str,
        draft_hash: str,
        connection_id: str,
    ) -> tuple[bool, BankOperationRecord | None]:
        """Атомарно переводит черновик из ``draft`` в ``executing`` внутри ``BEGIN IMMEDIATE``.

        Аргументы:
            operation_id: Идентификатор операции.
            client_id: Идентификатор клиента-владельца.
            draft_hash: Ожидаемый SHA-256 хэш черновика.
            connection_id: Идентификатор текущего подключения к банку.

        Возвращает:
            Кортеж ``(успех_захвата, актуальная_запись)``.
        """
        with self._cond:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    f"SELECT {_OPERATION_COLUMNS} FROM bank_operations WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                if row is None:
                    self._conn.execute("COMMIT")
                    return False, None
                rec = _row_to_record(row, state_cipher=self._state_cipher)
                if (
                    rec.status != "draft"
                    or rec.client_id != client_id
                    or not secrets.compare_digest(rec.draft_hash, draft_hash)
                    or rec.connection_id != connection_id
                ):
                    self._conn.execute("COMMIT")
                    return False, rec
                now_iso = sqlite_utils._now_iso()
                next_attempts = rec.attempt_count + 1
                self._conn.execute(
                    """
                    UPDATE bank_operations
                    SET status = 'executing', attempt_count = ?, updated_at = ?
                    WHERE operation_id = ?
                    """,
                    (next_attempts, now_iso, operation_id),
                )
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
                return True, replace(rec, status="executing", attempt_count=next_attempts, updated_at=now_iso)
            except Exception:
                sqlite_utils._rollback_if_active(self._conn)
                raise

    def try_begin_reconcile(
        self,
        operation_id: str,
        *,
        client_id: str,
        connection_id: str,
        stale_after_seconds: float = 310.0,
    ) -> tuple[bool, BankOperationRecord | None]:
        """Атомарно захватывает сверку ``uncertain`` или зависшей записи внутри ``BEGIN IMMEDIATE``.

        Аргументы:
            operation_id: Идентификатор операции.
            client_id: Идентификатор клиента-владельца.
            connection_id: Идентификатор исходного банковского подключения.
            stale_after_seconds: Порог истечения аренды для зависших ``executing``/``reconciling``.

        Возвращает:
            Кортеж ``(успех_захвата, актуальная_запись)``.
        """
        with self._cond:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    f"SELECT {_OPERATION_COLUMNS} FROM bank_operations WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                if row is None:
                    self._conn.execute("COMMIT")
                    return False, None
                rec = _row_to_record(row, state_cipher=self._state_cipher)
                now = datetime.now(UTC)
                if not _can_capture_reconcile(
                    rec,
                    client_id=client_id,
                    connection_id=connection_id,
                    stale_after_seconds=stale_after_seconds,
                    now=now,
                ):
                    self._conn.execute("COMMIT")
                    return False, rec
                deadline = _pending_request_deadline(rec, now=now)
                now_iso = now.isoformat()
                next_attempts = rec.attempt_count + 1
                self._conn.execute(
                    """
                    UPDATE bank_operations
                    SET status = 'reconciling', attempt_count = ?, updated_at = ?, pending_request_until = ?
                    WHERE operation_id = ?
                    """,
                    (next_attempts, now_iso, deadline, operation_id),
                )
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
                return True, replace(
                    rec,
                    status="reconciling",
                    attempt_count=next_attempts,
                    updated_at=now_iso,
                    pending_request_until=deadline,
                )
            except Exception:
                sqlite_utils._rollback_if_active(self._conn)
                raise

    def try_record_post(self, operation_id: str, *, expected_attempt: int) -> bool:
        """Атомарно сохраняет окно отправки только за владельцем текущего захвата SQLite."""
        with self._cond:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    f"SELECT {_OPERATION_COLUMNS} FROM bank_operations "
                    "WHERE operation_id = ? AND attempt_count = ? AND status IN ('executing', 'reconciling')",
                    (operation_id, expected_attempt),
                ).fetchone()
                if row is None:
                    self._conn.execute("COMMIT")
                    return False
                self._conn.execute(
                    "UPDATE bank_operations SET pending_request_until = ? WHERE operation_id = ?",
                    (_new_post_deadline(_row_to_record(row, state_cipher=self._state_cipher)), operation_id),
                )
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
                return True
            except Exception:
                sqlite_utils._rollback_if_active(self._conn)
                raise

    def mark_completed(
        self,
        operation_id: str,
        *,
        external_id: str | None = None,
        result_payload: dict[str, Any] | None = None,
        expected_attempt: int | None = None,
    ) -> BankOperationRecord | None:
        """Фиксирует завершённый статус операции и уведомляет ожидающие потоки.

        Аргументы:
            operation_id: Идентификатор операции.
            external_id: Внешний идентификатор операции в банке.
            result_payload: Безопасный JSON-словарь результата операции.
            expected_attempt: Необязательный fencing-токен ``attempt_count`` захватившего воркера.

        Возвращает:
            Актуальную запись ``BankOperationRecord`` или ``None``, если запись не найдена.
        """
        with self._cond:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    f"SELECT {_OPERATION_COLUMNS} FROM bank_operations WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                if row is None:
                    self._conn.execute("COMMIT")
                    return None
                rec = _row_to_record(row, state_cipher=self._state_cipher)
                if rec.status not in ("executing", "reconciling", "uncertain"):
                    self._conn.execute("COMMIT")
                    return rec
                if expected_attempt is not None and rec.attempt_count != expected_attempt:
                    self._conn.execute("COMMIT")
                    return rec
                now_iso = sqlite_utils._now_iso()
                sanitized_params = _sanitize_execution_params_pans(rec.execution_params)
                params_json = self._state_cipher.encrypt_json(
                    sanitized_params,
                    table="bank_operations.execution_params_json",
                    row_key=operation_id,
                    client_id=rec.client_id,
                )
                payload_json = (
                    self._state_cipher.encrypt_json(
                        result_payload,
                        table="bank_operations.result_payload_json",
                        row_key=operation_id,
                        client_id=rec.client_id,
                    )
                    if result_payload is not None
                    else None
                )
                self._conn.execute(
                    """
                    UPDATE bank_operations
                    SET status = 'completed', execution_params_json = ?, external_id = ?,
                        result_payload_json = ?, error_message = NULL, updated_at = ?
                    WHERE operation_id = ?
                    """,
                    (params_json, external_id, payload_json, now_iso, operation_id),
                )
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
                self._cond.notify_all()
                return replace(
                    rec,
                    status="completed",
                    execution_params=sanitized_params,
                    external_id=external_id,
                    result_payload=copy.deepcopy(result_payload),
                    error_message=None,
                    updated_at=now_iso,
                )
            except Exception:
                sqlite_utils._rollback_if_active(self._conn)
                raise

    def mark_rejected(
        self,
        operation_id: str,
        *,
        reason: str,
        expected_statuses: tuple[BankOperationStatus, ...] | None = None,
        expected_attempt: int | None = None,
    ) -> BankOperationRecord | None:
        """Фиксирует отказ или отмену операции при допустимом статусе и уведомляет потоки.

        Аргументы:
            operation_id: Идентификатор операции.
            reason: Безопасная причина отказа или отмены.
            expected_statuses: Допустимые исходные статусы; по умолчанию
                ``("draft", "executing", "reconciling", "uncertain")``.
            expected_attempt: Необязательный fencing-токен ``attempt_count`` захватившего воркера.

        Возвращает:
            Актуальную запись или ``None``, если операция не найдена.

        Побочные эффекты:
            При несовпадении статуса или ``expected_attempt`` запись не изменяется и ``notify_all()`` не вызывается.
        """
        allowed = _DEFAULT_REJECTABLE_STATUSES if expected_statuses is None else expected_statuses
        with self._cond:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    f"SELECT {_OPERATION_COLUMNS} FROM bank_operations WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                if row is None:
                    self._conn.execute("COMMIT")
                    return None
                rec = _row_to_record(row, state_cipher=self._state_cipher)
                if rec.status in ("completed", "rejected") or rec.status not in allowed:
                    self._conn.execute("COMMIT")
                    return rec
                if expected_attempt is not None and rec.attempt_count != expected_attempt:
                    self._conn.execute("COMMIT")
                    return rec
                now_iso = sqlite_utils._now_iso()
                sanitized_params = _sanitize_execution_params_pans(rec.execution_params)
                params_json = self._state_cipher.encrypt_json(
                    sanitized_params,
                    table="bank_operations.execution_params_json",
                    row_key=operation_id,
                    client_id=rec.client_id,
                )
                self._conn.execute(
                    """
                    UPDATE bank_operations
                    SET status = 'rejected', execution_params_json = ?, error_message = ?, updated_at = ?
                    WHERE operation_id = ?
                    """,
                    (params_json, reason, now_iso, operation_id),
                )
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
                self._cond.notify_all()
                return replace(
                    rec,
                    status="rejected",
                    execution_params=sanitized_params,
                    error_message=reason,
                    updated_at=now_iso,
                )
            except Exception:
                sqlite_utils._rollback_if_active(self._conn)
                raise

    def mark_uncertain(
        self,
        operation_id: str,
        *,
        reason: str,
        expected_attempt: int | None = None,
        previous_pending_request_until: str | None = None,
    ) -> BankOperationRecord | None:
        """Фиксирует неопределённый статус операции и уведомляет ожидающие потоки.

        Аргументы:
            operation_id: Идентификатор операции.
            reason: Пояснение причины неопределённости.
            expected_attempt: Необязательный fencing-токен ``attempt_count`` захватившего воркера.
            previous_pending_request_until: Прежняя граница окна для однозначно отклонённого POST.

        Возвращает:
            Актуальную запись или ``None``, если операция не найдена.
        """
        with self._cond:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    f"SELECT {_OPERATION_COLUMNS} FROM bank_operations WHERE operation_id = ?",
                    (operation_id,),
                ).fetchone()
                if row is None:
                    self._conn.execute("COMMIT")
                    return None
                rec = _row_to_record(row, state_cipher=self._state_cipher)
                if rec.status not in ("executing", "reconciling"):
                    self._conn.execute("COMMIT")
                    return rec
                if expected_attempt is not None and rec.attempt_count != expected_attempt:
                    self._conn.execute("COMMIT")
                    return rec
                now_iso = sqlite_utils._now_iso()
                deadline = previous_pending_request_until or rec.pending_request_until
                self._conn.execute(
                    """
                    UPDATE bank_operations
                    SET status = 'uncertain', error_message = ?, updated_at = ?, pending_request_until = ?
                    WHERE operation_id = ?
                    """,
                    (reason, now_iso, deadline, operation_id),
                )
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
                self._cond.notify_all()
                return replace(
                    rec,
                    status="uncertain",
                    error_message=reason,
                    updated_at=now_iso,
                    pending_request_until=deadline,
                )
            except Exception:
                sqlite_utils._rollback_if_active(self._conn)
                raise

    def wait_until_settled(self, operation_id: str, timeout: float = 5.0) -> BankOperationRecord | None:
        """Ожидает завершения активной отправки или сверки по уведомлению или опросу SQLite.

        Аргументы:
            operation_id: Идентификатор ожидаемой операции.
            timeout: Предел ожидания в секундах.

        Возвращает:
            Текущую запись операции или ``None``, если операция не найдена.
        """
        deadline = time.monotonic() + max(0.0, timeout)
        with self._cond:
            while True:
                rec = self.get(operation_id)
                if rec is None or rec.status not in ("executing", "reconciling"):
                    return rec
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return rec
                self._cond.wait(timeout=min(0.05, remaining))


def _sanitize_execution_params_pans(execution_params: dict[str, Any]) -> dict[str, Any]:
    """Маскирует номера карт в текстовых полях ``execution_params`` при финализации операции."""
    copied = copy.deepcopy(execution_params)
    for key in ("destination", "recipient", "description"):
        val = copied.get(key)
        if isinstance(val, str):
            copied[key] = sanitize_card_text(val) or ""
    return copied


def _pending_request_deadline(record: BankOperationRecord, *, now: datetime) -> str:
    """Сохраняет срок предыдущего POST или восстанавливает его для старой записи без отметки отправки."""
    known_deadline = sqlite_utils._parse_iso_utc(record.pending_request_until)
    if known_deadline is not None:
        return known_deadline.isoformat()
    if record.status in ("executing", "reconciling", "uncertain") and record.attempt_count > 0:
        started_at = sqlite_utils._parse_iso_utc(record.updated_at) or now
        return (started_at + _PENDING_REQUEST_WINDOW).isoformat()
    return now.isoformat()


def _new_post_deadline(record: BankOperationRecord) -> str:
    """Продлевает окно только при фактическом допуске новой отправки."""
    new_deadline = datetime.now(UTC) + _PENDING_REQUEST_WINDOW
    known_deadline = sqlite_utils._parse_iso_utc(record.pending_request_until)
    return max(new_deadline, known_deadline or new_deadline).isoformat()


def _can_capture_reconcile(
    rec: BankOperationRecord,
    *,
    client_id: str,
    connection_id: str,
    stale_after_seconds: float,
    now: datetime,
) -> bool:
    """Проверяет, допустим ли захват сверки для ``uncertain`` или зависшей записи."""
    if (
        rec.client_id != client_id
        or rec.connection_id != connection_id
        or not (rec.supports_idempotency or rec.supports_reconcile)
    ):
        return False
    if rec.status == "uncertain":
        return True
    if rec.status in ("executing", "reconciling"):
        updated_dt = sqlite_utils._parse_iso_utc(rec.updated_at)
        if updated_dt is None:
            return False
        lease = timedelta(seconds=max(0.0, stale_after_seconds))
        return (now - updated_dt) >= lease
    return False


def _clone_record(record: BankOperationRecord) -> BankOperationRecord:
    """Возвращает копию записи с глубоким копированием вложенных JSON-словарей."""
    return replace(
        record,
        execution_params=copy.deepcopy(record.execution_params),
        display=copy.deepcopy(record.display),
        confirmation=copy.deepcopy(record.confirmation),
        result_payload=copy.deepcopy(record.result_payload),
    )


def _row_to_record(row: tuple[Any, ...], *, state_cipher: StateCipher) -> BankOperationRecord:
    """Преобразует и расшифровывает строку таблицы ``bank_operations`` в ``BankOperationRecord``."""
    operation_id = row[0]
    client_id = row[2]
    env: BankEnvironment = row[5]
    if env not in ("real", "custom", "local", "simulation"):
        raise ValueError("Неизвестная среда сохранённой банковской операции.")
    status: BankOperationStatus = row[13]
    execution_params = state_cipher.decrypt_json(
        row[8],
        table="bank_operations.execution_params_json",
        row_key=operation_id,
        client_id=client_id,
    )
    display = state_cipher.decrypt_json(
        row[9],
        table="bank_operations.display_json",
        row_key=operation_id,
        client_id=client_id,
    )
    confirmation = state_cipher.decrypt_json(
        row[10],
        table="bank_operations.confirmation_json",
        row_key=operation_id,
        client_id=client_id,
    )
    result_payload = (
        state_cipher.decrypt_json(
            row[19],
            table="bank_operations.result_payload_json",
            row_key=operation_id,
            client_id=client_id,
        )
        if row[19] is not None
        else None
    )
    return BankOperationRecord(
        operation_id=operation_id,
        thread_id=row[1],
        client_id=client_id,
        action=row[3],
        connection_id=row[4],
        environment=env,
        idempotency_key=row[6],
        draft_hash=row[7],
        execution_params=execution_params,
        display=display,
        confirmation=confirmation,
        supports_idempotency=bool(row[11]),
        supports_reconcile=bool(row[12]),
        status=status,
        attempt_count=int(row[14]),
        created_at=row[15],
        expires_at=row[16],
        updated_at=row[17],
        external_id=row[18],
        result_payload=result_payload,
        error_message=row[20],
        pending_request_until=row[21],
    )
