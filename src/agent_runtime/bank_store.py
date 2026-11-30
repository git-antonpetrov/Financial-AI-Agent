"""Реализует потокобезопасное хранилище банковских операций и SQLite-checkpointer LangGraph."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Iterator, Sequence
from contextlib import AbstractContextManager, nullcontext
import copy
from dataclasses import replace
from datetime import UTC, datetime, timedelta
import json
import os
from pathlib import Path
import random
import secrets
import sqlite3
import stat
import tempfile
import threading
import time
from types import TracebackType
from typing import TYPE_CHECKING, Any, Protocol, runtime_checkable

from langgraph.checkpoint.base import (
    WRITES_IDX_MAP,
    BaseCheckpointSaver,
    ChannelVersions,
    Checkpoint,
    CheckpointMetadata,
    CheckpointTuple,
    get_checkpoint_id,
    get_checkpoint_metadata,
    writes_sort_key,
)
from langgraph.checkpoint.serde.base import SerializerProtocol
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer

from .bank_models import BankEnvironment, BankOperationRecord, BankOperationStatus, sanitize_card_text
from .thread_lock import lock_sqlite_thread

if TYPE_CHECKING:
    from langchain_core.runnables import RunnableConfig

_PENDING_REQUEST_WINDOW = timedelta(seconds=305)

_DEFAULT_REJECTABLE_STATUSES: tuple[BankOperationStatus, ...] = (
    "draft",
    "executing",
    "reconciling",
    "uncertain",
)
_PROTECTED_POSIX_DIRS: tuple[str, ...] = (
    "/",
    "/tmp",
    "/var",
    "/var/tmp",
    "/dev",
    "/dev/shm",
    "/run",
    "/etc",
    "/usr",
    "/home",
    "/root",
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
                updated_at=_now_iso(),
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
                updated_at=_now_iso(),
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
                updated_at=_now_iso(),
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
                updated_at=_now_iso(),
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

    def __init__(self, path: str | Path = ":memory:") -> None:
        """Открывает соединение SQLite и создаёт таблицы операций и владельцев потоков.

        Аргументы:
            path: Путь к файлу SQLite или ``:memory:`` для базы в памяти.

        Побочные эффекты:
            Создаёт файл и каталог БД (с ограничением прав ``0o700``/``0o600``) и таблицы SQLite.
        """
        self._lock = threading.RLock()
        self._cond = threading.Condition(self._lock)
        self._db_path = _resolve_file_db_path(path)
        self._conn = _open_sqlite(path)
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
                _restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
            except Exception:
                _rollback_if_active(self._conn)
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
            _restrict_sqlite_files(self._db_path)
        except BaseException:
            self._conn.close()
            raise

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
                    _restrict_sqlite_files(self._db_path)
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
                    (thread_id, client_id, _now_iso()),
                )
                _restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
                return True
            except Exception:
                _rollback_if_active(self._conn)
                raise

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
                        json.dumps(record.execution_params, ensure_ascii=False),
                        json.dumps(record.display, ensure_ascii=False),
                        json.dumps(record.confirmation, ensure_ascii=False),
                        1 if record.supports_idempotency else 0,
                        1 if record.supports_reconcile else 0,
                        record.status,
                        record.attempt_count,
                        record.created_at,
                        record.expires_at,
                        record.updated_at,
                        record.external_id,
                        json.dumps(record.result_payload, ensure_ascii=False)
                        if record.result_payload is not None
                        else None,
                        record.error_message,
                    ),
                )
                _restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
            except Exception:
                _rollback_if_active(self._conn)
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
            return _row_to_record(row) if row is not None else None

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
            return _row_to_record(row) if row is not None else None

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
                rec = _row_to_record(row)
                if (
                    rec.status != "draft"
                    or rec.client_id != client_id
                    or not secrets.compare_digest(rec.draft_hash, draft_hash)
                    or rec.connection_id != connection_id
                ):
                    self._conn.execute("COMMIT")
                    return False, rec
                now_iso = _now_iso()
                next_attempts = rec.attempt_count + 1
                self._conn.execute(
                    """
                    UPDATE bank_operations
                    SET status = 'executing', attempt_count = ?, updated_at = ?
                    WHERE operation_id = ?
                    """,
                    (next_attempts, now_iso, operation_id),
                )
                _restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
                return True, replace(rec, status="executing", attempt_count=next_attempts, updated_at=now_iso)
            except Exception:
                _rollback_if_active(self._conn)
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
                rec = _row_to_record(row)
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
                _restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
                return True, replace(
                    rec,
                    status="reconciling",
                    attempt_count=next_attempts,
                    updated_at=now_iso,
                    pending_request_until=deadline,
                )
            except Exception:
                _rollback_if_active(self._conn)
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
                    (_new_post_deadline(_row_to_record(row)), operation_id),
                )
                _restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
                return True
            except Exception:
                _rollback_if_active(self._conn)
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
                rec = _row_to_record(row)
                if rec.status not in ("executing", "reconciling", "uncertain"):
                    self._conn.execute("COMMIT")
                    return rec
                if expected_attempt is not None and rec.attempt_count != expected_attempt:
                    self._conn.execute("COMMIT")
                    return rec
                now_iso = _now_iso()
                sanitized_params = _sanitize_execution_params_pans(rec.execution_params)
                params_json = json.dumps(sanitized_params, ensure_ascii=False)
                payload_json = json.dumps(result_payload, ensure_ascii=False) if result_payload is not None else None
                self._conn.execute(
                    """
                    UPDATE bank_operations
                    SET status = 'completed', execution_params_json = ?, external_id = ?,
                        result_payload_json = ?, error_message = NULL, updated_at = ?
                    WHERE operation_id = ?
                    """,
                    (params_json, external_id, payload_json, now_iso, operation_id),
                )
                _restrict_sqlite_files(self._db_path)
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
                _rollback_if_active(self._conn)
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
                rec = _row_to_record(row)
                if rec.status in ("completed", "rejected") or rec.status not in allowed:
                    self._conn.execute("COMMIT")
                    return rec
                if expected_attempt is not None and rec.attempt_count != expected_attempt:
                    self._conn.execute("COMMIT")
                    return rec
                now_iso = _now_iso()
                sanitized_params = _sanitize_execution_params_pans(rec.execution_params)
                params_json = json.dumps(sanitized_params, ensure_ascii=False)
                self._conn.execute(
                    """
                    UPDATE bank_operations
                    SET status = 'rejected', execution_params_json = ?, error_message = ?, updated_at = ?
                    WHERE operation_id = ?
                    """,
                    (params_json, reason, now_iso, operation_id),
                )
                _restrict_sqlite_files(self._db_path)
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
                _rollback_if_active(self._conn)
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
                rec = _row_to_record(row)
                if rec.status not in ("executing", "reconciling"):
                    self._conn.execute("COMMIT")
                    return rec
                if expected_attempt is not None and rec.attempt_count != expected_attempt:
                    self._conn.execute("COMMIT")
                    return rec
                now_iso = _now_iso()
                deadline = previous_pending_request_until or rec.pending_request_until
                self._conn.execute(
                    """
                    UPDATE bank_operations
                    SET status = 'uncertain', error_message = ?, updated_at = ?, pending_request_until = ?
                    WHERE operation_id = ?
                    """,
                    (reason, now_iso, deadline, operation_id),
                )
                _restrict_sqlite_files(self._db_path)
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
                _rollback_if_active(self._conn)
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


class SqliteCheckpointSaver(BaseCheckpointSaver[str]):
    """Сохраняет контрольные точки LangGraph в SQLite без pickle-десериализации."""

    def __init__(
        self,
        path: str | Path = ":memory:",
        *,
        serde: SerializerProtocol | None = None,
    ) -> None:
        """Инициализирует таблицы контрольных точек и безопасный JSON/msgpack-сериализатор.

        Аргументы:
            path: Путь к файлу SQLite или ``:memory:``.
            serde: Необязательный сериализатор; по умолчанию ``JsonPlusSerializer(pickle_fallback=False)``.

        Побочные эффекты:
            Создаёт таблицы контрольных точек и ограничивает права доступа к файлам БД.
        """
        effective_serde = serde or JsonPlusSerializer(pickle_fallback=False, allowed_msgpack_modules=None)
        super().__init__(serde=effective_serde)
        self._lock = threading.RLock()
        self._db_path = _resolve_file_db_path(path)
        self._conn = _open_sqlite(path)
        self._closed = False
        try:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoints (
                    thread_id TEXT NOT NULL,
                    checkpoint_ns TEXT NOT NULL DEFAULT '',
                    checkpoint_id TEXT NOT NULL,
                    parent_checkpoint_id TEXT,
                    type TEXT NOT NULL,
                    checkpoint BLOB NOT NULL,
                    metadata_type TEXT NOT NULL,
                    metadata BLOB NOT NULL,
                    PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoint_blobs (
                    thread_id TEXT NOT NULL,
                    checkpoint_ns TEXT NOT NULL DEFAULT '',
                    channel TEXT NOT NULL,
                    version TEXT NOT NULL,
                    type TEXT NOT NULL,
                    blob BLOB,
                    PRIMARY KEY (thread_id, checkpoint_ns, channel, version)
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS checkpoint_writes (
                    thread_id TEXT NOT NULL,
                    checkpoint_ns TEXT NOT NULL DEFAULT '',
                    checkpoint_id TEXT NOT NULL,
                    task_id TEXT NOT NULL,
                    idx INTEGER NOT NULL,
                    channel TEXT NOT NULL,
                    type TEXT NOT NULL,
                    blob BLOB NOT NULL,
                    task_path TEXT NOT NULL DEFAULT '',
                    PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id, task_id, idx)
                )
                """
            )
            _restrict_sqlite_files(self._db_path)
        except BaseException:
            self._conn.close()
            raise

    def lock_thread(self, thread_id: str) -> AbstractContextManager[None]:
        """Сериализует чтение и запись графа одного потока файловой БД между процессами."""
        if self._db_path is None:
            return nullcontext()
        return lock_sqlite_thread(self._db_path, thread_id)

    def __enter__(self) -> "SqliteCheckpointSaver":
        """Поддерживает контекстный менеджер для закрытия соединения SQLite.

        Возвращает:
            Текущий экземпляр ``SqliteCheckpointSaver``.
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
                    _restrict_sqlite_files(self._db_path)
                finally:
                    self._conn.close()
                    self._closed = True

    def get_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        """Возвращает сохранённую контрольную точку по конфигурации или последнюю для потока.

        Аргументы:
            config: Конфигурация запуска с ключом ``configurable.thread_id``.

        Возвращает:
            Кортеж ``CheckpointTuple`` или ``None``, если точка не найдена.

        Вызывает:
            ValueError: В БД встречен запрещённый формат сериализации ``pickle``.
        """
        thread_id = str(config["configurable"]["thread_id"])
        checkpoint_ns = str(config["configurable"].get("checkpoint_ns", ""))
        checkpoint_id = get_checkpoint_id(config)
        with self._lock:
            if checkpoint_id:
                row = self._conn.execute(
                    """
                    SELECT checkpoint_id, parent_checkpoint_id, type, checkpoint, metadata_type, metadata
                    FROM checkpoints
                    WHERE thread_id = ? AND checkpoint_ns = ? AND checkpoint_id = ?
                    """,
                    (thread_id, checkpoint_ns, checkpoint_id),
                ).fetchone()
            else:
                row = self._conn.execute(
                    """
                    SELECT checkpoint_id, parent_checkpoint_id, type, checkpoint, metadata_type, metadata
                    FROM checkpoints
                    WHERE thread_id = ? AND checkpoint_ns = ?
                    ORDER BY checkpoint_id DESC
                    LIMIT 1
                    """,
                    (thread_id, checkpoint_ns),
                ).fetchone()
            if row is None:
                return None

            resolved_id, parent_id, ckpt_type, ckpt_blob, meta_type, meta_blob = row
            checkpoint_: Checkpoint = self._loads_safe(ckpt_type, ckpt_blob)
            metadata: CheckpointMetadata = self._loads_safe(meta_type, meta_blob)
            channel_values = self._load_blobs(thread_id, checkpoint_ns, checkpoint_["channel_versions"])
            pending_writes = self._load_ordered_writes(thread_id, checkpoint_ns, resolved_id)
            resolved_config: RunnableConfig = (
                config
                if checkpoint_id
                else {
                    "configurable": {
                        "thread_id": thread_id,
                        "checkpoint_ns": checkpoint_ns,
                        "checkpoint_id": resolved_id,
                    }
                }
            )
            parent_config: RunnableConfig | None = (
                {
                    "configurable": {
                        "thread_id": thread_id,
                        "checkpoint_ns": checkpoint_ns,
                        "checkpoint_id": parent_id,
                    }
                }
                if parent_id
                else None
            )
            return CheckpointTuple(
                config=resolved_config,
                checkpoint={**checkpoint_, "channel_values": channel_values},
                metadata=metadata,
                parent_config=parent_config,
                pending_writes=pending_writes,
            )

    def list(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> Iterator[CheckpointTuple]:
        """Перечисляет контрольные точки в обратном порядке с фильтрацией по метаданным и границе.

        Аргументы:
            config: Необязательная конфигурация фильтрации по потоку и пространству имён.
            filter: Необязательный фильтр по ключам метаданных.
            before: Необязательная верхняя граница ``checkpoint_id``.
            limit: Максимальное количество возвращаемых точек.

        Возвращает:
            Итератор по объектам ``CheckpointTuple``.

        Вызывает:
            ValueError: В БД встречен запрещённый формат сериализации ``pickle``.
        """
        clauses: list[str] = []
        params: list[Any] = []
        if config is not None:
            clauses.append("thread_id = ?")
            params.append(str(config["configurable"]["thread_id"]))
            if "checkpoint_ns" in config["configurable"]:
                clauses.append("checkpoint_ns = ?")
                params.append(str(config["configurable"]["checkpoint_ns"]))
            if config_checkpoint_id := get_checkpoint_id(config):
                clauses.append("checkpoint_id = ?")
                params.append(config_checkpoint_id)
        if before is not None and (before_id := get_checkpoint_id(before)):
            clauses.append("checkpoint_id < ?")
            params.append(before_id)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        results: list[CheckpointTuple] = []
        with self._lock:
            rows = self._conn.execute(
                f"""
                SELECT thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id,
                       type, checkpoint, metadata_type, metadata
                FROM checkpoints
                {where_sql}
                ORDER BY checkpoint_id DESC
                """,
                params,
            ).fetchall()

            remaining = limit
            for row in rows:
                thread_id, checkpoint_ns, checkpoint_id, parent_id, ckpt_type, ckpt_blob, meta_type, meta_blob = row
                metadata = self._loads_safe(meta_type, meta_blob)
                if filter and not all(metadata.get(key) == value for key, value in filter.items()):
                    continue
                if remaining is not None:
                    if remaining <= 0:
                        break
                    remaining -= 1
                checkpoint_: Checkpoint = self._loads_safe(ckpt_type, ckpt_blob)
                channel_values = self._load_blobs(thread_id, checkpoint_ns, checkpoint_["channel_versions"])
                pending_writes = self._load_ordered_writes(thread_id, checkpoint_ns, checkpoint_id)
                results.append(
                    CheckpointTuple(
                        config={
                            "configurable": {
                                "thread_id": thread_id,
                                "checkpoint_ns": checkpoint_ns,
                                "checkpoint_id": checkpoint_id,
                            }
                        },
                        checkpoint={**checkpoint_, "channel_values": channel_values},
                        metadata=metadata,
                        parent_config=(
                            {
                                "configurable": {
                                    "thread_id": thread_id,
                                    "checkpoint_ns": checkpoint_ns,
                                    "checkpoint_id": parent_id,
                                }
                            }
                            if parent_id
                            else None
                        ),
                        pending_writes=pending_writes,
                    )
                )
        yield from results

    def put(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        """Сохраняет контрольную точку и новые версии каналов в одной транзакции SQLite.

        Аргументы:
            config: Конфигурация потока и родительской точки.
            checkpoint: Снимок состояния графа.
            metadata: Метаданные шага выполнения.
            new_versions: Новые версии изменённых каналов.

        Возвращает:
            Обновлённую конфигурацию с новым ``checkpoint_id``.
        """
        copied = dict(checkpoint)
        thread_id = str(config["configurable"]["thread_id"])
        checkpoint_ns = str(config["configurable"].get("checkpoint_ns", ""))
        parent_checkpoint_id = config["configurable"].get("checkpoint_id")
        raw_values = copied.pop("channel_values", {})
        values: dict[str, Any] = dict(raw_values) if isinstance(raw_values, dict) else {}

        ckpt_type, ckpt_blob = self.serde.dumps_typed(copied)
        meta_type, meta_blob = self.serde.dumps_typed(get_checkpoint_metadata(config, metadata))

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for channel, version in new_versions.items():
                    if channel in values:
                        blob_type, blob_bytes = self.serde.dumps_typed(values[channel])
                    else:
                        blob_type, blob_bytes = ("empty", b"")
                    self._conn.execute(
                        """
                        INSERT OR REPLACE INTO checkpoint_blobs (thread_id, checkpoint_ns, channel, version, type, blob)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (thread_id, checkpoint_ns, channel, str(version), blob_type, blob_bytes),
                    )
                self._conn.execute(
                    """
                    INSERT OR REPLACE INTO checkpoints (
                        thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id,
                        type, checkpoint, metadata_type, metadata
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        thread_id,
                        checkpoint_ns,
                        copied["id"],
                        parent_checkpoint_id,
                        ckpt_type,
                        ckpt_blob,
                        meta_type,
                        meta_blob,
                    ),
                )
                _restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
            except Exception:
                _rollback_if_active(self._conn)
                raise

        return {
            "configurable": {
                "thread_id": thread_id,
                "checkpoint_ns": checkpoint_ns,
                "checkpoint_id": copied["id"],
            }
        }

    def put_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        """Сохраняет промежуточные записи узлов с соблюдением порядка и идемпотентности.

        Аргументы:
            config: Конфигурация потока и контрольной точки.
            writes: Последовательность пар ``(канал, значение)``.
            task_id: Идентификатор задачи LangGraph.
            task_path: Необязательный путь вложенной задачи.
        """
        thread_id = str(config["configurable"]["thread_id"])
        checkpoint_ns = str(config["configurable"].get("checkpoint_ns", ""))
        checkpoint_id = str(config["configurable"]["checkpoint_id"])

        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                for idx, (channel, value) in enumerate(writes):
                    mapped_idx = WRITES_IDX_MAP.get(channel, idx)
                    write_type, write_blob = self.serde.dumps_typed(value)
                    sql = (
                        """
                        INSERT OR IGNORE INTO checkpoint_writes (
                            thread_id, checkpoint_ns, checkpoint_id, task_id, idx, channel, type, blob, task_path
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """
                        if mapped_idx >= 0
                        else """
                        INSERT OR REPLACE INTO checkpoint_writes (
                            thread_id, checkpoint_ns, checkpoint_id, task_id, idx, channel, type, blob, task_path
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """
                    )
                    self._conn.execute(
                        sql,
                        (
                            thread_id,
                            checkpoint_ns,
                            checkpoint_id,
                            task_id,
                            mapped_idx,
                            channel,
                            write_type,
                            write_blob,
                            task_path,
                        ),
                    )
                _restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
            except Exception:
                _rollback_if_active(self._conn)
                raise

    def delete_thread(self, thread_id: str) -> None:
        """Удаляет все контрольные точки, блобы и записи указанного потока.

        Аргументы:
            thread_id: Идентификатор очищаемого потока диалога.
        """
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute("DELETE FROM checkpoints WHERE thread_id = ?", (thread_id,))
                self._conn.execute("DELETE FROM checkpoint_blobs WHERE thread_id = ?", (thread_id,))
                self._conn.execute("DELETE FROM checkpoint_writes WHERE thread_id = ?", (thread_id,))
                _restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
            except Exception:
                _rollback_if_active(self._conn)
                raise

    def get_next_version(self, current: str | None, channel: None) -> str:
        """Формирует монотонно возрастающую строковую версию канала.

        Аргументы:
            current: Текущая строка версии канала или ``None``.
            channel: Неиспользуемый аргумент интерфейса LangGraph.

        Возвращает:
            Новую лексикографически возрастающую строку версии.
        """
        if current is None:
            current_v = 0
        elif isinstance(current, int):
            current_v = current
        else:
            current_v = int(str(current).split(".")[0])
        next_v = current_v + 1
        next_h = random.random()
        return f"{next_v:032}.{next_h:016}"

    async def aget_tuple(self, config: RunnableConfig) -> CheckpointTuple | None:
        """Асинхронно возвращает контрольную точку в рабочем потоке."""
        return await asyncio.to_thread(self.get_tuple, config)

    async def alist(
        self,
        config: RunnableConfig | None,
        *,
        filter: dict[str, Any] | None = None,
        before: RunnableConfig | None = None,
        limit: int | None = None,
    ) -> AsyncIterator[CheckpointTuple]:
        """Асинхронно перечисляет контрольные точки в рабочем потоке."""
        items = await asyncio.to_thread(lambda: list(self.list(config, filter=filter, before=before, limit=limit)))
        for item in items:
            yield item

    async def aput(
        self,
        config: RunnableConfig,
        checkpoint: Checkpoint,
        metadata: CheckpointMetadata,
        new_versions: ChannelVersions,
    ) -> RunnableConfig:
        """Асинхронно сохраняет контрольную точку в рабочем потоке."""
        return await asyncio.to_thread(self.put, config, checkpoint, metadata, new_versions)

    async def aput_writes(
        self,
        config: RunnableConfig,
        writes: Sequence[tuple[str, Any]],
        task_id: str,
        task_path: str = "",
    ) -> None:
        """Асинхронно сохраняет промежуточные записи узлов в рабочем потоке."""
        await asyncio.to_thread(self.put_writes, config, writes, task_id, task_path)

    async def adelete_thread(self, thread_id: str) -> None:
        """Асинхронно удаляет все данные потока из SQLite."""
        await asyncio.to_thread(self.delete_thread, thread_id)

    def _loads_safe(self, type_name: str, payload: bytes) -> Any:
        """Десериализует данные контрольной точки с явным отклонением формата ``pickle``."""
        if type_name == "pickle":
            raise ValueError("Десериализация формата pickle запрещена.")
        return self.serde.loads_typed((type_name, payload))

    def _load_blobs(self, thread_id: str, checkpoint_ns: str, versions: ChannelVersions) -> dict[str, Any]:
        """Загружает непустые значения каналов для версий указанной контрольной точки."""
        result: dict[str, Any] = {}
        for channel, version in versions.items():
            row = self._conn.execute(
                """
                SELECT type, blob
                FROM checkpoint_blobs
                WHERE thread_id = ? AND checkpoint_ns = ? AND channel = ? AND version = ?
                """,
                (thread_id, checkpoint_ns, channel, str(version)),
            ).fetchone()
            if row is None or row[0] == "empty":
                continue
            result[channel] = self._loads_safe(row[0], row[1])
        return result

    def _load_ordered_writes(
        self,
        thread_id: str,
        checkpoint_ns: str,
        checkpoint_id: str,
    ) -> list[tuple[str, str, Any]]:
        """Загружает и сортирует отложенные записи узлов в каноническом порядке ``writes_sort_key``."""
        rows = self._conn.execute(
            """
            SELECT task_id, idx, channel, type, blob, task_path
            FROM checkpoint_writes
            WHERE thread_id = ? AND checkpoint_ns = ? AND checkpoint_id = ?
            """,
            (thread_id, checkpoint_ns, checkpoint_id),
        ).fetchall()
        ordered = sorted(rows, key=lambda item: writes_sort_key(item[5], item[0], item[1]))
        return [
            (task_id, channel, self._loads_safe(write_type, write_blob))
            for task_id, _, channel, write_type, write_blob, _ in ordered
        ]


_OPERATION_COLUMNS = (
    "operation_id, thread_id, client_id, action, connection_id, environment, "
    "idempotency_key, draft_hash, execution_params_json, display_json, confirmation_json, "
    "supports_idempotency, supports_reconcile, status, attempt_count, created_at, "
    "expires_at, updated_at, external_id, result_payload_json, error_message, pending_request_until"
)


def _resolve_file_db_path(path: str | Path) -> Path | None:
    """Возвращает путь к файлу SQLite или ``None`` для базы в памяти и отклоняет ``file:`` URI."""
    raw = str(path)
    if raw.strip().lower().startswith("file:"):
        raise ValueError("URI SQLite с префиксом file: не поддерживаются.")
    if raw == ":memory:":
        return None
    return Path(path).resolve()


def _should_restrict_directory(directory: Path, *, existed_before: bool) -> bool:
    """Определяет, безопасно ли сузить права каталога БД до ``0o700``."""
    resolved = directory.resolve()
    if resolved == resolved.parent:
        return False
    if resolved == Path.home().resolve() or resolved == Path(tempfile.gettempdir()).resolve():
        return False
    if existed_before and resolved == Path.cwd().resolve():
        return False
    if os.name == "posix":
        protected = {Path(item).resolve() for item in _PROTECTED_POSIX_DIRS}
        if resolved in protected:
            return False
        st = resolved.stat()
        if st.st_mode & stat.S_ISVTX:
            return False
        if hasattr(os, "geteuid") and st.st_uid != os.geteuid():
            return False
    return True


def _restrict_sqlite_files(target: Path | None) -> None:
    """Выставляет права ``0o600`` на файл SQLite, WAL, SHM и откатный журнал."""
    if target is None:
        return
    os.chmod(target, 0o600)
    for suffix in ("-wal", "-shm", "-journal"):
        try:
            os.chmod(Path(f"{target}{suffix}"), 0o600)
        except FileNotFoundError:
            continue


def _open_sqlite(path: str | Path) -> sqlite3.Connection:
    """Открывает соединение SQLite, создаёт каталог с правами ``0o700`` и включает WAL для файловой БД."""
    raw = str(path)
    target = _resolve_file_db_path(path)
    if target is not None:
        parent = target.parent
        missing_dirs: list[Path] = []
        cursor = parent
        while not cursor.exists():
            missing_dirs.append(cursor)
            if cursor.parent == cursor:
                break
            cursor = cursor.parent
        for directory in reversed(missing_dirs):
            directory.mkdir(mode=0o700, exist_ok=True)
            if _should_restrict_directory(directory, existed_before=False):
                os.chmod(directory, 0o700)
        if not missing_dirs and _should_restrict_directory(parent, existed_before=True):
            os.chmod(parent, 0o700)
        if os.name == "posix" and not target.exists():
            fd = os.open(target, os.O_RDWR | os.O_CREAT, 0o600)
            os.close(fd)
        if target.exists():
            os.chmod(target, 0o600)
    conn = sqlite3.connect(raw, check_same_thread=False, timeout=30.0, isolation_level=None)
    try:
        conn.execute("PRAGMA busy_timeout=5000")
        if target is not None:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            _restrict_sqlite_files(target)
    except Exception:
        conn.close()
        raise
    return conn


def _rollback_if_active(conn: sqlite3.Connection) -> None:
    """Откатывает транзакцию SQLite только при наличии активной транзакции."""
    if conn.in_transaction:
        conn.execute("ROLLBACK")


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
    known_deadline = _parse_iso_utc(record.pending_request_until)
    if known_deadline is not None:
        return known_deadline.isoformat()
    if record.status in ("executing", "reconciling", "uncertain") and record.attempt_count > 0:
        started_at = _parse_iso_utc(record.updated_at) or now
        return (started_at + _PENDING_REQUEST_WINDOW).isoformat()
    return now.isoformat()


def _new_post_deadline(record: BankOperationRecord) -> str:
    """Продлевает окно только при фактическом допуске новой отправки."""
    new_deadline = datetime.now(UTC) + _PENDING_REQUEST_WINDOW
    known_deadline = _parse_iso_utc(record.pending_request_until)
    return max(new_deadline, known_deadline or new_deadline).isoformat()


def _parse_iso_utc(raw: str | None) -> datetime | None:
    """Разбирает строку времени ISO-8601 и нормализует её в часовой пояс UTC."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        parsed = datetime.fromisoformat(raw.strip())
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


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
        updated_dt = _parse_iso_utc(rec.updated_at)
        if updated_dt is None:
            return False
        lease = timedelta(seconds=max(0.0, stale_after_seconds))
        return (now - updated_dt) >= lease
    return False


def _now_iso() -> str:
    """Возвращает текущее время UTC в формате ISO-8601."""
    return datetime.now(UTC).isoformat()


def _clone_record(record: BankOperationRecord) -> BankOperationRecord:
    """Возвращает копию записи с глубоким копированием вложенных JSON-словарей."""
    return replace(
        record,
        execution_params=copy.deepcopy(record.execution_params),
        display=copy.deepcopy(record.display),
        confirmation=copy.deepcopy(record.confirmation),
        result_payload=copy.deepcopy(record.result_payload),
    )


def _row_to_record(row: tuple[Any, ...]) -> BankOperationRecord:
    """Преобразует строку таблицы ``bank_operations`` в ``BankOperationRecord``."""
    env: BankEnvironment = "real" if row[5] == "real" else "simulation"
    status: BankOperationStatus = row[13]
    result_payload = json.loads(row[19]) if row[19] is not None else None
    return BankOperationRecord(
        operation_id=row[0],
        thread_id=row[1],
        client_id=row[2],
        action=row[3],
        connection_id=row[4],
        environment=env,
        idempotency_key=row[6],
        draft_hash=row[7],
        execution_params=json.loads(row[8]),
        display=json.loads(row[9]),
        confirmation=json.loads(row[10]),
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
