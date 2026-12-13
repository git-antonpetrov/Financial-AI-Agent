"""Хранит операции цифрового рубля, активированные контракты и контекст диалога в SQLite."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import datetime
import json
from pathlib import Path
import sqlite3
import threading
from typing import TYPE_CHECKING, Any

from ..privacy.errors import PrivacyStorageError
from ..shared import sqlite_utils
from .models import (
    DigitalContractState,
    DigitalOperation,
    DigitalOperationState,
    DigitalRejectedError,
    canonical_json,
    sanitize_wallet_text,
)

if TYPE_CHECKING:
    from ..privacy.store import StateCipher

_SCHEMA = """
CREATE TABLE IF NOT EXISTS digital_operations (
    operation_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    draft_hash TEXT NOT NULL,
    contract_hash TEXT,
    status TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS digital_pending_draft
ON digital_operations(thread_id) WHERE status = 'draft';
CREATE INDEX IF NOT EXISTS digital_thread_operations
ON digital_operations(thread_id, client_id, draft_hash);

CREATE TABLE IF NOT EXISTS digital_contracts (
    contract_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    client_id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    contract_hash TEXT NOT NULL,
    creator_wallet_id TEXT NOT NULL,
    receiver_wallet_id TEXT NOT NULL,
    amount TEXT NOT NULL,
    allow_cancel INTEGER NOT NULL,
    status TEXT NOT NULL,
    payload TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    PRIMARY KEY (contract_id, client_id)
);
CREATE INDEX IF NOT EXISTS digital_contracts_client
ON digital_contracts(client_id, status);

CREATE TABLE IF NOT EXISTS digital_dialog_context (
    thread_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"""


class DigitalStore:
    """Управляет SQLite-журналом операций цифрового рубля и состоянием контрактов."""

    def __init__(self, path: str | Path, *, state_cipher: StateCipher | None = None) -> None:
        """Открывает локальный SQLite-файл или базу в памяти, настраивает шифрование и таблицы.

        Аргументы:
            path: Путь к файлу SQLite или ``:memory:``.
            state_cipher: Необязательный шифратор ``StateCipher`` для защиты колонок ``payload``.
        """
        self._lock = threading.RLock()
        self._db_path = sqlite_utils._resolve_file_db_path(path)
        self._state_cipher = (
            state_cipher if state_cipher is not None else sqlite_utils.resolve_state_cipher(path)
        )
        self._db = sqlite_utils._open_sqlite(path)
        self._closed = False
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA synchronous=FULL")
        try:
            self._db.executescript(_SCHEMA)
            _ensure_composite_contracts_pk(self._db)
            sqlite_utils._restrict_sqlite_files(self._db_path)
        except BaseException:
            self._db.close()
            self._closed = True
            raise

    @property
    def db_path(self) -> Path | None:
        """Возвращает канонический путь к файлу SQLite либо ``None`` для БД в памяти."""
        return self._db_path

    def close(self) -> None:
        """Закрывает соединение с SQLite."""
        with self._lock:
            if not self._closed:
                try:
                    sqlite_utils._restrict_sqlite_files(self._db_path)
                finally:
                    self._db.close()
                    self._closed = True

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Обеспечивает исключительную транзакцию ``BEGIN IMMEDIATE`` в SQLite."""
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._db.execute("COMMIT")
                sqlite_utils._restrict_sqlite_files(self._db_path)
            except BaseException:
                sqlite_utils._rollback_if_active(self._db)
                raise

    def save_draft(self, operation: DigitalOperation, *, replace_op: DigitalOperation | None = None) -> None:
        """Сохраняет черновик или атомарно заменяет прежний черновик в потоке."""
        with self.transaction() as db:
            if replace_op is not None:
                if not _transition(
                    db, replace_op.operation_id, ("draft",), "cancelled", None, state_cipher=self._state_cipher
                ):
                    raise DigitalRejectedError("Исходный черновик уже обработан.")
            try:
                db.execute(
                    "INSERT INTO digital_operations (operation_id, client_id, thread_id, draft_hash, contract_hash, "
                    "status, payload) VALUES (?, ?, ?, ?, ?, 'draft', ?)",
                    (
                        operation.operation_id,
                        operation.client_id,
                        operation.thread_id,
                        operation.draft_hash,
                        operation.contract_hash,
                        _encode_operation(operation, state_cipher=self._state_cipher),
                    ),
                )
            except sqlite3.IntegrityError:
                raise DigitalRejectedError("В этом потоке уже ожидается подтверждение операции.") from None

    def get(self, operation_id: str) -> DigitalOperation | None:
        """Возвращает сохранённую операцию по идентификатору или ``None``."""
        with self._lock:
            return _get_operation(self._db, operation_id, state_cipher=self._state_cipher)

    def find(self, thread_id: str, client_id: str, draft_hash: str | None = None) -> DigitalOperation | None:
        """Находит операцию по точному хешу либо активный черновик в потоке владельца."""
        with self._lock:
            if draft_hash is None:
                row = self._db.execute(
                    "SELECT operation_id, client_id, payload FROM digital_operations "
                    "WHERE thread_id=? AND client_id=? AND status='draft'",
                    (thread_id, client_id),
                ).fetchone()
            else:
                row = self._db.execute(
                    "SELECT operation_id, client_id, payload FROM digital_operations "
                    "WHERE thread_id=? AND client_id=? AND draft_hash=?",
                    (thread_id, client_id, draft_hash),
                ).fetchone()
        return (
            _decode_operation(
                row["payload"],
                operation_id=row["operation_id"],
                client_id=row["client_id"],
                state_cipher=self._state_cipher,
            )
            if row
            else None
        )

    def finish(
        self,
        operation_id: str,
        expected: tuple[DigitalOperationState, ...],
        status: DigitalOperationState,
        result: dict[str, Any] | None = None,
    ) -> bool:
        """Выполняет допустимый переход состояния операции в одной транзакции."""
        with self.transaction() as db:
            return _transition(db, operation_id, expected, status, result, state_cipher=self._state_cipher)

    def begin_send(self, operation: DigitalOperation, *, sent_at: datetime, nonce: str) -> bool:
        """Атомарно фиксирует ``nonce`` и время ``sent_at`` до отправки HTTP-запроса."""
        with self.transaction() as db:
            current = _get_operation(db, operation.operation_id, state_cipher=self._state_cipher)
            if current is None or current.status != "draft" or sent_at >= current.expires_at:
                return False
            return _transition(
                db,
                current.operation_id,
                ("draft",),
                "sending",
                None,
                state_cipher=self._state_cipher,
                nonce=nonce,
                sent_at=sent_at,
            )

    def cancel_pending(self, thread_id: str, *, client_id: str, clear_dialog: bool = True) -> bool:
        """Отменяет ожидающий черновик и при необходимости очищает контекст диалога потока."""
        with self.transaction() as db:
            cancelled = False
            row = db.execute(
                "SELECT operation_id FROM digital_operations WHERE thread_id=? AND client_id=? AND status='draft'",
                (thread_id, client_id),
            ).fetchone()
            if row is not None:
                cancelled = _transition(
                    db,
                    row["operation_id"],
                    ("draft",),
                    "cancelled",
                    {"reason": "Отменено переходом к новому запросу."},
                    state_cipher=self._state_cipher,
                )
            if clear_dialog:
                db.execute(
                    "DELETE FROM digital_dialog_context WHERE thread_id=? AND client_id=?",
                    (thread_id, client_id),
                )
            return cancelled

    def save_contract(
        self,
        *,
        contract_id: str,
        operation: DigitalOperation,
        creator_wallet_id: str,
        receiver_wallet_id: str,
        amount: str,
        allow_cancel: bool,
        status: DigitalContractState,
        payload: dict[str, Any],
    ) -> None:
        """Сохраняет карточку и завершает активацию в одной транзакции журнала."""
        encrypted_payload = self._state_cipher.encrypt_text(
            canonical_json(payload),
            table="digital_contracts",
            row_key=contract_id,
            client_id=operation.client_id,
        )
        with self.transaction() as db:
            if not _transition(
                db, operation.operation_id, ("sending", "uncertain"), "completed", payload,
                state_cipher=self._state_cipher,
            ):
                return
            db.execute(
                """
                INSERT INTO digital_contracts (
                    contract_id, operation_id, client_id, thread_id, connection_id,
                    contract_hash, creator_wallet_id, receiver_wallet_id, amount,
                    allow_cancel, status, payload, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(contract_id, client_id) DO NOTHING
                """,
                (
                    contract_id,
                    operation.operation_id,
                    operation.client_id,
                    operation.thread_id,
                    operation.connection_id,
                    operation.contract_hash or "",
                    creator_wallet_id,
                    receiver_wallet_id,
                    amount,
                    1 if allow_cancel else 0,
                    status,
                    encrypted_payload,
                    sqlite_utils._now_iso(),
                ),
            )

    def finish_contract_cancellation(self, operation: DigitalOperation, payload: dict[str, Any]) -> None:
        """Завершает отмену и обновляет принадлежащую подключению карточку в одной транзакции."""
        contract_id = str(payload["contract_id"])
        encrypted_payload = self._state_cipher.encrypt_text(
            canonical_json(payload),
            table="digital_contracts",
            row_key=contract_id,
            client_id=operation.client_id,
        )
        with self.transaction() as db:
            if not _transition(
                db, operation.operation_id, ("sending", "uncertain"), "completed", payload,
                state_cipher=self._state_cipher,
            ):
                return
            db.execute(
                """
                UPDATE digital_contracts SET status='cancelled', payload=?, updated_at=?
                WHERE contract_id=? AND client_id=? AND connection_id=?
                AND status NOT IN ('executed', 'expired', 'failed', 'cancelled')
                """,
                (
                    encrypted_payload,
                    sqlite_utils._now_iso(),
                    contract_id,
                    operation.client_id,
                    operation.connection_id,
                ),
            )

    def update_contract_status(
        self,
        contract_id: str,
        *,
        client_id: str,
        connection_id: str,
        status: DigitalContractState,
        payload: dict[str, Any],
    ) -> bool:
        """Обновляет статус и снимок событий незавершённого контракта владельца."""
        encrypted_payload = self._state_cipher.encrypt_text(
            canonical_json(payload),
            table="digital_contracts",
            row_key=contract_id,
            client_id=client_id,
        )
        with self.transaction() as db:
            cur = db.execute(
                """
                UPDATE digital_contracts SET status=?, payload=?, updated_at=?
                WHERE contract_id=? AND client_id=? AND connection_id=?
                AND status IN ('reserved', 'awaiting_events')
                """,
                (
                    status,
                    encrypted_payload,
                    sqlite_utils._now_iso(),
                    contract_id,
                    client_id,
                    connection_id,
                ),
            )
            return cur.rowcount > 0

    def get_contract(self, contract_id: str, *, client_id: str) -> dict[str, Any] | None:
        """Возвращает сохранённые метаданные смарт-контракта по идентификатору и владельцу."""
        with self._lock:
            row = self._db.execute(
                "SELECT * FROM digital_contracts WHERE contract_id=? AND client_id=?",
                (contract_id, client_id),
            ).fetchone()
        if row is None:
            return None
        return _decode_contract_row(row, state_cipher=self._state_cipher)

    def list_contracts(self, client_id: str) -> list[dict[str, Any]]:
        """Возвращает все сохранённые смарт-контракты указанного клиента."""
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM digital_contracts WHERE client_id=? ORDER BY rowid",
                (client_id,),
            ).fetchall()
        return [_decode_contract_row(row, state_cipher=self._state_cipher) for row in rows]

    def get_dialog_context(self, thread_id: str, client_id: str) -> dict[str, Any] | None:
        """Возвращает сохранённый и расшифрованный контекст уточнения для потока и клиента."""
        with self._lock:
            row = self._db.execute(
                "SELECT payload FROM digital_dialog_context WHERE thread_id=? AND client_id=?",
                (thread_id, client_id),
            ).fetchone()
        if row is None:
            return None
        parsed = self._state_cipher.decrypt_json(
            row["payload"],
            table="digital_dialog_context",
            row_key=thread_id,
            client_id=client_id,
        )
        return parsed if isinstance(parsed, dict) else None

    def save_dialog_context(self, thread_id: str, client_id: str, context: dict[str, Any]) -> None:
        """Сохраняет зашифрованный контекст многошагового диалога по потоку, запрещая чужое чтение."""
        safe_context = _sanitize_dialog_context(context)
        encrypted_payload = self._state_cipher.encrypt_text(
            canonical_json(safe_context),
            table="digital_dialog_context",
            row_key=thread_id,
            client_id=client_id,
        )
        with self.transaction() as db:
            cursor = db.execute(
                """
                INSERT INTO digital_dialog_context (thread_id, client_id, payload, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(thread_id) DO UPDATE SET
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                WHERE digital_dialog_context.client_id = excluded.client_id
                """,
                (thread_id, client_id, encrypted_payload, sqlite_utils._now_iso()),
            )
            if cursor.rowcount != 1:
                raise PermissionError("Контекст диалога цифрового рубля принадлежит другому клиенту.")

    def clear_dialog_context(self, thread_id: str, client_id: str) -> None:
        """Удаляет временный контекст диалога после завершения подготовки черновика."""
        with self.transaction() as db:
            db.execute(
                "DELETE FROM digital_dialog_context WHERE thread_id=? AND client_id=?",
                (thread_id, client_id),
            )


def _encode_operation(operation: DigitalOperation, *, state_cipher: StateCipher) -> str:
    """Кодирует и шифрует операцию в формате ``PENC1:`` без использования pickle."""
    data = asdict(operation)
    for field in ("prepared_at", "expires_at", "sent_at"):
        if isinstance(data[field], datetime):
            data[field] = data[field].isoformat()
    return state_cipher.encrypt_text(
        canonical_json(data),
        table="digital_operations",
        row_key=operation.operation_id,
        client_id=operation.client_id,
    )


def _decode_operation(
    data: str,
    *,
    operation_id: str,
    client_id: str,
    state_cipher: StateCipher,
) -> DigitalOperation:
    """Расшифровывает и декодирует операцию с восстановлением временных меток ISO-8601."""
    fields = state_cipher.decrypt_json(
        data,
        table="digital_operations",
        row_key=operation_id,
        client_id=client_id,
    )
    for field in ("prepared_at", "expires_at", "sent_at"):
        if fields[field] is not None:
            fields[field] = datetime.fromisoformat(fields[field])
    return DigitalOperation(**fields)


def _get_operation(
    db: sqlite3.Connection,
    operation_id: str,
    *,
    state_cipher: StateCipher,
) -> DigitalOperation | None:
    """Читает и расшифровывает запись операции внутри активной транзакции или блокировки."""
    row = db.execute(
        "SELECT operation_id, client_id, payload FROM digital_operations WHERE operation_id=?",
        (operation_id,),
    ).fetchone()
    return (
        _decode_operation(
            row["payload"],
            operation_id=row["operation_id"],
            client_id=row["client_id"],
            state_cipher=state_cipher,
        )
        if row
        else None
    )


def _transition(
    db: sqlite3.Connection,
    operation_id: str,
    expected: tuple[DigitalOperationState, ...],
    status: DigitalOperationState,
    result: dict[str, Any] | None,
    *,
    state_cipher: StateCipher,
    **changes: Any,
) -> bool:
    """Обновляет статус операции только из разрешённого исходного состояния."""
    operation = _get_operation(db, operation_id, state_cipher=state_cipher)
    if operation is None or operation.status not in expected:
        return False
    updated = replace(operation, status=status, result=result, **changes)
    db.execute(
        "UPDATE digital_operations SET status=?, payload=? WHERE operation_id=?",
        (status, _encode_operation(updated, state_cipher=state_cipher), operation_id),
    )
    return True


def _ensure_composite_contracts_pk(db: sqlite3.Connection) -> None:
    """Мигрирует таблицу ``digital_contracts`` на составной ключ ``(contract_id, client_id)``."""
    rows = db.execute("PRAGMA table_info(digital_contracts)").fetchall()
    if not rows:
        return
    pk_columns = {row["name"]: int(row["pk"]) for row in rows if int(row["pk"]) > 0}
    if pk_columns == {"contract_id": 1, "client_id": 2}:
        return
    db.execute("BEGIN IMMEDIATE")
    try:
        inner_rows = db.execute("PRAGMA table_info(digital_contracts)").fetchall()
        inner_pk = {row["name"]: int(row["pk"]) for row in inner_rows if int(row["pk"]) > 0}
        if inner_pk == {"contract_id": 1, "client_id": 2}:
            db.execute("COMMIT")
            return
        db.execute("DROP TABLE IF EXISTS digital_contracts_migrated")
        db.execute(
            """
            CREATE TABLE digital_contracts_migrated (
                contract_id TEXT NOT NULL,
                operation_id TEXT NOT NULL,
                client_id TEXT NOT NULL,
                thread_id TEXT NOT NULL,
                connection_id TEXT NOT NULL,
                contract_hash TEXT NOT NULL,
                creator_wallet_id TEXT NOT NULL,
                receiver_wallet_id TEXT NOT NULL,
                amount TEXT NOT NULL,
                allow_cancel INTEGER NOT NULL,
                status TEXT NOT NULL,
                payload TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                PRIMARY KEY (contract_id, client_id)
            )
            """
        )
        db.execute(
            """
            INSERT OR IGNORE INTO digital_contracts_migrated (
                contract_id, operation_id, client_id, thread_id, connection_id,
                contract_hash, creator_wallet_id, receiver_wallet_id, amount,
                allow_cancel, status, payload, updated_at
            )
            SELECT
                contract_id, operation_id, client_id, thread_id, connection_id,
                contract_hash, creator_wallet_id, receiver_wallet_id, amount,
                allow_cancel, status, payload, updated_at
            FROM digital_contracts
            """
        )
        db.execute("DROP TABLE digital_contracts")
        db.execute("ALTER TABLE digital_contracts_migrated RENAME TO digital_contracts")
        db.execute("CREATE INDEX IF NOT EXISTS digital_contracts_client ON digital_contracts(client_id, status)")
        db.execute("COMMIT")
    except BaseException:
        sqlite_utils._rollback_if_active(db)
        raise


def _sanitize_dialog_context(value: Any, *, field_key: str | None = None) -> Any:
    """Маскирует возможные номера кошельков в полях контекста диалога перед записью в SQLite."""
    if field_key == "resolved_receiver_wallet_id":
        return value
    if isinstance(value, str):
        return sanitize_wallet_text(value)
    if isinstance(value, dict):
        return {key: _sanitize_dialog_context(item, field_key=key) for key, item in value.items()}
    if isinstance(value, list):
        return [_sanitize_dialog_context(item) for item in value]
    return value


def _decode_contract_row(row: sqlite3.Row, *, state_cipher: StateCipher) -> dict[str, Any]:
    """Преобразует строку таблицы ``digital_contracts`` с расшифровкой либо миграционным JSON-фоллбеком."""
    raw_payload = row["payload"]
    if isinstance(raw_payload, str) and raw_payload.startswith("PENC1:"):
        payload = state_cipher.decrypt_json(
            raw_payload,
            table="digital_contracts",
            row_key=row["contract_id"],
            client_id=row["client_id"],
        )
    elif isinstance(raw_payload, str) and raw_payload.lstrip().startswith("{"):
        payload = json.loads(raw_payload)
    else:
        raise PrivacyStorageError("Недопустимый формат сохранённых данных смарт-контракта.")
    return {
        "contract_id": row["contract_id"],
        "operation_id": row["operation_id"],
        "client_id": row["client_id"],
        "thread_id": row["thread_id"],
        "connection_id": row["connection_id"],
        "contract_hash": row["contract_hash"],
        "creator_wallet_id": row["creator_wallet_id"],
        "receiver_wallet_id": row["receiver_wallet_id"],
        "amount": row["amount"],
        "allow_cancel": bool(row["allow_cancel"]),
        "status": row["status"],
        "payload": payload,
        "updated_at": row["updated_at"],
    }
