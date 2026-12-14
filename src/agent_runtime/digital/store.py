"""Хранит операции цифрового рубля, активированные контракты и контекст диалога в PostgreSQL."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, replace
from datetime import datetime
from pathlib import Path
import threading
from typing import TYPE_CHECKING, Any

from ..privacy.errors import PrivacyStorageError
from ..shared import postgres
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


class DigitalStore:
    """Управляет PostgreSQL-журналом операций цифрового рубля и состоянием контрактов."""

    def __init__(self, path: str | Path | None = None, *, state_cipher: StateCipher | None = None) -> None:
        """Открывает соединение с мигрированной БД и привязывает шифратор доменного состояния."""
        self._lock = threading.RLock()
        path = postgres.state_locator() if path is None else path
        self._db_path = path
        self._state_cipher = state_cipher if state_cipher is not None else postgres.resolve_state_cipher(path)
        self._db = postgres.open_postgres(path)
        self._closed = False

    @property
    def db_path(self) -> str | Path:
        """Возвращает идентификатор хранилища для привязки privacy к той же БД."""
        return self._db_path

    def close(self) -> None:
        """Закрывает соединение с PostgreSQL."""
        with self._lock:
            if not self._closed:
                self._db.close()
                self._closed = True

    @contextmanager
    def transaction(self) -> Iterator[postgres.Connection]:
        """Сериализует составные записи до конца транзакции PostgreSQL."""
        with self._lock:
            self._db.begin_write("operations")
            try:
                yield self._db
                self._db.commit()
            except BaseException:
                postgres._rollback_if_active(self._db)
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
                    "status, payload) VALUES (%s, %s, %s, %s, %s, 'draft', %s)",
                    (
                        operation.operation_id,
                        operation.client_id,
                        operation.thread_id,
                        operation.draft_hash,
                        operation.contract_hash,
                        _encode_operation(operation, state_cipher=self._state_cipher),
                    ),
                )
            except postgres.IntegrityError:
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
                    "WHERE thread_id=%s AND client_id=%s AND status='draft'",
                    (thread_id, client_id),
                ).fetchone()
            else:
                row = self._db.execute(
                    "SELECT operation_id, client_id, payload FROM digital_operations "
                    "WHERE thread_id=%s AND client_id=%s AND draft_hash=%s",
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
                "SELECT operation_id FROM digital_operations WHERE thread_id=%s AND client_id=%s AND status='draft'",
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
                    "DELETE FROM digital_dialog_context WHERE thread_id=%s AND client_id=%s",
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
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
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
                    postgres._now_iso(),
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
                UPDATE digital_contracts SET status='cancelled', payload=%s, updated_at=%s
                WHERE contract_id=%s AND client_id=%s AND connection_id=%s
                AND status NOT IN ('executed', 'expired', 'failed', 'cancelled')
                """,
                (
                    encrypted_payload,
                    postgres._now_iso(),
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
                UPDATE digital_contracts SET status=%s, payload=%s, updated_at=%s
                WHERE contract_id=%s AND client_id=%s AND connection_id=%s
                AND status IN ('reserved', 'awaiting_events')
                """,
                (
                    status,
                    encrypted_payload,
                    postgres._now_iso(),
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
                "SELECT * FROM digital_contracts WHERE contract_id=%s AND client_id=%s",
                (contract_id, client_id),
            ).fetchone()
        if row is None:
            return None
        return _decode_contract_row(row, state_cipher=self._state_cipher)

    def list_contracts(self, client_id: str) -> list[dict[str, Any]]:
        """Возвращает все сохранённые смарт-контракты указанного клиента."""
        with self._lock:
            rows = self._db.execute(
                "SELECT * FROM digital_contracts WHERE client_id=%s ORDER BY seq",
                (client_id,),
            ).fetchall()
        return [_decode_contract_row(row, state_cipher=self._state_cipher) for row in rows]

    def get_dialog_context(self, thread_id: str, client_id: str) -> dict[str, Any] | None:
        """Возвращает сохранённый и расшифрованный контекст уточнения для потока и клиента."""
        with self._lock:
            row = self._db.execute(
                "SELECT payload FROM digital_dialog_context WHERE thread_id=%s AND client_id=%s",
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
                VALUES (%s, %s, %s, %s)
                ON CONFLICT(thread_id) DO UPDATE SET
                    payload = excluded.payload,
                    updated_at = excluded.updated_at
                WHERE digital_dialog_context.client_id = excluded.client_id
                """,
                (thread_id, client_id, encrypted_payload, postgres._now_iso()),
            )
            if cursor.rowcount != 1:
                raise PermissionError("Контекст диалога цифрового рубля принадлежит другому клиенту.")

    def clear_dialog_context(self, thread_id: str, client_id: str) -> None:
        """Удаляет временный контекст диалога после завершения подготовки черновика."""
        with self.transaction() as db:
            db.execute(
                "DELETE FROM digital_dialog_context WHERE thread_id=%s AND client_id=%s",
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
    db: postgres.Connection,
    operation_id: str,
    *,
    state_cipher: StateCipher,
) -> DigitalOperation | None:
    """Читает и расшифровывает запись операции внутри активной транзакции или блокировки."""
    row = db.execute(
        "SELECT operation_id, client_id, payload FROM digital_operations WHERE operation_id=%s",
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
    db: postgres.Connection,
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
        "UPDATE digital_operations SET status=%s, payload=%s WHERE operation_id=%s",
        (status, _encode_operation(updated, state_cipher=state_cipher), operation_id),
    )
    return True


def _sanitize_dialog_context(value: Any, *, field_key: str | None = None) -> Any:
    """Маскирует возможные номера кошельков в полях контекста диалога перед записью в PostgreSQL."""
    if field_key == "resolved_receiver_wallet_id":
        return value
    if isinstance(value, str):
        return sanitize_wallet_text(value)
    if isinstance(value, dict):
        return {key: _sanitize_dialog_context(item, field_key=key) for key, item in value.items()}
    if isinstance(value, list):
        return [_sanitize_dialog_context(item) for item in value]
    return value


def _decode_contract_row(row: postgres.Row, *, state_cipher: StateCipher) -> dict[str, Any]:
    """Проверяет привязку зашифрованной квитанции к контракту и его владельцу."""
    raw_payload = row["payload"]
    if not isinstance(raw_payload, str) or not raw_payload.startswith("PENC1:"):
        raise PrivacyStorageError("Недопустимый формат сохранённых данных смарт-контракта.")
    payload = state_cipher.decrypt_json(
        raw_payload,
        table="digital_contracts",
        row_key=row["contract_id"],
        client_id=row["client_id"],
    )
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
