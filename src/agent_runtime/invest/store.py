"""Хранит инвестиционные черновики, версии стратегий и резервы поручений."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, replace
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
import threading
from typing import TYPE_CHECKING, Any

from ..privacy.errors import PrivacyStorageError
from ..shared import postgres
from .models import InvestOperation, InvestRejectedError, OperationState, TradingOrderResult, canonical_json

if TYPE_CHECKING:
    from ..privacy.store import StateCipher

_ACTIVE_STATE_CIPHER: ContextVar[StateCipher | None] = ContextVar("_INVEST_ACTIVE_STATE_CIPHER", default=None)
_DB_CIPHERS_GUARD = threading.Lock()
_DB_CIPHERS: dict[int, StateCipher] = {}


class InvestStore:
    """Записывает согласия, факты отправки, стратегии и резервы в PostgreSQL."""

    def __init__(self, path: str | Path | None = None, *, state_cipher: StateCipher | None = None) -> None:
        """Открывает соединение с мигрированной БД и привязывает шифратор доменного состояния."""
        self._lock = threading.RLock()
        path = postgres.state_locator() if path is None else path
        self._db_path = path
        self._state_cipher = state_cipher if state_cipher is not None else postgres.resolve_state_cipher(path)
        self._db = postgres.open_postgres(path)
        self._closed = False
        with _DB_CIPHERS_GUARD:
            _DB_CIPHERS[id(self._db)] = self._state_cipher

    @property
    def db_path(self) -> str | Path:
        """Возвращает идентификатор хранилища для привязки privacy к той же БД."""
        return self._db_path

    def close(self) -> None:
        """Закрывает соединение после завершения вызовов подграфа."""
        with self._lock:
            if not self._closed:
                with _DB_CIPHERS_GUARD:
                    _DB_CIPHERS.pop(id(self._db), None)
                self._db.close()
                self._closed = True

    @contextmanager
    def transaction(self) -> Iterator[postgres.Connection]:
        """Предоставляет одной записи исключительный доступ к изменяемым данным PostgreSQL."""
        with self._lock:
            self._db.begin_write("operations")
            token = _ACTIVE_STATE_CIPHER.set(self._state_cipher)
            try:
                yield self._db
                self._db.commit()
            except BaseException:
                postgres._rollback_if_active(self._db)
                raise
            finally:
                _ACTIVE_STATE_CIPHER.reset(token)

    def save_draft(self, operation: InvestOperation, *, replace: InvestOperation | None = None) -> None:
        """Сохраняет черновик или атомарно заменяет прежнее согласие новой версией."""
        with self.transaction() as db:
            if replace is not None:
                if not _transition(
                    db, replace.operation_id, ("draft",), "cancelled", None, state_cipher=self._state_cipher
                ):
                    raise InvestRejectedError("Исходный черновик уже обработан.")
            try:
                db.execute(
                    "INSERT INTO invest_operations (operation_id, client_id, thread_id, draft_hash, status, payload) "
                    "VALUES (%s, %s, %s, %s, 'draft', %s)",
                    (
                        operation.operation_id,
                        operation.client_id,
                        operation.thread_id,
                        operation.draft_hash,
                        _encode_operation(operation, state_cipher=self._state_cipher),
                    ),
                )
            except postgres.IntegrityError:
                raise InvestRejectedError("В этом потоке уже ожидается подтверждение.") from None

    def get(self, operation_id: str) -> InvestOperation | None:
        """Возвращает сохранённые реквизиты операции."""
        with self._lock:
            return _get_operation(self._db, operation_id, state_cipher=self._state_cipher)

    def find(self, thread_id: str, client_id: str, draft_hash: str | None = None) -> InvestOperation | None:
        """Находит запись по точному хешу либо черновик, ожидающий подтверждения."""
        with self._lock:
            if draft_hash is None:
                row = self._db.execute(
                    "SELECT operation_id, client_id, payload FROM invest_operations "
                    "WHERE thread_id=%s AND client_id=%s AND status='draft'",
                    (thread_id, client_id),
                ).fetchone()
            else:
                row = self._db.execute(
                    "SELECT operation_id, client_id, payload FROM invest_operations "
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
        expected: tuple[OperationState, ...],
        status: OperationState,
        result: dict[str, Any] | None = None,
    ) -> bool:
        """Фиксирует исход операции, если другой вызов ещё не обработал исходное состояние."""
        with self.transaction() as db:
            return _transition(db, operation_id, expected, status, result, state_cipher=self._state_cipher)

    def begin_send(self, operation: InvestOperation, *, sent_at: datetime, nonce: str) -> bool:
        """Записывает nonce до отправки и для покупки атомарно резервирует её цену."""
        with self.transaction() as db:
            current = _get_operation(db, operation.operation_id, state_cipher=self._state_cipher)
            if current is None or current.status != "draft" or sent_at >= current.expires_at:
                return False
            if current.action == "create_order":
                self._reserve(db, current)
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

    @staticmethod
    def _reserve(db: postgres.Connection, operation: InvestOperation) -> None:
        """Проверяет активность версии и остаток лимита внутри той же транзакции."""
        strategy = _get_strategy(db, operation.client_id, operation.details["strategy_id"])
        if not strategy or strategy["status"] != "active" or strategy["version"] != operation.details["version"]:
            raise InvestRejectedError("Стратегия приостановлена или её версия изменилась.")
        consumed = _consumed_budget(db, operation.client_id, strategy["strategy_id"])
        order_cost = Decimal(operation.details["cost"])
        if consumed + order_cost > Decimal(strategy["budget"]):
            raise InvestRejectedError("Недостаточно свободного бюджета стратегии.")
        db.execute(
            "INSERT INTO invest_trade_reservations "
            "(order_id, client_id, strategy_id, operation_status, reserved, executed, filled_quantity) "
            "VALUES (%s, %s, %s, 'sending', %s, '0', 0)",
            (operation.operation_id, operation.client_id, strategy["strategy_id"], str(order_cost)),
        )

    def strategy(self, client_id: str, strategy_id: str) -> dict[str, Any] | None:
        """Возвращает последнюю подтверждённую версию стратегии владельца."""
        with self._lock:
            return _get_strategy(self._db, client_id, strategy_id, state_cipher=self._state_cipher)

    def list_strategies(self, client_id: str) -> list[dict[str, Any]]:
        """Перечисляет сохранённые версии стратегий владельца."""
        with self._lock:
            rows = self._db.execute(
                "SELECT strategy_id, version, payload, status FROM invest_strategy_versions "
                "WHERE client_id=%s ORDER BY strategy_id, version",
                (client_id,),
            ).fetchall()
        return [
            dict(
                self._state_cipher.decrypt_json(
                    row["payload"],
                    table="invest_strategy_versions",
                    row_key=f"{row['strategy_id']}:{row['version']}",
                    client_id=client_id,
                ),
                status=row["status"],
            )
            for row in rows
        ]

    def pause_strategy(self, client_id: str, strategy_id: str) -> dict[str, Any] | None:
        """Приостанавливает текущую версию в одной транзакции с проверкой её владельца."""
        with self.transaction() as db:
            strategy = _get_strategy(db, client_id, strategy_id, state_cipher=self._state_cipher)
            if strategy is None:
                return None
            if strategy["status"] not in ("active", "paused"):
                raise InvestRejectedError("Эту версию стратегии больше нельзя приостановить.")
            db.execute(
                "UPDATE invest_strategy_versions SET status='paused' "
                "WHERE client_id=%s AND strategy_id=%s AND version=%s",
                (client_id, strategy_id, strategy["version"]),
            )
            return dict(strategy, status="paused")

    def activate_strategy(self, operation: InvestOperation) -> bool:
        """Активирует подтверждённую версию и записывает её исход в той же транзакции."""
        details = operation.details
        with self.transaction() as db:
            current = _get_operation(db, operation.operation_id, state_cipher=self._state_cipher)
            if current is None or current.status != "draft" or datetime.now(UTC) >= current.expires_at:
                return False
            previous = _get_strategy(db, operation.client_id, details["strategy_id"], state_cipher=self._state_cipher)
            previous_version = previous["version"] if previous else 0
            next_status = "active"
            if operation.action == "resume_strategy":
                if previous_version != details["version"] or not previous or previous["status"] != "paused":
                    raise InvestRejectedError("Версия стратегии или её состояние изменились.")
                db.execute(
                    "UPDATE invest_strategy_versions SET status='active' WHERE client_id=%s AND strategy_id=%s "
                    "AND version=%s AND status='paused'",
                    (operation.client_id, details["strategy_id"], details["version"]),
                )
            elif operation.action == "complete_strategy":
                if not previous or previous_version != details["version"] or previous["status"] != details["status"]:
                    raise InvestRejectedError("Версия стратегии или её состояние изменились.")
                next_status = "completed"
                db.execute(
                    "UPDATE invest_strategy_versions SET status='completed' "
                    "WHERE client_id=%s AND strategy_id=%s AND version=%s",
                    (operation.client_id, details["strategy_id"], details["version"]),
                )
            else:
                if previous_version + 1 != details["version"]:
                    raise InvestRejectedError("Подготовлена более новая версия стратегии.")
                if _consumed_budget(db, operation.client_id, details["strategy_id"]) > Decimal(details["budget"]):
                    raise InvestRejectedError("Новый бюджет меньше суммы уже исполненных и зарезервированных покупок.")
                if previous is not None:
                    db.execute(
                        "UPDATE invest_strategy_versions SET status='superseded' WHERE client_id=%s AND strategy_id=%s "
                        "AND version=%s",
                        (operation.client_id, details["strategy_id"], previous_version),
                    )
                encrypted_strategy = self._state_cipher.encrypt_text(
                    canonical_json(details),
                    table="invest_strategy_versions",
                    row_key=f"{details['strategy_id']}:{details['version']}",
                    client_id=operation.client_id,
                )
                db.execute(
                    "INSERT INTO invest_strategy_versions (client_id, strategy_id, version, status, payload) "
                    "VALUES (%s, %s, %s, 'active', %s)",
                    (operation.client_id, details["strategy_id"], details["version"], encrypted_strategy),
                )
            result = dict(details, status=next_status)
            result.pop("broker_connection_id")
            return _transition(
                db, operation.operation_id, ("draft",), "completed", result, state_cipher=self._state_cipher
            )

    def settle_order(self, operation: InvestOperation, result: TradingOrderResult) -> bool:
        """Сохраняет фактический итог заявки и меняет резерв только по подтверждённому состоянию."""
        order_id = operation.operation_id if operation.action == "create_order" else operation.details["order_id"]
        with self.transaction() as db:
            source = _get_operation(db, order_id, state_cipher=self._state_cipher)
            previous = db.execute(
                "SELECT operation_status, filled_quantity, executed FROM invest_trade_reservations "
                "WHERE order_id=%s AND client_id=%s",
                (order_id, operation.client_id),
            ).fetchone()
            if (
                source is None
                or source.action != "create_order"
                or source.client_id != operation.client_id
                or source.connection_id != operation.connection_id
                or previous is None
            ):
                return False
            if (
                result.order_id != order_id
                or result.filled_quantity < previous["filled_quantity"]
                or result.executed_amount < Decimal(previous["executed"])
            ):
                return False
            terminal = {"filled", "rejected", "cancelled"}
            if previous["operation_status"] in terminal and result.status != previous["operation_status"]:
                return False
            quantity = source.details["quantity"]
            price = Decimal(source.details["limit_price"])
            if not 0 <= result.filled_quantity <= quantity or not Decimal(0) <= result.executed_amount <= (
                result.filled_quantity * price
            ):
                return False
            if result.status == "filled" and result.filled_quantity != quantity:
                return False
            if result.status == "partially_filled" and not 0 < result.filled_quantity < quantity:
                return False
            if result.status in ("open", "rejected") and result.filled_quantity != 0:
                return False
            if result.status not in terminal | {"open", "partially_filled"}:
                return False
            is_open = result.status in ("open", "partially_filled")
            reserved = (quantity - result.filled_quantity) * price if is_open else Decimal("0.00")
            if db.execute(
                "UPDATE invest_trade_reservations SET operation_status=%s, reserved=%s, "
                "executed=%s, filled_quantity=%s "
                "WHERE order_id=%s AND filled_quantity<=%s",
                (
                    result.status,
                    str(reserved),
                    str(result.executed_amount),
                    result.filled_quantity,
                    order_id,
                    result.filled_quantity,
                ),
            ).rowcount != 1:
                return False
            value = {
                "order_id": order_id,
                "status": result.status,
                "filled_quantity": result.filled_quantity,
                "executed_amount": str(result.executed_amount),
                "reserved_amount": str(reserved),
            }
            state: OperationState = "rejected" if result.status == "rejected" else "completed"
            _transition(
                db,
                source.operation_id,
                ("sending", "uncertain", "completed"),
                state,
                value,
                state_cipher=self._state_cipher,
            )
            if operation.action == "cancel_order" and result.status == "cancelled":
                _transition(
                    db,
                    operation.operation_id,
                    ("sending", "uncertain"),
                    "completed",
                    value,
                    state_cipher=self._state_cipher,
                )
            return True

    def reject_order_send(self, operation: InvestOperation, *, reason: str) -> bool:
        """Освобождает резерв, когда адаптер подтвердил отказ до создания поручения."""
        with self.transaction() as db:
            return _reject_unplaced_order(db, operation, ("sending",), reason, state_cipher=self._state_cipher)

    def list_orders(self, client_id: str) -> list[dict[str, Any]]:
        """Показывает журнал фактов исполнения и неосвобождённых резервов владельца."""
        with self._lock:
            rows = self._db.execute(
                "SELECT reservations.*, operations.status FROM invest_trade_reservations AS reservations "
                "JOIN invest_operations AS operations ON reservations.order_id=operations.operation_id "
                "WHERE reservations.client_id=%s ORDER BY reservations.seq",
                (client_id,),
            ).fetchall()
        return [{
            "order_id": row["order_id"], "strategy_id": row["strategy_id"],
            "status": "uncertain" if row["status"] == "uncertain" else row["operation_status"],
            "reserved_amount": row["reserved"], "executed_amount": row["executed"],
            "filled_quantity": row["filled_quantity"],
        } for row in rows]


def _resolve_conn_cipher(db: postgres.Connection, state_cipher: StateCipher | None) -> StateCipher:
    """Возвращает явный либо привязанный к транзакции/соединению ``StateCipher``."""
    if state_cipher is not None:
        return state_cipher
    active = _ACTIVE_STATE_CIPHER.get()
    if active is not None:
        return active
    with _DB_CIPHERS_GUARD:
        bound = _DB_CIPHERS.get(id(db))
    if bound is not None:
        return bound
    raise PrivacyStorageError("Отсутствует шифратор состояния для соединения PostgreSQL инвестиций.")


def _encode_operation(operation: InvestOperation, *, state_cipher: StateCipher) -> str:
    """Кодирует и шифрует запись операции в формате ``PENC1:`` без Python pickle."""
    data = asdict(operation)
    for field in ("prepared_at", "expires_at", "sent_at"):
        if isinstance(data[field], datetime):
            data[field] = data[field].isoformat()
    return state_cipher.encrypt_text(
        canonical_json(data),
        table="invest_operations",
        row_key=operation.operation_id,
        client_id=operation.client_id,
    )


def _decode_operation(
    data: str,
    *,
    operation_id: str,
    client_id: str,
    state_cipher: StateCipher,
) -> InvestOperation:
    """Расшифровывает и читает сохранённую запись с исходными часовыми поясами."""
    fields = state_cipher.decrypt_json(
        data,
        table="invest_operations",
        row_key=operation_id,
        client_id=client_id,
    )
    for field in ("prepared_at", "expires_at", "sent_at"):
        if fields[field] is not None:
            fields[field] = datetime.fromisoformat(fields[field])
    return InvestOperation(**fields)


def _get_operation(
    db: postgres.Connection,
    operation_id: str,
    *,
    state_cipher: StateCipher | None = None,
) -> InvestOperation | None:
    """Находит и расшифровывает инвестиционную операцию внутри текущей транзакции."""
    cipher = _resolve_conn_cipher(db, state_cipher)
    row = db.execute(
        "SELECT operation_id, client_id, payload FROM invest_operations WHERE operation_id=%s",
        (operation_id,),
    ).fetchone()
    return (
        _decode_operation(
            row["payload"],
            operation_id=row["operation_id"],
            client_id=row["client_id"],
            state_cipher=cipher,
        )
        if row
        else None
    )


def _transition(
    db: postgres.Connection,
    operation_id: str,
    expected: tuple[OperationState, ...],
    status: OperationState,
    result: dict[str, Any] | None,
    *,
    state_cipher: StateCipher | None = None,
    **changes: Any,
) -> bool:
    """Применяет один допустимый переход к записи под блокировкой PostgreSQL."""
    cipher = _resolve_conn_cipher(db, state_cipher)
    operation = _get_operation(db, operation_id, state_cipher=cipher)
    if operation is None or operation.status not in expected:
        return False
    updated = replace(operation, status=status, result=result, **changes)
    db.execute(
        "UPDATE invest_operations SET status=%s, payload=%s WHERE operation_id=%s",
        (status, _encode_operation(updated, state_cipher=cipher), operation_id),
    )
    return True


def _reject_unplaced_order(
    db: postgres.Connection,
    operation: InvestOperation,
    states: tuple[OperationState, ...],
    reason: str,
    *,
    state_cipher: StateCipher | None = None,
) -> bool:
    """Отклоняет незаписанное поручение и снимает его резерв в одной транзакции."""
    cipher = _resolve_conn_cipher(db, state_cipher)
    current = _get_operation(db, operation.operation_id, state_cipher=cipher)
    if (
        current is None
        or current.action != "create_order"
        or current.status not in states
        or current.client_id != operation.client_id
        or current.connection_id != operation.connection_id
        or current.draft_hash != operation.draft_hash
    ):
        return False
    # Сохраняет резерв ранее подтверждённого поручения при чтении старой базы.
    released = db.execute(
        "UPDATE invest_trade_reservations SET operation_status='rejected', reserved='0' "
        "WHERE order_id=%s AND client_id=%s AND operation_status='sending' AND executed='0' "
        "AND filled_quantity=0 AND NOT legacy_placed",
        (current.operation_id, current.client_id),
    )
    if released.rowcount != 1:
        return False
    return _transition(db, current.operation_id, states, "rejected", {"reason": reason}, state_cipher=cipher)


def _get_strategy(
    db: postgres.Connection,
    client_id: str,
    strategy_id: str,
    *,
    state_cipher: StateCipher | None = None,
) -> dict[str, Any] | None:
    """Находит и расшифровывает текущую версию стратегии только у указанного владельца."""
    cipher = _resolve_conn_cipher(db, state_cipher)
    row = db.execute(
        "SELECT strategy_id, version, payload, status FROM invest_strategy_versions "
        "WHERE client_id=%s AND strategy_id=%s ORDER BY version DESC LIMIT 1",
        (client_id, strategy_id),
    ).fetchone()
    if row is None:
        return None
    decrypted = cipher.decrypt_json(
        row["payload"],
        table="invest_strategy_versions",
        row_key=f"{row['strategy_id']}:{row['version']}",
        client_id=client_id,
    )
    return dict(decrypted, status=row["status"])


def _consumed_budget(db: postgres.Connection, client_id: str, strategy_id: str) -> Decimal:
    """Суммирует исполнения и незакрытые резервы всех версий стратегии без округления PostgreSQL."""
    rows = db.execute(
        "SELECT reserved, executed FROM invest_trade_reservations WHERE client_id=%s AND strategy_id=%s",
        (client_id, strategy_id),
    )
    return sum((Decimal(row["reserved"]) + Decimal(row["executed"]) for row in rows), Decimal(0))
