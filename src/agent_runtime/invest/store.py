"""Хранит инвестиционные черновики, версии стратегий и резервы учебных поручений."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import asdict, replace
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
import sqlite3
import threading
from typing import TYPE_CHECKING, Any

from ..privacy.errors import PrivacyStorageError
from ..shared import sqlite_utils
from .models import InvestOperation, InvestRejectedError, OperationState, PaperOrderResult, canonical_json

if TYPE_CHECKING:
    from ..privacy.store import StateCipher

_ACTIVE_STATE_CIPHER: ContextVar[StateCipher | None] = ContextVar("_INVEST_ACTIVE_STATE_CIPHER", default=None)
_DB_CIPHERS_GUARD = threading.Lock()
_DB_CIPHERS: dict[int, StateCipher] = {}

_SCHEMA = """
CREATE TABLE IF NOT EXISTS invest_operations (
    operation_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    draft_hash TEXT NOT NULL,
    status TEXT NOT NULL,
    payload TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS invest_pending_draft
ON invest_operations(thread_id) WHERE status = 'draft';
CREATE INDEX IF NOT EXISTS invest_thread_operations
ON invest_operations(thread_id, client_id, draft_hash);
CREATE TABLE IF NOT EXISTS invest_strategy_versions (
    client_id TEXT NOT NULL,
    strategy_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    status TEXT NOT NULL,
    payload TEXT NOT NULL,
    PRIMARY KEY (client_id, strategy_id, version)
);
CREATE UNIQUE INDEX IF NOT EXISTS invest_single_active_strategy
ON invest_strategy_versions(client_id, strategy_id) WHERE status = 'active';
CREATE TABLE IF NOT EXISTS invest_trade_reservations (
    order_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    strategy_id TEXT NOT NULL,
    operation_status TEXT NOT NULL,
    reserved TEXT NOT NULL,
    executed TEXT NOT NULL,
    filled_quantity INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS invest_paper_orders (
    order_id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    connection_id TEXT NOT NULL,
    request TEXT NOT NULL,
    status TEXT NOT NULL,
    filled_quantity INTEGER NOT NULL,
    executed_amount TEXT NOT NULL
);
"""


class InvestStore:
    """Записывает согласия, факты отправки, стратегии и резервы в SQLite."""

    def __init__(self, path: str | Path, *, state_cipher: StateCipher | None = None) -> None:
        """Открывает локальный SQLite-журнал, настраивает шифрование и создаёт инвестиционные таблицы.

        Аргументы:
            path: Путь к файлу SQLite или ``:memory:``.
            state_cipher: Необязательный шифратор ``StateCipher`` для защиты столбцов ``payload``.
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
            sqlite_utils._restrict_sqlite_files(self._db_path)
            with _DB_CIPHERS_GUARD:
                _DB_CIPHERS[id(self._db)] = self._state_cipher
        except BaseException:
            self._db.close()
            self._closed = True
            raise

    @property
    def db_path(self) -> Path | None:
        """Возвращает канонический путь к файлу SQLite либо ``None`` для БД в памяти."""
        return self._db_path

    def close(self) -> None:
        """Закрывает соединение после завершения вызовов подграфа."""
        with self._lock:
            if not self._closed:
                with _DB_CIPHERS_GUARD:
                    _DB_CIPHERS.pop(id(self._db), None)
                try:
                    sqlite_utils._restrict_sqlite_files(self._db_path)
                finally:
                    self._db.close()
                    self._closed = True

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Предоставляет одной записи исключительный доступ к изменяемым данным SQLite."""
        token = _ACTIVE_STATE_CIPHER.set(self._state_cipher)
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                yield self._db
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._db.execute("COMMIT")
                sqlite_utils._restrict_sqlite_files(self._db_path)
            except BaseException:
                sqlite_utils._rollback_if_active(self._db)
                sqlite_utils._restrict_sqlite_files(self._db_path)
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
                    "INSERT INTO invest_operations VALUES (?, ?, ?, ?, 'draft', ?)",
                    (
                        operation.operation_id,
                        operation.client_id,
                        operation.thread_id,
                        operation.draft_hash,
                        _encode_operation(operation, state_cipher=self._state_cipher),
                    ),
                )
            except sqlite3.IntegrityError:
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
                    "WHERE thread_id=? AND client_id=? AND status='draft'",
                    (thread_id, client_id),
                ).fetchone()
            else:
                row = self._db.execute(
                    "SELECT operation_id, client_id, payload FROM invest_operations "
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
    def _reserve(db: sqlite3.Connection, operation: InvestOperation) -> None:
        """Проверяет активность версии и остаток лимита внутри той же транзакции."""
        strategy = _get_strategy(db, operation.client_id, operation.details["strategy_id"])
        if not strategy or strategy["status"] != "active" or strategy["version"] != operation.details["version"]:
            raise InvestRejectedError("Стратегия приостановлена или её версия изменилась.")
        consumed = _consumed_budget(db, operation.client_id, strategy["strategy_id"])
        order_cost = Decimal(operation.details["cost"])
        if consumed + order_cost > Decimal(strategy["budget"]):
            raise InvestRejectedError("Недостаточно свободного бюджета стратегии.")
        db.execute(
            "INSERT INTO invest_trade_reservations VALUES (?, ?, ?, 'sending', ?, '0', 0)",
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
                "WHERE client_id=? ORDER BY strategy_id, version",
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
                "UPDATE invest_strategy_versions SET status='paused' WHERE client_id=? AND strategy_id=? AND version=?",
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
                    "UPDATE invest_strategy_versions SET status='active' WHERE client_id=? AND strategy_id=? "
                    "AND version=? AND status='paused'",
                    (operation.client_id, details["strategy_id"], details["version"]),
                )
            elif operation.action == "complete_strategy":
                if not previous or previous_version != details["version"] or previous["status"] != details["status"]:
                    raise InvestRejectedError("Версия стратегии или её состояние изменились.")
                next_status = "completed"
                db.execute(
                    "UPDATE invest_strategy_versions SET status='completed' "
                    "WHERE client_id=? AND strategy_id=? AND version=?",
                    (operation.client_id, details["strategy_id"], details["version"]),
                )
            else:
                if previous_version + 1 != details["version"]:
                    raise InvestRejectedError("Подготовлена более новая версия стратегии.")
                if _consumed_budget(db, operation.client_id, details["strategy_id"]) > Decimal(details["budget"]):
                    raise InvestRejectedError("Новый бюджет меньше суммы уже исполненных и зарезервированных покупок.")
                if previous is not None:
                    db.execute(
                        "UPDATE invest_strategy_versions SET status='superseded' WHERE client_id=? AND strategy_id=? "
                        "AND version=?",
                        (operation.client_id, details["strategy_id"], previous_version),
                    )
                encrypted_strategy = self._state_cipher.encrypt_text(
                    canonical_json(details),
                    table="invest_strategy_versions",
                    row_key=f"{details['strategy_id']}:{details['version']}",
                    client_id=operation.client_id,
                )
                db.execute(
                    "INSERT INTO invest_strategy_versions VALUES (?, ?, ?, 'active', ?)",
                    (operation.client_id, details["strategy_id"], details["version"], encrypted_strategy),
                )
            result = dict(details, status=next_status)
            result.pop("broker_connection_id")
            return _transition(
                db, operation.operation_id, ("draft",), "completed", result, state_cipher=self._state_cipher
            )

    def settle_paper_order(self, operation: InvestOperation, result: PaperOrderResult) -> bool:
        """Сохраняет фактический итог заявки и меняет резерв только по подтверждённому состоянию."""
        order_id = operation.operation_id if operation.action == "create_order" else operation.details["order_id"]
        with self.transaction() as db:
            source = _get_operation(db, order_id, state_cipher=self._state_cipher)
            previous = db.execute(
                "SELECT operation_status, filled_quantity, executed FROM invest_trade_reservations "
                "WHERE order_id=? AND client_id=?",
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
                "UPDATE invest_trade_reservations SET operation_status=?, reserved=?, executed=?, filled_quantity=? "
                "WHERE order_id=? AND filled_quantity<=?",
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

    def reject_paper_send(self, operation: InvestOperation, *, reason: str) -> bool:
        """Освобождает резерв, когда учебный адаптер подтвердил отказ до создания поручения."""
        with self.transaction() as db:
            return _reject_unplaced_order(db, operation, ("sending",), reason, state_cipher=self._state_cipher)

    def reject_expired_unplaced_order(self, operation: InvestOperation, *, clock: Callable[[], datetime]) -> bool:
        """Под той же блокировкой, что и отправка, доказывает отсутствие просроченной заявки и снимает резерв."""
        with self.transaction() as db:
            current = _get_operation(db, operation.operation_id, state_cipher=self._state_cipher)
            if current is None or current.draft_hash != operation.draft_hash or clock() < current.expires_at:
                return False
            return _reject_unplaced_order(
                db,
                operation,
                ("sending", "uncertain"),
                "Согласие истекло, заявка в учебный журнал не поступила.",
                state_cipher=self._state_cipher,
            )

    def list_orders(self, client_id: str) -> list[dict[str, Any]]:
        """Показывает журнал фактов исполнения и неосвобождённых резервов владельца."""
        with self._lock:
            rows = self._db.execute(
                "SELECT reservations.*, operations.status FROM invest_trade_reservations AS reservations "
                "JOIN invest_operations AS operations ON reservations.order_id=operations.operation_id "
                "WHERE reservations.client_id=? ORDER BY reservations.rowid",
                (client_id,),
            ).fetchall()
        return [{
            "order_id": row["order_id"], "strategy_id": row["strategy_id"],
            "status": "uncertain" if row["status"] == "uncertain" else row["operation_status"],
            "reserved_amount": row["reserved"], "executed_amount": row["executed"],
            "filled_quantity": row["filled_quantity"],
        } for row in rows]


def _resolve_conn_cipher(db: sqlite3.Connection, state_cipher: StateCipher | None) -> StateCipher:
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
    raise PrivacyStorageError("Отсутствует шифратор состояния для соединения SQLite инвестиций.")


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
    db: sqlite3.Connection,
    operation_id: str,
    *,
    state_cipher: StateCipher | None = None,
) -> InvestOperation | None:
    """Находит и расшифровывает инвестиционную операцию внутри текущей транзакции."""
    cipher = _resolve_conn_cipher(db, state_cipher)
    row = db.execute(
        "SELECT operation_id, client_id, payload FROM invest_operations WHERE operation_id=?",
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
    db: sqlite3.Connection,
    operation_id: str,
    expected: tuple[OperationState, ...],
    status: OperationState,
    result: dict[str, Any] | None,
    *,
    state_cipher: StateCipher | None = None,
    **changes: Any,
) -> bool:
    """Применяет один допустимый переход к записи под блокировкой SQLite."""
    cipher = _resolve_conn_cipher(db, state_cipher)
    operation = _get_operation(db, operation_id, state_cipher=cipher)
    if operation is None or operation.status not in expected:
        return False
    updated = replace(operation, status=status, result=result, **changes)
    db.execute(
        "UPDATE invest_operations SET status=?, payload=? WHERE operation_id=?",
        (status, _encode_operation(updated, state_cipher=cipher), operation_id),
    )
    return True


def _reject_unplaced_order(
    db: sqlite3.Connection,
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
    if db.execute("SELECT 1 FROM invest_paper_orders WHERE order_id=?", (current.operation_id,)).fetchone():
        return False
    released = db.execute(
        "UPDATE invest_trade_reservations SET operation_status='rejected', reserved='0' "
        "WHERE order_id=? AND client_id=? AND operation_status='sending' AND executed='0' AND filled_quantity=0",
        (current.operation_id, current.client_id),
    )
    if released.rowcount != 1:
        return False
    return _transition(db, current.operation_id, states, "rejected", {"reason": reason}, state_cipher=cipher)


def _get_strategy(
    db: sqlite3.Connection,
    client_id: str,
    strategy_id: str,
    *,
    state_cipher: StateCipher | None = None,
) -> dict[str, Any] | None:
    """Находит и расшифровывает текущую версию стратегии только у указанного владельца."""
    cipher = _resolve_conn_cipher(db, state_cipher)
    row = db.execute(
        "SELECT strategy_id, version, payload, status FROM invest_strategy_versions "
        "WHERE client_id=? AND strategy_id=? ORDER BY version DESC LIMIT 1",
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


def _consumed_budget(db: sqlite3.Connection, client_id: str, strategy_id: str) -> Decimal:
    """Суммирует исполнения и незакрытые резервы всех версий стратегии без округления SQLite."""
    rows = db.execute(
        "SELECT reserved, executed FROM invest_trade_reservations WHERE client_id=? AND strategy_id=?",
        (client_id, strategy_id),
    )
    return sum((Decimal(row["reserved"]) + Decimal(row["executed"]) for row in rows), Decimal(0))
