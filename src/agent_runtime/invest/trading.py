"""Исполняет учебные лимитные покупки в локальной базе без обращения к бирже."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from .models import (
    InvestOperation,
    InvestRejectedError,
    InvestTermsChangedError,
    PaperOrderResult,
    Quote,
    canonical_json,
)
from .store import InvestStore, _get_strategy

_QUOTES = {"SBER": ("250.00", 1), "GAZP": ("125.00", 1), "LKOH": ("6000.00", 1),
           "OFZ26238": ("650.00", 1), "TGLD": ("13.50", 1)}
_QUOTE_INTERVAL_SECONDS = 60
_MAX_FAVORABLE_QUOTE_CHANGE = Decimal("0.02")


class PaperTradingAdapter:
    """Предоставляет фиксированные учебные котировки и сохраняет биржевые исходы между запусками."""

    connection_id = "invest-paper:v1"
    supported_instruments = tuple(_QUOTES)

    def __init__(self, store: InvestStore, *, clock: Callable[[], datetime] | None = None) -> None:
        """Использует локальный журнал для независимой записи результата заявки."""
        self._store = store
        self._clock = clock or _utc_now

    @property
    def supports_unplaced_local_reconcile(self) -> bool:
        """Подтверждает поддержку локального снятия зависшего резерва только штатным бумажным адаптером."""
        return type(self) is PaperTradingAdapter

    def quote(self, instrument: str, *, now: datetime) -> Quote:
        """Возвращает котировку из учебного каталога с ограниченным сроком действия."""
        if instrument not in _QUOTES:
            raise InvestRejectedError("Учебная котировка для этого инструмента недоступна.")
        price, lot_size = _QUOTES[instrument]
        boundary = int(now.timestamp()) // _QUOTE_INTERVAL_SECONDS * _QUOTE_INTERVAL_SECONDS
        start = datetime.fromtimestamp(boundary, UTC)
        expires = start + timedelta(seconds=_QUOTE_INTERVAL_SECONDS * 2)
        return Quote(instrument, Decimal(price), lot_size, start, expires)

    def place_order(self, operation: InvestOperation) -> PaperOrderResult:
        """Принимает подтверждённую покупку с текущей ценой и фиксирует результат один раз."""
        details = operation.details
        request = canonical_json(details)
        with self._store.transaction() as db:
            existing = db.execute(
                "SELECT * FROM invest_paper_orders WHERE order_id=?", (operation.operation_id,),
            ).fetchone()
            if existing is not None:
                if (
                    existing["client_id"] != operation.client_id
                    or existing["connection_id"] != self.connection_id
                    or existing["request"] != request
                ):
                    raise InvestRejectedError("Параметры заявки конфликтуют с сохранённой записью.")
                return _from_row(existing)
            now = self._clock()
            if now >= operation.expires_at:
                raise InvestRejectedError("Согласие истекло до отправки учебного поручения.")
            strategy = _get_strategy(db, operation.client_id, details["strategy_id"])
            if strategy is None or strategy["status"] != "active" or strategy["version"] != details["version"]:
                raise InvestRejectedError("Стратегия приостановлена до отправки поручения.")
            if now >= datetime.fromisoformat(strategy["horizon_ends_at"]):
                raise InvestRejectedError("Горизонт стратегии истёк до отправки поручения.")
            reserved = db.execute(
                "SELECT reserved FROM invest_trade_reservations WHERE order_id=? AND client_id=? "
                "AND operation_status='sending'", (operation.operation_id, operation.client_id),
            ).fetchone()
            if reserved is None or Decimal(reserved["reserved"]) != Decimal(details["cost"]):
                raise InvestRejectedError("Учебное поручение не имеет действующего резерва.")
            quote = self.quote(details["instrument"], now=now)
            if not _quote_is_acceptable(quote, details, now):
                raise InvestTermsChangedError("Котировка изменилась перед размещением поручения.")
            result = self._fill(operation, quote)
            db.execute(
                "INSERT INTO invest_paper_orders VALUES (?, ?, ?, ?, ?, ?, ?)",
                (operation.operation_id, operation.client_id, self.connection_id, request, result.status,
                 result.filled_quantity, str(result.executed_amount)),
            )
            return result

    def _fill(self, operation: InvestOperation, quote: Quote) -> PaperOrderResult:
        """Исполняет целиком до четырёх лотов, оставляя остаток более крупной заявки открытым."""
        liquidity = 4 * quote.lot_size
        wanted = operation.details["quantity"]
        limit = Decimal(operation.details["limit_price"])
        if quote.price > limit:
            return PaperOrderResult(operation.operation_id, "open", 0, Decimal("0.00"))
        filled = min(wanted, liquidity)
        status = "filled" if filled == wanted else "partially_filled"
        return PaperOrderResult(operation.operation_id, status, filled, filled * quote.price)

    def reconcile(self, order_id: str, *, client_id: str) -> PaperOrderResult | None:
        """Возвращает последний подтверждённый статус заявки в исходном журнале."""
        with self._store.transaction() as db:
            row = db.execute(
                "SELECT * FROM invest_paper_orders WHERE order_id=? AND client_id=? AND connection_id=?",
                (order_id, client_id, self.connection_id),
            ).fetchone()
            return _from_row(row) if row else None

    def reject_expired_unplaced_order(self, operation: InvestOperation, *, journal: InvestStore) -> None:
        """Закрывает локальную отправку, если её заявка отсутствует после срока согласия."""
        if (
            journal is self._store
            and operation.action == "create_order"
            and operation.connection_id == self.connection_id
        ):
            self._store.reject_expired_unplaced_order(operation, clock=self._clock)

    def cancel(self, operation: InvestOperation) -> PaperOrderResult:
        """Отменяет остаток заявки владельца, сохраняя исполненную часть и её стоимость."""
        order_id = operation.details["order_id"]
        with self._store.transaction() as db:
            row = db.execute(
                "SELECT * FROM invest_paper_orders WHERE order_id=? AND client_id=? AND connection_id=?",
                (order_id, operation.client_id, self.connection_id),
            ).fetchone()
            if row is None or row["filled_quantity"] != operation.details["filled_quantity"] or row["status"] not in (
                operation.details["status"], "cancelled",
            ):
                raise InvestTermsChangedError("Условия отмены изменились после согласия.")
            if row["status"] != "cancelled" and self._clock() >= operation.expires_at:
                raise InvestRejectedError("Срок согласия истёк до отмены поручения.")
            db.execute("UPDATE invest_paper_orders SET status='cancelled' WHERE order_id=?", (order_id,))
            return PaperOrderResult(order_id, "cancelled", row["filled_quantity"], Decimal(row["executed_amount"]))


def _quote_is_acceptable(quote: Quote, draft: dict[str, Any], now: datetime) -> bool:
    """Отклоняет просроченную цену, изменение лота или выход цены за лимит."""
    price_limit = Decimal(draft["limit_price"])
    return (
        datetime.fromisoformat(draft["quoted_at"]) <= now < datetime.fromisoformat(draft["quote_expires_at"])
        and quote.quoted_at <= now < quote.expires_at
        and quote.instrument == draft["instrument"]
        and price_limit * (1 - _MAX_FAVORABLE_QUOTE_CHANGE) <= quote.price <= price_limit
        and quote.lot_size == draft["lot_size"]
        and draft["quantity"] % quote.lot_size == 0
        and price_limit * draft["quantity"] == Decimal(draft["cost"])
    )


def _from_row(row: Any) -> PaperOrderResult:
    """Декодирует сохранённый результат адаптера без двоичного округления."""
    return PaperOrderResult(row["order_id"], row["status"], row["filled_quantity"], Decimal(row["executed_amount"]))


def _utc_now() -> datetime:
    """Читает время UTC непосредственно в транзакции адаптера."""
    return datetime.now(UTC)
