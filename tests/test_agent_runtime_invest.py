"""Проверяет инвестиционный подграф, долговечность согласий и резервов."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import json
from pathlib import Path
from typing import Any

import pytest

from src.agent_runtime.invest.graph import InvestRuntime
from src.agent_runtime.invest.models import (
    InvestConfirmationError,
    InvestOperation,
    InvestResult,
    InvestTermsChangedError,
    InvestUncertainError,
    Quote,
    TradingOrderResult,
)
from src.agent_runtime.invest.store import InvestStore
from src.agent_runtime.shared import postgres

_CLIENT = "client-1"
_BANK = "bank-1"
_BROKER = "broker-1"
_STRATEGY = {
    "goal": "Учебная покупка", "horizon_months": 4, "liquidity": "medium",
    "instruments": ["SBER"], "budget": "3000.00", "risk": "medium",
}


class _IntentModel:
    """Хранит заранее заданный ответ модельного адаптера."""

    def __init__(self) -> None:
        """Устанавливает чтение портфеля как начальное действие."""
        self.intent: dict[str, Any] = {"action": "portfolio"}

    def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
        """Возвращает JSON намерения без обращения к внешней модели."""
        return json.dumps(self.intent)


class _Provider:
    """Возвращает локальные данные и может потерять успешный ответ об открытии."""

    connection_id = "test-provider:source"

    def __init__(self) -> None:
        """Создаёт тестовый портфель, условия и счётчик отправок."""
        self.rate = "15.00"
        self.send_count = 0
        self.lose_response = False
        self.change_on_send = False
        self.receipts: dict[str, dict[str, Any]] = {}

    def get_portfolio(self, client_id: str) -> dict[str, list[dict[str, Any]]]:
        """Предоставляет пустые вклады и один подходящий брокерский счёт."""
        return {"deposits": [], "savings_accounts": [], "broker_accounts": [
            {"id": _BROKER, "client_id": _CLIENT, "status": "active", "balance": "0.00"},
        ]}

    def get_product_terms(self) -> dict[str, Any]:
        """Предоставляет изменяемую ставку вклада и ставку накопительного счёта."""
        return {"deposit_rates": {"6": self.rate}, "savings_account_rate": "10.00"}

    def get_funding_accounts(self, client_id: str) -> list[dict[str, Any]]:
        """Возвращает собственный и чужой счета для проверки фильтра владельца."""
        return [
            {"id": _BANK, "client_id": _CLIENT, "status": "active", "balance": "12000.00", "currency": "RUB"},
            {"id": "foreign-bank", "client_id": "client-2", "status": "active", "balance": "90000.00", "currency": "RUB"},
        ]

    def get_strategies(self) -> list[dict[str, Any]]:
        """Возвращает пустой независимый каталог."""
        return []

    def execute(self, operation: InvestOperation) -> dict[str, Any]:
        """Фиксирует один исход, сохраняя реквизиты подтверждения."""
        assert operation.nonce and operation.sent_at
        self.send_count += 1
        assert operation.operation_id not in self.receipts
        if self.change_on_send:
            self.change_on_send = False
            self.rate = "16.00"
            raise InvestTermsChangedError("Ставка изменилась до движения.")
        result = {"deposit_id": "deposit-1", "rate": operation.details["request"]["expected_rate"]}
        self.receipts[operation.operation_id] = result
        if self.lose_response:
            raise InvestUncertainError
        return result

    def reconcile(self, operation: InvestOperation) -> dict[str, Any] | None:
        """Читает подтверждённый исход по исходному ключу."""
        return self.receipts.get(operation.operation_id)


class _Broker:
    """Фиксирует ответы тестового брокера независимо от локального хранилища приложения."""

    connection_id = "broker-test"
    supported_instruments = ("SBER",)
    price = Decimal("250.00")

    def __init__(self, *, lose_response: bool = False) -> None:
        """Создаёт независимый журнал ответов поставщика для проверки сверки."""
        self.orders: dict[str, TradingOrderResult] = {}
        self.lose_response = lose_response

    def quote(self, instrument: str, *, now: datetime) -> Quote:
        """Возвращает выбранную тестовую цену и срок её действия."""
        return Quote(instrument, self.price, 1, now, now + timedelta(minutes=1))

    def place_order(self, operation: InvestOperation) -> TradingOrderResult:
        """Возвращает контролируемый результат единственной разрешённой заявки."""
        assert operation.operation_id not in self.orders
        quantity = operation.details["quantity"]
        status = "partially_filled" if quantity > 4 else "filled"
        result = TradingOrderResult(operation.operation_id, status, 4, self.price * 4)
        self.orders[operation.operation_id] = result
        if self.lose_response:
            raise InvestUncertainError
        return result

    def reconcile(self, order_id: str, *, client_id: str) -> TradingOrderResult | None:
        """Возвращает уже принятый результат без новой отправки."""
        assert client_id == _CLIENT
        return self.orders.get(order_id)

    def cancel(self, operation: InvestOperation) -> TradingOrderResult:
        """Отменяет только остаток ранее принятой заявки."""
        order_id = operation.details["order_id"]
        self.orders[order_id] = replace(self.orders[order_id], status="cancelled")
        return self.orders[order_id]


def _request(model: _IntentModel, runtime: InvestRuntime, thread_id: str, **intent: Any) -> InvestResult:
    """Вызывает обычный вход инвестиционной ветки с заданным намерением."""
    model.intent = intent
    return runtime.run("Учебный запрос", client_id=_CLIENT, thread_id=thread_id)


def _confirm(runtime: InvestRuntime, draft: InvestResult, *, client_id: str = _CLIENT) -> InvestResult:
    """Обращается к отдельному входу подтверждения с полными реквизитами."""
    assert draft["status"] == "awaiting_confirmation"
    confirmation = draft["confirmation"]
    assert confirmation is not None
    return runtime.resume(
        client_id=client_id, thread_id=draft["thread_id"], approved=True,
        operation_id=confirmation["operation_id"], draft_hash=confirmation["draft_hash"],
    )


def _deposit(model: _IntentModel, runtime: InvestRuntime, thread_id: str = "deposit") -> InvestResult:
    """Готовит рублёвый вклад с заранее известными условиями."""
    return _request(
        model, runtime, thread_id, action="open_deposit", bank_account_id=_BANK, amount="1200.00", term_months=6,
    )


def _strategy(model: _IntentModel, runtime: InvestRuntime) -> str:
    """Утверждает учебную стратегию и возвращает стабильный идентификатор."""
    draft = _request(model, runtime, "strategy", action="design_strategy", broker_account_id=_BROKER, strategy=_STRATEGY)
    result = _confirm(runtime, draft)
    assert result["status"] == "operation_completed"
    return result["invest_data"]["result"]["strategy_id"]


def test_open_requires_owner_and_new_consent_for_changed_terms(tmp_path: Path) -> None:
    """Отклоняет чужой счёт и выдаёт новую версию согласия при смене ставки."""
    provider = _Provider()
    model = _IntentModel()
    store = InvestStore(tmp_path / "runtime")
    try:
        runtime = InvestRuntime(provider, store, model)
        foreign = _request(
            model, runtime, "foreign", action="open_deposit", bank_account_id="foreign-bank",
            amount="1200.00", term_months=6,
        )
        assert foreign["status"] == "invest_rejected"
        draft = _deposit(model, runtime)
        assert draft["status"] == "awaiting_confirmation"
        assert provider.send_count == 0
        with pytest.raises(InvestConfirmationError, match="Реквизиты согласия"):
            _confirm(runtime, draft, client_id="client-2")

        provider.rate = "16.00"
        replacement = _confirm(runtime, draft)
        assert replacement["status"] == "awaiting_confirmation"
        assert replacement["confirmation"]["details"]["request"]["expected_rate"] == "16.00"
        assert provider.send_count == 0
        assert _confirm(runtime, draft)["status"] == "operation_cancelled"

        result = _confirm(runtime, replacement)
        assert result["status"] == "operation_completed"
        assert _confirm(runtime, replacement) == result
        assert provider.send_count == 1
    finally:
        store.close()


def test_lost_product_response_recovers_only_original_connection(tmp_path: Path) -> None:
    """Сверяет потерянный результат после рестарта и не повторяет отправку."""
    provider = _Provider()
    provider.lose_response = True
    model = _IntentModel()
    path = tmp_path / "runtime"
    store = InvestStore(path)
    try:
        runtime = InvestRuntime(provider, store, model)
        draft = _deposit(model, runtime)
        result = _confirm(runtime, draft)
        assert result["status"] == "operation_uncertain"
        operation_id = draft["confirmation"]["operation_id"]
    finally:
        store.close()
    restarted = InvestStore(path)
    try:
        wrong_connection = _Provider()
        wrong_connection.connection_id = "test-provider:other"
        result = InvestRuntime(wrong_connection, restarted).reconcile_operation(operation_id, client_id=_CLIENT)
        assert result["status"] == "operation_uncertain"
        result = InvestRuntime(provider, restarted).reconcile_operation(operation_id, client_id=_CLIENT)
        assert result["status"] == "operation_completed"
        assert provider.send_count == 1
        assert wrong_connection.send_count == 0
    finally:
        restarted.close()


def test_proven_server_precondition_failure_requires_fresh_confirmation(tmp_path: Path) -> None:
    """Пересобирает черновик после отказа сервера до движения по старым условиям."""
    provider = _Provider()
    provider.change_on_send = True
    model = _IntentModel()
    store = InvestStore(tmp_path / "runtime")
    try:
        runtime = InvestRuntime(provider, store, model)
        original = _deposit(model, runtime)
        updated = _confirm(runtime, original)
        assert updated["status"] == "awaiting_confirmation"
        assert updated["confirmation"]["details"]["request"]["expected_rate"] == "16.00"
        assert not provider.receipts
        assert _confirm(runtime, original)["status"] == "operation_rejected"
        assert _confirm(runtime, updated)["status"] == "operation_completed"
        assert provider.send_count == 2
        assert len(provider.receipts) == 1
    finally:
        store.close()


def test_quote_change_creates_new_order_without_early_reservation(tmp_path: Path) -> None:
    """Показывает новую цену и переносит резервирование до нового согласия."""
    model = _IntentModel()
    store = InvestStore(tmp_path / "runtime")
    try:
        trading = _Broker()
        runtime = InvestRuntime(_Provider(), store, model, trading=trading)
        strategy_id = _strategy(model, runtime)
        order = _request(
            model, runtime, "order", action="create_order", strategy_id=strategy_id, instrument="SBER", quantity=4,
        )
        trading.price = Decimal("275.00")
        new_order = _confirm(runtime, order)
        assert new_order["status"] == "awaiting_confirmation"
        assert new_order["confirmation"]["details"]["limit_price"] == "275.00"
        assert store.list_orders(_CLIENT) == []
        assert _confirm(runtime, new_order)["status"] == "operation_completed"
        assert store.list_orders(_CLIENT)[0]["executed_amount"] == "1100.00"
    finally:
        store.close()


def test_confirmation_rejects_mismatched_operation_hash_and_thread(tmp_path: Path) -> None:
    """Отличает ошибку реквизитов согласия от отказа в самой операции."""
    model = _IntentModel()
    provider = _Provider()
    store = InvestStore(tmp_path / "runtime")
    try:
        runtime = InvestRuntime(provider, store, model)
        first = _deposit(model, runtime, "first")["confirmation"]
        second = _deposit(model, runtime, "second")["confirmation"]
        assert first is not None and second is not None
        with pytest.raises(InvestConfirmationError, match="Реквизиты согласия"):
            runtime.resume(
                client_id=_CLIENT, approved=True, thread_id="first",
                operation_id=first["operation_id"], draft_hash=second["draft_hash"],
            )
        with pytest.raises(InvestConfirmationError, match="Реквизиты согласия"):
            runtime.resume(
                client_id=_CLIENT, approved=True, thread_id="second",
                operation_id=first["operation_id"], draft_hash=first["draft_hash"],
            )
        assert provider.send_count == 0
    finally:
        store.close()


@pytest.mark.parametrize("legacy_receipt", [False, True])
def test_order_reservation_survives_storage_transition(tmp_path: Path, legacy_receipt: bool) -> None:
    """Защищает резерв прежней исполненной заявки без создания удалённого журнала в новой БД."""
    model = _IntentModel()
    path = tmp_path / "orders"
    store = InvestStore(path)
    try:
        runtime = InvestRuntime(_Provider(), store, model, trading=_Broker())
        strategy_id = _strategy(model, runtime)
        order = _request(
            model, runtime, "first-order", action="create_order", strategy_id=strategy_id,
            instrument="SBER", quantity=8,
        )
        order_id = order["confirmation"]["operation_id"]
        operation = store.get(order_id)
        assert operation is not None and store.begin_send(operation, sent_at=datetime.now(UTC), nonce="order-test")
        with store.transaction() as db:
            if legacy_receipt:
                db.execute("UPDATE invest_trade_reservations SET legacy_placed=TRUE WHERE order_id=%s", (order_id,))
    finally:
        store.close()

    reopened = InvestStore(path)
    try:
        pending = reopened.get(order_id)
        assert pending is not None and pending.status == "sending"
        assert reopened.reject_order_send(pending, reason="Отказ провайдера") is not legacy_receipt
        expected = Decimal("2000.00") if legacy_receipt else Decimal("0.00")
        assert Decimal(reopened.list_orders(_CLIENT)[0]["reserved_amount"]) == expected
    finally:
        reopened.close()


def test_duplicate_reservation_rolls_back_and_connection_recovers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Откатывает весь резерв при нарушении уникальности и разрешает повтор из исходного черновика."""
    model = _IntentModel()
    path = tmp_path / "rollback"
    store = InvestStore(path)
    observer = InvestStore(path)
    try:
        runtime = InvestRuntime(_Provider(), store, model, trading=_Broker())
        strategy_id = _strategy(model, runtime)
        draft = _request(
            model, runtime, "rollback", action="create_order", strategy_id=strategy_id,
            instrument="SBER", quantity=8,
        )
        operation = store.get(draft["confirmation"]["operation_id"])
        assert operation is not None
        reserve = InvestStore._reserve

        def reserve_twice(db: postgres.Connection, current: InvestOperation) -> None:
            """Имитирует повтор SQL внутри ещё не завершённой отправки."""
            reserve(db, current)
            assert observer.list_orders(_CLIENT) == []
            db.execute(
                "INSERT INTO invest_trade_reservations "
                "(order_id, client_id, strategy_id, operation_status, reserved, executed) "
                "SELECT order_id, client_id, strategy_id, operation_status, reserved, executed "
                "FROM invest_trade_reservations WHERE order_id=%s",
                (current.operation_id,),
            )

        with monkeypatch.context() as patch:
            patch.setattr(store, "_reserve", reserve_twice)
            with pytest.raises(postgres.IntegrityError):
                store.begin_send(operation, sent_at=datetime.now(UTC), nonce="duplicate")
        assert observer.list_orders(_CLIENT) == []
        assert observer.get(operation.operation_id) == operation
        assert store.begin_send(operation, sent_at=datetime.now(UTC), nonce="retry")
        assert len(observer.list_orders(_CLIENT)) == 1
    finally:
        observer.close()
        store.close()


def test_concurrent_orders_reserve_budget_once_across_postgres_connections(tmp_path: Path) -> None:
    """Оставляет ровно один резерв на два параллельных подтверждения по 2000 рублей."""
    provider = _Provider()
    model = _IntentModel()
    path = tmp_path / "runtime"
    stores = (InvestStore(path), InvestStore(path))
    try:
        first = InvestRuntime(provider, stores[0], model, trading=_Broker())
        second = InvestRuntime(provider, stores[1], model, trading=_Broker())
        strategy_id = _strategy(model, first)
        drafts = [
            _request(
                model, runtime, thread_id, action="create_order", strategy_id=strategy_id, instrument="SBER", quantity=8,
            )
            for thread_id, runtime in (("first", first), ("second", second))
        ]
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = [executor.submit(_confirm, runtime, draft)
                       for runtime, draft in zip((first, second), drafts, strict=True)]
            statuses = {job.result(timeout=10)["status"] for job in results}
        assert statuses == {"operation_completed", "operation_rejected"}
        rows = stores[0].list_orders(_CLIENT)
        assert len(rows) == 1
        assert rows[0]["status"] == "partially_filled"
        assert rows[0]["executed_amount"] == "1000.00"
        assert rows[0]["reserved_amount"] == "1000.00"
    finally:
        for store in stores:
            store.close()


def test_paused_strategy_blocks_sends_but_allows_reconcile_and_cancel(tmp_path: Path) -> None:
    """Сохраняет резерв при потере ответа, извлекает его после рестарта и отменяет остаток."""
    provider = _Provider()
    model = _IntentModel()
    path = tmp_path / "runtime"
    store = InvestStore(path)
    try:
        broker = _Broker(lose_response=True)
        runtime = InvestRuntime(provider, store, model, trading=broker)
        strategy_id = _strategy(model, runtime)
        order = _request(
            model, runtime, "order", action="create_order", strategy_id=strategy_id, instrument="SBER", quantity=8,
        )
        assert _confirm(runtime, order)["status"] == "operation_uncertain"
        order_id = order["confirmation"]["operation_id"]
        assert store.list_orders(_CLIENT)[0]["reserved_amount"] == "2000.00"
        pending = _request(
            model, runtime, "pending", action="create_order", strategy_id=strategy_id, instrument="SBER", quantity=1,
        )
        paused = _request(model, runtime, "pause", action="pause_strategy", strategy_id=strategy_id)
        assert paused["invest_data"]["strategy"]["status"] == "paused"
        assert _confirm(runtime, pending)["status"] == "operation_rejected"
    finally:
        store.close()
    restarted = InvestStore(path)
    try:
        runtime = InvestRuntime(provider, restarted, model, trading=broker)
        reconciled = runtime.reconcile_operation(order_id, client_id=_CLIENT)
        assert reconciled["status"] == "operation_completed"
        assert reconciled["invest_data"]["result"]["reserved_amount"] == "1000.00"
        cancellation = _request(model, runtime, "cancellation", action="cancel_order", order_id=order_id)
        assert _confirm(runtime, cancellation)["status"] == "operation_completed"
        rows = restarted.list_orders(_CLIENT)
        assert rows[0]["status"] == "cancelled"
        assert rows[0]["executed_amount"] == "1000.00"
        assert rows[0]["reserved_amount"] == "0.00"
    finally:
        restarted.close()

@pytest.mark.parametrize("original_provider", [None, "previous-broker"])
def test_cancel_requires_original_broker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, original_provider: str | None,
) -> None:
    """Запрещает сверку и отмену старого поручения после подмены провайдера при том же ID подключения."""
    model = _IntentModel()
    store = InvestStore(tmp_path / "runtime")
    try:
        runtime = InvestRuntime(_Provider(), store, model, trading=_Broker())
        strategy_id = _strategy(model, runtime)
        draft = _request(
            model, runtime, "order", action="create_order", strategy_id=strategy_id, instrument="SBER", quantity=8,
        )
        assert _confirm(runtime, draft)["status"] == "operation_completed"
        order_id = draft["confirmation"]["operation_id"]
        load = store.get

        def previous_order(key: str) -> InvestOperation | None:
            """Моделирует запись прежнего провайдера без изменения хэша действующего поручения."""
            order = load(key)
            if order and key == order_id:
                return replace(order, provider_id=original_provider)
            return order

        monkeypatch.setattr(store, "get", previous_order)
        for method in ("reconcile_order", "cancel_order"):
            monkeypatch.setattr(runtime._session, method, lambda *a, **kw: pytest.fail("Вызван чужой брокер"))
        for action in ("cancel_order", "reconcile_order"):
            result = _request(model, runtime, action, action=action, order_id=order_id)
            assert result["status"] == "invest_rejected"
    finally:
        store.close()
