"""Проверяет инвестиционный подграф, долговечность согласий и учебных резервов."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime
from decimal import Decimal
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from src.agent_runtime.invest.graph import InvestRuntime
from src.agent_runtime.invest.http import HttpInvestClient
from src.agent_runtime.invest.models import (
    InvestConfirmationError,
    InvestOperation,
    InvestRejectedError,
    InvestResult,
    InvestTermsChangedError,
    InvestUncertainError,
    PaperOrderResult,
    Quote,
)
from src.agent_runtime.invest.store import InvestStore
from src.agent_runtime.invest.trading import PaperTradingAdapter
from tests.test_agent_runtime_bank import _mock_bank_http, _sign_bank_receipt, pki_material as pki_material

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


class _Simulation:
    """Возвращает локальные данные и может потерять успешный ответ об открытии."""

    connection_id = "test-simulation:source"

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


class _LosingPaperAdapter(PaperTradingAdapter):
    """Теряет ответ после записи заявки в постоянный учебный журнал."""

    def place_order(self, operation: InvestOperation) -> PaperOrderResult:
        """Записывает заявку и сообщает подграфу неопределённый исход."""
        super().place_order(operation)
        raise InvestUncertainError


class _PriceChangingPaperAdapter(PaperTradingAdapter):
    """Управляет изменением учебной цены перед повторной проверкой."""

    price = Decimal("250.00")

    def quote(self, instrument: str, *, now: datetime) -> Quote:
        """Возвращает выбранную тестовую цену с текущим сроком действия."""
        return replace(super().quote(instrument, now=now), price=self.price)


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
    simulation = _Simulation()
    model = _IntentModel()
    store = InvestStore(tmp_path / "runtime.sqlite")
    try:
        runtime = InvestRuntime(simulation, store, model)
        foreign = _request(
            model, runtime, "foreign", action="open_deposit", bank_account_id="foreign-bank",
            amount="1200.00", term_months=6,
        )
        assert foreign["status"] == "invest_rejected"
        draft = _deposit(model, runtime)
        assert draft["status"] == "awaiting_confirmation"
        assert simulation.send_count == 0
        with pytest.raises(InvestConfirmationError, match="Реквизиты согласия"):
            _confirm(runtime, draft, client_id="client-2")

        simulation.rate = "16.00"
        replacement = _confirm(runtime, draft)
        assert replacement["status"] == "awaiting_confirmation"
        assert replacement["confirmation"]["details"]["request"]["expected_rate"] == "16.00"
        assert simulation.send_count == 0
        assert _confirm(runtime, draft)["status"] == "operation_cancelled"

        result = _confirm(runtime, replacement)
        assert result["status"] == "operation_completed"
        assert _confirm(runtime, replacement) == result
        assert simulation.send_count == 1
    finally:
        store.close()


def test_lost_product_response_recovers_only_original_connection(tmp_path: Path) -> None:
    """Сверяет потерянный результат после рестарта и не повторяет отправку."""
    simulation = _Simulation()
    simulation.lose_response = True
    model = _IntentModel()
    path = tmp_path / "runtime.sqlite"
    store = InvestStore(path)
    try:
        runtime = InvestRuntime(simulation, store, model)
        draft = _deposit(model, runtime)
        result = _confirm(runtime, draft)
        assert result["status"] == "operation_uncertain"
        operation_id = draft["confirmation"]["operation_id"]
    finally:
        store.close()
    restarted = InvestStore(path)
    try:
        wrong_connection = _Simulation()
        wrong_connection.connection_id = "test-simulation:other"
        result = InvestRuntime(wrong_connection, restarted).reconcile_operation(operation_id, client_id=_CLIENT)
        assert result["status"] == "operation_uncertain"
        result = InvestRuntime(simulation, restarted).reconcile_operation(operation_id, client_id=_CLIENT)
        assert result["status"] == "operation_completed"
        assert simulation.send_count == 1
        assert wrong_connection.send_count == 0
    finally:
        restarted.close()


def test_proven_server_precondition_failure_requires_fresh_confirmation(tmp_path: Path) -> None:
    """Пересобирает черновик после отказа сервера до движения по старым условиям."""
    simulation = _Simulation()
    simulation.change_on_send = True
    model = _IntentModel()
    store = InvestStore(tmp_path / "runtime.sqlite")
    try:
        runtime = InvestRuntime(simulation, store, model)
        original = _deposit(model, runtime)
        updated = _confirm(runtime, original)
        assert updated["status"] == "awaiting_confirmation"
        assert updated["confirmation"]["details"]["request"]["expected_rate"] == "16.00"
        assert not simulation.receipts
        assert _confirm(runtime, original)["status"] == "operation_rejected"
        assert _confirm(runtime, updated)["status"] == "operation_completed"
        assert simulation.send_count == 2
        assert len(simulation.receipts) == 1
    finally:
        store.close()


def test_quote_change_creates_new_order_without_early_reservation(tmp_path: Path) -> None:
    """Показывает новую цену и переносит резервирование до нового согласия."""
    model = _IntentModel()
    store = InvestStore(tmp_path / "runtime.sqlite")
    try:
        trading = _PriceChangingPaperAdapter(store)
        runtime = InvestRuntime(_Simulation(), store, model, trading=trading)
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


def test_order_checks_approval_and_quote_after_obtaining_sqlite_lock(tmp_path: Path) -> None:
    """Проверяет часы внутри транзакции и освобождает резерв при истечении котировки или согласия."""
    model = _IntentModel()
    store = InvestStore(tmp_path / "runtime.sqlite")
    current_time = datetime.now(UTC)

    def locked_clock() -> datetime:
        """Возвращает момент захвата уже удерживаемой SQLite-блокировки."""
        assert store._db.in_transaction
        return current_time

    try:
        runtime = InvestRuntime(_Simulation(), store, model, trading=PaperTradingAdapter(store, clock=locked_clock))
        strategy_id = _strategy(model, runtime)
        order = _request(
            model, runtime, "order", action="create_order", strategy_id=strategy_id, instrument="SBER", quantity=8,
        )
        current_time = datetime.fromisoformat(order["confirmation"]["details"]["quote_expires_at"])
        renewed = _confirm(runtime, order)
        assert renewed["status"] == "awaiting_confirmation"
        assert store.list_orders(_CLIENT)[0]["reserved_amount"] == "0"
        current_time = datetime.fromisoformat(renewed["confirmation"]["expires_at"])
        rejected = _confirm(runtime, renewed)
        assert rejected["status"] == "operation_rejected"
        rows = store.list_orders(_CLIENT)
        assert all(row["status"] == "rejected" and row["reserved_amount"] == "0" for row in rows)
    finally:
        store.close()


def test_cancel_does_not_change_order_if_consent_expires_under_lock(tmp_path: Path) -> None:
    """Оставляет частично исполненное поручение и его резерв при просроченном согласии на отмену."""
    model = _IntentModel()
    store = InvestStore(tmp_path / "runtime.sqlite")
    current_time = datetime.now(UTC)

    def locked_clock() -> datetime:
        """Возвращает время из удерживаемой транзакции адаптера."""
        assert store._db.in_transaction
        return current_time

    try:
        runtime = InvestRuntime(_Simulation(), store, model, trading=PaperTradingAdapter(store, clock=locked_clock))
        strategy_id = _strategy(model, runtime)
        order = _request(
            model, runtime, "order", action="create_order", strategy_id=strategy_id, instrument="SBER", quantity=8,
        )
        current_time = datetime.fromisoformat(order["confirmation"]["details"]["quoted_at"])
        result = _confirm(runtime, order)
        assert result["status"] == "operation_completed"
        order_id = order["confirmation"]["operation_id"]
        cancellation = _request(model, runtime, "cancellation", action="cancel_order", order_id=order_id)
        current_time = datetime.fromisoformat(cancellation["confirmation"]["expires_at"])
        assert _confirm(runtime, cancellation)["status"] == "operation_rejected"
        row = store.list_orders(_CLIENT)[0]
        assert row["status"] == "partially_filled" and row["reserved_amount"] == "1000.00"
    finally:
        store.close()


def test_confirmation_rejects_mismatched_operation_hash_and_thread(tmp_path: Path) -> None:
    """Отличает ошибку реквизитов согласия от отказа в самой операции."""
    model = _IntentModel()
    simulation = _Simulation()
    store = InvestStore(tmp_path / "runtime.sqlite")
    try:
        runtime = InvestRuntime(simulation, store, model)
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
        assert simulation.send_count == 0
    finally:
        store.close()


@pytest.mark.parametrize(
    ("reason_amount", "reason", "expected"),
    [
        ("1200.00", "bank_movement_absent", "operation_rejected"),
        ("1200.00", "bank_idempotency_conflict", "operation_rejected"),
        ("2200.00", "bank_movement_absent", "operation_uncertain"),
        ("1200.00", "unverified_reason", "operation_uncertain"),
    ],
)
def test_recovery_requires_signed_terminal_close_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, pki_material: dict[str, Any],
    reason_amount: str, reason: str, expected: str,
) -> None:
    """Фиксирует только подписанный окончательный отказ с исходными реквизитами и суммой."""
    model = _IntentModel()
    store = InvestStore(tmp_path / "runtime.sqlite")
    attempted: list[tuple[str, str]] = []
    close_request: dict[str, str] = {}

    def fake_response(data: Any, headers: dict[str, str] | None = None) -> httpx.Response:
        """Формирует JSON-ответ симуляции для потокового чтения."""
        return httpx.Response(
            200, headers={"content-type": "application/json", **(headers or {})},
            stream=httpx.ByteStream(json.dumps(data).encode("utf-8")),
        )

    def handler(request: httpx.Request) -> httpx.Response:
        """Теряет исход закрытия и выдаёт подписанный ответ во время восстановления."""
        path = request.url.path
        attempted.append((request.method, path))
        if path.endswith("/portfolio/client-1"):
            return fake_response({"broker_accounts": [], "savings_accounts": [], "deposits": [
                {"id": "deposit-1", "client_id": _CLIENT, "status": "active", "balance": "1200.00"},
            ]})
        if path.endswith("/bank-accounts"):
            return fake_response([
                {"id": _BANK, "client_id": _CLIENT, "status": "active", "balance": "12000.00", "currency": "RUB"},
            ])
        if path.endswith("/deposit-1/close"):
            close_request.update(key=request.headers["x-idempotency-key"], nonce=request.headers["x-nonce"])
            raise httpx.ReadTimeout("Учебная потеря ответа.", request=request)
        if path.endswith("/recover"):
            signed = _sign_bank_receipt(
                pki_material["bank_key"], pki_material["bank_cert"],
                action="invest_deposit_close", status="rejected", request_nonce=close_request["nonce"],
                data={
                    "client_id": _CLIENT, "idempotency_key": close_request["key"], "deposit_id": "deposit-1",
                    "to_bank_account_id": _BANK, "requested_amount": reason_amount, "reason": reason,
                },
            )
            return fake_response(
                {"signed_receipt": signed},
                {"X-Bank-Signature": signed["signature"], "X-Receipt-ID": signed["receipt"]["receipt_id"]},
            )
        assert request.method == "GET" and path.endswith(close_request["key"])
        return httpx.Response(404)

    paths = {"CA": "ca_path", "CLIENT_CERT": "cert_path", "CLIENT_KEY": "key_path", "SERVER_CERT": "server_path"}
    monkeypatch.setenv("AGENT_RUNTIME_INVEST_URL", "https://simulation.test")
    for name, path in paths.items():
        monkeypatch.setenv(f"AGENT_RUNTIME_INVEST_{name}", str(pki_material[path]))
    _mock_bank_http(monkeypatch, handler)
    service = HttpInvestClient.from_env()
    assert service is not None
    try:
        runtime = InvestRuntime(service, store, model)
        draft = _request(model, runtime, "close", action="close_deposit", product_id="deposit-1", bank_account_id=_BANK)
        assert _confirm(runtime, draft)["status"] == "operation_uncertain"
        confirmation = draft["confirmation"]
        assert confirmation is not None
        # Истёкшее согласие допускает только чтение. Ответ 404 не разрешает новый POST.
        with monkeypatch.context() as expired:
            from src.agent_runtime.privacy.store import PrivacyStore
            expired.setattr(PrivacyStore, "_is_expired", staticmethod(lambda *args, **kw: True))
            before = len(attempted)
            unknown = runtime.reconcile_operation(confirmation["operation_id"], client_id=_CLIENT)
            assert unknown["status"] == "operation_uncertain"
            assert [method for method, _ in attempted[before:]] == ["GET"]
        reconciled = runtime.reconcile_operation(confirmation["operation_id"], client_id=_CLIENT)
        assert len([entry for entry in attempted if entry == ("POST", "/invest/deposits/deposit-1/close")]) == 1
        assert attempted[-1][0] == "POST" and attempted[-1][1].endswith("/recover")
        assert reconciled["status"] == expected
        if expected == "operation_rejected":
            result = reconciled["invest_data"]["result"]
            assert result["receipt_id"] and result["expected_returned_amount"] == "1200.00"
            assert "returned_amount" not in result
            assert result["reason_code"] == reason
    finally:
        store.close()


@pytest.mark.parametrize("mark_uncertain", [False, True], ids=["sending", "uncertain"])
def test_expired_unplaced_paper_order_releases_budget_after_restart(tmp_path: Path, mark_uncertain: bool) -> None:
    """Снимает резерв лишь по исходному SQLite-журналу и блокирует запоздалую отправку."""
    model = _IntentModel()
    simulation = _Simulation()
    path = tmp_path / "runtime.sqlite"
    store = InvestStore(path)
    try:
        runtime = InvestRuntime(simulation, store, model, trading=PaperTradingAdapter(store))
        strategy_id = _strategy(model, runtime)
        order = _request(
            model, runtime, "first-order", action="create_order", strategy_id=strategy_id,
            instrument="SBER", quantity=8,
        )
        confirmation = order["confirmation"]
        assert confirmation is not None
        order_id = confirmation["operation_id"]
        operation = store.get(order_id)
        assert operation is not None
        assert store.begin_send(operation, sent_at=datetime.now(UTC), nonce="paper-request")
        operation = store.get(order_id)
        assert operation is not None and operation.status == "sending"
        if mark_uncertain:
            assert store.finish(order_id, ("sending",), "uncertain")
        assert store.list_orders(_CLIENT)[0]["reserved_amount"] == "2000.00"
    finally:
        store.close()

    restarted = InvestStore(path)
    current_time = datetime.now(UTC)

    def locked_clock() -> datetime:
        """Измеряет срок уже под исключительной блокировкой журнала."""
        assert restarted._db.in_transaction
        return current_time

    try:
        paper = PaperTradingAdapter(restarted, clock=locked_clock)
        runtime = InvestRuntime(simulation, restarted, model, trading=paper)
        assert runtime.reconcile_operation(order_id, client_id=_CLIENT)["status"] == "operation_uncertain"
        current_time = operation.expires_at
        substitute = InvestRuntime(simulation, restarted, trading=_LosingPaperAdapter(restarted, clock=locked_clock))
        assert substitute.reconcile_operation(order_id, client_id=_CLIENT)["status"] == "operation_uncertain"
        assert restarted.list_orders(_CLIENT)[0]["reserved_amount"] == "2000.00"
        failed = runtime.reconcile_operation(order_id, client_id=_CLIENT)
        assert failed["status"] == "operation_rejected"
        assert runtime.reconcile_operation(order_id, client_id=_CLIENT) == failed
        assert restarted.list_orders(_CLIENT)[0]["reserved_amount"] == "0"
        with pytest.raises(InvestRejectedError, match="Согласие истекло"):
            paper.place_order(operation)
        current_time = datetime.fromisoformat(operation.details["quoted_at"])
        with pytest.raises(InvestRejectedError, match="резерва"):
            paper.place_order(operation)
        assert paper.reconcile(order_id, client_id=_CLIENT) is None

        current_time = datetime.now(UTC)
        next_order = _request(
            model, runtime, "next-order", action="create_order", strategy_id=strategy_id, instrument="SBER", quantity=8,
        )
        current_time = datetime.fromisoformat(next_order["confirmation"]["details"]["quoted_at"])
        assert _confirm(runtime, next_order)["status"] == "operation_completed"
    finally:
        restarted.close()


def test_concurrent_orders_reserve_budget_once_across_sqlite_connections(tmp_path: Path) -> None:
    """Оставляет ровно один резерв на два параллельных подтверждения по 2000 рублей."""
    simulation = _Simulation()
    model = _IntentModel()
    path = tmp_path / "runtime.sqlite"
    stores = (InvestStore(path), InvestStore(path))
    try:
        first = InvestRuntime(simulation, stores[0], model, trading=PaperTradingAdapter(stores[0]))
        second = InvestRuntime(simulation, stores[1], model, trading=PaperTradingAdapter(stores[1]))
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
    simulation = _Simulation()
    model = _IntentModel()
    path = tmp_path / "runtime.sqlite"
    store = InvestStore(path)
    try:
        runtime = InvestRuntime(simulation, store, model, trading=_LosingPaperAdapter(store))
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
        runtime = InvestRuntime(simulation, restarted, model, trading=PaperTradingAdapter(restarted))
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
    store = InvestStore(tmp_path / "runtime.sqlite")
    try:
        runtime = InvestRuntime(_Simulation(), store, model, trading=PaperTradingAdapter(store))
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
