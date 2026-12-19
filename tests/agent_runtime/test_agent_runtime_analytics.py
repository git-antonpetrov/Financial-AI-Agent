"""Проверяет аналитический движок, периоды, часовые пояса, изоляцию снимков и маршрутизацию Supervisor."""

from __future__ import annotations

from datetime import UTC, datetime
import json
from typing import Any

import pytest

from src.agent_runtime import Supervisor
from src.agent_runtime.agents.analytics.engine import (
    DomainDataset,
    compute_market_revaluation,
    compute_period_report,
    resolve_period_bounds,
)
from src.agent_runtime.agents.analytics.graph import AnalyticsRuntime
from src.agent_runtime.agents.analytics.models import AnalyticsIntent, sanitize_analytics_text
from src.agent_runtime.agents.analytics.store import AnalyticsStore
from src.agent_runtime.shared.models import ModelCallError


_NOW = datetime(2026, 12, 4, 12, tzinfo=UTC)
_PERIOD = resolve_period_bounds(
    AnalyticsIntent(
        scenario="period_report", start_date="2026-11-01", end_date="2026-11-30", timezone="Europe/Moscow"
    ),
    now_utc=_NOW,
)


def _completed(tx_id: str, **changes: Any) -> dict[str, Any]:
    """Возвращает подтверждённую банковскую проводку в формате аналитического снимка."""
    return {
        "id": tx_id, "account_id": "acc-1", "client_id": "client-1", "category": "income",
        "operation_type": "salary", "amount": "15.00", "commission": "0.00", "status": "completed",
        "date": "2026-11-01", "time": "00:00:00",
        **changes,
    }


def _seed_bank_snapshot(store: AnalyticsStore, client_id: str = "client-1", balance: str = "1000.00") -> None:
    """Сохраняет тестовый банковский снимок с покрытием истории для заданного владельца."""
    store.save_snapshot(
        client_id=client_id,
        source="bank",
        connection_id="bank-snapshot-1",
        captured_at=_NOW,
        history_from="2026-10-01T00:00:00+00:00",
        history_to=_NOW.isoformat(),
        payload={
            "history_requested": True,
            "accounts": [{"id": "acc-1", "client_id": client_id, "currency": "RUB", "balance": balance, "status": "active"}],
            "transactions": [],
        },
    )


@pytest.mark.parametrize("transfer_type", ["transfer_out_account", "transfer_sbp", "transfer_non_sbp"])
def test_period_uses_distinct_confirmed_rows_and_keeps_ambiguous_transfers_separate(transfer_type: str) -> None:
    """Не складывает дубликаты, конфликтующие суммы или переводы с неизвестной второй стороной."""
    assert _PERIOD is not None
    salary = _completed("salary")
    result = compute_period_report(
        client_id="client-1",
        period=_PERIOD,
        requested_domains=["bank"],
        now_utc=_NOW,
        datasets={
            "bank": DomainDataset(
                "bank", "fresh", _NOW.isoformat(),
                history_from="2026-11-05T00:00:00+00:00",
                history_to=_NOW.isoformat(),
                payload={
                    "accounts": [{"id": "acc-1", "client_id": "client-1", "currency": "RUB"}],
                    "transactions": [
                        salary, salary.copy(),
                        _completed("ambiguous-date", date="2026-11-02"),
                        _completed("ambiguous-date", amount="18.00"),
                        _completed("outside", date="2026-12-01"),
                        _completed("external", category="expense", amount="3.00",
                                   counterparty_scope="external", operation_type=transfer_type),
                        _completed("unknown", category="expense", operation_type=transfer_type),
                        _completed("fee", category="expense", operation_type="service_fee", amount="2.00"),
                    ],
                },
            ),
        },
    )
    assert result["sources"]["bank"]["status"] == "insufficient_history"
    assert result["is_partial"]
    assert result["flows_by_currency"]["RUB"] == {
        "income": "15.00", "expense": "3.00", "commissions": "2.00", "net_cash_flow": "10.00",
        "internal_transfers": "0.00", "internal_breakdown": {},
    }
    unresolved = {row["reason"]: row["amount"] for row in result["unclassified"]}
    assert unresolved == {"conflicting_transaction_id": None, "unconfirmed_counterparty": "15.00"}


@pytest.mark.parametrize("bank_rows,digital_rows", [(2, 1), (1, 2)])
def test_conflicting_cross_ledger_movements_are_reported_once(bank_rows: int, digital_rows: int) -> None:
    """Показывает одну неопределённую сумму для одного конфликтующего ключа нескольких проводок."""
    assert _PERIOD is not None
    key = "test-only-unpublished-cross-ledger-key"
    captured_at = _NOW.isoformat()
    coverage = {"history_from": "2026-10-01T00:00:00+00:00", "history_to": captured_at}
    bank = DomainDataset(
        "bank", "fresh", captured_at, **coverage,
        payload={
            "accounts": [{"id": "acc-1", "client_id": "client-1", "currency": "RUB"}],
            "transactions": [
                _completed(
                    f"bank-{index}", category="expense", operation_type="transfer_out_ruble",
                    amount="2000.00", commission="15.00", idempotency_key=key,
                )
                for index in range(bank_rows)
            ],
        },
    )
    digital = DomainDataset(
        "digital", "fresh", captured_at, **coverage,
        payload={
            "wallet": {"id": "wallet-1"},
            "transactions": [
                {
                    "id": f"digital-{index}", "sender_wallet_id": None, "receiver_wallet_id": "wallet-1",
                    "client_id": "client-1", "bank_account_id": "acc-1", "timestamp": "2026-11-01T00:01:00+03:00",
                    "status": "completed", "amount": "2000.00", "idempotency_key": key,
                }
                for index in range(digital_rows)
            ],
        },
    )
    report = compute_period_report(
        client_id="client-1", period=_PERIOD, datasets={"bank": bank, "digital": digital},
        requested_domains=["bank", "digital"], now_utc=_NOW,
    )
    assert report["flows_by_currency"] == {}
    assert len(report["unclassified"]) == 1
    assert report["unclassified"][0]["reason"] == "idempotency_key_conflict"
    assert report["unclassified"][0]["amount"] is None
    assert key not in json.dumps(report)


def test_market_revaluation_requires_comparable_closing_and_opening_positions() -> None:
    """Вычисляет переоценку только для одного состава и количества бумаг на обеих границах."""
    assert _PERIOD is not None
    start, end = _PERIOD.start_at.isoformat(), _PERIOD.end_at.isoformat()
    open_row = {"instrument": "MOCK", "quantity": "2", "currency": "RUB", "valuation": "100.00", "as_of": start}
    close_row = dict(open_row, valuation="108.55", as_of=end)
    history = [{"captured_at": start, "payload": {"positions": [open_row]}}]

    def market(row: dict[str, str]) -> dict[str, Any]:
        """Строит результат переоценки для выбранного признака конечной позиции."""
        dataset = DomainDataset("invest", "fresh", _NOW.isoformat(), payload={"positions": [row]})
        return compute_market_revaluation(period=_PERIOD, invest_dataset=dataset, invest_snapshots=history)

    assert market(close_row)["by_currency"] == {"RUB": "8.55"}
    assert market(dict(close_row, quantity="3"))["amount"] is None
    assert market(dict(close_row, as_of=_NOW.isoformat()))["status"] == "insufficient_history"


def test_smart_contract_flow_excludes_verified_return_of_reserve() -> None:
    """Учитывает выплату завершённого контракта без возврата части резерва своему кошельку."""
    assert _PERIOD is not None
    contract = {
        "id": "contract-1", "creator_wallet_id": "wallet-1", "receiver_wallet_id": "wallet-2", "status": "executed",
    }
    transaction = {
        "id": "payment", "sender_wallet_id": "wallet-1", "receiver_wallet_id": "wallet-2", "amount": "7.00",
        "timestamp": "2026-11-12T15:00:00+03:00", "smart_contract_id": "contract-1", "status": "completed",
    }

    def report(contract_row: dict[str, Any]) -> dict[str, Any]:
        """Рассчитывает потоки для доступа с подтверждённым расчётом или без него."""
        return compute_period_report(
            client_id="client-1",
            period=_PERIOD,
            requested_domains=["digital"],
            now_utc=_NOW,
            datasets={"digital": DomainDataset(
                "digital", "fresh", _NOW.isoformat(),
                history_from="2026-10-01T00:00:00+00:00", history_to=_NOW.isoformat(),
                payload={
                    "wallet": {"id": "wallet-1"},
                    "transactions": [
                        transaction, dict(transaction, id="refund", receiver_wallet_id="wallet-1", amount="2.00"),
                    ],
                    "smart_contracts": [contract_row],
                },
            )},
        )

    verified = report(dict(contract, verified_settlement={"paid_amount": "7.00", "refunded_amount": "3.00"}))
    assert verified["flows_by_currency"]["RUB"]["expense"] == "7.00"
    assert verified["unclassified"] == []
    unverified = report(contract)
    assert unverified["flows_by_currency"] == {}
    assert {row["reason"] for row in unverified["unclassified"]} == {"smart_contract_settlement_unverified"}


def test_supervisor_routes_analytics_summary_on_router_model_failure() -> None:
    """Разбирает аналитическую сводку по сохранённому снимку даже при отказе модели маршрутизатора."""

    class _FailingRouterModel:
        """Имитирует недоступность модели маршрутизации."""

        def generate(self, instruction: str, message: str) -> str:
            """Вызывает ModelCallError при каждом обращении."""
            raise ModelCallError("Учебный отказ модели.")

    analytics = AnalyticsStore()
    try:
        _seed_bank_snapshot(analytics, client_id="client-1", balance="1000.00")
        runtime = AnalyticsRuntime(analytics, clock=lambda: _NOW)
        supervisor = Supervisor(_FailingRouterModel(), analytics_runtime=runtime)
        summary = supervisor.run("Покажи текущие остатки", client_id="client-1", thread_id="analytics-fallback")
        assert summary.route == "analytics"
        assert summary.status == "analytics_read" and summary.analytics_data is not None
        assert summary.analytics_data["totals_by_currency"]["RUB"]["total"] == "1000.00"
    finally:
        analytics.close()


class _ModelWithWrongPeriod:
    """Возвращает синтаксически корректные границы, отличные от явно запрошенных."""

    def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
        """Подставляет ноябрь вместо октября и Нью-Йорк вместо указанного пояса."""
        return json.dumps({
            "scenario": "period_report", "start_date": "2026-11-01",
            "end_date": "2026-11-30", "timezone": "America/New_York",
        })


def test_local_history_is_owner_scoped_and_never_reported_as_live() -> None:
    """Читает снимок текущего владельца и не подставляет его вместо запрошенного обновления."""
    store = AnalyticsStore()
    runtime = AnalyticsRuntime(store, clock=lambda: _NOW)
    try:
        for owner, amount in (("alice", "10.00"), ("bob", "500.00")):
            store.save_snapshot(
                client_id=owner, source="bank", connection_id="same-bank", captured_at=_NOW,
                history_from=None, history_to=None,
                payload={"accounts": [{"currency": "RUB", "balance": amount, "status": "active"}]},
            )
        context = {"client_id": "alice", "thread_id": "history"}
        result = runtime.run("Покажи сохранённые остатки", **context)
        assert result["status"] == "analytics_read"
        report = result["analytics_data"]
        assert report["sources"]["bank"]["status"] == "stale_snapshot"
        assert report["totals_by_currency"]["RUB"]["total"] == "10.00"
        assert runtime.run("Обнови остатки", **context)["status"] == "analytics_error"
    finally:
        runtime.close()
        store.close()


def test_request_period_and_timezone_take_precedence_over_model() -> None:
    """Применяет точные даты, названный год и пояс пользователя, а неполный период уточняет."""
    store = AnalyticsStore()
    try:
        _seed_bank_snapshot(store)
        runtime = AnalyticsRuntime(store, _ModelWithWrongPeriod(), clock=lambda: _NOW)
        owner = {"client_id": "client-1", "thread_id": "explicit-period"}
        for message in ("Покажи отчёт за период", "Покажи отчёт за ноябрь"):
            assert runtime.run(message, **owner)["status"] == "analytics_clarify"

        result = runtime.run("Покажи отчёт с 2026-10-01 по 2026-10-31 в Europe/Berlin", **owner)
        assert result["analytics_data"]["period"] == {
            "preset": "custom", "start_at": "2026-10-01T00:00:00+02:00",
            "end_at": "2026-10-31T23:59:59.999999+01:00", "timezone": "Europe/Berlin",
        }
        result = runtime.run("Покажи отчёт за октябрь 2026 по московскому времени", **owner)
        period = result["analytics_data"]["period"]
        assert period["start_at"].startswith("2026-10-01T00:00:00")
        assert period["end_at"].startswith("2026-10-31T23:59:59")
        assert period["timezone"] == "Europe/Moscow"
    finally:
        store.close()


@pytest.mark.parametrize(("message", "start", "end"), [
    ("Покажи отчёт с октября 2026 по ноябрь 2026", "2026-10-01", "2026-11-30"),
    ("Покажи отчёт за период с 1 по 15 ноября 2026", "2026-11-01", "2026-11-15"),
])
def test_named_month_does_not_replace_explicit_natural_language_range(message: str, start: str, end: str) -> None:
    """Принимает обе границы естественного диапазона или запрашивает их при отказе модели."""

    class RangeModel:
        """Распознаёт границы естественного диапазона или имитирует отказ."""

        available = True

        def generate_structured(self, instruction: str, prompt: str, *, response_schema: dict[str, Any]) -> str:
            """Возвращает заданные границы, пока модель доступна."""
            if not self.available:
                raise ModelCallError("Учебный отказ модели.")
            return json.dumps({"scenario": "period_report", "start_date": start, "end_date": end})

    store = AnalyticsStore()
    model = RangeModel()
    try:
        _seed_bank_snapshot(store)
        runtime = AnalyticsRuntime(store, model, clock=lambda: _NOW)
        result = runtime.run(message, client_id="client-1", thread_id="range-with-model")
        assert result["status"] == "analytics_read"
        assert result["analytics_data"]["period"]["start_at"][:10] == start
        assert result["analytics_data"]["period"]["end_at"][:10] == end

        model.available = False
        result = runtime.run(message, client_id="client-1", thread_id="range-without-model")
        assert result["status"] == "analytics_clarify"
    finally:
        store.close()


def test_supervisor_prioritizes_multidomain_summary_and_explicit_period_followup() -> None:
    """Приоритизирует многодоменную сводку и продолжает уточнение периода поверх маршрутизатора."""

    class _SwitchRouteModel:
        """Возвращает настраиваемый ответ маршрутизатора Supervisor."""

        def __init__(self) -> None:
            self.reply = '{"route":"answer","text":"Учебный ответ."}'

        def generate(self, instruction: str, message: str) -> str:
            """Возвращает заданный ответ маршрутизатора."""
            return self.reply

    model = _SwitchRouteModel()
    store = AnalyticsStore()
    try:
        _seed_bank_snapshot(store)
        runtime = AnalyticsRuntime(store, _ModelWithWrongPeriod(), clock=lambda: _NOW)
        supervisor = Supervisor(model, analytics_runtime=runtime)
        owner = {"client_id": "client-1", "thread_id": "routed-analytics"}

        summary = supervisor.run("Покажи сводку по банку, инвестициям и цифровым рублям", **owner)
        assert summary.route == "analytics" and summary.status == "analytics_read"

        model.reply = '{"route":"analytics"}'
        assert supervisor.run("Покажи отчёт за период", **owner).status == "analytics_clarify"

        model.reply = '{"route":"bank"}'
        followup = supervisor.run("с 2026-10-01 по 2026-10-31", **owner)
        assert followup.route == "analytics" and followup.status == "analytics_read"
        assert followup.analytics_data is not None
        assert followup.analytics_data["period"]["start_at"].startswith("2026-10-01")
        assert supervisor.run("Покажи остаток банковского счёта", client_id="client-1").route == "bank"
    finally:
        store.close()


def test_summary_does_not_treat_restricted_assets_or_missing_details_as_available() -> None:
    """Учитывает заблокированный остаток в итоге и оставляет неизвестную детализацию пустой."""
    store = AnalyticsStore()
    try:
        store.save_snapshot(
            client_id="client-1",
            source="digital",
            connection_id="fixture-digital-read",
            captured_at=_NOW,
            history_from=None,
            history_to=None,
            payload={
                "wallet": {
                    "id": "wallet-1",
                    "client_id": "client-1",
                    "balance": "50.00",
                    "status": "blocked",
                    "frozen_balance": "10.00",
                },
                "source_gaps": ["Детализация смарт-контрактов недоступна."],
            },
        )
        runtime = AnalyticsRuntime(store, clock=lambda: _NOW)
        result = runtime.run("Покажи текущие остатки", client_id="client-1", thread_id="blocked-wallet")
        report = result["analytics_data"]
        assert report is not None and report["sources"]["digital"]["status"] == "stale_snapshot"
        assert report["domains"]["digital"]["outgoing_active_contracts"] is None
        assert report["totals_by_currency"]["RUB"] == {
            "available_total": "0.00", "reserved_total": "10.00", "restricted_total": "50.00",
            "investment_total": "0.00", "total": "60.00",
        }
    finally:
        store.close()


@pytest.mark.parametrize("account", ["40817810000000000001", "40817-8100-00000-000001", "40817 8100 00000 000001"])
def test_analytics_masks_account_from_model_input(account: str) -> None:
    """Маскирует полный номер счёта независимо от обычных разделителей."""
    assert sanitize_analytics_text(f"Посчитай остаток по счёту {account}") == "Посчитай остаток по счёту ****0001"
