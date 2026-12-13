"""Проверяет сводку и отчёт через CLI, HTTP-адаптеры и учебные базы симуляции."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, date, datetime, time, timedelta
from decimal import Decimal
from itertools import count
import json
from pathlib import Path
import ssl
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
import httpx
import pytest
from sqlalchemy import Engine
from sqlalchemy.orm import Session

from src.agent_runtime import execution
from src.agent_runtime.analytics.graph import AnalyticsRuntime
from src.agent_runtime.shared.models import AnalyticsAccessDenied, ModelCallError
from src.simulations.api.routers import bank, invest, ruble
from src.simulations.core.crypto import get_receipt_signer
from src.simulations.db.bank.db.database import Base as BankBase
from src.simulations.db.bank.db.models import Account, Transaction
from src.simulations.db.digital_ruble.db.database import Base as DigitalBase
from src.simulations.db.digital_ruble.db.models import RubleTransaction, SmartContract, Wallet
from src.simulations.db.invest.db.database import Base as InvestBase
from src.simulations.db.invest.db.models import Deposit
from tests.test_agent_runtime_digital import (
    _AsyncSessionAdapter,
    _find_sqlite_text,
    _run_cli,
    _sqlite_engine,
    _test_pki_paths,
)

_CLIENT = "analytics-alice"
_FOREIGN_CLIENT = "analytics-bob"
_ACCOUNT = "analytics-bank-alice"
_FOREIGN_ACCOUNT = "analytics-bank-foreign"
_WALLET = "analytics-wallet-alice"
_FOREIGN_WALLET = "analytics-wallet-bob"
_ACCOUNT_NUMBER = "40817810000000001234"
_WALLET_NUMBER = "5123456789014321"
_DEPOSIT_NUMBER = "40817810000000001235"
_DESCRIPTION = "Полное описание учебной проводки"
_SUMMARY_REQUEST = "Покажи, сколько у меня сейчас в банке, инвестициях и цифровых рублях."
_PERIOD_REQUEST = "Покажи доходы, расходы и переводы за ноябрь 2026 по московскому времени."
_SAVED_REQUEST = "Покажи сводку по сохранённым снимкам."


class _AnalyticsModel:
    """Возвращает намерение по тестовому запросу и сохраняет вход модели."""

    def __init__(self) -> None:
        """Хранит запросы к модели для проверки обезличивания."""
        self.prompts: list[str] = []
        self.fail_saved_request = True
        self.misroute_summary = False

    def generate(self, instruction: str, message: str) -> str:
        """Выбирает штатный маршрут аналитики."""
        self.prompts.append(message)
        if "Подготовь цифровой перевод" in message:
            return '{"route":"digital"}'
        if self.misroute_summary and message == _SUMMARY_REQUEST:
            return '{"route":"answer","text":"Учебная ошибка маршрутизации"}'
        return '{"route":"analytics"}'

    def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
        """Возвращает запрошенный сценарий, цифровой перевод или границы ноября."""
        self.prompts.append(message)
        if "Подготовь цифровой перевод" in message:
            return json.dumps({"action": "transfer", "receiver_identifier": _FOREIGN_WALLET, "amount": "100.00"})
        assert "scenario" in response_schema["properties"]
        if "сохранённым снимкам" in message and self.fail_saved_request:
            raise ModelCallError("Учебный отказ при распознавании запроса.")
        if "ноябрь" not in message:
            return '{"scenario":"summary"}'
        return json.dumps({
            "scenario": "period_report",
            "start_date": "2026-11-01",
            "end_date": "2026-11-30",
            "timezone": "Europe/Moscow",
        })


AnalyticsCliFixture = tuple[_AnalyticsModel, dict[str, int | None], list[str]]


def _seed_bank(engine: Engine) -> None:
    """Записывает внешние, внутренние и незавершённые банковские проводки."""
    with Session(engine) as session:
        session.add_all([
            Account(id=_ACCOUNT, client_id=_CLIENT, account_number=_ACCOUNT_NUMBER,
                    balance=Decimal("21800"), tariff_id="test-tariff", currency="RUB",
                    created_at=datetime(2026, 10, 12, 13)),
            Account(id="analytics-bank-usd", client_id=_CLIENT, account_number="40817840000000001234",
                    balance=Decimal("50"), tariff_id="test-tariff", currency="USD",
                    created_at=datetime(2026, 10, 12, 13)),
            Account(id=_FOREIGN_ACCOUNT, client_id=_FOREIGN_CLIENT,
                    account_number="40817810000000001236", balance=Decimal("400000"),
                    tariff_id="test-tariff", currency="RUB"),
        ])
        for identifier, amount, category, operation_type, day, local_time, status in (
            ("salary", "30000", "income", "salary", date(2026, 11, 1), time(0), "completed"),
            ("expense", "1200", "expense", "purchase", date(2026, 11, 30), time(23, 59, 59), "completed"),
            ("wallet-funding", "2000", "expense", "transfer_out_ruble", date(2026, 11, 15), time(13), "completed"),
            ("deposit-funding", "5000", "expense", "transfer_out_invest", date(2026, 11, 20), time(13), "completed"),
            ("pending", "100", "expense", "purchase", date(2026, 11, 19), time(13), "pending"),
            ("outside-period", "150", "income", "salary", date(2026, 12, 1), time(0), "completed"),
        ):
            session.add(Transaction(
                id=f"analytics-entry-{identifier}", account_id=_ACCOUNT, category=category,
                operation_type=operation_type, amount=Decimal(amount), commission=Decimal("0"),
                description=_DESCRIPTION, status=status, date=day, time=local_time, idempotency_key=identifier,
            ))
        session.commit()


def _seed_other_sources(invest_engine: Engine, digital_engine: Engine) -> None:
    """Записывает вторые стороны межкнижных движений и исходящий резерв."""
    signer = get_receipt_signer()
    deposit_receipt = signer.create_and_sign_receipt(
        action="invest_deposit_open",
        data={
            "client_id": _CLIENT,
            "from_bank_account_id": _ACCOUNT,
            "deposit_id": "analytics-deposit-alice",
            "idempotency_key": "deposit-funding",
            "amount": "5000.00",
        },
    )
    with Session(invest_engine) as session:
        session.add(Deposit(
            id="analytics-deposit-alice", client_id=_CLIENT, account_number=_DEPOSIT_NUMBER,
            balance=Decimal("5000"), opened_at=datetime(2026, 11, 20, 13), idempotency_key="deposit-funding",
            response_payload=json.dumps({"signed_receipt": deposit_receipt}),
        ))
        session.commit()
    funding_receipt = signer.create_and_sign_receipt(
        action="ruble_wallet_fund",
        data={
            "client_id": _CLIENT,
            "wallet_id": _WALLET,
            "bank_account_id": _ACCOUNT,
            "idempotency_key": "wallet-funding",
            "amount": "2000.00",
        },
    )
    with Session(digital_engine) as session:
        session.add_all([
            Wallet(id=_WALLET, client_id=_CLIENT, wallet_number=_WALLET_NUMBER, balance=Decimal("1200"),
                   frozen_balance=Decimal("800"), opened_at=datetime(2026, 10, 12, 13)),
            Wallet(id=_FOREIGN_WALLET, client_id=_FOREIGN_CLIENT, wallet_number="5987654321098765",
                   balance=Decimal("400000")),
            RubleTransaction(
                id="analytics-digital-funding", receiver_wallet_id=_WALLET, amount=Decimal("2000"),
                timestamp=datetime(2026, 11, 15, 13), idempotency_key="wallet-funding",
                response_payload=json.dumps({"signed_receipt": funding_receipt}),
            ),
            SmartContract(
                id="analytics-test-reserve", creator_wallet_id=_WALLET, receiver_wallet_id=_FOREIGN_WALLET,
                amount=Decimal("800"), status="active", condition_type="test",
            ),
            SmartContract(
                id="analytics-settled-contract", creator_wallet_id=_FOREIGN_WALLET, receiver_wallet_id=_WALLET,
                amount=Decimal("200"), status="executed", condition_type="test", contract_hash="a" * 64,
                executed_at=datetime(2026, 10, 20, 13), settled_paid_amount=Decimal("200"),
                settled_refund_amount=Decimal("0"),
            ),
            RubleTransaction(
                id="analytics-contract-payment", sender_wallet_id=_FOREIGN_WALLET, receiver_wallet_id=_WALLET,
                amount=Decimal("200"), smart_contract_id="analytics-settled-contract",
                timestamp=datetime(2026, 10, 20, 13),
            ),
        ])
        session.commit()


@pytest.fixture
def analytics_cli(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, request: pytest.FixtureRequest,
) -> Iterator[AnalyticsCliFixture]:
    """Настраивает CLI и сохраняет маршрутизацию, проверку подписей и три настоящих API."""
    bank_engine, invest_engine, digital_engine = (_sqlite_engine() for _ in range(3))
    for base, engine in ((BankBase, bank_engine), (InvestBase, invest_engine), (DigitalBase, digital_engine)):
        request.addfinalizer(engine.dispose)
        base.metadata.create_all(engine)
    _seed_bank(bank_engine)
    _seed_other_sources(invest_engine, digital_engine)
    monkeypatch.setattr(bank, "get_db", lambda: _AsyncSessionAdapter(bank_engine))
    monkeypatch.setattr(invest, "invest_db", lambda: _AsyncSessionAdapter(invest_engine))
    monkeypatch.setattr(ruble, "ruble_db", lambda: _AsyncSessionAdapter(digital_engine))
    monkeypatch.setattr(ruble, "bank_db", lambda: _AsyncSessionAdapter(bank_engine))

    app = FastAPI()
    for domain, router in (("bank", bank.router), ("invest", invest.router), ("ruble", ruble.router)):
        app.include_router(router, prefix=f"/{domain}")
    pki = _test_pki_paths(tmp_path, ou="bank_operator")
    for domain in ("BANK", "INVEST", "DIGITAL"):
        monkeypatch.setenv(f"AGENT_RUNTIME_{domain}_URL", "https://simulation.test")
        for suffix, key in {
            "CA": "ca", "CLIENT_CERT": "client_cert", "CLIENT_KEY": "client_key", "SERVER_CERT": "server_cert",
        }.items():
            monkeypatch.setenv(f"AGENT_RUNTIME_{domain}_{suffix}", str(pki[key]))
    monkeypatch.setenv("VERTEX_PROJECT", "test-project")
    monkeypatch.setenv("MAIN_MODEL_NAME", "vertex_ai/gemini-4-neon")
    monkeypatch.setenv("AGENT_RUNTIME_CLIENT_ID", _CLIENT)
    monkeypatch.setenv("AGENT_RUNTIME_STATE_DB", str(tmp_path / "runtime.sqlite"))
    monkeypatch.setattr(execution.HttpRagSearch, "from_env", lambda: None)
    ticks = count()

    def analytics_with_clock(*args: Any, **options: Any) -> AnalyticsRuntime:
        """Фиксирует часы отчёта и упорядочивает даты последовательных снимков."""
        return AnalyticsRuntime(
            *args, **options,
            clock=lambda: datetime(2026, 12, 4, 12, tzinfo=UTC) + timedelta(seconds=next(ticks)),
        )

    monkeypatch.setattr(execution, "AnalyticsRuntime", analytics_with_clock)
    model = _AnalyticsModel()
    monkeypatch.setattr(execution, "VertexModel", lambda _config: model)
    http_faults: dict[str, int | None] = {}
    seen_paths: list[str] = []
    http_client = httpx.Client
    with TestClient(app) as api:

        def dispatch(outgoing: httpx.Request) -> httpx.Response:
            """Пропускает только чтение и моделирует отказ выбранного API."""
            assert outgoing.method == "GET"
            path = outgoing.url.path
            seen_paths.append(path)
            fault_key = path if path in http_faults else path.split("/")[1]
            if fault_key in http_faults:
                status = http_faults[fault_key]
                if status is None:
                    raise httpx.ReadTimeout("Учебный отказ источника", request=outgoing)
                body = json.dumps({"detail": "Учебный отказ доступа"}).encode("utf-8")
                return httpx.Response(status, headers={"content-type": "application/json"}, stream=httpx.ByteStream(body))
            response = api.get(path, headers=dict(outgoing.headers))
            assert response.status_code != 401, path
            return httpx.Response(
                response.status_code, headers=dict(response.headers), stream=httpx.ByteStream(response.content),
            )

        def connect(**options: Any) -> httpx.Client:
            """Проверяет TLS-параметры клиента и передаёт HTTP в тестовое приложение."""
            tls = options["verify"]
            assert isinstance(tls, ssl.SSLContext)
            assert tls.check_hostname and tls.verify_mode == ssl.CERT_REQUIRED
            assert tls.minimum_version == ssl.TLSVersion.TLSv1_3
            return http_client(transport=httpx.MockTransport(dispatch), **options)

        monkeypatch.setattr(httpx, "Client", connect)
        yield model, http_faults, seen_paths


def test_analytics_cli_summary_period_and_snapshot(
    analytics_cli: AnalyticsCliFixture,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """Проверяет три сценария на одном учебном наборе и повторное открытие SQLite."""
    model, http_faults, paths = analytics_cli
    _, summary, _ = _run_cli(monkeypatch, capsys, "analytics-summary", message=_SUMMARY_REQUEST)
    assert summary is not None and summary["status"] == "analytics_read"
    data = summary["analytics_data"]
    assert set(data["sources"]) == {"bank", "invest", "digital"}
    captured_at = {source["snapshot_at"] for source in data["sources"].values()}
    assert None not in captured_at and len(captured_at) == 3
    assert data["is_atomic"] is False
    assert data["totals_by_currency"]["RUB"]["total"] == "28800.00"
    assert data["totals_by_currency"]["USD"]["total"] == "50.00"
    assert data["domains"]["digital"]["wallet"]["reserved"] == "800.00"
    assert data["domains"]["digital"]["wallet"]["total"] == "2000.00"
    assert data["domains"]["digital"]["outgoing_active_contracts"]["amount"] == "800.00"

    _, report, _ = _run_cli(monkeypatch, capsys, "analytics-period", message=_PERIOD_REQUEST)
    assert report is not None and report["status"] == "analytics_read"
    period_data = report["analytics_data"]
    flows = period_data["flows_by_currency"]["RUB"]
    assert (flows["income"], flows["expense"], flows["net_cash_flow"]) == ("30000.00", "1200.00", "28800.00")
    assert flows["internal_transfers"] == "7000.00", period_data["unclassified"]
    assert flows["internal_breakdown"] == {"bank_to_digital": "2000.00", "bank_to_invest": "5000.00"}
    assert period_data["period"]["timezone"] == "Europe/Moscow"
    assert period_data["non_completed_operations"]["RUB"]["pending"]["amount"] == "100.00"
    assert f"/ruble/clients/{_CLIENT}/smart-contracts/analytics-settled-contract/settlement" in paths
    assert period_data["sources"]["digital"]["status"] == "fresh"

    http_faults["ruble"] = None
    _, partial, _ = _run_cli(monkeypatch, capsys, "analytics-summary", message=_SUMMARY_REQUEST)
    assert partial is not None and partial["status"] == "analytics_read"
    partial_data = partial["analytics_data"]
    assert partial_data["is_partial"]
    stale_digital = partial_data["sources"]["digital"]
    assert stale_digital["status"] == "stale_snapshot" and stale_digital["snapshot_at"]
    assert stale_digital["snapshot_at"] < partial_data["sources"]["bank"]["snapshot_at"]
    assert partial_data["domains"]["digital"]["wallet"]["total"] == "2000.00"
    assert f"/bank/clients/{_CLIENT}/accounts/{_ACCOUNT}/transactions" in paths
    assert not any("/recover" in path for path in paths)
    for value in (_ACCOUNT_NUMBER, _WALLET_NUMBER, _DEPOSIT_NUMBER, _DESCRIPTION, _FOREIGN_CLIENT, _FOREIGN_WALLET):
        assert value not in json.dumps((summary, report, partial, model.prompts), ensure_ascii=False)
        assert _find_sqlite_text(tmp_path / "runtime.sqlite", value) is None

    _, foreign, _ = _run_cli(
        monkeypatch, capsys, "analytics-foreign", "--client-id", _FOREIGN_CLIENT, message=_SUMMARY_REQUEST,
    )
    assert foreign is not None and foreign["status"] == "analytics_read"
    foreign_data = foreign["analytics_data"]
    assert foreign_data["sources"]["digital"]["status"] == "unavailable"
    assert foreign_data["sources"]["digital"]["snapshot_at"] is None
    assert foreign_data["totals_by_currency"]["RUB"]["total"] == "400000.00"
    assert "USD" not in foreign_data["totals_by_currency"]

    requests_before = len(paths)
    _, from_store, _ = _run_cli(monkeypatch, capsys, "analytics-summary", message=_SAVED_REQUEST)
    assert len(paths) == requests_before
    assert from_store is not None and from_store["status"] == "analytics_read"
    assert from_store["analytics_data"]["totals_by_currency"]["RUB"]["total"] == "28800.00"
    model.fail_saved_request = False
    _, from_store, _ = _run_cli(monkeypatch, capsys, "analytics-summary", message=_SAVED_REQUEST)
    assert len(paths) == requests_before
    assert from_store is not None and from_store["analytics_data"]["data_mode"] == "snapshots_only"

    monkeypatch.setenv("AGENT_RUNTIME_DIGITAL_URL", "https://another-simulation.test")
    _, other_connection, _ = _run_cli(monkeypatch, capsys, "analytics-summary", message=_SUMMARY_REQUEST)
    assert other_connection is not None and other_connection["status"] == "analytics_read"
    other_data = other_connection["analytics_data"]
    assert other_data["sources"]["digital"]["status"] == "unavailable"
    assert other_data["sources"]["digital"]["snapshot_at"] is None

    _, _, error = _run_cli(
        monkeypatch, capsys, "analytics-summary", "--client-id", _FOREIGN_CLIENT,
        message=_SUMMARY_REQUEST, expected_code=2,
    )
    assert "другому клиенту" in error


def test_analytics_cli_preserves_pending_digital_draft(
    analytics_cli: AnalyticsCliFixture,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Сохраняет подтверждаемый цифровой черновик после чтения в том же потоке."""
    model, _, _ = analytics_cli
    thread_id = "analytics-with-digital-draft"
    _, draft, _ = _run_cli(
        monkeypatch, capsys, thread_id,
        message=f"Подготовь цифровой перевод 100 рублей в учебный кошелёк {_FOREIGN_WALLET}",
    )
    assert draft is not None and draft["status"] == "awaiting_confirmation"
    assert "analytics_data" not in draft
    model.misroute_summary = True
    _, summary, _ = _run_cli(monkeypatch, capsys, thread_id, message=_SUMMARY_REQUEST)
    assert summary is not None and summary["status"] == "analytics_read"
    assert summary["requires_confirmation"] is False
    confirmation = draft["confirmation"]
    _, rejected, _ = _run_cli(
        monkeypatch, capsys, thread_id, "--reject",
        "--operation-id", confirmation["operation_id"], "--draft-hash", confirmation["draft_hash"],
    )
    assert rejected is not None and rejected["status"] == "operation_cancelled"


def test_analytics_read_routes_check_ledger_owners(
    analytics_cli: AnalyticsCliFixture,
) -> None:
    """Отклоняет чтение чужих проводок через подписанный маршрут каждого домена."""
    _, _, paths = analytics_cli
    bank_client = execution.HttpBankClient.from_env()
    digital_client = execution.HttpDigitalClient.from_env()
    assert bank_client is not None and digital_client is not None
    with pytest.raises(AnalyticsAccessDenied):
        bank_client.get_client_transactions(_CLIENT, _FOREIGN_ACCOUNT)
    with pytest.raises(AnalyticsAccessDenied):
        digital_client.get_client_transactions(_CLIENT, _FOREIGN_WALLET)
    assert paths == [
        f"/bank/clients/{_CLIENT}/accounts/{_FOREIGN_ACCOUNT}/transactions",
        f"/ruble/clients/{_CLIENT}/wallets/{_FOREIGN_WALLET}/transactions",
    ]


@pytest.mark.parametrize(("domain", "fault_path", "status"), [
    ("bank", f"/bank/clients/{_CLIENT}/accounts/{_ACCOUNT}/transactions", 403),
    ("invest", f"/invest/clients/{_CLIENT}/analytics-portfolio", 401),
    ("digital", f"/ruble/clients/{_CLIENT}/wallets/{_WALLET}/transactions", 403),
    ("digital", f"/ruble/clients/{_CLIENT}/smart-contracts/analytics-settled-contract/settlement", 403),
])
def test_analytics_cli_does_not_use_snapshot_after_source_denies_access(
    analytics_cli: AnalyticsCliFixture,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    domain: str,
    fault_path: str,
    status: int,
) -> None:
    """Возвращает доступную часть отчёта без снимка источника, запретившего чтение."""
    _, http_faults, paths = analytics_cli
    _, report, _ = _run_cli(monkeypatch, capsys, "analytics-access", message=_PERIOD_REQUEST)
    assert report is not None and report["analytics_data"]["sources"][domain]["snapshot_at"] is not None

    paths.clear()
    http_faults[fault_path] = status
    _, partial, _ = _run_cli(monkeypatch, capsys, "analytics-access", message=_PERIOD_REQUEST)
    assert fault_path in paths
    assert partial is not None and partial["status"] == "analytics_read"
    data = partial["analytics_data"]
    assert data["is_partial"] and data["sources"][domain]["snapshot_at"] is None
    assert all(data["sources"][other]["snapshot_at"] for other in data["sources"] if other != domain)


def test_analytics_cli_isolates_bank_snapshot_after_client_certificate_rotation(
    analytics_cli: AnalyticsCliFixture,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    tmp_path: Path,
) -> None:
    """Привязывает сохранённые данные банка к действующему клиентскому сертификату."""
    _, http_faults, _ = analytics_cli
    _, summary, _ = _run_cli(monkeypatch, capsys, "analytics-bank-key", message=_SUMMARY_REQUEST)
    assert summary is not None and summary["analytics_data"]["sources"]["bank"]["status"] == "fresh"

    http_faults["bank"] = None
    _, fallback, _ = _run_cli(monkeypatch, capsys, "analytics-bank-key", message=_SUMMARY_REQUEST)
    assert fallback is not None and fallback["analytics_data"]["sources"]["bank"]["status"] == "stale_snapshot"

    rotated_pki = _test_pki_paths(tmp_path / "rotation", ou="bank_operator")
    monkeypatch.setenv("AGENT_RUNTIME_BANK_CLIENT_CERT", str(rotated_pki["client_cert"]))
    monkeypatch.setenv("AGENT_RUNTIME_BANK_CLIENT_KEY", str(rotated_pki["client_key"]))
    _, partial, _ = _run_cli(monkeypatch, capsys, "analytics-bank-key", message=_SUMMARY_REQUEST)
    assert partial is not None and partial["status"] == "analytics_read"
    data = partial["analytics_data"]
    assert data["sources"]["bank"]["status"] == "unavailable"
    assert data["sources"]["bank"]["snapshot_at"] is None
    assert data["totals_by_currency"]["RUB"]["total"] == "7000.00"
