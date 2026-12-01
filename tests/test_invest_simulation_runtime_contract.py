"""Проверяет штатные HTTP-маршруты инвестиций на двух учебных магазинах SQLite."""

import asyncio
from datetime import date, datetime
from decimal import Decimal

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.simulations.api.routers import invest
from src.simulations.db.bank.db.database import Base as BankBase
from src.simulations.db.bank.db.models import Account, BankIdempotencyClaim, Transaction
from src.simulations.db.invest.db.database import Base as InvestBase
from src.simulations.db.invest.db.models import BrokerAccount, Deposit, InvestmentStrategy, SavingsAccount
from src.simulations.workers.invest_eod import tasks as invest_eod


class _TestSession:
    """Подключает API к SQLite через минимальный интерфейс асинхронной сессии."""

    def __init__(self, engine) -> None:
        """Создаёт сессию одного из двух хранилищ."""
        self.session = Session(engine, expire_on_commit=False)

    async def __aenter__(self):
        """Открывает тестовый контекст сессии."""
        return self

    async def __aexit__(self, *_args) -> None:
        """Закрывает сессию и откатывает незаписанную транзакцию."""
        self.session.close()

    async def execute(self, stmt):
        """Выполняет запрос списка."""
        return self.session.execute(stmt)

    async def scalar(self, stmt):
        """Читает одно значение."""
        return self.session.scalar(stmt)

    async def get(self, model, key, **kwargs):
        """Читает запись по первичному ключу."""
        return self.session.get(model, key, **kwargs)

    def add(self, row) -> None:
        """Записывает объект в очередь изменений."""
        self.session.add(row)

    async def commit(self) -> None:
        """Фиксирует изменения текущей базы."""
        self.session.commit()


def _engine():
    """Создаёт учебное хранилище для потока тестового HTTP-клиента."""
    return create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        hide_parameters=True,
    )


@pytest.fixture
def simulation(monkeypatch, request):
    """Поднимает реальный FastAPI-роутер, две ORM-базы и изолированный источник nonce."""
    bank = _engine()
    catalog = _engine()
    request.addfinalizer(bank.dispose)
    request.addfinalizer(catalog.dispose)
    BankBase.metadata.create_all(bank)
    InvestBase.metadata.create_all(catalog)
    with Session(bank) as session:
        session.add_all([
            Account(id="funding-1", client_id="alice", account_number="12345678901234567890",
                    balance=Decimal("1000"), tariff_id="test-tariff", currency="RUB", status="active"),
            Account(id="funding-2", client_id="bob", account_number="22345678901234567890",
                    balance=Decimal("2000"), tariff_id="test-tariff", currency="RUB", status="active"),
        ])
        session.commit()
    with Session(catalog) as session:
        session.add_all([
            BrokerAccount(id="broker-1", client_id="alice", account_number="30345678901234567890",
                          balance=Decimal("500"), status="active"),
            InvestmentStrategy(id="catalog-1", name="Тестовая стратегия", risk_level="Low",
                               instruments="Облигации", expected_yield=Decimal("5.00"),
                               commission_fee=Decimal("10.00")),
        ])
        session.commit()

    async def use_test_nonce(request: Request) -> str:
        """Имитирует проверенную подпись только внутри контракта с тестовым клиентом."""
        nonce = request.headers.get("X-Nonce")
        if nonce is None:
            raise HTTPException(401, "Тестовый запрос требует nonce")
        request.state.enclave_nonce = nonce
        return nonce

    monkeypatch.setattr(invest, "bank_db", lambda: _TestSession(bank))
    monkeypatch.setattr(invest, "invest_db", lambda: _TestSession(catalog))
    app = FastAPI()
    app.dependency_overrides[invest.verify_invest_token] = use_test_nonce
    app.include_router(invest.router, prefix="/invest")
    with TestClient(app) as client:
        yield client, bank, catalog


def _headers(key: str, nonce: str = "original-nonce") -> dict[str, str]:
    """Создаёт вымышленные ключ и nonce операции."""
    return {"X-Nonce": nonce, "X-Idempotency-Key": key}


def _deposit_request(key: str) -> dict:
    """Возвращает согласованные параметры учебного вклада."""
    return {
        "client_id": "alice",
        "from_bank_account_id": "funding-1",
        "initial_amount": "250.00",
        "term_months": 6,
        "expected_rate": "15.00",
        "idempotency_key": key,
    }


def _receipt_path(action: str, key: str, owner: str = "alice") -> str:
    """Строит подписываемый путь сверки конкретного владельца и действия."""
    return f"/invest/clients/{owner}/operations/{action}/{key}"


def _bank_facts(engine) -> tuple[Decimal, int]:
    """Читает текущий остаток источника и количество банковских проводок."""
    with Session(engine) as session:
        return session.get(Account, "funding-1").balance, session.scalar(select(func.count()).select_from(Transaction))


def test_open_deposit_replays_receipt_and_validates_exact_fingerprint(simulation) -> None:
    """Сохраняет квитанцию открытия и возвращает её только для исходных параметров."""
    client, bank, catalog = simulation
    key = "open-deposit-1"
    params = _deposit_request(key)
    response = client.post("/invest/deposits/open", json=params, headers=_headers(key))
    assert response.status_code == 200, response.text
    receipt = response.json()["signed_receipt"]
    data = receipt["receipt"]["data"]
    assert receipt["receipt"]["request_nonce"] == "original-nonce"
    assert data["idempotency_key"] == key
    assert data["client_id"] == "alice"
    assert data["from_bank_account_id"] == "funding-1"
    assert data["amount"] == "250.00"
    assert data["rate"] == "15.00"
    assert data["term_months"] == 6
    assert response.headers["X-Bank-Signature"] == receipt["signature"]
    assert response.headers["X-Receipt-ID"] == receipt["receipt"]["receipt_id"]
    replay = client.post("/invest/deposits/open", json=params, headers=_headers(key, "retry-nonce"))
    assert replay.status_code == 200, replay.text
    assert replay.json()["signed_receipt"] == receipt
    for field, value in [
        ("term_months", 12), ("initial_amount", "249.99"), ("client_id", "bob"),
        ("from_bank_account_id", "funding-2"), ("expected_rate", "11.00"),
    ]:
        conflict = client.post("/invest/deposits/open", json={**params, field: value}, headers=_headers(key))
        assert conflict.status_code == 409, conflict.text
    assert _bank_facts(bank) == (Decimal("750.00"), 1)
    with Session(catalog) as session:
        assert session.scalar(select(func.count()).select_from(Deposit)) == 1

    lookup = client.get(_receipt_path("invest_deposit_open", key), headers=_headers(key, "lookup"))
    assert lookup.status_code == 200, lookup.text
    assert lookup.json()["signed_receipt"] == receipt
    assert client.get(_receipt_path("invest_deposit_open", key, "bob"), headers=_headers(key)).status_code == 404


def test_open_guards_owner_rate_and_signed_key(simulation) -> None:
    """Отклоняет чужой источник, устаревшую ставку и разные ключи до списания."""
    client, bank, _ = simulation
    params = _deposit_request("rate-guard")
    assert client.get("/invest/clients/alice/bank-accounts").status_code == 401
    funding = client.get("/invest/clients/alice/bank-accounts", headers=_headers("funding"))
    assert funding.status_code == 200
    assert [(item["id"], item["balance"]) for item in funding.json()] == [("funding-1", "1000.00")]
    assert client.post("/invest/deposits/open", json=params, headers=_headers("different")).status_code == 400
    stale = client.post(
        "/invest/deposits/open", json={**params, "expected_rate": "14.00"}, headers=_headers("rate-guard")
    )
    assert stale.status_code == 412, stale.text
    foreign_key = "foreign-owner"
    foreign = client.post(
        "/invest/deposits/open", json={**_deposit_request(foreign_key), "client_id": "bob"}, headers=_headers(foreign_key)
    )
    assert foreign.status_code == 403, foreign.text
    assert _bank_facts(bank) == (Decimal("1000.00"), 0)


def test_open_recovery_finalizes_only_posted_intent(simulation, monkeypatch) -> None:
    """Доводит намерение с проводкой после сбоя записи продукта без нового списания."""
    client, bank, catalog = simulation
    key = "open-cross-ledger"
    original = invest._persist_open_product
    calls = 0

    async def fail_first(*args, **kwargs):
        """Прерывает первую запись продукта после коммита банка."""
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("Тестовый отказ второй базы")
        return await original(*args, **kwargs)

    monkeypatch.setattr(invest, "_persist_open_product", fail_first)
    failed = client.post("/invest/deposits/open", json=_deposit_request(key), headers=_headers(key))
    assert failed.status_code == 503, failed.text
    assert _bank_facts(bank) == (Decimal("750.00"), 1)
    with Session(catalog) as session:
        assert session.scalar(select(func.count()).select_from(Deposit)) == 0
    path = _receipt_path("invest_deposit_open", key)
    assert client.get(path, headers=_headers(key, "lookup")).status_code == 404
    assert client.post(f"{path}-missing/recover", headers=_headers(key)).status_code == 404
    assert (
        client.post(_receipt_path("invest_deposit_open", key, "bob") + "/recover", headers=_headers(key)).status_code
        == 404
    )
    recovered = client.post(path + "/recover", headers=_headers(key, "recover"))
    assert recovered.status_code == 200, recovered.text
    receipt = recovered.json()["signed_receipt"]
    assert receipt["receipt"]["request_nonce"] == "original-nonce"
    assert receipt["receipt"]["data"]["idempotency_key"] == key
    assert client.get(path, headers=_headers(key)).json()["signed_receipt"] == receipt
    assert _bank_facts(bank) == (Decimal("750.00"), 1)
    assert calls == 2


def test_close_recovery_and_original_destination(simulation, monkeypatch) -> None:
    """Удерживает сумму, владельца и получателя выплаты при отказе второй базы."""
    client, bank, catalog = simulation
    open_key = "for-close"
    opened = client.post("/invest/deposits/open", json=_deposit_request(open_key), headers=_headers(open_key))
    assert opened.status_code == 200, opened.text
    product_id = opened.json()["id"]
    key = "close-after-credit"
    params = {
        "client_id": "alice",
        "to_bank_account_id": "funding-1",
        "expected_returned_amount": "250.00",
        "idempotency_key": key,
    }
    url = f"/invest/deposits/{product_id}/close"
    assert client.post(url, json={**params, "client_id": "bob"}, headers=_headers(key)).status_code == 403
    stale = client.post(url, json={**params, "expected_returned_amount": "249.99"}, headers=_headers(key))
    assert stale.status_code == 412, stale.text

    original = invest._commit_product_close
    calls = 0

    async def fail_first(*args, **kwargs):
        """Прерывает фиксацию после первого банковского зачисления."""
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("Тестовый отказ записи закрытия")
        return await original(*args, **kwargs)

    monkeypatch.setattr(invest, "_commit_product_close", fail_first)
    assert client.post(url, json=params, headers=_headers(key, "close-nonce")).status_code == 503
    assert _bank_facts(bank) == (Decimal("1000.00"), 2)
    with Session(catalog) as session:
        assert session.get(Deposit, product_id).status == "active"
    assert client.post(url, json={**params, "to_bank_account_id": "funding-2"}, headers=_headers(key)).status_code == 409
    path = _receipt_path("invest_deposit_close", key)
    assert client.get(path, headers=_headers(key)).status_code == 404
    recovered = client.post(path + "/recover", headers=_headers(key, "recovery-nonce"))
    assert recovered.status_code == 200, recovered.text
    receipt = recovered.json()["signed_receipt"]
    assert receipt["receipt"]["request_nonce"] == "close-nonce"
    assert receipt["receipt"]["data"]["to_bank_account_id"] == "funding-1"
    assert receipt["receipt"]["data"]["returned_amount"] == "250.00"
    assert client.post(url, json=params, headers=_headers(key)).json()["signed_receipt"] == receipt
    assert _bank_facts(bank) == (Decimal("1000.00"), 2)
    assert calls == 2
    with Session(catalog) as session:
        assert session.get(Deposit, product_id).status == "closed"


def test_catalog_subscription_uses_current_terms_and_replays_by_key(simulation) -> None:
    """Проверяет подписку, отписку и доказательство независимой каталожной операции."""
    client, _, catalog = simulation
    terms = client.get("/invest/strategies", headers=_headers("catalog")).json()[0]
    key = "subscription"
    params = {
        "client_id": "alice", "strategy_id": "catalog-1", "previous_strategy_id": None,
        "expected_strategy_terms": terms, "idempotency_key": key,
    }
    url = "/invest/broker-accounts/broker-1/strategy/subscribe"
    assert client.post(url, json={**params, "client_id": "bob"}, headers=_headers(key)).status_code == 403
    assert client.post(url, json={**params, "strategy_id": "missing"}, headers=_headers(key)).status_code == 404
    stale = client.post(
        url,
        json={**params, "expected_strategy_terms": {**terms, "commission_fee": "5.00"}},
        headers=_headers(key),
    )
    assert stale.status_code == 412, stale.text
    result = client.post(url, json=params, headers=_headers(key))
    assert result.status_code == 200, result.text
    receipt = result.json()["signed_receipt"]
    assert receipt["receipt"]["data"]["strategy_terms"] == terms
    assert receipt["receipt"]["data"]["broker_id"] == "broker-1"
    assert client.post(url, json=params, headers=_headers(key, "retry")).json()["signed_receipt"] == receipt
    found = client.get(_receipt_path("invest_strategy_subscribe", key), headers=_headers(key))
    assert found.json()["signed_receipt"] == receipt
    assert client.get(_receipt_path("invest_strategy_unsubscribe", key), headers=_headers(key)).status_code == 404
    release_key = "unsubscribe"
    released = client.post(
        "/invest/broker-accounts/broker-1/strategy/unsubscribe",
        json={"client_id": "alice", "previous_strategy_id": "catalog-1", "idempotency_key": release_key},
        headers=_headers(release_key),
    )
    assert released.status_code == 200, released.text
    assert released.json()["signed_receipt"]["receipt"]["data"]["strategy_id"] is None
    with Session(catalog) as session:
        assert session.get(BrokerAccount, "broker-1").strategy_id is None


@pytest.mark.parametrize(
    ("kind", "collection", "model"),
    [("deposit", "deposits", Deposit), ("savings", "savings", SavingsAccount)],
)
def test_absent_close_recovers_as_signed_rejection_without_stalling_product(
    simulation, monkeypatch, kind, collection, model
) -> None:
    """Снимает намерение только после проверки банка и запрещает позднему повтору зачисление."""
    client, bank, catalog = simulation
    open_key = "before-close-timeout"
    opened = client.post(
        f"/invest/{collection}/open",
        json=_deposit_request(open_key) if kind == "deposit" else {
            "client_id": "alice", "from_bank_account_id": "funding-1", "initial_amount": "250.00",
            "expected_rate": "10.00", "idempotency_key": open_key,
        },
        headers=_headers(open_key),
    )
    assert opened.status_code == 200, opened.text
    product_id = opened.json()["id"]
    key = "close-before-bank-commit"
    params = {
        "client_id": "alice", "to_bank_account_id": "funding-1",
        "expected_returned_amount": "250.00", "idempotency_key": key,
    }
    url = f"/invest/{collection}/{product_id}/close"

    async def fail_before_credit(*args, **kwargs):
        """Обрывает исходное закрытие до фиксации банковского движения."""
        raise RuntimeError("Тестовый отказ до банковского коммита")

    with monkeypatch.context() as patch:
        patch.setattr(invest, "credit_deposit_return", fail_before_credit)
        failed = client.post(url, json=params, headers=_headers(key, "original-close-nonce"))
    assert failed.status_code == 503, failed.text

    path = _receipt_path(f"invest_{kind}_close", key)
    assert client.get(path, headers=_headers(key, "lookup")).status_code == 404

    async def bank_unavailable(*args, **kwargs):
        """Имитирует неполученный результат сверки банковской базы."""
        raise HTTPException(503, "Банковская база недоступна")

    with monkeypatch.context() as patch:
        patch.setattr(invest, "_bank_movement_state", bank_unavailable)
        assert client.post(path + "/recover", headers=_headers(key, "unavailable")).status_code == 503
    with Session(catalog) as session:
        assert session.get(model, product_id).payout_key == key

    assert client.post(
        _receipt_path(f"invest_{kind}_close", key, "bob") + "/recover", headers=_headers(key, "foreign")
    ).status_code == 404
    recovered = client.post(path + "/recover", headers=_headers(key, "recovery-nonce"))
    assert recovered.status_code == 200, recovered.text
    receipt = recovered.json()["signed_receipt"]
    assert recovered.headers["X-Bank-Signature"] == receipt["signature"]
    assert receipt["receipt"]["status"] == "rejected"
    assert receipt["receipt"]["request_nonce"] == "original-close-nonce"
    assert receipt["receipt"]["data"] == {
        "idempotency_key": key, "client_id": "alice", f"{kind}_id": product_id,
        "requested_amount": "250.00", "to_bank_account_id": "funding-1", "reason": "bank_movement_absent",
    }
    with Session(catalog) as session:
        row = session.get(model, product_id)
        assert row.status == "active"
        assert row.payout_key is None
        assert row.close_idempotency_key is None
        assert row.payout_amount is None
        assert row.payout_account_id is None
        assert row.payout_nonce is None

    assert client.get(path, headers=_headers(key, "second-lookup")).json()["signed_receipt"] == receipt
    replay = client.post(url, json=params, headers=_headers(key, "late-original"))
    assert replay.status_code == 200, replay.text
    assert replay.json() == {"status": "rejected", "requested_amount": "250.00", "signed_receipt": receipt}
    altered = client.post(url, json={**params, "to_bank_account_id": "funding-2"}, headers=_headers(key, "altered"))
    assert altered.status_code == 409
    legacy = client.post(url, json={"to_bank_account_id": "funding-1"}, headers=_headers(key, "legacy"))
    assert legacy.status_code == 409
    assert _bank_facts(bank) == (Decimal("750.00"), 1)

    fresh_key = "fresh-close-after-rejection"
    fresh = client.post(url, json={**params, "idempotency_key": fresh_key}, headers=_headers(fresh_key, "fresh"))
    assert fresh.status_code == 200, fresh.text
    assert fresh.json()["signed_receipt"]["receipt"]["status"] == "completed"
    assert _bank_facts(bank) == (Decimal("1000.00"), 2)


def test_manual_close_preserves_maturity_recovery_after_eod_credit(simulation, monkeypatch) -> None:
    """Не записывает ручное намерение поверх банковской выплаты закрытия дня."""
    client, bank, catalog = simulation
    open_key = "deposit-before-eod"
    opened = client.post("/invest/deposits/open", json=_deposit_request(open_key), headers=_headers(open_key))
    assert opened.status_code == 200, opened.text
    product_id = opened.json()["id"]
    with Session(catalog) as session:
        row = session.get(Deposit, product_id)
        row.opened_at = datetime(2026, 1, 1)
        row.next_payment_date = datetime(2026, 2, 1)
        row.next_payment_amount = Decimal("0.00")
        row.term_months = 1
        session.commit()

    monkeypatch.setattr(invest_eod, "get_bank_session_maker", lambda: lambda: _TestSession(bank))
    assert asyncio.run(invest_eod.return_deposit_to_bank(
        "alice", opened.json()["account_number"], Decimal("250.00"), f"eod-mature:{product_id}"
    ))
    assert _bank_facts(bank) == (Decimal("1000.00"), 2)

    key = "manual-close-after-eod-bank-commit"
    failed = client.post(
        f"/invest/deposits/{product_id}/close",
        json={
            "client_id": "alice", "to_bank_account_id": "funding-1",
            "expected_returned_amount": "250.00", "idempotency_key": key,
        },
        headers=_headers(key),
    )
    assert failed.status_code == 409, failed.text
    assert _bank_facts(bank) == (Decimal("1000.00"), 2)
    with Session(catalog) as session:
        row = session.get(Deposit, product_id)
        assert row.status == "active"
        assert row.payout_key is None

    async def finish_eod() -> None:
        """Повторяет обработку вкладов после отдельного банковского коммита."""
        async with _TestSession(catalog) as session:
            await invest_eod.process_deposits(session, date(2026, 2, 2))

    asyncio.run(finish_eod())
    assert _bank_facts(bank) == (Decimal("1000.00"), 2)
    with Session(catalog) as session:
        row = session.get(Deposit, product_id)
        assert row.status == "closed"
        assert row.payout_key == f"eod-mature:{product_id}"


@pytest.mark.parametrize(
    ("conflicting_claim", "reason"),
    [(False, "bank_movement_absent"), (True, "bank_idempotency_conflict")],
)
def test_bank_rejection_after_close_intent_is_resolved_by_signed_proof(
    simulation, conflicting_claim: bool, reason: str
) -> None:
    """Оставляет банковский отказ неопределённым до сверки и сохраняет чужую проводку."""
    client, bank, catalog = simulation
    open_key = "open-before-bank-refusal"
    opened = client.post("/invest/deposits/open", json=_deposit_request(open_key), headers=_headers(open_key))
    assert opened.status_code == 200, opened.text
    deposit_id = opened.json()["id"]
    key = "close-with-bank-refusal"
    if conflicting_claim:
        another_operation = client.post(
            "/invest/savings/open",
            json={
                "client_id": "alice", "from_bank_account_id": "funding-1", "initial_amount": "25.00",
                "expected_rate": "10.00", "idempotency_key": key,
            },
            headers=_headers(key, "independent-credit"),
        )
        assert another_operation.status_code == 200, another_operation.text
    destination = "funding-1" if conflicting_claim else "funding-2"
    expected_bank = (Decimal("725.00"), 2) if conflicting_claim else (Decimal("750.00"), 1)
    payload = {
        "client_id": "alice", "to_bank_account_id": destination,
        "expected_returned_amount": "250.00", "idempotency_key": key,
    }
    url = f"/invest/deposits/{deposit_id}/close"
    failed = client.post(url, json=payload, headers=_headers(key, "initial-bank-refusal"))
    assert failed.status_code == 503, failed.text
    assert "signed_receipt" not in failed.json()
    with Session(catalog) as session:
        assert session.get(Deposit, deposit_id).payout_key == key
    assert _bank_facts(bank) == expected_bank

    path = _receipt_path("invest_deposit_close", key)
    assert client.get(path, headers=_headers(key, "before-proof")).status_code == 404
    recovered = client.post(path + "/recover", headers=_headers(key, "settled-bank-refusal"))
    assert recovered.status_code == 200, recovered.text
    receipt = recovered.json()["signed_receipt"]
    assert receipt["receipt"]["status"] == "rejected"
    assert receipt["receipt"]["request_nonce"] == "initial-bank-refusal"
    assert receipt["receipt"]["data"]["reason"] == reason
    assert receipt["receipt"]["data"]["requested_amount"] == "250.00"
    assert receipt["receipt"]["data"]["to_bank_account_id"] == destination
    assert client.post(url, json=payload, headers=_headers(key, "retry")).json()["signed_receipt"] == receipt
    assert _bank_facts(bank) == expected_bank
    with Session(catalog) as session:
        assert session.get(Deposit, deposit_id).payout_key is None
    if conflicting_claim:
        with Session(bank) as session:
            claim = session.get(BankIdempotencyClaim, key)
            assert claim.operation_type == "transfer_out_savings"
            assert claim.amount == Decimal("25.00")
            assert claim.direction == "expense"
