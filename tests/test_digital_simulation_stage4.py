"""Тестирует доработки симуляции цифрового рубля этапа 4."""

import asyncio
import base64
import hashlib
import json
import os
import time
from contextlib import asynccontextmanager
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from pathlib import Path
from threading import Lock
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.agent_runtime.shared.http_pki import signed_simulation_headers
from src.simulations.api.routers import ruble
from src.simulations.api.schemas.responses import (
    SmartContractResponse,
    WalletLookupResponse,
)
from src.simulations.core.crypto import get_oracle_verifier
from src.simulations.core.crypto.at_rest import is_encrypted_text
from src.simulations.core.crypto.receipt_signer import ReceiptSigner
from src.simulations.db.bank.db.database import Base as BankBase
from src.simulations.db.bank.db.models import Account, BankIdempotencyClaim
from src.simulations.db.digital_ruble.db.database import Base as RubleBase
from src.simulations.db.digital_ruble.db.models import (
    RubleTransaction,
    SmartContract,
    SmartContractEvent,
    Wallet,
)
from src.simulations.db.digital_ruble.scripts import seed_db as ruble_seed
from src.simulations.smart_contracts.dsl.context import ContractContext
from src.simulations.smart_contracts.sandbox.executor import SmartContractSandbox
from src.simulations.workers.digital_eod import tasks as digital_eod


class _TestSession:
    """Адаптирует синхронную сессию SQLite к асинхронному интерфейсу роутера и EOD."""

    def __init__(self, engine) -> None:
        self.session = Session(engine, expire_on_commit=False)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args) -> None:
        self.session.close()

    async def execute(self, stmt):
        return self.session.execute(stmt)

    async def scalar(self, stmt):
        return self.session.scalar(stmt)

    async def get(self, model, key, **kwargs):
        return self.session.get(model, key, **kwargs)

    def add(self, row) -> None:
        self.session.add(row)

    async def delete(self, row) -> None:
        self.session.delete(row)

    async def flush(self) -> None:
        self.session.flush()

    async def refresh(self, row) -> None:
        self.session.refresh(row)

    async def commit(self) -> None:
        self.session.commit()

    @asynccontextmanager
    async def begin_nested(self):
        with self.session.begin_nested():
            yield


def _sqlite_engine():
    """Создаёт изолированную SQLite БД в памяти для тестов этапа 4."""
    return create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        hide_parameters=True,
    )


def _headers(key: str | None = None, nonce: str = "enclave-nonce-1") -> dict[str, str]:
    """Формирует заголовки с тестовым nonce анклава и опциональным ключом идемпотентности."""
    result = {"X-Nonce": nonce}
    if key is not None:
        result["X-Idempotency-Key"] = key
    return result


def _spec_and_hash(spec: dict) -> tuple[dict, str]:
    """Вычисляет канонический SHA-256 хеш спецификации контракта."""
    raw = json.dumps(spec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return spec, hashlib.sha256(raw.encode("utf-8")).hexdigest()


@pytest.fixture
def ruble_sim(monkeypatch, request):
    """Поднимает FastAPI с роутером цифрового рубля и двумя реальными SQLite БД."""
    bank_engine = _sqlite_engine()
    ruble_engine = _sqlite_engine()
    request.addfinalizer(bank_engine.dispose)
    request.addfinalizer(ruble_engine.dispose)
    BankBase.metadata.create_all(bank_engine)
    RubleBase.metadata.create_all(ruble_engine)

    with Session(bank_engine) as bdb:
        bdb.add_all(
            [
                Account(
                    id="bank-alice-1",
                    client_id="alice",
                    account_number="40817810000000000001",
                    balance=Decimal("1000.00"),
                    tariff_id="tariff-1",
                    currency="RUB",
                    status="active",
                ),
                Account(
                    id="bank-bob-1",
                    client_id="bob",
                    account_number="40817810000000000002",
                    balance=Decimal("500.00"),
                    tariff_id="tariff-1",
                    currency="RUB",
                    status="active",
                ),
            ]
        )
        bdb.commit()

    with Session(ruble_engine) as rdb:
        rdb.add_all(
            [
                Wallet(
                    id="wallet-alice",
                    client_id="alice",
                    wallet_number="5123456789014321",
                    balance=Decimal("400.00"),
                    frozen_balance=Decimal("0.00"),
                    status="active",
                ),
                Wallet(
                    id="wallet-bob",
                    client_id="bob",
                    wallet_number="5987654321098765",
                    balance=Decimal("100.00"),
                    frozen_balance=Decimal("0.00"),
                    status="active",
                ),
                Wallet(
                    id="wallet-blocked",
                    client_id="charlie",
                    wallet_number="5555666677778888",
                    balance=Decimal("50.00"),
                    frozen_balance=Decimal("0.00"),
                    status="blocked",
                ),
            ]
        )
        rdb.commit()

    async def use_test_auth(req: Request) -> str:
        nonce = req.headers.get("X-Nonce")
        if nonce:
            req.state.enclave_nonce = nonce
        return nonce or "test-token"

    monkeypatch.setattr(ruble, "bank_db", lambda: _TestSession(bank_engine))
    monkeypatch.setattr(ruble, "ruble_db", lambda: _TestSession(ruble_engine))

    app = FastAPI()
    app.dependency_overrides[ruble.verify_digital_token] = use_test_auth
    app.dependency_overrides[ruble.verify_oracle_token] = use_test_auth
    app.include_router(ruble.router, prefix="/ruble")

    with TestClient(app) as client:
        yield client, bank_engine, ruble_engine


def test_models_indexes_encryption_and_event_uniqueness():
    """Проверяет новые индексы, шифрование полей и уникальность события на контракт."""
    for col_name in ("contract_hash", "template_id", "scheduled_at", "expires_at", "cancel_idempotency_key"):
        assert SmartContract.__table__.c[col_name].index is True
    assert SmartContractEvent.__table__.c["contract_id"].index is True
    assert SmartContractEvent.__table__.c["event_type"].index is True

    engine = _sqlite_engine()
    try:
        RubleBase.metadata.create_all(engine)
        with Session(engine) as session:
            session.add_all(
                [
                    Wallet(id="w1", client_id="c1", wallet_number="5000000000000001", balance=Decimal("500.00")),
                    Wallet(id="w2", client_id="c2", wallet_number="5000000000000002", balance=Decimal("0.00")),
                ]
            )
            session.flush()
            spec_raw = json.dumps({"required_events": ["delivery"]}, sort_keys=True)
            sc = SmartContract(
                id="sc-enc",
                creator_wallet_id="w1",
                receiver_wallet_id="w2",
                amount=Decimal("100.00"),
                condition_type="delivery",
                contract_spec=spec_raw,
                cancel_response_payload='{"status":"cancelled"}',
            )
            session.add(sc)
            session.add(
                SmartContractEvent(
                    id="ev-1",
                    contract_id="sc-enc",
                    event_type="delivery",
                    status="fulfilled",
                    oracle_name="logistics",
                    reason="Подтверждено накладной №42",
                )
            )
            session.commit()

            raw_spec = session.execute(
                text("SELECT contract_spec FROM smart_contracts WHERE id = :cid"),
                {"cid": "sc-enc"},
            ).scalar_one()
            raw_cancel = session.execute(
                text("SELECT cancel_response_payload FROM smart_contracts WHERE id = :cid"),
                {"cid": "sc-enc"},
            ).scalar_one()
            raw_reason = session.execute(
                text("SELECT reason FROM smart_contract_events WHERE id = :eid"),
                {"eid": "ev-1"},
            ).scalar_one()
            assert is_encrypted_text(raw_spec)
            assert is_encrypted_text(raw_cancel)
            assert is_encrypted_text(raw_reason)
            assert "Подтверждено" not in raw_reason

            session.add(
                SmartContractEvent(
                    id="ev-dup",
                    contract_id="sc-enc",
                    event_type="delivery",
                    status="fulfilled",
                    oracle_name="logistics",
                )
            )
            with pytest.raises(IntegrityError):
                session.commit()
    finally:
        engine.dispose()


def test_seed_db_populates_valid_stage4_contracts(monkeypatch):
    """Проверяет, что сидер цифрового рубля заполняет валидные спецификацию, хеш, пояс и DSL."""
    engine = _sqlite_engine()
    try:
        RubleBase.metadata.create_all(engine)

        async def mock_init_db():
            return None

        monkeypatch.setattr(ruble_seed, "init_db", mock_init_db)
        monkeypatch.setattr(ruble_seed, "AsyncSessionLocal", lambda: _TestSession(engine))
        asyncio.run(ruble_seed.seed_data())

        with Session(engine) as session:
            contracts = session.scalars(select(SmartContract)).all()
            assert len(contracts) == 5
            now_utc = datetime.now(UTC)
            for sc in contracts:
                assert sc.timezone == "Europe/Moscow"
                assert sc.allow_cancel is True
                assert sc.expires_at is not None
                exp_utc = sc.expires_at.replace(tzinfo=UTC) if sc.expires_at.tzinfo is None else sc.expires_at
                assert exp_utc > now_utc
                assert sc.contract_spec is not None
                spec = json.loads(sc.contract_spec)
                expected_hash = hashlib.sha256(
                    json.dumps(spec, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
                ).hexdigest()
                assert sc.contract_hash == expected_hash
                SmartContractSandbox.validate_code(sc.contract_code)
    finally:
        engine.dispose()


def test_oracle_verifier_event_type_binding_and_legacy_compatibility():
    """Проверяет привязку подписи оракула к event_type и сохранение legacy-формата."""
    verifier = get_oracle_verifier()
    ts = int(time.time())

    legacy_payload = verifier.get_canonical_payload("c-1", "fulfilled", "oracle_a", nonce="n1", timestamp=ts)
    assert b":event=" not in legacy_payload

    event_payload = verifier.get_canonical_payload(
        "c-1", "fulfilled", "oracle_a", nonce="n1", timestamp=ts, event_type=" delivery "
    )
    assert b":event=delivery:" in event_payload

    sig = verifier.sign_condition(
        contract_id="c-1",
        status="fulfilled",
        oracle_name="oracle_a",
        nonce="n-ev-1",
        timestamp=ts,
        event_type="delivery",
    )
    ok, _ = verifier.verify_condition_signature(
        contract_id="c-1",
        status="fulfilled",
        oracle_name="oracle_a",
        signature_b64=sig,
        nonce="n-ev-1",
        timestamp=ts,
        event_type="delivery",
    )
    assert ok is True

    # Подпись одного события не подходит для другого события или без event_type
    ok_other, _ = verifier.verify_condition_signature(
        contract_id="c-1",
        status="fulfilled",
        oracle_name="oracle_a",
        signature_b64=sig,
        nonce="n-ev-2",
        timestamp=ts,
        event_type="acceptance",
    )
    assert ok_other is False

    ok_none, _ = verifier.verify_condition_signature(
        contract_id="c-1",
        status="fulfilled",
        oracle_name="oracle_a",
        signature_b64=sig,
        nonce="n-ev-3",
        timestamp=ts,
        event_type=None,
    )
    assert ok_none is False

    ok_empty, err_empty = verifier.verify_condition_signature(
        contract_id="c-1",
        status="fulfilled",
        oracle_name="oracle_a",
        signature_b64=sig,
        nonce="n-empty-keep",
        timestamp=ts,
        event_type="   ",
    )
    assert ok_empty is False
    assert "пустым" in err_empty


def test_contract_context_events_time_utc_and_sandbox():
    """Проверяет события, UTC-время, защиту атрибутов и исполнение без циклов в песочнице."""
    naive_now = datetime(2026, 12, 10, 10, 0, 0)
    aware_sched = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)  # 12:00 UTC > 10:00 UTC
    aware_exp = datetime(2026, 12, 11, 12, 0, 0, tzinfo=UTC)

    ctx = ContractContext(
        "sc-ctx",
        "w-1",
        "w-2",
        Decimal("250.00"),
        "pending",
        current_datetime=naive_now,
        scheduled_at=aware_sched,
        expires_at=aware_exp,
        events={
            "delivery": {"status": "fulfilled", "oracle_name": "trusted_a"},
            "fake_ev": {"status": "fulfilled", "oracle_name": "rogue_oracle"},
        },
        required_events=["delivery", "acceptance"],
        trusted_oracles=["trusted_a", "trusted_b"],
        allow_cancel=False,
    )
    assert ctx.current_datetime.tzinfo == UTC
    assert ctx.current_date == naive_now.date()
    assert ctx.allow_cancel is False
    assert ctx.get_event_status("delivery") == "fulfilled"
    assert ctx.has_event("delivery", "fulfilled") is True
    assert ctx.get_event_status("fake_ev") == "pending"
    assert ctx.all_events_fulfilled() is False
    assert ctx.any_event_failed() is False
    assert ctx.is_schedule_due() is False
    assert ctx.is_expired() is False

    for attr in ("current_datetime", "scheduled_at", "expires_at", "allow_cancel"):
        with pytest.raises(AttributeError, match="Модификация защищенного атрибута"):
            setattr(ctx, attr, None)

    code = """
def execute(ctx):
    if ctx.is_expired() or ctx.any_event_failed():
        ctx.expire()
        return False
    if ctx.is_schedule_due() and ctx.all_events_fulfilled():
        ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.amount)
        return True
    return False
"""
    ctx_due = ContractContext(
        "sc-ctx-2",
        "w-1",
        "w-2",
        Decimal("250.00"),
        "fulfilled",
        current_datetime=datetime(2026, 12, 10, 13, 0, 0, tzinfo=UTC),
        scheduled_at=aware_sched,
        expires_at=aware_exp,
        events={"delivery": "fulfilled", "acceptance": "fulfilled"},
        required_events=["delivery", "acceptance"],
    )
    success, completed, transfers, err = SmartContractSandbox.execute_contract(code, ctx_due)
    assert success is True and err is None
    assert completed is True
    assert transfers == [{"from": "w-1", "to": "w-2", "amount": Decimal("250.00")}]

    ctx_failed = ContractContext(
        "sc-ctx-3",
        "w-1",
        "w-2",
        Decimal("250.00"),
        "failed",
        current_datetime=datetime(2026, 12, 10, 13, 0, 0, tzinfo=UTC),
        scheduled_at=aware_sched,
        expires_at=aware_exp,
        events={"delivery": "fulfilled", "acceptance": "failed"},
        required_events=["delivery", "acceptance"],
    )
    success_f, completed_f, transfers_f, _ = SmartContractSandbox.execute_contract(code, ctx_failed)
    assert success_f is True
    assert completed_f is False
    assert transfers_f == []
    assert ctx_failed._is_expired is True


def test_smart_contract_response_avoids_unloaded_events_lazy_load():
    """Проверяет, что SmartContractResponse не обращается к unloaded-связи events и разбирает JSON."""
    engine = _sqlite_engine()
    try:
        RubleBase.metadata.create_all(engine)
        with Session(engine) as session:
            session.add_all(
                [
                    Wallet(id="w1", client_id="c1", wallet_number="5000000000000011", balance=Decimal("100.00")),
                    Wallet(id="w2", client_id="c2", wallet_number="5000000000000012", balance=Decimal("0.00")),
                ]
            )
            session.flush()
            session.add(
                SmartContract(
                    id="sc-unloaded",
                    creator_wallet_id="w1",
                    receiver_wallet_id="w2",
                    amount=Decimal("50.00"),
                    condition_type="delivery",
                    contract_spec=json.dumps({"required_events": ["delivery"]}),
                    allow_cancel=False,
                )
            )
            session.commit()

        with Session(engine) as session:
            detached = session.scalar(select(SmartContract).where(SmartContract.id == "sc-unloaded"))
        # Сессия закрыта, связь events не подгружена: обращение к detached.events вызвало бы DetachedInstanceError
        resp = SmartContractResponse.model_validate(detached)
        assert resp.id == "sc-unloaded"
        assert resp.contract_spec == {"required_events": ["delivery"]}
        assert resp.allow_cancel is False
        assert resp.events == []
    finally:
        engine.dispose()


def test_wallet_lookup_bank_accounts_and_receipt_signing(ruble_sim):
    """Проверяет поиск получателя, список счетов, криптографические квитанции и защиту от чужого client_id."""
    client, _, _ = ruble_sim

    accounts = client.get("/ruble/clients/alice/bank-accounts", headers=_headers())
    assert accounts.status_code == 200
    assert [acc["id"] for acc in accounts.json()] == ["bank-alice-1"]

    for ident in ("wallet-bob", "bob", "5987654321098765"):
        res = client.get(f"/ruble/wallets/lookup/{ident}", headers=_headers())
        assert res.status_code == 200
        body = res.json()
        assert set(body.keys()) == set(WalletLookupResponse.model_fields.keys())
        assert body["id"] == "wallet-bob"
        assert body["client_id"] == "bob"
        assert body["wallet_number"] == "5987********8765"
        assert "balance" not in body
        assert "frozen_balance" not in body

    assert client.get("/ruble/wallets/lookup/non-existent", headers=_headers()).status_code == 404

    # Неоднозначный идентификатор (совпадение id одного кошелька с client_id другого) -> 409
    _, _, ruble_engine = ruble_sim
    with Session(ruble_engine) as rdb:
        rdb.add(
            Wallet(
                id="bob",
                client_id="distinct-client",
                wallet_number="5111222233334444",
                balance=Decimal("0.00"),
                status="active",
            )
        )
        rdb.commit()
    assert client.get("/ruble/wallets/lookup/bob", headers=_headers()).status_code == 409

    # Пополнение с чужим client_id отклоняется с 403
    foreign_fund = client.post(
        "/ruble/wallets/wallet-alice/fund",
        json={"bank_account_id": "bank-alice-1", "amount": "50.00", "client_id": "bob"},
        headers=_headers("fund-foreign", "nonce-f0"),
    )
    assert foreign_fund.status_code == 403

    # Штатное пополнение, вывод и P2P перевод с проверкой реальной квитанции и заголовков
    fund_res = client.post(
        "/ruble/wallets/wallet-alice/fund",
        json={"bank_account_id": "bank-alice-1", "amount": "100.00", "client_id": "alice"},
        headers=_headers("fund-k1", "nonce-fund-1"),
    )
    assert fund_res.status_code == 200, fund_res.text
    fund_receipt = fund_res.json()["signed_receipt"]
    assert ReceiptSigner.verify_receipt(fund_receipt)[0] is True
    assert fund_receipt["receipt"]["request_nonce"] == "nonce-fund-1"
    assert fund_receipt["receipt"]["data"]["client_id"] == "alice"
    assert fund_receipt["receipt"]["data"]["idempotency_key"] == "fund-k1"
    assert fund_res.headers["X-Bank-Signature"] == fund_receipt["signature"]
    assert fund_res.headers["X-Receipt-ID"] == fund_receipt["receipt"]["receipt_id"]

    # Конфликт при повторе с другим client_id
    fund_conflict = client.post(
        "/ruble/wallets/wallet-alice/fund",
        json={"bank_account_id": "bank-alice-1", "amount": "100.00", "client_id": "bob"},
        headers=_headers("fund-k1", "nonce-fund-2"),
    )
    assert fund_conflict.status_code == 409

    # Вывод
    wd_res = client.post(
        "/ruble/wallets/wallet-alice/withdraw",
        json={"bank_account_id": "bank-alice-1", "amount": "40.00", "client_id": "alice"},
        headers=_headers("wd-k1", "nonce-wd-1"),
    )
    assert wd_res.status_code == 200, wd_res.text
    wd_receipt = wd_res.json()["signed_receipt"]
    assert ReceiptSigner.verify_receipt(wd_receipt)[0] is True
    assert wd_res.headers["X-Receipt-ID"] == wd_receipt["receipt"]["receipt_id"]

    # P2P перевод
    tr_res = client.post(
        "/ruble/wallets/wallet-alice/transfers",
        json={"to_wallet_id": "wallet-bob", "amount": "60.00", "client_id": "alice"},
        headers=_headers("tr-k1", "nonce-tr-1"),
    )
    assert tr_res.status_code == 200, tr_res.text
    tr_receipt = tr_res.json()["signed_receipt"]
    assert ReceiptSigner.verify_receipt(tr_receipt)[0] is True
    assert tr_receipt["receipt"]["action"] == "ruble_transfer"
    assert tr_receipt["receipt"]["request_nonce"] == "nonce-tr-1"
    assert tr_res.headers["X-Bank-Signature"] == tr_receipt["signature"]
    assert tr_res.headers["X-Receipt-ID"] == tr_receipt["receipt"]["receipt_id"]

    # Получение квитанции через GET /operations/{action}/{key} и отказ чужому клиенту
    get_tr = client.get("/ruble/clients/alice/operations/ruble_transfer/tr-k1", headers=_headers())
    assert get_tr.status_code == 200
    assert get_tr.json()["signed_receipt"] == tr_receipt
    assert get_tr.headers["X-Receipt-ID"] == tr_receipt["receipt"]["receipt_id"]
    assert client.get("/ruble/clients/bob/operations/ruble_transfer/tr-k1", headers=_headers()).status_code == 404


def test_smart_contract_lifecycle_create_events_cancel_and_validation(ruble_sim):
    """Проверяет создание, валидацию, отмену, multi-event оракул и идемпотентность контрактов."""
    client, _, ruble_engine = ruble_sim
    future_exp = (datetime.now(UTC) + timedelta(days=5)).replace(microsecond=0)
    future_sched = (datetime.now(UTC) + timedelta(days=1)).replace(microsecond=0)
    valid_code = """
def execute(ctx):
    if ctx.is_expired() or ctx.any_event_failed():
        ctx.expire()
        return False
    if ctx.is_schedule_due() and ctx.all_events_fulfilled():
        ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.amount)
        return True
    return False
""".strip()
    spec, spec_hash = _spec_and_hash(
        {
            "required_events": ["delivery", "acceptance"],
            "trusted_oracles": ["logistics_oracle", "buyer_oracle"],
            "event_oracles": {
                "delivery": ["logistics_oracle"],
                "acceptance": ["buyer_oracle"],
            },
            "timezone": "Europe/Moscow",
            "allow_cancel": True,
        }
    )

    base_req = {
        "client_id": "alice",
        "receiver_wallet_id": "wallet-bob",
        "amount": "150.00",
        "condition_type": "multi_event",
        "contract_code": valid_code,
        "contract_spec": spec,
        "contract_hash": spec_hash,
        "template_id": "two_stage_escrow",
        "template_version": "1.0",
        "timezone": "Europe/Moscow",
        "scheduled_at": future_sched.isoformat(),
        "expires_at": future_exp.isoformat(),
        "allow_cancel": True,
    }

    # Несуществующий или заблокированный получатель, плохой hash/timezone/DSL отклоняются
    assert (
        client.post(
            "/ruble/wallets/wallet-alice/smart-contracts",
            json={**base_req, "receiver_wallet_id": "missing"},
            headers=_headers("sc-bad-recv"),
        ).status_code
        == 404
    )
    assert (
        client.post(
            "/ruble/wallets/wallet-alice/smart-contracts",
            json={**base_req, "receiver_wallet_id": "wallet-blocked"},
            headers=_headers("sc-blk-recv"),
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/ruble/wallets/wallet-alice/smart-contracts",
            json={**base_req, "timezone": "Mars/Olympus"},
            headers=_headers("sc-bad-tz"),
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/ruble/wallets/wallet-alice/smart-contracts",
            json={**base_req, "contract_hash": "0" * 64},
            headers=_headers("sc-bad-hash"),
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/ruble/wallets/wallet-alice/smart-contracts",
            json={**base_req, "contract_code": "for x in [1]: pass"},
            headers=_headers("sc-bad-dsl"),
        ).status_code
        == 400
    )

    # Успешное создание + квитанция + точный повтор + конфликт при изменении параметра
    created = client.post(
        "/ruble/wallets/wallet-alice/smart-contracts",
        json=base_req,
        headers=_headers("sc-create-1", "nonce-sc-create"),
    )
    assert created.status_code == 200, created.text
    sc_body = created.json()
    sc_id = sc_body["id"]
    create_receipt = sc_body["signed_receipt"]
    assert ReceiptSigner.verify_receipt(create_receipt)[0] is True
    assert create_receipt["receipt"]["data"]["contract_hash"] == spec_hash
    assert created.headers["X-Bank-Signature"] == create_receipt["signature"]
    assert created.headers["X-Receipt-ID"] == create_receipt["receipt"]["receipt_id"]

    replay = client.post(
        "/ruble/wallets/wallet-alice/smart-contracts",
        json=base_req,
        headers=_headers("sc-create-1", "nonce-sc-retry"),
    )
    assert replay.status_code == 200
    assert replay.json()["signed_receipt"] == create_receipt

    assert (
        client.post(
            "/ruble/wallets/wallet-alice/smart-contracts",
            json={**base_req, "timezone": "UTC"},
            headers=_headers("sc-create-1"),
        ).status_code
        == 409
    )

    # Multi-event обновления оракулом
    verifier = get_oracle_verifier()
    ts = int(time.time())

    # 1. Без event_type -> 400
    assert (
        client.post(
            f"/ruble/smart-contracts/{sc_id}/condition",
            json={
                "status": "fulfilled",
                "oracle_name": "logistics_oracle",
                "signature": verifier.sign_condition(sc_id, "fulfilled", "logistics_oracle", nonce="n-noev", timestamp=ts),
                "nonce": "n-noev",
                "timestamp": ts,
            },
            headers=_headers(),
        ).status_code
        == 400
    )

    # 2. Необъявленное событие -> 400
    assert (
        client.post(
            f"/ruble/smart-contracts/{sc_id}/condition",
            json={
                "status": "fulfilled",
                "oracle_name": "logistics_oracle",
                "event_type": "unknown_ev",
                "signature": verifier.sign_condition(
                    sc_id, "fulfilled", "logistics_oracle", nonce="n-unk", timestamp=ts, event_type="unknown_ev"
                ),
                "nonce": "n-unk",
                "timestamp": ts,
            },
            headers=_headers(),
        ).status_code
        == 400
    )

    # 3. Неавторизованный оракул для события -> 403
    assert (
        client.post(
            f"/ruble/smart-contracts/{sc_id}/condition",
            json={
                "status": "fulfilled",
                "oracle_name": "buyer_oracle",
                "event_type": "delivery",
                "signature": verifier.sign_condition(
                    sc_id, "fulfilled", "buyer_oracle", nonce="n-unauth", timestamp=ts, event_type="delivery"
                ),
                "nonce": "n-unauth",
                "timestamp": ts,
            },
            headers=_headers(),
        ).status_code
        == 403
    )

    # 4. Первое событие delivery=fulfilled -> condition_status остаётся pending
    ev1 = client.post(
        f"/ruble/smart-contracts/{sc_id}/condition",
        json={
            "status": "fulfilled",
            "oracle_name": "logistics_oracle",
            "event_type": "delivery",
            "reason": "Доставлено",
            "signature": verifier.sign_condition(
                sc_id, "fulfilled", "logistics_oracle", nonce="n-del-1", timestamp=ts, event_type="delivery"
            ),
            "nonce": "n-del-1",
            "timestamp": ts,
        },
        headers=_headers(),
    )
    assert ev1.status_code == 200, ev1.text
    assert ev1.json()["new_condition_status"] == "pending"

    # 5. Дубликат с тем же статусом -> идемпотентно 200 без дубля в БД
    ev1_dup = client.post(
        f"/ruble/smart-contracts/{sc_id}/condition",
        json={
            "status": "fulfilled",
            "oracle_name": "logistics_oracle",
            "event_type": "delivery",
            "signature": verifier.sign_condition(
                sc_id, "fulfilled", "logistics_oracle", nonce="n-del-2", timestamp=ts, event_type="delivery"
            ),
            "nonce": "n-del-2",
            "timestamp": ts,
        },
        headers=_headers(),
    )
    assert ev1_dup.status_code == 200
    with Session(ruble_engine) as session:
        assert session.scalar(select(func.count()).select_from(SmartContractEvent)) == 1

    # 6. Конфликт статуса для того же события -> 409
    ev1_conflict = client.post(
        f"/ruble/smart-contracts/{sc_id}/condition",
        json={
            "status": "failed",
            "oracle_name": "logistics_oracle",
            "event_type": "delivery",
            "signature": verifier.sign_condition(
                sc_id, "failed", "logistics_oracle", nonce="n-del-3", timestamp=ts, event_type="delivery"
            ),
            "nonce": "n-del-3",
            "timestamp": ts,
        },
        headers=_headers(),
    )
    assert ev1_conflict.status_code == 409

    # 7. Второе событие acceptance=fulfilled -> condition_status становится fulfilled
    ev2 = client.post(
        f"/ruble/smart-contracts/{sc_id}/condition",
        json={
            "status": "fulfilled",
            "oracle_name": "buyer_oracle",
            "event_type": "acceptance",
            "signature": verifier.sign_condition(
                sc_id, "fulfilled", "buyer_oracle", nonce="n-acc-1", timestamp=ts, event_type="acceptance"
            ),
            "nonce": "n-acc-1",
            "timestamp": ts,
        },
        headers=_headers(),
    )
    assert ev2.status_code == 200
    assert ev2.json()["new_condition_status"] == "fulfilled"

    # GET /smart-contracts/{id} возвращает оба события и разобранную спецификацию
    details = client.get(f"/ruble/smart-contracts/{sc_id}", headers=_headers())
    assert details.status_code == 200
    assert len(details.json()["events"]) == 2
    assert details.json()["contract_spec"]["required_events"] == ["delivery", "acceptance"]

    # Чужой client_id при отмене -> 403
    assert (
        client.post(
            f"/ruble/smart-contracts/{sc_id}/cancel",
            json={"client_id": "bob", "reason": "hack"},
            headers=_headers("cancel-foreign"),
        ).status_code
        == 403
    )

    # Идемпотентная отмена владельцем -> frozen возвращён, квитанция подписана
    cancelled = client.post(
        f"/ruble/smart-contracts/{sc_id}/cancel",
        json={"client_id": "alice", "reason": "Передумал"},
        headers=_headers("cancel-k1", "nonce-cancel-1"),
    )
    assert cancelled.status_code == 200, cancelled.text
    c_body = cancelled.json()
    assert c_body["status"] == "cancelled"
    cancel_receipt = c_body["signed_receipt"]
    assert ReceiptSigner.verify_receipt(cancel_receipt)[0] is True
    assert cancel_receipt["receipt"]["action"] == "ruble_smart_contract_cancel"
    assert cancel_receipt["receipt"]["data"]["contract_hash"] == spec_hash
    assert cancel_receipt["receipt"]["data"]["status"] == "cancelled"
    assert cancelled.headers["X-Receipt-ID"] == cancel_receipt["receipt"]["receipt_id"]

    with pytest.raises(HTTPException) as nan_err:
        ruble._canonical_spec_json_and_hash({"bad": float("nan")})
    assert nan_err.value.status_code == 400

    with Session(ruble_engine) as session:
        alice_w = session.get(Wallet, "wallet-alice")
        assert alice_w.balance == Decimal("400.00")
        assert alice_w.frozen_balance == Decimal("0.00")

    # Повтор отмены тем же ключом идемпотентен, другим ключом -> 409
    replay_cancel = client.post(
        f"/ruble/smart-contracts/{sc_id}/cancel",
        json={"client_id": "alice", "reason": "Передумал"},
        headers=_headers("cancel-k1"),
    )
    assert replay_cancel.status_code == 200
    assert replay_cancel.json()["signed_receipt"] == cancel_receipt
    assert (
        client.post(
            f"/ruble/smart-contracts/{sc_id}/cancel",
            json={"client_id": "alice"},
            headers=_headers("cancel-k2"),
        ).status_code
        == 409
    )


def test_cancel_forbidden_and_late_oracle_event_rejected(ruble_sim):
    """Проверяет запрет отмены при allow_cancel=False и отклонение запоздалого события после expires_at."""
    client, _, _ = ruble_sim
    past_exp = (datetime.now(UTC) - timedelta(minutes=5)).replace(microsecond=0)
    spec, spec_hash = _spec_and_hash({"allow_cancel": False, "trusted_oracles": ["default_oracle"]})
    created = client.post(
        "/ruble/wallets/wallet-alice/smart-contracts",
        json={
            "client_id": "alice",
            "receiver_wallet_id": "wallet-bob",
            "amount": "50.00",
            "condition_type": "date",
            "contract_code": "def execute(ctx): return False",
            "contract_spec": spec,
            "contract_hash": spec_hash,
            "expires_at": past_exp.isoformat(),
            "allow_cancel": False,
        },
        headers=_headers("sc-nocancel"),
    )
    assert created.status_code == 200
    sc_id = created.json()["id"]

    assert (
        client.post(
            f"/ruble/smart-contracts/{sc_id}/cancel",
            json={"client_id": "alice"},
            headers=_headers("cancel-denied"),
        ).status_code
        == 409
    )

    ts = int(time.time())
    sig = get_oracle_verifier().sign_condition(sc_id, "fulfilled", "default_oracle", nonce="n-late", timestamp=ts)
    late_res = client.post(
        f"/ruble/smart-contracts/{sc_id}/condition",
        json={
            "status": "fulfilled",
            "oracle_name": "default_oracle",
            "signature": sig,
            "nonce": "n-late",
            "timestamp": ts,
        },
        headers=_headers(),
    )
    assert late_res.status_code == 409


def test_ruble_recover_completes_and_compensates_cross_ledger(ruble_sim, monkeypatch):
    """Проверяет восстановление и компенсацию зависших fund и withdraw без двойных проводок."""
    client, bank_engine, ruble_engine = ruble_sim

    # Без enclave_nonce маршрут recover возвращает 403
    no_nonce = client.post("/ruble/clients/alice/operations/ruble_wallet_withdraw/any-key/recover")
    assert no_nonce.status_code == 403

    # 1. Зависший withdraw с отсутствующим движением в банке -> возврат в кошелёк и signed rejected квитанция
    with Session(ruble_engine) as rdb:
        w = rdb.get(Wallet, "wallet-alice")
        w.balance = Decimal("300.00")
        rdb.add(
            RubleTransaction(
                id="rtx-stuck-wd-absent",
                sender_wallet_id="wallet-alice",
                receiver_wallet_id="wallet-alice",
                amount=Decimal("100.00"),
                status="completed",
                idempotency_key="wd-absent-key",
                response_payload=ruble._withdraw_intent(
                    "wallet-alice",
                    "bank-alice-1",
                    Decimal("100.00"),
                    client_id="alice",
                    request_nonce="orig-wd-nonce-1",
                ),
            )
        )
        rdb.commit()

    rec_absent = client.post(
        "/ruble/clients/alice/operations/ruble_wallet_withdraw/wd-absent-key/recover",
        headers=_headers(nonce="recovery-nonce-1"),
    )
    assert rec_absent.status_code == 200, rec_absent.text
    rej_receipt = rec_absent.json()["signed_receipt"]
    assert ReceiptSigner.verify_receipt(rej_receipt)[0] is True
    assert rej_receipt["receipt"]["status"] == "rejected"
    assert rej_receipt["receipt"]["request_nonce"] == "orig-wd-nonce-1"
    assert rej_receipt["receipt"]["data"]["reason"] == "bank_movement_absent"
    assert rec_absent.headers["X-Receipt-ID"] == rej_receipt["receipt"]["receipt_id"]

    with Session(ruble_engine) as rdb:
        assert rdb.get(Wallet, "wallet-alice").balance == Decimal("400.00")
        assert rdb.get(RubleTransaction, "rtx-stuck-wd-absent").status == "failed"

    # Повторный recover идемпотентен и второй раз не возвращает средства
    rec_absent_2 = client.post(
        "/ruble/clients/alice/operations/ruble_wallet_withdraw/wd-absent-key/recover",
        headers=_headers(nonce="recovery-nonce-2"),
    )
    assert rec_absent_2.status_code == 200
    assert rec_absent_2.json()["signed_receipt"] == rej_receipt
    with Session(ruble_engine) as rdb:
        assert rdb.get(Wallet, "wallet-alice").balance == Decimal("400.00")

    # 2. Зависший withdraw с уже проведённым зачислением в банке -> completed квитанция с исходным nonce
    with Session(bank_engine) as bdb:
        acc = bdb.get(Account, "bank-alice-1")
        acc.balance = Decimal("1050.00")
        bdb.add(
            BankIdempotencyClaim(
                key="wd-posted-key",
                operation_type="transfer_in_ruble",
                account_id="bank-alice-1",
                amount=Decimal("50.00"),
                direction="income",
            )
        )
        bdb.commit()
    with Session(ruble_engine) as rdb:
        w = rdb.get(Wallet, "wallet-alice")
        w.balance = Decimal("350.00")
        rdb.add(
            RubleTransaction(
                id="rtx-stuck-wd-posted",
                sender_wallet_id="wallet-alice",
                receiver_wallet_id="wallet-alice",
                amount=Decimal("50.00"),
                status="completed",
                idempotency_key="wd-posted-key",
                response_payload=ruble._withdraw_intent(
                    "wallet-alice",
                    "bank-alice-1",
                    Decimal("50.00"),
                    client_id="alice",
                    request_nonce="orig-wd-nonce-2",
                ),
            )
        )
        rdb.commit()

    rec_posted = client.post(
        "/ruble/clients/alice/operations/ruble_wallet_withdraw/wd-posted-key/recover",
        headers=_headers(nonce="recovery-nonce-3"),
    )
    assert rec_posted.status_code == 200
    comp_receipt = rec_posted.json()["signed_receipt"]
    assert ReceiptSigner.verify_receipt(comp_receipt)[0] is True
    assert comp_receipt["receipt"]["status"] == "completed"
    assert comp_receipt["receipt"]["request_nonce"] == "orig-wd-nonce-2"
    with Session(bank_engine) as bdb:
        assert bdb.get(Account, "bank-alice-1").balance == Decimal("1050.00")
    with Session(ruble_engine) as rdb:
        assert rdb.get(Wallet, "wallet-alice").balance == Decimal("350.00")

    # 3. Зависший fund после списания банка без записи в рублёвой БД -> зачисляет кошелёк один раз
    with Session(bank_engine) as bdb:
        acc = bdb.get(Account, "bank-alice-1")
        acc.balance = Decimal("950.00")
        bdb.add(
            BankIdempotencyClaim(
                key="fund-bank-only",
                operation_type="transfer_out_ruble:wallet-alice",
                account_id="bank-alice-1",
                amount=Decimal("100.00"),
                direction="expense",
            )
        )
        bdb.commit()

    # Неопределённость банка даёт 503 без изменения кошелька
    async def bank_unavailable(*_args, **_kwargs):
        raise HTTPException(503, "Банк временно недоступен")

    with monkeypatch.context() as patch:
        patch.setattr(ruble, "_bank_movement_state", bank_unavailable)
        assert (
            client.post(
                "/ruble/clients/alice/operations/ruble_wallet_fund/fund-bank-only/recover",
                headers=_headers(nonce="recovery-503"),
            ).status_code
            == 503
        )
    with Session(ruble_engine) as rdb:
        assert rdb.get(Wallet, "wallet-alice").balance == Decimal("350.00")

    rec_fund = client.post(
        "/ruble/clients/alice/operations/ruble_wallet_fund/fund-bank-only/recover",
        headers=_headers(nonce="recovery-fund-ok"),
    )
    assert rec_fund.status_code == 200, rec_fund.text
    fund_rec = rec_fund.json()["signed_receipt"]
    assert ReceiptSigner.verify_receipt(fund_rec)[0] is True
    assert fund_rec["receipt"]["status"] == "completed"
    with Session(ruble_engine) as rdb:
        assert rdb.get(Wallet, "wallet-alice").balance == Decimal("450.00")

    # 4. Зависший fund с сохранённым намерением после обеих проводок до сохранения чека -> восстанавливает request_nonce
    with Session(bank_engine) as bdb:
        bdb.add(
            BankIdempotencyClaim(
                key="fund-intent-nonce",
                operation_type="transfer_out_ruble:wallet-alice",
                account_id="bank-alice-1",
                amount=Decimal("25.00"),
                direction="expense",
            )
        )
        bdb.commit()
    with Session(ruble_engine) as rdb:
        rdb.add(
            RubleTransaction(
                id="rtx-fund-intent",
                sender_wallet_id=None,
                receiver_wallet_id="wallet-alice",
                amount=Decimal("25.00"),
                status="completed",
                idempotency_key="fund-intent-nonce",
                response_payload=ruble._ruble_intent(
                    "ruble_wallet_fund",
                    "wallet-alice",
                    "bank-alice-1",
                    Decimal("25.00"),
                    client_id="alice",
                    request_nonce="orig-fund-nonce-99",
                ),
            )
        )
        rdb.commit()
    rec_fund_intent = client.post(
        "/ruble/clients/alice/operations/ruble_wallet_fund/fund-intent-nonce/recover",
        headers=_headers(nonce="recovery-other-nonce"),
    )
    assert rec_fund_intent.status_code == 200
    assert rec_fund_intent.json()["signed_receipt"]["receipt"]["request_nonce"] == "orig-fund-nonce-99"

    # 5. Зависший fund без подтверждения списания в банке -> снимает пополнение и выдаёт signed rejected квитанцию
    with Session(ruble_engine) as rdb:
        w = rdb.get(Wallet, "wallet-alice")
        w.balance = Decimal("475.00")
        rdb.add(
            RubleTransaction(
                id="rtx-fund-unpaid",
                sender_wallet_id=None,
                receiver_wallet_id="wallet-alice",
                amount=Decimal("25.00"),
                status="completed",
                idempotency_key="fund-unpaid-recover",
                response_payload=ruble._ruble_intent(
                    "ruble_wallet_fund",
                    "wallet-alice",
                    "bank-alice-1",
                    Decimal("25.00"),
                    client_id="alice",
                    request_nonce="orig-fund-unpaid-nonce",
                ),
            )
        )
        rdb.commit()
    rec_fund_unpaid = client.post(
        "/ruble/clients/alice/operations/ruble_wallet_fund/fund-unpaid-recover/recover",
        headers=_headers(nonce="recovery-fund-unpaid"),
    )
    assert rec_fund_unpaid.status_code == 200
    unpaid_rec = rec_fund_unpaid.json()["signed_receipt"]
    assert ReceiptSigner.verify_receipt(unpaid_rec)[0] is True
    assert unpaid_rec["receipt"]["status"] == "rejected"
    assert unpaid_rec["receipt"]["request_nonce"] == "orig-fund-unpaid-nonce"
    assert unpaid_rec["receipt"]["data"]["reason"] == "bank_movement_absent"
    with Session(ruble_engine) as rdb:
        assert rdb.get(Wallet, "wallet-alice").balance == Decimal("450.00")
        assert rdb.get(RubleTransaction, "rtx-fund-unpaid").status == "failed"


def test_digital_eod_schedule_expiry_multievent_and_idempotency():
    """Проверяет расписание, просрочку, провал условия, multi-event и повторный запуск EOD."""
    engine = _sqlite_engine()
    try:
        RubleBase.metadata.create_all(engine)
        t0 = datetime(2026, 12, 10, 9, 0, tzinfo=UTC)
        sched = datetime(2026, 12, 10, 12, 0, tzinfo=UTC)
        exp = datetime(2026, 12, 11, 12, 0, tzinfo=UTC)

        dsl = """
def execute(ctx):
    if ctx.is_expired() or ctx.any_event_failed():
        ctx.expire()
        return False
    if ctx.is_schedule_due() and ctx.all_events_fulfilled():
        ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.amount)
        return True
    return False
""".strip()
        spec = json.dumps(
            {
                "required_events": ["delivery", "acceptance"],
                "trusted_oracles": ["oracle_ok"],
            }
        )

        with Session(engine) as session:
            session.add_all(
                [
                    Wallet(
                        id="w-creator",
                        client_id="c1",
                        wallet_number="5000000000000101",
                        balance=Decimal("100.00"),
                        frozen_balance=Decimal("300.00"),
                        status="active",
                    ),
                    Wallet(
                        id="w-receiver",
                        client_id="c2",
                        wallet_number="5000000000000102",
                        balance=Decimal("50.00"),
                        frozen_balance=Decimal("0.00"),
                        status="active",
                    ),
                    SmartContract(
                        id="sc-exec",
                        creator_wallet_id="w-creator",
                        receiver_wallet_id="w-receiver",
                        amount=Decimal("100.00"),
                        condition_type="multi_event",
                        contract_code=dsl,
                        contract_spec=spec,
                        scheduled_at=sched,
                        expires_at=exp,
                        condition_status="pending",
                        status="active",
                    ),
                    SmartContract(
                        id="sc-expire",
                        creator_wallet_id="w-creator",
                        receiver_wallet_id="w-receiver",
                        amount=Decimal("100.00"),
                        condition_type="multi_event",
                        contract_code=dsl,
                        contract_spec=spec,
                        scheduled_at=sched,
                        expires_at=exp,
                        condition_status="pending",
                        status="active",
                    ),
                    SmartContract(
                        id="sc-fail-cond",
                        creator_wallet_id="w-creator",
                        receiver_wallet_id="w-receiver",
                        amount=Decimal("100.00"),
                        condition_type="multi_event",
                        contract_code="def execute(ctx): return False",
                        contract_spec=spec,
                        scheduled_at=sched,
                        expires_at=exp,
                        condition_status="pending",
                        status="active",
                    ),
                ]
            )
            session.add_all(
                [
                    SmartContractEvent(
                        id="e1",
                        contract_id="sc-exec",
                        event_type="delivery",
                        status="fulfilled",
                        oracle_name="oracle_ok",
                        occurred_at=t0 - timedelta(minutes=1),
                    ),
                    SmartContractEvent(
                        id="e2",
                        contract_id="sc-exec",
                        event_type="acceptance",
                        status="fulfilled",
                        oracle_name="oracle_ok",
                        occurred_at=t0 - timedelta(minutes=1),
                    ),
                    SmartContractEvent(
                        id="e3",
                        contract_id="sc-fail-cond",
                        event_type="delivery",
                        status="failed",
                        oracle_name="oracle_ok",
                        occurred_at=t0 - timedelta(minutes=1),
                    ),
                ]
            )
            session.commit()

        async def _run() -> None:
            async with _TestSession(engine) as s:
                # До наступления scheduled_at контракт sc-exec ждёт (pending), а sc-fail-cond истекает по failed
                sc_exec = await s.get(SmartContract, "sc-exec")
                assert await digital_eod.process_single_contract(s, sc_exec, now=t0) == "pending"
                await s.commit()

            async with _TestSession(engine) as s:
                # В момент расписания sc-exec исполняется, sc-fail-cond истекает по провалу события, sc-expire ждёт
                await digital_eod.process_smart_contracts(s, now=sched)

            with Session(engine) as check:
                assert check.get(SmartContract, "sc-exec").status == "executed"
                assert check.get(SmartContract, "sc-fail-cond").status == "expired"
                assert check.get(SmartContract, "sc-expire").status == "active"
                assert check.get(Wallet, "w-receiver").balance == Decimal("150.00")
                assert check.get(Wallet, "w-creator").balance == Decimal("200.00")
                assert check.get(Wallet, "w-creator").frozen_balance == Decimal("100.00")

            async with _TestSession(engine) as s:
                # После срока expires_at sc-expire возвращает остаток эскроу и становится expired
                await digital_eod.process_smart_contracts(s, now=exp + timedelta(minutes=1))
                # Повторный запуск на неактивных контрактах возвращает skipped и не дублирует переводы
                sc_exec_done = await s.get(SmartContract, "sc-exec")
                assert await digital_eod.process_single_contract(s, sc_exec_done, now=exp + timedelta(minutes=2)) == "skipped"
                await digital_eod.process_smart_contracts(s, now=exp + timedelta(minutes=2))

            with Session(engine) as check:
                assert check.get(SmartContract, "sc-expire").status == "expired"
                assert check.get(Wallet, "w-creator").balance == Decimal("300.00")
                assert check.get(Wallet, "w-creator").frozen_balance == Decimal("0.00")
                assert check.get(Wallet, "w-receiver").balance == Decimal("150.00")
                assert check.scalar(select(func.count()).select_from(RubleTransaction)) == 1

        asyncio.run(_run())
    finally:
        engine.dispose()


def test_digital_eod_executes_fulfilled_multievent_contract_after_expires_at():
    """Исполняет multi-event контракт, события которого приняты до expires_at, при позднем запуске EOD."""
    engine = _sqlite_engine()
    try:
        RubleBase.metadata.create_all(engine)
        expires_at = datetime(2026, 12, 10, 18, 0, tzinfo=UTC)
        before_exp = datetime(2026, 12, 10, 17, 30, tzinfo=UTC)
        eod_run_at = datetime(2026, 12, 10, 23, 45, tzinfo=UTC)

        dsl = """
def execute(ctx):
    if ctx.all_events_fulfilled():
        ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.amount)
        return True
    if ctx.is_expired() or ctx.any_event_failed():
        ctx.expire()
        return False
    return False
""".strip()
        spec = json.dumps(
            {
                "required_events": ["delivery", "acceptance"],
                "trusted_oracles": ["oracle_ok"],
            }
        )

        with Session(engine) as session:
            session.add_all(
                [
                    Wallet(
                        id="w-creator-late",
                        client_id="c1",
                        wallet_number="5000000000000201",
                        balance=Decimal("100.00"),
                        frozen_balance=Decimal("300.00"),
                        status="active",
                    ),
                    Wallet(
                        id="w-receiver-late",
                        client_id="c2",
                        wallet_number="5000000000000202",
                        balance=Decimal("20.00"),
                        frozen_balance=Decimal("0.00"),
                        status="active",
                    ),
                    SmartContract(
                        id="sc-fulfilled-before-exp",
                        creator_wallet_id="w-creator-late",
                        receiver_wallet_id="w-receiver-late",
                        amount=Decimal("200.00"),
                        condition_type="multi_event",
                        contract_code=dsl,
                        contract_spec=spec,
                        expires_at=expires_at,
                        condition_status="fulfilled",
                        status="active",
                    ),
                    SmartContract(
                        id="sc-partial-before-exp",
                        creator_wallet_id="w-creator-late",
                        receiver_wallet_id="w-receiver-late",
                        amount=Decimal("100.00"),
                        condition_type="multi_event",
                        contract_code=dsl,
                        contract_spec=spec,
                        expires_at=expires_at,
                        condition_status="pending",
                        status="active",
                    ),
                ]
            )
            session.add_all(
                [
                    SmartContractEvent(
                        id="ev-late-1",
                        contract_id="sc-fulfilled-before-exp",
                        event_type="delivery",
                        status="fulfilled",
                        oracle_name="oracle_ok",
                        occurred_at=before_exp,
                    ),
                    SmartContractEvent(
                        id="ev-late-2",
                        contract_id="sc-fulfilled-before-exp",
                        event_type="acceptance",
                        status="fulfilled",
                        oracle_name="oracle_ok",
                        occurred_at=before_exp + timedelta(minutes=5),
                    ),
                    SmartContractEvent(
                        id="ev-part-1",
                        contract_id="sc-partial-before-exp",
                        event_type="delivery",
                        status="fulfilled",
                        oracle_name="oracle_ok",
                        occurred_at=before_exp,
                    ),
                ]
            )
            session.commit()

        async def _run() -> None:
            async with _TestSession(engine) as s:
                await digital_eod.process_smart_contracts(s, now=eod_run_at)

            with Session(engine) as check:
                sc_ok = check.get(SmartContract, "sc-fulfilled-before-exp")
                sc_exp = check.get(SmartContract, "sc-partial-before-exp")
                assert sc_ok.status == "executed"
                assert sc_exp.status == "expired"
                assert check.get(Wallet, "w-receiver-late").balance == Decimal("220.00")
                assert check.get(Wallet, "w-creator-late").balance == Decimal("200.00")
                assert check.get(Wallet, "w-creator-late").frozen_balance == Decimal("0.00")
                assert check.scalar(select(func.count()).select_from(RubleTransaction)) == 1

        asyncio.run(_run())
    finally:
        engine.dispose()


def _issue_x509_client_cert(
    ca_cert: x509.Certificate,
    ca_key: rsa.RSAPrivateKey,
    *,
    cn: str,
    ou: str,
) -> tuple[rsa.RSAPrivateKey, str]:
    """Выпускает тестовый клиентский X.509 сертификат, подписанный корневым CA."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "RU"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Financial AI Agent Simulation"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    cert_b64 = base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii")
    return key, cert_b64


def test_ruble_router_x509_auth_separates_digital_and_oracle_roles(monkeypatch):
    """Проверяет раздельную X.509-аутентификацию роутов цифрового рубля и оракула без dependency_overrides."""
    engine = _sqlite_engine()
    try:
        RubleBase.metadata.create_all(engine)
        dsl = """
def execute(ctx):
    if ctx.condition_status == "fulfilled":
        ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.amount)
        return True
    return False
""".strip()
        with Session(engine) as session:
            session.add_all(
                [
                    Wallet(
                        id="w-x509-creator",
                        client_id="client-x509-1",
                        wallet_number="5000000000000301",
                        balance=Decimal("500.00"),
                        frozen_balance=Decimal("100.00"),
                        status="active",
                    ),
                    Wallet(
                        id="w-x509-receiver",
                        client_id="client-x509-2",
                        wallet_number="5000000000000302",
                        balance=Decimal("50.00"),
                        frozen_balance=Decimal("0.00"),
                        status="active",
                    ),
                    SmartContract(
                        id="sc-x509-1",
                        creator_wallet_id="w-x509-creator",
                        receiver_wallet_id="w-x509-receiver",
                        amount=Decimal("100.00"),
                        condition_type="oracle_condition",
                        contract_code=dsl,
                        condition_status="pending",
                        status="active",
                    ),
                ]
            )
            session.commit()

        monkeypatch.setattr(ruble, "ruble_db", lambda: _TestSession(engine))

        ca_cert_path = Path(os.environ["ROOT_CA_CERT_PATH"])
        ca_key_path = ca_cert_path.with_name("ca.key")
        ca_cert = x509.load_pem_x509_certificate(ca_cert_path.read_bytes())
        ca_key = serialization.load_pem_private_key(ca_key_path.read_bytes(), password=None)
        assert isinstance(ca_key, rsa.RSAPrivateKey)

        oracle_key, oracle_cert_b64 = _issue_x509_client_cert(
            ca_cert,
            ca_key,
            cn="oracle-service.simulation",
            ou="oracle",
        )
        operator_key, operator_cert_b64 = _issue_x509_client_cert(
            ca_cert,
            ca_key,
            cn="digital-operator.simulation",
            ou="digital_operator",
        )

        app = FastAPI()
        app.include_router(ruble.router, prefix="/ruble")
        assert not app.dependency_overrides

        ts = str(int(time.time()))
        oracle_sig = get_oracle_verifier().sign_condition(
            contract_id="sc-x509-1",
            status="fulfilled",
            oracle_name="default_oracle",
            nonce="oracle-body-nonce-1",
            timestamp=ts,
        )
        condition_body = json.dumps(
            {
                "status": "fulfilled",
                "oracle_name": "default_oracle",
                "signature": oracle_sig,
                "nonce": "oracle-body-nonce-1",
                "timestamp": ts,
            }
        ).encode("utf-8")

        condition_path = "/ruble/smart-contracts/sc-x509-1/condition"
        wallet_path = "/ruble/wallets/client-x509-1"

        with TestClient(app) as client:
            oracle_ok_headers = signed_simulation_headers(
                "POST",
                condition_path,
                condition_body,
                client_key=oracle_key,
                client_certificate_b64=oracle_cert_b64,
                timestamp=ts,
                nonce="http-oracle-nonce-1",
            )
            res_ok = client.post(condition_path, content=condition_body, headers=oracle_ok_headers)
            assert res_ok.status_code == 200, res_ok.text

            res_replay = client.post(condition_path, content=condition_body, headers=oracle_ok_headers)
            assert res_replay.status_code == 409, res_replay.text

            oracle_wallet_headers = signed_simulation_headers(
                "GET",
                wallet_path,
                b"",
                client_key=oracle_key,
                client_certificate_b64=oracle_cert_b64,
                timestamp=ts,
                nonce="http-oracle-nonce-2",
            )
            res_oracle_wallet = client.get(wallet_path, headers=oracle_wallet_headers)
            assert res_oracle_wallet.status_code == 403, res_oracle_wallet.text

            operator_condition_headers = signed_simulation_headers(
                "POST",
                condition_path,
                condition_body,
                client_key=operator_key,
                client_certificate_b64=operator_cert_b64,
                timestamp=ts,
                nonce="http-operator-nonce-1",
            )
            res_operator_condition = client.post(
                condition_path,
                content=condition_body,
                headers=operator_condition_headers,
            )
            assert res_operator_condition.status_code == 403, res_operator_condition.text

            operator_wallet_headers = signed_simulation_headers(
                "GET",
                wallet_path,
                b"",
                client_key=operator_key,
                client_certificate_b64=operator_cert_b64,
                timestamp=ts,
                nonce="http-operator-nonce-2",
            )
            res_operator_wallet = client.get(wallet_path, headers=operator_wallet_headers)
            assert res_operator_wallet.status_code == 200, res_operator_wallet.text
    finally:
        engine.dispose()


def test_contract_settlement_accessible_to_receiver_and_denied_for_outsider(ruble_sim):
    """Разрешает сверку settlement для создателя и получателя и отклоняет третье лицо."""
    client, _, ruble_engine = ruble_sim
    exp_dt = (datetime.now(UTC) + timedelta(hours=2)).replace(microsecond=0)
    dsl = """
def execute(ctx):
    if ctx.condition_status == "fulfilled":
        ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.amount)
        return True
    return False
""".strip()
    spec, spec_hash = _spec_and_hash(
        {
            "allow_cancel": True,
            "trusted_oracles": ["default_oracle"],
        }
    )
    created = client.post(
        "/ruble/wallets/wallet-alice/smart-contracts",
        json={
            "client_id": "alice",
            "receiver_wallet_id": "wallet-bob",
            "amount": "75.00",
            "condition_type": "oracle_condition",
            "contract_code": dsl,
            "contract_spec": spec,
            "contract_hash": spec_hash,
            "expires_at": exp_dt.isoformat(),
        },
        headers=_headers("sc-settle-1", "n-sc-settle-create"),
    )
    assert created.status_code == 200, created.text
    sc_id = created.json()["id"]

    ts = int(time.time())
    sig = get_oracle_verifier().sign_condition(sc_id, "fulfilled", "default_oracle", nonce="n-settle-cond", timestamp=ts)
    cond_res = client.post(
        f"/ruble/smart-contracts/{sc_id}/condition",
        json={
            "status": "fulfilled",
            "oracle_name": "default_oracle",
            "signature": sig,
            "nonce": "n-settle-cond",
            "timestamp": ts,
        },
        headers=_headers(),
    )
    assert cond_res.status_code == 200, cond_res.text

    async def _settle() -> None:
        async with _TestSession(ruble_engine) as s:
            await digital_eod.process_smart_contracts(s, now=exp_dt - timedelta(minutes=10))

    asyncio.run(_settle())

    # Получатель (bob) получает подписанную квитанцию со всеми полями расчёта
    bob_res = client.get(
        f"/ruble/clients/bob/smart-contracts/{sc_id}/settlement",
        headers=_headers(nonce="n-settle-bob"),
    )
    assert bob_res.status_code == 200, bob_res.text
    bob_receipt = bob_res.json()["signed_receipt"]
    assert ReceiptSigner.verify_receipt(bob_receipt)[0] is True
    assert bob_receipt["receipt"]["action"] == "ruble_smart_contract_settlement"
    assert bob_receipt["receipt"]["request_nonce"] == "n-settle-bob"
    bob_data = bob_receipt["receipt"]["data"]
    assert bob_data == {
        "client_id": "bob",
        "contract_id": sc_id,
        "contract_hash": spec_hash,
        "creator_wallet_id": "wallet-alice",
        "receiver_wallet_id": "wallet-bob",
        "amount": "75.00",
        "contract_status": "executed",
        "paid_amount": "75.00",
        "refunded_amount": "0.00",
    }

    # Создатель (alice) также имеет доступ
    alice_res = client.get(
        f"/ruble/clients/alice/smart-contracts/{sc_id}/settlement",
        headers=_headers(nonce="n-settle-alice"),
    )
    assert alice_res.status_code == 200, alice_res.text
    assert alice_res.json()["signed_receipt"]["receipt"]["data"]["client_id"] == "alice"

    # Третий клиент (charlie) получает 403
    outsider_res = client.get(
        f"/ruble/clients/charlie/smart-contracts/{sc_id}/settlement",
        headers=_headers(nonce="n-settle-charlie"),
    )
    assert outsider_res.status_code == 403

    # Несуществующий контракт возвращает 404
    missing_res = client.get(
        "/ruble/clients/alice/smart-contracts/nonexistent-contract/settlement",
        headers=_headers(nonce="n-settle-missing"),
    )
    assert missing_res.status_code == 404


def test_create_smart_contract_rejects_non_string_spec_datetimes(ruble_sim):
    """Отклоняет нестроковые даты (int, bool, float, list, dict, date) в contract_spec с HTTP 400."""
    client, _, _ = ruble_sim
    invalid_values = [1700000000, True, False, 12.5, ["2026-12-10T10:00:00Z"], {"iso": "2026-12-10T10:00:00Z"}]
    for idx, bad_val in enumerate(invalid_values):
        for field in ("scheduled_at", "expires_at"):
            spec, spec_hash = _spec_and_hash({field: bad_val})
            res = client.post(
                "/ruble/wallets/wallet-alice/smart-contracts",
                json={
                    "client_id": "alice",
                    "receiver_wallet_id": "wallet-bob",
                    "amount": "25.00",
                    "condition_type": "date",
                    "contract_code": "def execute(ctx): return True",
                    "contract_spec": spec,
                    "contract_hash": spec_hash,
                },
                headers=_headers(f"bad-dt-{idx}-{field}"),
            )
            assert res.status_code == 400, f"{field}={bad_val!r} -> {res.status_code}: {res.text}"

    with pytest.raises(HTTPException) as exc_info:
        ruble._normalize_contract_dt(date(2026, 12, 10), None)
    assert exc_info.value.status_code == 400


def test_fund_and_withdraw_reject_missing_bank_account_client_id(ruble_sim, monkeypatch):
    """Отклоняет пополнение и вывод при пустом или отсутствующем client_id счёта, когда client_id передан."""
    client, bank_engine, ruble_engine = ruble_sim
    with Session(bank_engine) as bdb:
        bdb.add(
            Account(
                id="bank-no-owner-empty",
                client_id="",
                account_number="40817810000000000092",
                balance=Decimal("500.00"),
                tariff_id="tariff-1",
                currency="RUB",
                status="active",
            )
        )
        bdb.commit()

    fund_res = client.post(
        "/ruble/wallets/wallet-alice/fund",
        json={"bank_account_id": "bank-no-owner-empty", "amount": "50.00", "client_id": "alice"},
        headers=_headers("no-owner-fund-empty", "n-no-f-empty"),
    )
    assert fund_res.status_code == 403

    wd_res = client.post(
        "/ruble/wallets/wallet-alice/withdraw",
        json={"bank_account_id": "bank-no-owner-empty", "amount": "50.00", "client_id": "alice"},
        headers=_headers("no-owner-wd-empty", "n-no-w-empty"),
    )
    assert wd_res.status_code == 403

    # Проверяем также случай acc.client_id is None через изолированную сессию банка
    acc_none = SimpleNamespace(
        id="bank-no-owner-none",
        client_id=None,
        balance=Decimal("500.00"),
        currency="RUB",
        status="active",
    )

    @asynccontextmanager
    async def _bank_cm():
        sess = AsyncMock()
        sess.scalar = AsyncMock(return_value=acc_none)
        yield sess

    monkeypatch.setattr(ruble, "bank_db", _bank_cm)

    async def _check_none() -> None:
        with pytest.raises(HTTPException) as fund_exc:
            await ruble._assert_fund_parties(
                "wallet-alice",
                "bank-no-owner-none",
                Decimal("50.00"),
                expected_client_id="alice",
            )
        assert fund_exc.value.status_code == 403

        with pytest.raises(HTTPException) as wd_exc:
            await ruble._assert_withdraw_parties(
                "wallet-alice",
                "bank-no-owner-none",
                Decimal("50.00"),
                expected_client_id="alice",
            )
        assert wd_exc.value.status_code == 403

    asyncio.run(_check_none())

    with Session(ruble_engine) as rdb:
        assert rdb.get(Wallet, "wallet-alice").balance == Decimal("400.00")


def test_ruble_key_guard_returns_503_on_busy_local_and_postgres_locks(ruble_sim, monkeypatch):
    """Возвращает HTTP 503 при конкурентной занятости локальной и PostgreSQL-блокировки ключа."""
    client, _, _ = ruble_sim
    busy_key = "busy-fund-key-stage4"
    held_lock = Lock()
    held_lock.acquire()
    with ruble._local_guard_mutex:
        ruble._local_guards[busy_key] = held_lock
    try:
        res = client.post(
            "/ruble/wallets/wallet-alice/fund",
            json={"bank_account_id": "bank-alice-1", "amount": "20.00", "client_id": "alice"},
            headers=_headers(busy_key, "n-busy-1"),
        )
        assert res.status_code == 503
    finally:
        held_lock.release()
        with ruble._local_guard_mutex:
            ruble._local_guards.pop(busy_key, None)

    @asynccontextmanager
    async def _cm_for(value):
        yield value

    pg_session = MagicMock(spec=AsyncSession)
    pg_session.get_bind.return_value.dialect.name = "postgresql"
    pg_session.begin.return_value = _cm_for(None)
    pg_session.scalar = AsyncMock(return_value=False)
    monkeypatch.setattr(ruble, "ruble_db", lambda: _cm_for(pg_session))

    async def _run_pg_busy() -> None:
        with pytest.raises(HTTPException) as exc_info:
            async with ruble._ruble_key_guard("pg-busy-key"):
                pass
        assert exc_info.value.status_code == 503
        assert ruble._guard_slots._value == 4

        async def _timeout_wait_for(coro, timeout=None):
            coro.close()
            raise TimeoutError()

        monkeypatch.setattr(ruble.asyncio, "wait_for", _timeout_wait_for)
        with pytest.raises(HTTPException) as timeout_exc:
            async with ruble._ruble_key_guard("pg-timeout-key"):
                pass
        assert timeout_exc.value.status_code == 503

    asyncio.run(_run_pg_busy())


def test_condition_rejects_repeat_same_status_and_late_named_event_with_409(ruble_sim):
    """Отклоняет повторное условие с тем же статусом и новым nonce, а также запоздалое именованное событие с 409."""
    client, _, _ = ruble_sim
    verifier = get_oracle_verifier()
    ts = int(time.time())
    future_exp = (datetime.now(UTC) + timedelta(hours=1)).replace(microsecond=0)

    # 1. Контракт с одним условием (без event_type): повтор с тем же статусом и новым nonce -> 409
    spec_single, hash_single = _spec_and_hash({"trusted_oracles": ["default_oracle"]})
    created_single = client.post(
        "/ruble/wallets/wallet-alice/smart-contracts",
        json={
            "client_id": "alice",
            "receiver_wallet_id": "wallet-bob",
            "amount": "30.00",
            "condition_type": "delivery",
            "contract_code": "def execute(ctx): return True",
            "contract_spec": spec_single,
            "contract_hash": hash_single,
            "expires_at": future_exp.isoformat(),
        },
        headers=_headers("sc-single-repeat"),
    )
    assert created_single.status_code == 200, created_single.text
    single_id = created_single.json()["id"]

    sig1 = verifier.sign_condition(single_id, "fulfilled", "default_oracle", nonce="n-single-1", timestamp=ts)
    first_res = client.post(
        f"/ruble/smart-contracts/{single_id}/condition",
        json={
            "status": "fulfilled",
            "oracle_name": "default_oracle",
            "signature": sig1,
            "nonce": "n-single-1",
            "timestamp": ts,
        },
        headers=_headers(nonce="x509-single-1"),
    )
    assert first_res.status_code == 200

    sig2 = verifier.sign_condition(single_id, "fulfilled", "default_oracle", nonce="n-single-2", timestamp=ts)
    repeat_res = client.post(
        f"/ruble/smart-contracts/{single_id}/condition",
        json={
            "status": "fulfilled",
            "oracle_name": "default_oracle",
            "signature": sig2,
            "nonce": "n-single-2",
            "timestamp": ts,
        },
        headers=_headers(nonce="x509-single-2"),
    )
    assert repeat_res.status_code == 409

    # 2. Контракт с именованными событиями: событие после expires_at -> 409
    past_exp = (datetime.now(UTC) - timedelta(minutes=5)).replace(microsecond=0)
    spec_named, hash_named = _spec_and_hash(
        {
            "required_events": ["delivery"],
            "trusted_oracles": ["logistics_oracle"],
            "event_oracles": {"delivery": ["logistics_oracle"]},
        }
    )
    created_named = client.post(
        "/ruble/wallets/wallet-alice/smart-contracts",
        json={
            "client_id": "alice",
            "receiver_wallet_id": "wallet-bob",
            "amount": "40.00",
            "condition_type": "multi_event",
            "contract_code": "def execute(ctx): return False",
            "contract_spec": spec_named,
            "contract_hash": hash_named,
            "expires_at": past_exp.isoformat(),
        },
        headers=_headers("sc-named-late"),
    )
    assert created_named.status_code == 200, created_named.text
    named_id = created_named.json()["id"]

    late_sig = verifier.sign_condition(
        named_id,
        "fulfilled",
        "logistics_oracle",
        nonce="n-named-late",
        timestamp=ts,
        event_type="delivery",
    )
    late_res = client.post(
        f"/ruble/smart-contracts/{named_id}/condition",
        json={
            "status": "fulfilled",
            "oracle_name": "logistics_oracle",
            "event_type": "delivery",
            "signature": late_sig,
            "nonce": "n-named-late",
            "timestamp": ts,
        },
        headers=_headers(nonce="x509-named-late"),
    )
    assert late_res.status_code == 409


def test_ruble_toctou_blocks_account_or_wallet_deactivation_and_currency_change(ruble_sim, monkeypatch) -> None:
    """Блокирует TOCTOU-изменение статуса/валюты счёта или кошелька при списании и повторе вывода."""
    client, bank_engine, ruble_engine = ruble_sim

    # 1. TOCTOU при fund: после _assert_fund_parties и до _debit_bank_for_ruble счёт блокируют
    orig_assert_fund = ruble._assert_fund_parties

    async def freeze_account_after_fund_check(*args, **kwargs):
        owner = await orig_assert_fund(*args, **kwargs)
        with Session(bank_engine) as bdb:
            acc = bdb.get(Account, "bank-alice-1")
            acc.status = "blocked"
            bdb.commit()
        return owner

    with monkeypatch.context() as patch:
        patch.setattr(ruble, "_assert_fund_parties", freeze_account_after_fund_check)
        res_frozen_acc = client.post(
            "/ruble/wallets/wallet-alice/fund",
            json={"bank_account_id": "bank-alice-1", "amount": "50.00", "client_id": "alice"},
            headers=_headers("toctou-fund-frozen", "n-toctou-f1"),
        )
        assert res_frozen_acc.status_code == 400

    with Session(bank_engine) as bdb:
        acc = bdb.get(Account, "bank-alice-1")
        assert acc.balance == Decimal("1000.00")
        acc.status = "active"
        bdb.commit()

    # 2. TOCTOU при fund: смена валюты счёта на USD после проверки
    async def switch_currency_after_fund_check(*args, **kwargs):
        owner = await orig_assert_fund(*args, **kwargs)
        with Session(bank_engine) as bdb:
            acc = bdb.get(Account, "bank-alice-1")
            acc.currency = "USD"
            bdb.commit()
        return owner

    with monkeypatch.context() as patch:
        patch.setattr(ruble, "_assert_fund_parties", switch_currency_after_fund_check)
        res_usd_acc = client.post(
            "/ruble/wallets/wallet-alice/fund",
            json={"bank_account_id": "bank-alice-1", "amount": "50.00", "client_id": "alice"},
            headers=_headers("toctou-fund-usd", "n-toctou-f2"),
        )
        assert res_usd_acc.status_code == 400

    with Session(bank_engine) as bdb:
        acc = bdb.get(Account, "bank-alice-1")
        assert acc.balance == Decimal("1000.00")
        acc.currency = "RUB"
        bdb.commit()

    # 3. Повтор незавершённого withdraw при заблокированном кошельке -> 400 без зачисления в банк
    with Session(ruble_engine) as rdb:
        w = rdb.get(Wallet, "wallet-alice")
        w.balance = Decimal("360.00")
        w.status = "blocked"
        rdb.add(
            RubleTransaction(
                id="rtx-wd-toctou-wallet",
                sender_wallet_id="wallet-alice",
                receiver_wallet_id="wallet-alice",
                amount=Decimal("40.00"),
                status="completed",
                idempotency_key="wd-retry-blocked-wallet",
                response_payload=ruble._withdraw_intent(
                    "wallet-alice",
                    "bank-alice-1",
                    Decimal("40.00"),
                    client_id="alice",
                    request_nonce="n-wd-blk-1",
                ),
            )
        )
        rdb.commit()

    res_blocked_w = client.post(
        "/ruble/wallets/wallet-alice/withdraw",
        json={"bank_account_id": "bank-alice-1", "amount": "40.00", "client_id": "alice"},
        headers=_headers("wd-retry-blocked-wallet", "n-wd-blk-1"),
    )
    assert res_blocked_w.status_code == 400
    with Session(bank_engine) as bdb:
        assert bdb.get(Account, "bank-alice-1").balance == Decimal("1000.00")

    # 4. Повтор незавершённого withdraw при сменившейся валюте/статусе банковского счёта -> 400 и компенсация кошелька
    with Session(ruble_engine) as rdb:
        w = rdb.get(Wallet, "wallet-alice")
        w.status = "active"
        rdb.commit()
    with Session(bank_engine) as bdb:
        acc = bdb.get(Account, "bank-alice-1")
        acc.currency = "USD"
        bdb.commit()

    res_usd_wd = client.post(
        "/ruble/wallets/wallet-alice/withdraw",
        json={"bank_account_id": "bank-alice-1", "amount": "40.00", "client_id": "alice"},
        headers=_headers("wd-retry-blocked-wallet", "n-wd-blk-1"),
    )
    assert res_usd_wd.status_code == 400
    with Session(bank_engine) as bdb:
        assert bdb.get(Account, "bank-alice-1").balance == Decimal("1000.00")
    with Session(ruble_engine) as rdb:
        assert rdb.get(Wallet, "wallet-alice").balance == Decimal("400.00")


def test_ruble_rejects_empty_and_missing_client_id_fail_closed(ruble_sim, monkeypatch) -> None:
    """Отклоняет пустой строковый client_id (400) и одностороннее отсутствие владельца (403)."""
    client, _, _ = ruble_sim

    for bad_client in ("", "   "):
        assert (
            client.post(
                "/ruble/wallets/wallet-alice/fund",
                json={"bank_account_id": "bank-alice-1", "amount": "10.00", "client_id": bad_client},
                headers=_headers("empty-cid-fund"),
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/ruble/wallets/wallet-alice/withdraw",
                json={"bank_account_id": "bank-alice-1", "amount": "10.00", "client_id": bad_client},
                headers=_headers("empty-cid-wd"),
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/ruble/wallets/wallet-alice/transfers",
                json={"to_wallet_id": "wallet-bob", "amount": "10.00", "client_id": bad_client},
                headers=_headers("empty-cid-tr"),
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/ruble/wallets/wallet-alice/smart-contracts",
                json={
                    "client_id": bad_client,
                    "receiver_wallet_id": "wallet-bob",
                    "amount": "10.00",
                    "condition_type": "date",
                    "contract_code": "def execute(ctx): return True",
                },
                headers=_headers("empty-cid-sc"),
            ).status_code
            == 400
        )
        assert (
            client.post(
                "/ruble/smart-contracts/any-sc/cancel",
                json={"client_id": bad_client},
                headers=_headers("empty-cid-cancel"),
            ).status_code
            == 400
        )

    # Одностороннее отсутствие client_id (None или "") без передачи client_id в запросе отклоняется fail-closed (403)
    acc_none = SimpleNamespace(
        id="bank-none-owner",
        client_id=None,
        balance=Decimal("500.00"),
        currency="RUB",
        status="active",
    )
    wallet_alice = SimpleNamespace(
        id="wallet-alice",
        client_id="alice",
        balance=Decimal("400.00"),
        status="active",
    )
    wallet_empty = SimpleNamespace(
        id="wallet-empty",
        client_id="",
        balance=Decimal("400.00"),
        status="active",
    )

    @asynccontextmanager
    async def _cm_single(obj):
        sess = AsyncMock()
        sess.scalar = AsyncMock(return_value=obj)
        sess.commit = AsyncMock()
        yield sess

    async def _check_fail_closed() -> None:
        with monkeypatch.context() as patch:
            patch.setattr(ruble, "bank_db", lambda: _cm_single(acc_none))
            patch.setattr(ruble, "ruble_db", lambda: _cm_single(wallet_alice))
            with pytest.raises(HTTPException) as fund_exc:
                await ruble._assert_fund_parties("wallet-alice", "bank-none-owner", Decimal("10.00"))
            assert fund_exc.value.status_code == 403

            with pytest.raises(HTTPException) as wd_exc:
                await ruble._assert_withdraw_parties("wallet-alice", "bank-none-owner", Decimal("10.00"))
            assert wd_exc.value.status_code == 403

            with pytest.raises(HTTPException) as cred_bank_exc:
                await ruble._credit_bank_for_ruble("bank-none-owner", Decimal("10.00"), "k-cred-none", "alice")
            assert cred_bank_exc.value.status_code == 403

            with pytest.raises(HTTPException) as deb_bank_exc:
                await ruble._debit_bank_for_ruble(
                    "bank-none-owner", Decimal("10.00"), "k-deb-none", "alice", "wallet-alice"
                )
            assert deb_bank_exc.value.status_code == 403

        with monkeypatch.context() as patch:
            patch.setattr(ruble, "ruble_db", lambda: _cm_single(wallet_empty))
            with pytest.raises(HTTPException) as cred_w_exc:
                await ruble._credit_wallet_from_bank("wallet-empty", Decimal("10.00"), "k-w-empty", "alice")
            assert cred_w_exc.value.status_code == 403

    asyncio.run(_check_fail_closed())

    assert (
        ruble._smart_contract_replay_matches(
            {
                "body": {
                    "creator_wallet_id": "wallet-alice",
                    "receiver_wallet_id": "wallet-bob",
                    "amount": "10.00",
                    "condition_type": "date",
                    "contract_code": "def execute(ctx): return True",
                    "timezone": "UTC",
                },
                "signed_receipt": {
                    "receipt": {
                        "action": "ruble_smart_contract_create",
                        "data": {"client_id": ""},
                    }
                },
            },
            "wallet-alice",
            ruble.CreateContractRequest(
                client_id="",
                receiver_wallet_id="wallet-bob",
                amount=Decimal("10.00"),
                condition_type="date",
                contract_code="def execute(ctx): return True",
                timezone="UTC",
            ),
        )
        is False
    )


def test_normalize_contract_dt_rejects_dst_gaps_ambiguity_and_supports_tz_replay(ruble_sim) -> None:
    """Отклоняет пропущенный/неоднозначный час DST с HTTP 400 и корректно сверяет replay в часовом поясе."""
    client, _, _ = ruble_sim

    with pytest.raises(HTTPException) as bad_tz:
        ruble._normalize_contract_dt("2026-12-10T12:00:00", "Mars/Olympus")
    assert bad_tz.value.status_code == 400

    # Пропущенный час при весеннем переходе DST (America/New_York: 2026-03-08 02:30 не существует)
    with pytest.raises(HTTPException) as gap_exc:
        ruble._normalize_contract_dt("2026-03-08T02:30:00", "America/New_York")
    assert gap_exc.value.status_code == 400

    # Неоднозначный час при осеннем откате DST (America/New_York: 2026-11-01 01:30 случается дважды)
    with pytest.raises(HTTPException) as ambig_exc:
        ruble._normalize_contract_dt("2026-11-01T01:30:00", "America/New_York")
    assert ambig_exc.value.status_code == 400

    # HTTP-маршрут создания смарт-контракта также отклоняет пропущенный и двусмысленный час DST
    for idx, bad_dt in enumerate(("2026-03-08T02:30:00", "2026-11-01T01:30:00")):
        res = client.post(
            "/ruble/wallets/wallet-alice/smart-contracts",
            json={
                "client_id": "alice",
                "receiver_wallet_id": "wallet-bob",
                "amount": "25.00",
                "condition_type": "date",
                "contract_code": "def execute(ctx): return True",
                "timezone": "America/New_York",
                "scheduled_at": bad_dt,
            },
            headers=_headers(f"dst-bad-{idx}"),
        )
        assert res.status_code == 400

    # Повтор создания контракта с naive и aware представлением одного момента времени в таймзоне проходит
    create_payload = {
        "client_id": "alice",
        "receiver_wallet_id": "wallet-bob",
        "amount": "35.00",
        "condition_type": "date",
        "contract_code": "def execute(ctx): return True",
        "timezone": "Europe/Moscow",
        "scheduled_at": "2026-12-20T12:00:00",
        "expires_at": "2026-12-21T12:00:00",
    }
    first = client.post(
        "/ruble/wallets/wallet-alice/smart-contracts",
        json=create_payload,
        headers=_headers("tz-replay-k1", "n-tz-1"),
    )
    assert first.status_code == 200, first.text

    replay_equiv = client.post(
        "/ruble/wallets/wallet-alice/smart-contracts",
        json={
            **create_payload,
            "scheduled_at": "2026-12-20T09:00:00+00:00",
            "expires_at": "2026-12-21T09:00:00+00:00",
        },
        headers=_headers("tz-replay-k1", "n-tz-2"),
    )
    assert replay_equiv.status_code == 200
    assert replay_equiv.json()["signed_receipt"] == first.json()["signed_receipt"]

    # _smart_contract_replay_matches с naive body в том же поясе также сверяет с учётом tz_for_norm
    assert (
        ruble._smart_contract_replay_matches(
            {
                "body": {
                    "creator_wallet_id": "wallet-alice",
                    "receiver_wallet_id": "wallet-bob",
                    "amount": "35.00",
                    "condition_type": "date",
                    "contract_code": "def execute(ctx): return True",
                    "timezone": "Europe/Moscow",
                    "scheduled_at": "2026-12-20T12:00:00",
                    "expires_at": "2026-12-21T12:00:00",
                },
                "signed_receipt": first.json()["signed_receipt"],
            },
            "wallet-alice",
            ruble.CreateContractRequest(
                client_id="alice",
                receiver_wallet_id="wallet-bob",
                amount=Decimal("35.00"),
                condition_type="date",
                contract_code="def execute(ctx): return True",
                timezone="Europe/Moscow",
                scheduled_at=datetime.fromisoformat("2026-12-20T09:00:00+00:00"),
                expires_at=datetime.fromisoformat("2026-12-21T09:00:00+00:00"),
            ),
        )
        is True
    )
