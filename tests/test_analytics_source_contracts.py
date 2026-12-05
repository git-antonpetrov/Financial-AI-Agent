"""Проверяет подтверждение связей денежных движений источниками аналитики."""

import asyncio
from decimal import Decimal
from typing import Any

from fastapi import HTTPException
import pytest
from sqlalchemy.orm import Session

from src.agent_runtime.analytics.sources import fetch_digital_snapshot
from src.agent_runtime.digital.http import HttpDigitalClient
from src.simulations.api.routers import bank
from src.simulations.db.bank.db.database import Base
from src.simulations.db.bank.db.models import Account, IdempotencyRecord, Transaction
from src.simulations.db.digital_ruble.db.models import RubleTransaction, SmartContract
from tests.test_agent_runtime_digital import _AsyncSessionAdapter, _sqlite_engine
from tests.test_agent_runtime_digital import live_digital_stack as live_digital_stack


def test_analytics_statement_confirms_counterparty_without_disclosing_foreign_id(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Классифицирует однозначную пару и сохраняет неопределённость при расхождении суммы."""
    engine = _sqlite_engine()
    try:
        Base.metadata.create_all(engine)
        monkeypatch.setattr(bank, "get_db", lambda: _AsyncSessionAdapter(engine))
        with Session(engine) as session:
            for account_id, owner, suffix in (
                ("source", "client", "0001"),
                ("own-target", "client", "0002"),
                ("foreign-target", "other", "0003"),
            ):
                session.add(Account(
                    id=account_id, client_id=owner, account_number=f"4081781000000000{suffix}", tariff_id="test",
                ))
            for key, target, credit in (
                ("own", "own-target", "100.00"),
                ("external", "foreign-target", "100.00"),
                ("conflict", "own-target", "110.00"),
            ):
                session.add(Transaction(
                    id=f"{key}-debit", account_id="source", category="expense", operation_type="transfer_out_account",
                    amount=Decimal("100"), idempotency_key=key, description="Описание для старой выписки",
                ))
                session.add(Transaction(
                    id=f"{key}-credit", account_id=target, category="income", operation_type="transfer_in_account",
                    amount=Decimal(credit), idempotency_key=key,
                ))
                session.add(IdempotencyRecord(
                    key=key, from_account_id="source", to_account_id=target,
                    amount=Decimal("100"), transaction_id=f"{key}-debit",
                ))
            session.commit()

        entries = {row.idempotency_key: row for row in asyncio.run(bank.get_client_transactions("client", "source"))}
        assert (entries["own"].counterparty_scope, entries["own"].counterparty_account_id) == ("own", "own-target")
        assert (entries["external"].counterparty_scope, entries["external"].counterparty_account_id) == (
            "external", None,
        )
        assert (entries["conflict"].counterparty_scope, entries["conflict"].counterparty_account_id) == ("unknown", None)
        assert all(entry.description is None for entry in entries.values())

        with pytest.raises(HTTPException) as rejected:
            asyncio.run(bank.get_client_transactions("client", "foreign-target"))
        assert rejected.value.status_code == 403

        originals = asyncio.run(bank.get_transactions("source"))
        assert all(row.description == "Описание для старой выписки" for row in originals)
        assert all("counterparty_scope" not in row.model_dump() for row in originals)
    finally:
        engine.dispose()


def test_analytics_reads_signed_partial_contract_settlement(live_digital_stack: dict[str, Any]) -> None:
    """Сверяет подписанный расчёт с частичной выплатой и возвратом создателю."""
    contract_hash = "b" * 64
    with Session(live_digital_stack["ruble_engine"]) as session:
        session.add(SmartContract(
            id="partial-contract",
            creator_wallet_id="wallet-alice",
            receiver_wallet_id="wallet-bob",
            amount=Decimal("100.00"),
            condition_type="legacy",
            status="executed",
            contract_hash=contract_hash,
            settled_paid_amount=Decimal("60.00"),
            settled_refund_amount=Decimal("40.00"),
        ))
        session.add(RubleTransaction(
            sender_wallet_id="wallet-alice",
            receiver_wallet_id="wallet-bob",
            amount=Decimal("60.00"),
            smart_contract_id="partial-contract",
        ))
        session.commit()

    client = HttpDigitalClient.from_env()
    assert client is not None
    snapshot = fetch_digital_snapshot(client, "alice", include_history=True)
    assert snapshot.gaps == ()
    assert snapshot.payload["smart_contracts"][0]["verified_settlement"] == {
        "contract_status": "executed",
        "paid_amount": "60.00",
        "refunded_amount": "40.00",
    }
    peer = snapshot.payload["transactions"][0]["receiver_wallet_id"]
    assert peer.startswith("peer-")
    assert snapshot.payload["smart_contracts"][0]["receiver_wallet_id"] == peer
    assert snapshot.payload["transactions"][0]["sender_wallet_id"] == "wallet-alice"
    assert "wallet-bob" not in repr(snapshot.payload)
    current = fetch_digital_snapshot(client, "alice", include_history=False)
    assert current.payload["smart_contracts"][0]["receiver_wallet_id"] == peer
    receiver = fetch_digital_snapshot(client, "bob", include_history=True)
    assert receiver.payload["smart_contracts"][0]["receiver_wallet_id"] == "wallet-bob"
    assert receiver.payload["smart_contracts"][0]["creator_wallet_id"].startswith("peer-")
    assert "wallet-alice" not in repr(receiver.payload)
    assert all(method == "GET" for method, _ in live_digital_stack["fault_state"]["seen_requests"])

    assert client.get_contract_settlement({
        "client_id": "alice",
        "contract_id": "partial-contract",
        "creator_wallet_id": "wallet-alice",
        "receiver_wallet_id": "wallet-bob",
        "amount": "100.00",
        "contract_hash": contract_hash,
    }) is None
