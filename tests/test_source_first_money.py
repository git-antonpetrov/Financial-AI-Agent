"""Проверяет порядок межкнижных проводок, откат закрытия и идемпотентность автоплатежа."""

import asyncio
import json
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import date, datetime
from decimal import Decimal
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import sessionmaker

from src.simulations.api.routers.bank import (
    AutoPaymentCreate,
    TransferRequest,
    create_autopayment,
    get_autopayments,
    transfer_money,
)
from src.simulations.api.routers.invest import (
    CloseProductRequest,
    OpenProductRequest,
    close_deposit,
    close_savings,
    open_deposit,
)
from src.simulations.api.routers.ruble import FundWithdrawRequest, fund_wallet, withdraw_wallet
from src.simulations.db.bank.db.database import Base as BankBase
from src.simulations.db.bank.db.models import (
    Account,
    AutoPayment,
    BankIdempotencyClaim,
    IdempotencyRecord,
    Tariff,
    Transaction,
)
from src.simulations.db.digital_ruble.db.models import RubleTransaction, Wallet
from src.simulations.db.invest.db.models import BrokerAccount, Deposit, SavingsAccount
from src.simulations.workers.bank_eod.tasks import process_auto_payments
from src.simulations.workers.invest_eod.tasks import process_broker_accounts, process_deposits, process_savings_accounts


def compile_pg(stmt) -> str:
    """Компилирует выражение SQLAlchemy в текст PostgreSQL."""
    return str(stmt.compile(dialect=postgresql.dialect(), compile_kwargs={"literal_binds": True}))


def context(session):
    """Открывает переданную сессию как асинхронный контекст."""
    manager = MagicMock()
    manager.__aenter__.return_value = session
    manager.__aexit__.return_value = None
    return manager


def row_matches(row: object, sql: str) -> bool:
    """Сообщает, что строка относится к тексту запроса."""
    table = getattr(getattr(row, "__table__", None), "name", "")
    if not table or table not in sql:
        return False
    claim_key = getattr(row, "key", None) if table == "bank_idempotency_claims" else None
    key = getattr(row, "idempotency_key", None)
    close_key = getattr(row, "close_idempotency_key", None)
    row_id = getattr(row, "id", None)
    if claim_key and f"{table}.key" in sql and str(claim_key) in sql:
        return True
    if key and "idempotency_key" in sql and str(key) in sql:
        return True
    if close_key and "close_idempotency_key" in sql and str(close_key) in sql:
        return True
    return bool(row_id) and str(row_id) in sql


class MemorySession:
    """Хранит строки в памяти и отдаёт их по таблице и ключу из SQL."""

    def __init__(self) -> None:
        self.rows: list[object] = []

    def add(self, row: object) -> None:
        """Запоминает строку, если её ещё нет в сессии."""
        if row not in self.rows:
            self.rows.append(row)

    async def delete(self, row: object) -> None:
        """Удаляет строку из памяти."""
        if row in self.rows:
            self.rows.remove(row)

    async def commit(self) -> None:
        """Фиксирует сессию без базы."""
        return None

    async def flush(self) -> None:
        """Назначает идентификаторы новых строк до коммита."""
        for row in self.rows:
            if getattr(row, "id", None) is None:
                row.id = str(uuid.uuid4())

    async def rollback(self) -> None:
        """Откатывает сессию без базы."""
        return None

    async def refresh(self, row: object) -> None:
        """Оставляет строку как есть: идентификатор уже задан кодом."""
        if getattr(row, "id", None) is None:
            row.id = str(uuid.uuid4())

    async def get(self, model, ident, **_kwargs):
        """Возвращает строку модели с этим идентификатором."""
        for row in self.rows:
            if isinstance(row, model) and str(getattr(row, "id", "")) == str(ident):
                return row
        return None

    async def scalar(self, stmt) -> object | None:
        """Возвращает первую строку, которую описывает запрос."""
        sql = compile_pg(stmt)
        for row in self.rows:
            if row_matches(row, sql):
                return row
        return None

    async def execute(self, stmt):
        """Возвращает автоплатежи, если запрос читает их таблицу."""
        sql = compile_pg(stmt)
        found = [row for row in self.rows if isinstance(row, AutoPayment) and "auto_payments" in sql]
        result = MagicMock()
        result.scalars.return_value.all.return_value = found
        return result


def test_fund_debits_bank_before_wallet_and_retry_credits_once(monkeypatch):
    """Списывает банк до роста кошелька. Повтор после списания только зачисляет кошелёк."""

    async def _test():
        account = Account(
            id="bank_fund_order",
            client_id="client_1",
            balance=Decimal("100.00"),
            currency="RUB",
            status="active",
        )
        wallet = Wallet(id="wallet_fund_order", client_id="client_1", balance=Decimal("100.00"), status="active")
        bank = MemorySession()
        ruble = MemorySession()
        bank.rows.append(account)
        ruble.rows.append(wallet)
        seen: list[tuple[Decimal, Decimal]] = []

        async def ruble_commit() -> None:
            if any(isinstance(row, RubleTransaction) for row in ruble.rows):
                seen.append((account.balance, wallet.balance))

        ruble.commit = ruble_commit
        monkeypatch.setattr("src.simulations.api.routers.ruble.bank_db", lambda: context(bank))
        monkeypatch.setattr("src.simulations.api.routers.ruble.ruble_db", lambda: context(ruble))
        request = FundWithdrawRequest(
            bank_account_id="bank_fund_order",
            amount=Decimal("30.00"),
            idempotency_key="fund-source-first",
        )

        await fund_wallet("wallet_fund_order", request)
        account.balance = Decimal("0.00")
        wallet.balance = Decimal("100.00")
        ruble.rows[:] = [wallet]
        await fund_wallet("wallet_fund_order", request)

        assert seen[0] == (Decimal("70.00"), Decimal("130.00"))
        assert account.balance == Decimal("0.00")
        assert wallet.balance == Decimal("130.00")
        assert len([row for row in bank.rows if isinstance(row, Transaction)]) == 1

    asyncio.run(_test())


def test_withdraw_debits_wallet_before_bank_and_retry_credits_once(monkeypatch):
    """Списывает кошелёк до роста банка. Повтор после списания только зачисляет банк."""

    async def _test():
        account = Account(
            id="bank_wd_order",
            client_id="client_1",
            balance=Decimal("10.00"),
            currency="RUB",
            status="active",
        )
        wallet = Wallet(id="wallet_wd_order", client_id="client_1", balance=Decimal("80.00"), status="active")
        bank = MemorySession()
        ruble = MemorySession()
        bank.rows.append(account)
        ruble.rows.append(wallet)
        order: list[str] = []

        async def bank_commit() -> None:
            if any(isinstance(row, Transaction) for row in bank.rows):
                order.append(f"bank:{account.balance}:{wallet.balance}")

        async def ruble_commit() -> None:
            if any(isinstance(row, RubleTransaction) for row in ruble.rows):
                order.append(f"wallet:{account.balance}:{wallet.balance}")

        bank.commit = bank_commit
        ruble.commit = ruble_commit
        monkeypatch.setattr("src.simulations.api.routers.ruble.bank_db", lambda: context(bank))
        monkeypatch.setattr("src.simulations.api.routers.ruble.ruble_db", lambda: context(ruble))
        request = FundWithdrawRequest(
            bank_account_id="bank_wd_order",
            amount=Decimal("25.00"),
            idempotency_key="withdraw-source-first",
        )

        await withdraw_wallet("wallet_wd_order", request)
        for row in list(bank.rows):
            if isinstance(row, (Transaction, BankIdempotencyClaim)):
                bank.rows.remove(row)
        for row in ruble.rows:
            if isinstance(row, RubleTransaction):
                row.response_payload = None
        account.balance = Decimal("10.00")
        await withdraw_wallet("wallet_wd_order", request)

        assert order[0] == "wallet:10.00:55.00"
        assert order[1] == "bank:35.00:55.00"
        assert account.balance == Decimal("35.00")
        assert wallet.balance == Decimal("55.00")
        assert len([row for row in bank.rows if isinstance(row, Transaction)]) == 1

    asyncio.run(_test())


def test_unpaid_wallet_credit_is_not_spendable_before_bank_debit(monkeypatch):
    """Снимает зачисление кошелька, если банк ещё не списан, и проводит сумму один раз."""

    async def _test():
        account = Account(
            id="bank_unpaid",
            client_id="client_1",
            balance=Decimal("100.00"),
            currency="RUB",
            status="active",
        )
        wallet = Wallet(id="wallet_unpaid", client_id="client_1", balance=Decimal("130.00"), status="active")
        premature = RubleTransaction(
            id="rtx_unpaid",
            receiver_wallet_id="wallet_unpaid",
            amount=Decimal("30.00"),
            idempotency_key="fund-unpaid",
            status="completed",
        )
        bank = MemorySession()
        ruble = MemorySession()
        bank.rows.append(account)
        ruble.rows.extend([wallet, premature])
        monkeypatch.setattr("src.simulations.api.routers.ruble.bank_db", lambda: context(bank))
        monkeypatch.setattr("src.simulations.api.routers.ruble.ruble_db", lambda: context(ruble))
        request = FundWithdrawRequest(
            bank_account_id="bank_unpaid",
            amount=Decimal("30.00"),
            idempotency_key="fund-unpaid",
        )

        await fund_wallet("wallet_unpaid", request)

        assert account.balance == Decimal("70.00")
        assert wallet.balance == Decimal("130.00")

    asyncio.run(_test())


def test_open_deposit_debits_before_product_and_retry_creates_it_once(monkeypatch):
    """Списывает банк до появления активного вклада. Повтор только создаёт вклад."""

    async def _test():
        account = Account(
            id="bank_dep_order",
            client_id="client_1",
            balance=Decimal("200.00"),
            currency="RUB",
            status="active",
        )
        bank = MemorySession()
        invest = MemorySession()
        bank.rows.append(account)
        active_at_commit: list[Decimal] = []

        async def invest_commit() -> None:
            active = [row for row in invest.rows if isinstance(row, Deposit) and row.status == "active"]
            if active:
                active_at_commit.append(account.balance)

        invest.commit = invest_commit
        monkeypatch.setattr("src.simulations.api.routers.invest.bank_db", lambda: context(bank))
        monkeypatch.setattr("src.simulations.api.routers.invest.invest_db", lambda: context(invest))
        request = OpenProductRequest(
            client_id="client_1",
            from_bank_account_id="bank_dep_order",
            initial_amount=Decimal("50.00"),
            term_months=12,
            idempotency_key="deposit-source-first",
        )

        first = await open_deposit(request)
        invest.rows.clear()
        await open_deposit(request)

        deposits = [row for row in invest.rows if isinstance(row, Deposit)]
        assert active_at_commit[0] == Decimal("150.00")
        assert account.balance == Decimal("150.00")
        assert len(deposits) == 1
        assert deposits[0].status == "active"
        assert deposits[0].balance == Decimal("50.00")
        assert first.balance == Decimal("50.00")

    asyncio.run(_test())


def test_unpaid_products_are_not_paid_by_close_or_eod(monkeypatch):
    """Не оплачивает неоплаченные вклад, копилку и брокерский счёт закрытием или EOD."""

    async def _test():
        deposit = Deposit(
            id="dep_unpaid",
            client_id="client_1",
            balance=Decimal("500.00"),
            status="unfunded",
            interest_rate=Decimal("15.00"),
            term_months=6,
            next_payment_amount=Decimal("10.00"),
        )
        savings = SavingsAccount(
            id="sav_unpaid",
            client_id="client_1",
            balance=Decimal("80.00"),
            status="unfunded",
            interest_rate=Decimal("10.00"),
            next_payment_amount=Decimal("5.00"),
        )
        broker = BrokerAccount(
            id="brk_unpaid",
            client_id="client_1",
            balance=Decimal("40.00"),
            status="unfunded",
        )
        account = Account(
            id="bank_unpaid_close",
            client_id="client_1",
            balance=Decimal("100.00"),
            currency="RUB",
            status="active",
        )
        invest = MemorySession()
        bank = MemorySession()
        invest.rows.extend([deposit, savings, broker])
        bank.rows.append(account)
        monkeypatch.setattr("src.simulations.api.routers.invest.invest_db", lambda: context(invest))
        monkeypatch.setattr("src.simulations.api.routers.invest.bank_db", lambda: context(bank))

        async def paid(*_args, **_kwargs):
            raise AssertionError("EOD выплатил неоплаченный продукт")

        monkeypatch.setattr("src.simulations.workers.invest_eod.tasks.return_deposit_to_bank", paid)
        request = CloseProductRequest(to_bank_account_id="bank_unpaid_close", idempotency_key="close-unpaid")
        with pytest.raises(HTTPException) as deposit_error:
            await close_deposit("dep_unpaid", request)
        with pytest.raises(HTTPException) as savings_error:
            await close_savings("sav_unpaid", request)

        eod = AsyncMock()
        eod.commit = AsyncMock()
        deposit_result = MagicMock()
        deposit_result.scalars.return_value.all.return_value = [deposit]
        savings_result = MagicMock()
        savings_result.scalars.return_value.all.return_value = [savings]
        broker_result = MagicMock()
        broker_result.scalars.return_value.all.return_value = [broker]
        eod.execute = AsyncMock(side_effect=[deposit_result, savings_result, broker_result])
        current = date(2026, 11, 5)
        await process_deposits(eod, current)
        await process_savings_accounts(eod, current)
        await process_broker_accounts(eod, current)

        assert deposit_error.value.status_code == 409
        assert savings_error.value.status_code == 409
        assert "не оплачен" in str(deposit_error.value.detail)
        assert account.balance == Decimal("100.00")
        assert deposit.balance == Decimal("500.00")
        assert deposit.status == "unfunded"
        assert savings.balance == Decimal("80.00")
        assert broker.balance == Decimal("40.00")

    asyncio.run(_test())


def test_close_deposit_does_not_reverse_when_product_is_already_closed(monkeypatch):
    """Не уменьшает банк, если вклад уже закрыт после зачисления этого запроса."""

    async def _test():
        active = Deposit(id="dep_race", client_id="client_1", balance=Decimal("40.00"), status="active")
        closed = Deposit(
            id="dep_race",
            client_id="client_1",
            balance=Decimal("0.00"),
            status="closed",
            payout_key="close-race",
        )
        account = Account(
            id="bank_race",
            client_id="client_1",
            balance=Decimal("100.00"),
            currency="RUB",
            status="active",
        )
        calls = {"n": 0}

        invest = AsyncMock()

        async def invest_scalar(_stmt):
            calls["n"] += 1
            if calls["n"] == 1:
                return active
            return closed

        invest.scalar = invest_scalar
        invest.commit = AsyncMock()
        bank = AsyncMock()
        bank.scalar = AsyncMock(return_value=account)
        bank.add = MagicMock()
        bank.delete = AsyncMock()
        bank.commit = AsyncMock()
        monkeypatch.setattr("src.simulations.api.routers.invest.invest_db", lambda: context(invest))
        monkeypatch.setattr("src.simulations.api.routers.invest.bank_db", lambda: context(bank))
        request = CloseProductRequest(to_bank_account_id="bank_race", idempotency_key="close-race")

        with pytest.raises(HTTPException) as exc_info:
            await close_deposit("dep_race", request)

        assert exc_info.value.status_code == 409
        assert account.balance == Decimal("140.00")

    asyncio.run(_test())


def test_close_savings_commit_failure_reverses_only_this_credit(monkeypatch):
    """Возвращает выплату копилки, если закрытие после зачисления не сохранилось."""

    async def _test():
        savings = SavingsAccount(id="sav_fail", client_id="client_1", balance=Decimal("15.00"), status="active")
        account = Account(
            id="bank_sav_fail",
            client_id="client_1",
            balance=Decimal("20.00"),
            currency="RUB",
            status="active",
        )
        commits = {"n": 0}

        async def invest_commit():
            commits["n"] += 1
            if commits["n"] >= 2:
                raise RuntimeError("закрытие копилки не записано")

        invest = AsyncMock()
        invest.scalar = AsyncMock(return_value=savings)
        invest.commit = invest_commit
        added = []
        bank = AsyncMock()

        async def bank_scalar(stmt):
            sql = str(stmt)
            if "bank_idempotency_claims" in sql:
                for row in added:
                    if getattr(row, "key", None) == "savings-close-fail":
                        return row
                return None
            return account

        bank.scalar = bank_scalar
        bank.add = MagicMock(side_effect=added.append)
        bank.delete = AsyncMock()
        bank.commit = AsyncMock()
        monkeypatch.setattr("src.simulations.api.routers.invest.invest_db", lambda: context(invest))
        monkeypatch.setattr("src.simulations.api.routers.invest.bank_db", lambda: context(bank))
        request = CloseProductRequest(to_bank_account_id="bank_sav_fail", idempotency_key="savings-close-fail")

        with pytest.raises(HTTPException) as exc_info:
            await close_savings("sav_fail", request)

        assert exc_info.value.status_code == 500
        assert savings.status == "active"
        assert account.balance == Decimal("20.00")

    asyncio.run(_test())


def test_create_autopayment_requires_key_and_eod_debits_once(monkeypatch: pytest.MonkeyPatch) -> None:
    """Возвращает исходный автоплатёж после закрытия дня и отклоняет замену исходной даты."""

    async def _test() -> None:
        """Проверяет повторы до и после продвижения действующей даты расписания."""
        session = MemorySession()
        account = Account(id="acc_auto", balance=Decimal("100.00"), status="active")
        session.rows.append(account)
        monkeypatch.setattr("src.simulations.api.routers.bank.get_db", lambda: context(session))
        payload = dict(
            amount=Decimal("30.00"),
            recipient="ЖКХ",
            schedule="monthly",
            next_payment_date=date(2026, 11, 1),
            idempotency_key="autopay-once",
        )

        with pytest.raises(HTTPException) as missing:
            await create_autopayment("acc_auto", AutoPaymentCreate(**{**payload, "idempotency_key": None}))
        first = await create_autopayment("acc_auto", AutoPaymentCreate(**payload))
        second = await create_autopayment("acc_auto", AutoPaymentCreate(**payload))
        with pytest.raises(HTTPException) as conflict:
            await create_autopayment(
                "acc_auto",
                AutoPaymentCreate(**{**payload, "amount": Decimal("31.00")}),
            )

        payments = [row for row in session.rows if isinstance(row, AutoPayment)]
        current = date(2026, 11, 5)
        await process_auto_payments(session, current)
        await process_auto_payments(session, current)
        replay = await create_autopayment("acc_auto", AutoPaymentCreate(**payload))
        with pytest.raises(HTTPException) as advanced_date_conflict:
            await create_autopayment(
                "acc_auto",
                AutoPaymentCreate(**{**payload, "next_payment_date": replay.next_payment_date}),
            )

        assert missing.value.status_code == 400
        assert conflict.value.status_code == 409
        assert advanced_date_conflict.value.status_code == 409
        assert first.id == second.id == replay.id
        assert replay.next_payment_date == date(2026, 12, 1)
        assert len(payments) == 1
        assert payments[0].first_payment_date == date(2026, 11, 1)
        assert len([row for row in session.rows if isinstance(row, AutoPayment)]) == 1
        assert account.balance == Decimal("70.00")
        assert len([row for row in session.rows if isinstance(row, Transaction)]) == 1

    asyncio.run(_test())


def test_legacy_autopayment_remains_available_without_accepting_unverified_replay(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Сохраняет чтение и исполнение старого расписания без подтверждения неизвестной первой даты."""

    async def _test() -> None:
        """Читает, исполняет и проверяет отказ повтора устаревшей записи."""
        session = MemorySession()
        account = Account(id="acc_legacy", balance=Decimal("100.00"), status="active")
        payment = AutoPayment(
            id="ap_legacy",
            account_id=account.id,
            amount=Decimal("20.00"),
            recipient="Связь",
            schedule="weekly",
            next_payment_date=date(2026, 11, 1),
            idempotency_key="legacy-autopay",
            is_active=True,
        )
        session.rows.extend([account, payment])
        monkeypatch.setattr("src.simulations.api.routers.bank.get_db", lambda: context(session))

        await process_auto_payments(session, date(2026, 11, 2))
        assert [record.id for record in await get_autopayments(account.id)] == [payment.id]
        assert payment.next_payment_date == date(2026, 11, 8)
        with pytest.raises(HTTPException) as conflict:
            await create_autopayment(
                account.id,
                AutoPaymentCreate(
                    amount=payment.amount,
                    recipient=payment.recipient,
                    schedule=payment.schedule,
                    next_payment_date=payment.next_payment_date,
                    idempotency_key=payment.idempotency_key,
                ),
            )
        assert conflict.value.status_code == 409
        assert account.balance == Decimal("80.00")
        assert [row for row in session.rows if isinstance(row, AutoPayment)] == [payment]

    asyncio.run(_test())


def test_claim_and_payout_amounts_are_encrypted_before_sql():
    """Проверяет, что сумма заявки и сумма выплаты шифруются до отправки в SQL."""
    from src.simulations.core.crypto.at_rest import is_encrypted_text

    claim_bound = BankIdempotencyClaim.__table__.c.amount.type.process_bind_param(Decimal("10.50"), None)
    payout_bound = Deposit.__table__.c.payout_amount.type.process_bind_param(Decimal("70700.00"), None)
    assert is_encrypted_text(claim_bound)
    assert "10.50" not in claim_bound
    assert is_encrypted_text(payout_bound)
    assert "70700.00" not in payout_bound
    restored = BankIdempotencyClaim.__table__.c.amount.type.process_result_value(claim_bound, None)
    assert restored == Decimal("10.50")


def test_withdraw_replay_with_another_amount_does_not_credit_bank(monkeypatch):
    """Не зачисляет новую сумму, если ключ уже списал другую сумму с кошелька."""

    async def _test():
        account = Account(
            id="bank_wd_conflict",
            client_id="client_1",
            balance=Decimal("500.00"),
            currency="RUB",
            status="active",
        )
        wallet = Wallet(id="wallet_wd_conflict", client_id="client_1", balance=Decimal("0.00"), status="active")
        debit = RubleTransaction(
            sender_wallet_id="wallet_wd_conflict",
            receiver_wallet_id="wallet_wd_conflict",
            amount=Decimal("100.00"),
            idempotency_key="withdraw-conflict",
            status="completed",
            response_payload=json.dumps(
                {
                    "intent": {
                        "wallet_id": "wallet_wd_conflict",
                        "bank_account_id": "bank_wd_conflict",
                        "amount": "100.00",
                    }
                }
            ),
        )
        bank = MemorySession()
        ruble = MemorySession()
        bank.rows.append(account)
        ruble.rows.extend([wallet, debit])
        monkeypatch.setattr("src.simulations.api.routers.ruble.bank_db", lambda: context(bank))
        monkeypatch.setattr("src.simulations.api.routers.ruble.ruble_db", lambda: context(ruble))
        request = FundWithdrawRequest(
            bank_account_id="bank_wd_conflict",
            amount=Decimal("1000000.00"),
            idempotency_key="withdraw-conflict",
        )

        with pytest.raises(HTTPException) as error:
            await withdraw_wallet("wallet_wd_conflict", request)

        assert error.value.status_code == 409
        assert account.balance == Decimal("500.00")
        assert wallet.balance == Decimal("0.00")

    asyncio.run(_test())


def test_close_after_conflicting_claim_does_not_pay_again(monkeypatch):
    """Закрывает вклад без второго зачисления, если этот ключ уже зачислил ту же сумму."""

    async def _test():
        deposit = Deposit(
            id="dep_paid_key",
            client_id="client_1",
            balance=Decimal("40.00"),
            status="active",
            payout_key="close-paid",
            payout_amount=Decimal("40.00"),
        )
        account = Account(
            id="bank_paid_key",
            client_id="client_1",
            balance=Decimal("140.00"),
            currency="RUB",
            status="active",
        )
        claim = BankIdempotencyClaim(
            key="close-paid",
            operation_type="eod_deposit_return",
            account_id="bank_paid_key",
            amount=Decimal("40.00"),
            direction="income",
        )
        invest = MemorySession()
        bank = MemorySession()
        invest.rows.append(deposit)
        bank.rows.extend([account, claim])
        monkeypatch.setattr("src.simulations.api.routers.invest.invest_db", lambda: context(invest))
        monkeypatch.setattr("src.simulations.api.routers.invest.bank_db", lambda: context(bank))
        request = CloseProductRequest(to_bank_account_id="bank_paid_key", idempotency_key="close-paid")

        result = await close_deposit("dep_paid_key", request)

        assert result["status"] == "success"
        assert account.balance == Decimal("140.00")
        assert deposit.status == "closed"
        assert deposit.balance == Decimal("0.00")
        assert deposit.payout_key == "close-paid"

    asyncio.run(_test())


def test_savings_eod_does_not_capitalize_during_close():
    """Не прибавляет проценты к копилке, у которой уже зафиксирована выплата."""

    async def _test():
        savings = SavingsAccount(
            id="sav_closing",
            client_id="client_1",
            balance=Decimal("100.00"),
            interest_rate=Decimal("12.00"),
            status="active",
            next_payment_date=datetime(2026, 11, 1),
            next_payment_amount=Decimal("5.00"),
            payout_key="close-sav",
            payout_amount=Decimal("100.00"),
        )
        session = AsyncMock()
        session.commit = AsyncMock()
        found = MagicMock()
        found.scalars.return_value.all.return_value = [savings]
        session.execute = AsyncMock(return_value=found)

        await process_savings_accounts(session, date(2026, 11, 5))

        assert savings.balance == Decimal("100.00")
        assert savings.next_payment_amount == Decimal("5.00")

    asyncio.run(_test())


def test_repeat_autopay_same_day_does_not_skip_a_period():
    """Повторный прогон в те же сутки не сдвигает дату автоплатежа второй раз."""

    async def _test():
        payment = AutoPayment(
            id="ap_repeat",
            account_id="bank_ap",
            amount=Decimal("10.00"),
            recipient="shop",
            schedule="monthly",
            next_payment_date=date(2026, 9, 5),
            is_active=True,
        )
        account = Account(
            id="bank_ap",
            client_id="client_1",
            balance=Decimal("100.00"),
            currency="RUB",
            status="active",
        )
        session = MemorySession()
        session.rows.extend([payment, account])
        current = date(2026, 11, 5)

        await process_auto_payments(session, current)
        await process_auto_payments(session, current)

        assert payment.next_payment_date == date(2026, 10, 5)
        assert account.balance == Decimal("90.00")
        assert len([row for row in session.rows if isinstance(row, Transaction)]) == 1

    asyncio.run(_test())


def test_transfer_rejects_key_of_another_operation(monkeypatch):
    """Не объявляет успех перевода, если ключ уже описывает другую сумму."""

    async def _test():
        sender = Account(id="sender_foreign", balance=Decimal("500.00"), status="active", currency="RUB")
        receiver = Account(id="receiver_foreign", balance=Decimal("20.00"), status="active", currency="RUB")
        record = IdempotencyRecord(
            key="transfer-foreign",
            from_account_id="sender_other",
            to_account_id="receiver_other",
            amount=Decimal("10.00"),
            transaction_id="tx_other",
            response_payload=json.dumps(
                {
                    "status": "success",
                    "transaction_id": "tx_other",
                    "signed_receipt": {
                        "signature": "sig",
                        "data": {
                            "from_account_id": "sender_other",
                            "to_account_id": "receiver_other",
                            "amount": "10.00",
                            "transfer_type": "account",
                            "destination": "receiver_other",
                        },
                    },
                }
            ),
        )
        session = AsyncMock()
        session.scalar = AsyncMock(return_value=record)
        monkeypatch.setattr("src.simulations.api.routers.bank.get_db", lambda: context(session))
        request = TransferRequest(
            from_account_id="sender_foreign",
            to_account_id="receiver_foreign",
            amount=Decimal("300.00"),
            transfer_type="account",
            destination="receiver_foreign",
            idempotency_key="transfer-foreign",
        )

        with pytest.raises(HTTPException) as error:
            await transfer_money(request)

        assert error.value.status_code == 409
        assert sender.balance == Decimal("500.00")
        assert receiver.balance == Decimal("20.00")

    asyncio.run(_test())


def test_transfer_flushes_deferred_ids_without_committing_on_signer_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    """Получает ORM-идентификатор до подписи и откатывает проводки при сбое подписанта."""
    engine = create_engine("sqlite://")
    session_factory = sessionmaker(engine, expire_on_commit=False, autoflush=False)
    key = "transfer-deferred-id"
    request = TransferRequest(
        from_account_id="sender",
        amount=Decimal("30.00"),
        transfer_type="account",
        destination="40817810000000000002",
        idempotency_key=key,
    )

    @asynccontextmanager
    async def get_db() -> AsyncIterator[SimpleNamespace]:
        """Предоставляет роутеру асинхронный интерфейс реальной сессии SQLAlchemy."""
        with session_factory() as session:
            yield SimpleNamespace(
                add=session.add,
                scalar=AsyncMock(wraps=session.scalar),
                execute=AsyncMock(wraps=session.execute),
                flush=AsyncMock(wraps=session.flush),
                commit=AsyncMock(wraps=session.commit),
            )

    def fail_signing(*, data: dict[str, object], **_kwargs: object) -> None:
        """Подтверждает наличие назначенного ORM идентификатора и прерывает подпись."""
        assert uuid.UUID(str(data["transaction_id"]))
        raise RuntimeError("Подписант недоступен")

    try:
        with engine.begin() as connection:
            connection.exec_driver_sql("PRAGMA foreign_keys=ON")
            BankBase.metadata.create_all(connection)
        with session_factory.begin() as session:
            session.add(Tariff(id="test-tariff", name="Тестовый тариф"))
            session.flush()
            session.add_all(
                [
                    Account(
                        id="sender",
                        account_number="40817810000000000001",
                        client_id="sender-client",
                        balance=Decimal("100.00"),
                        currency="RUB",
                        tariff_id="test-tariff",
                        status="active",
                    ),
                    Account(
                        id="receiver",
                        account_number=request.destination,
                        client_id="receiver-client",
                        balance=Decimal("10.00"),
                        currency="RUB",
                        tariff_id="test-tariff",
                        status="active",
                    ),
                ]
            )
        monkeypatch.setattr("src.simulations.api.routers.bank.get_db", get_db)
        with monkeypatch.context() as signing_patch:
            signing_patch.setattr(
                "src.simulations.api.routers.bank.get_receipt_signer",
                lambda: SimpleNamespace(create_and_sign_receipt=fail_signing),
            )
            with pytest.raises(RuntimeError, match="Подписант недоступен"):
                asyncio.run(transfer_money(request))

        with session_factory() as session:
            assert session.get(Account, "sender").balance == Decimal("100.00")
            assert session.get(Account, "receiver").balance == Decimal("10.00")
            assert session.scalar(select(Transaction)) is None
            assert session.get(BankIdempotencyClaim, key) is None
            assert session.scalar(select(IdempotencyRecord)) is None
    finally:
        engine.dispose()


def test_fund_does_not_reverse_a_withdraw_with_the_same_key(monkeypatch):
    """Не списывает кошелёк ещё раз, если ключ уже принадлежит незавершённому выводу."""

    async def _test():
        account = Account(
            id="bank_cross_key",
            client_id="client_1",
            balance=Decimal("500.00"),
            currency="RUB",
            status="active",
        )
        wallet = Wallet(id="wallet_cross_key", client_id="client_1", balance=Decimal("400.00"), status="active")
        debit = RubleTransaction(
            sender_wallet_id="wallet_cross_key",
            receiver_wallet_id="wallet_cross_key",
            amount=Decimal("100.00"),
            idempotency_key="cross-key",
            status="completed",
        )
        bank = MemorySession()
        ruble = MemorySession()
        bank.rows.append(account)
        ruble.rows.extend([wallet, debit])
        monkeypatch.setattr("src.simulations.api.routers.ruble.bank_db", lambda: context(bank))
        monkeypatch.setattr("src.simulations.api.routers.ruble.ruble_db", lambda: context(ruble))
        request = FundWithdrawRequest(
            bank_account_id="bank_cross_key",
            amount=Decimal("100.00"),
            idempotency_key="cross-key",
        )

        with pytest.raises(HTTPException) as error:
            await fund_wallet("wallet_cross_key", request)

        assert error.value.status_code == 409
        assert wallet.balance == Decimal("400.00")
        assert account.balance == Decimal("500.00")
        assert debit in ruble.rows

    asyncio.run(_test())


def test_close_adopts_unpaid_eod_payout_key(monkeypatch):
    """Закрывает вклад клиентским ключом, если ночная выплата не дошла до банка."""

    async def _test():
        deposit = Deposit(
            id="dep_eod_stuck",
            client_id="client_1",
            balance=Decimal("40.00"),
            status="active",
            payout_key="eod-mature:dep_eod_stuck",
            payout_amount=Decimal("40.00"),
        )
        account = Account(
            id="bank_eod_stuck",
            client_id="client_1",
            balance=Decimal("100.00"),
            currency="RUB",
            status="active",
        )
        invest = MemorySession()
        bank = MemorySession()
        invest.rows.append(deposit)
        bank.rows.append(account)
        monkeypatch.setattr("src.simulations.api.routers.invest.invest_db", lambda: context(invest))
        monkeypatch.setattr("src.simulations.api.routers.invest.bank_db", lambda: context(bank))
        request = CloseProductRequest(to_bank_account_id="bank_eod_stuck", idempotency_key="client-close")

        result = await close_deposit("dep_eod_stuck", request)

        assert result["status"] == "success"
        assert account.balance == Decimal("140.00")
        assert deposit.status == "closed"
        assert deposit.payout_key == "client-close"

    asyncio.run(_test())


def test_completed_withdraw_key_is_rejected_by_fund_and_vice_versa(monkeypatch):
    """Завершённый вывод не подтверждает пополнение с тем же ключом, и наоборот."""

    async def _test():
        account = Account(
            id="bank_action_check",
            client_id="client_1",
            balance=Decimal("500.00"),
            currency="RUB",
            status="active",
        )
        wallet = Wallet(id="wallet_action_check", client_id="client_1", balance=Decimal("300.00"), status="active")
        bank = MemorySession()
        ruble = MemorySession()
        bank.rows.append(account)
        ruble.rows.append(wallet)
        monkeypatch.setattr("src.simulations.api.routers.ruble.bank_db", lambda: context(bank))
        monkeypatch.setattr("src.simulations.api.routers.ruble.ruble_db", lambda: context(ruble))

        withdraw_req = FundWithdrawRequest(
            bank_account_id="bank_action_check",
            amount=Decimal("100.00"),
            idempotency_key="same-ruble-key",
        )
        await withdraw_wallet("wallet_action_check", withdraw_req)
        assert wallet.balance == Decimal("200.00")
        assert account.balance == Decimal("600.00")

        with pytest.raises(HTTPException) as fund_conflict:
            await fund_wallet("wallet_action_check", withdraw_req)
        assert fund_conflict.value.status_code == 409
        assert wallet.balance == Decimal("200.00")
        assert account.balance == Decimal("600.00")

        fund_req = FundWithdrawRequest(
            bank_account_id="bank_action_check",
            amount=Decimal("50.00"),
            idempotency_key="same-fund-key",
        )
        await fund_wallet("wallet_action_check", fund_req)
        assert wallet.balance == Decimal("250.00")
        assert account.balance == Decimal("550.00")

        with pytest.raises(HTTPException) as withdraw_conflict:
            await withdraw_wallet("wallet_action_check", fund_req)
        assert withdraw_conflict.value.status_code == 409
        assert wallet.balance == Decimal("250.00")
        assert account.balance == Decimal("550.00")

    asyncio.run(_test())


def test_smart_contract_reads_header_key_and_invest_replay_checks_params(monkeypatch):
    """Читает ключ смарт-контракта из заголовка и сверяет параметры повтора в инвестициях."""
    from fastapi import Request

    from src.simulations.api.routers.invest import open_savings
    from src.simulations.api.routers.ruble import CreateContractRequest, create_smart_contract

    async def _test():
        creator = Wallet(
            id="wallet_sc_creator",
            client_id="client_1",
            balance=Decimal("200.00"),
            frozen_balance=Decimal("0.00"),
            status="active",
        )
        receiver = Wallet(
            id="wallet_sc_receiver",
            client_id="client_2",
            balance=Decimal("10.00"),
            frozen_balance=Decimal("0.00"),
            status="active",
        )
        ruble = MemorySession()
        ruble.rows.extend([creator, receiver])
        monkeypatch.setattr("src.simulations.api.routers.ruble.ruble_db", lambda: context(ruble))
        header_request = Request(
            {
                "type": "http",
                "method": "POST",
                "url": "http://testserver/ruble/wallets/wallet_sc_creator/smart-contracts",
                "headers": [(b"x-idempotency-key", b"sc-header-key")],
            }
        )
        contract_req = CreateContractRequest(
            receiver_wallet_id="wallet_sc_receiver",
            amount=Decimal("60.00"),
            condition_type="наступление_даты",
            contract_code="def execute(ctx):\n    return False",
            idempotency_key=None,
        )
        created = await create_smart_contract("wallet_sc_creator", contract_req, request=header_request)
        assert created.amount == Decimal("60.00")
        assert creator.balance == Decimal("140.00")
        assert creator.frozen_balance == Decimal("60.00")

        account = Account(
            id="bank_sav_param",
            client_id="client_1",
            balance=Decimal("500.00"),
            currency="RUB",
            status="active",
        )
        invest = MemorySession()
        bank = MemorySession()
        bank.rows.append(account)
        monkeypatch.setattr("src.simulations.api.routers.invest.invest_db", lambda: context(invest))
        monkeypatch.setattr("src.simulations.api.routers.invest.bank_db", lambda: context(bank))
        monkeypatch.setattr(
            "src.simulations.api.routers.invest.generate_unique_invest_account_number",
            AsyncMock(return_value="40820810000000000999"),
        )
        open_req = OpenProductRequest(
            client_id="client_1",
            from_bank_account_id="bank_sav_param",
            initial_amount=Decimal("100.00"),
            idempotency_key="sav-param-key",
        )
        await open_savings(open_req)
        with pytest.raises(HTTPException) as open_conflict:
            await open_savings(
                OpenProductRequest(
                    client_id="client_1",
                    from_bank_account_id="bank_sav_param",
                    initial_amount=Decimal("200.00"),
                    idempotency_key="sav-param-key",
                )
            )
        assert open_conflict.value.status_code == 409

        savings_id = str(invest.rows[-1].id)
        await close_savings(
            savings_id,
            CloseProductRequest(to_bank_account_id="bank_sav_param", idempotency_key="sav-close-param"),
        )
        with pytest.raises(HTTPException) as close_conflict:
            await close_savings(
                savings_id,
                CloseProductRequest(to_bank_account_id="bank_other", idempotency_key="sav-close-param"),
            )
        assert close_conflict.value.status_code == 409

    asyncio.run(_test())


def test_bank_post_lock_idempotency_autopayment_claims_and_locks(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет перепроверку под блокировкой, claim автоплатежа, FOR UPDATE и валидацию схем."""
    from fastapi import Request, Response
    from pydantic import ValidationError
    from sqlalchemy.pool import StaticPool
    from sqlalchemy.orm import Session

    from src.simulations.api.routers import bank as bank_router
    from src.simulations.db.bank.db.models import Card

    # 1. Валидация transfer_type и recipient
    with pytest.raises(ValidationError):
        TransferRequest(
            from_account_id="a1",
            amount=Decimal("10.00"),
            transfer_type="crypto",
            destination="x",
        )
    with pytest.raises(ValidationError):
        AutoPaymentCreate(
            amount=Decimal("10.00"),
            recipient="   ",
            schedule="monthly",
            next_payment_date=date(2026, 11, 1),
        )

    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    BankBase.metadata.create_all(engine)

    class _LockSpySession:
        def __init__(self, sess: Session, executed_sql: list[str] | None = None) -> None:
            self._s = sess
            self._sql = executed_sql

        def add(self, obj: object) -> None:
            self._s.add(obj)

        async def execute(self, stmt):
            if self._sql is not None:
                self._sql.append(compile_pg(stmt))
            return self._s.execute(stmt)

        async def scalar(self, stmt):
            if self._sql is not None:
                self._sql.append(compile_pg(stmt))
            return self._s.scalar(stmt)

        async def flush(self) -> None:
            self._s.flush()

        async def commit(self) -> None:
            self._s.commit()

        async def rollback(self) -> None:
            self._s.rollback()

        async def refresh(self, obj: object) -> None:
            self._s.refresh(obj)

    try:
        with Session(engine) as seed:
            seed.add(Tariff(id="tariff-1", name="Base", service_cost=Decimal("0.00")))
            seed.add_all(
                [
                    Account(
                        id="acc-lock-1",
                        client_id="cl-1",
                        account_number="40817810000000001001",
                        balance=Decimal("100.00"),
                        currency="RUB",
                        tariff_id="tariff-1",
                        status="active",
                    ),
                    Account(
                        id="acc-lock-2",
                        client_id="cl-2",
                        account_number="40817810000000001002",
                        balance=Decimal("0.00"),
                        currency="RUB",
                        tariff_id="tariff-1",
                        status="active",
                    ),
                    Account(
                        id="acc-zero-1",
                        client_id="cl-1",
                        account_number="40817810000000001003",
                        balance=Decimal("0.00"),
                        currency="RUB",
                        tariff_id="tariff-1",
                        status="active",
                    ),
                    Card(id="card-lock-1", account_id="acc-lock-1", card_number="4000000000001001", status="active"),
                ]
            )
            seed.commit()

        # 2. Гонка X-Idempotency-Key в transfer_money: кэш после with_for_update() выигрывает до sender_balance < amount
        async def _check_races_and_claims() -> None:
            with Session(engine) as s1:
                cached_resp = json.dumps({"status": "success", "transaction_id": "tx-raced", "signed_receipt": {"id": "1"}})
                wrapped = _LockSpySession(s1)
                orig_execute = wrapped.execute
                injected_transfer = False

                async def _race_on_transfer_lock(stmt):
                    nonlocal injected_transfer
                    res = await orig_execute(stmt)
                    if not injected_transfer and "FOR UPDATE" in compile_pg(stmt):
                        injected_transfer = True
                        with Session(engine) as writer:
                            a1 = writer.get(Account, "acc-lock-1")
                            a1.balance = Decimal("10.00")
                            writer.add(
                                IdempotencyRecord(
                                    key="race-tx-key",
                                    operation_type="bank_transfer",
                                    from_account_id="acc-lock-1",
                                    to_account_id="acc-lock-2",
                                    amount=Decimal("80.00"),
                                    transaction_id="tx-raced",
                                    response_payload=cached_resp,
                                )
                            )
                            writer.add(
                                BankIdempotencyClaim(
                                    key="race-tx-key",
                                    operation_type="bank_transfer",
                                    account_id="acc-lock-1",
                                    amount="80.00",
                                    direction="expense",
                                )
                            )
                            writer.commit()
                    return res

                wrapped.execute = _race_on_transfer_lock  # type: ignore[method-assign]
                monkeypatch.setattr(bank_router, "get_db", lambda: context(wrapped))
                res = await transfer_money(
                    TransferRequest(
                        from_account_id="acc-lock-1",
                        to_account_id="acc-lock-2",
                        amount=Decimal("80.00"),
                        transfer_type="account",
                        destination="40817810000000001002",
                        idempotency_key="race-tx-key",
                    )
                )
                assert res["transaction_id"] == "tx-raced"

            # 3. Гонка X-Idempotency-Key в close_account: кэш после with_for_update() до acc.status == "closed"
            with Session(engine) as s2:
                wrapped2 = _LockSpySession(s2)
                orig_scalar = wrapped2.scalar
                cached_close = json.dumps({"status": "success", "signed_receipt": {"action": "bank_account_close"}})

                async def _race_on_close_lock(stmt):
                    sql = compile_pg(stmt)
                    res = await orig_scalar(stmt)
                    if "FOR UPDATE" in sql:
                        with Session(engine) as writer:
                            az = writer.get(Account, "acc-zero-1")
                            az.status = "closed"
                            writer.add(
                                IdempotencyRecord(
                                    key="race-close-key",
                                    operation_type="bank_account_close",
                                    from_account_id="acc-zero-1",
                                    to_account_id="acc-zero-1",
                                    amount=Decimal("0.00"),
                                    transaction_id=None,
                                    response_payload=cached_close,
                                )
                            )
                            writer.commit()
                    return res

                wrapped2.scalar = _race_on_close_lock  # type: ignore[method-assign]
                monkeypatch.setattr(bank_router, "get_db", lambda: context(wrapped2))
                close_res = await bank_router.close_account(
                    "acc-zero-1",
                    request=Request(
                        {
                            "type": "http",
                            "method": "POST",
                            "url": "http://testserver/bank/accounts/acc-zero-1/close",
                            "headers": [(b"x-idempotency-key", b"race-close-key")],
                        }
                    ),
                )
                assert close_res["status"] == "success"

            # 4. BankIdempotencyClaim в create_autopayment + конфликт с transfer_money + FOR UPDATE на картах
            sql_log: list[str] = []
            with Session(engine) as s3:
                monkeypatch.setattr(bank_router, "get_db", lambda: context(_LockSpySession(s3, sql_log)))
                ap_req = AutoPaymentCreate(
                    amount=Decimal("15.00"),
                    recipient="ЖКХ",
                    schedule="monthly",
                    next_payment_date=date(2026, 12, 1),
                    idempotency_key="ap-claim-shared",
                )
                created_ap = await create_autopayment("acc-lock-1", ap_req)
                assert created_ap.signed_receipt["receipt"]["data"]["recipient"] == "ЖКХ"
                assert created_ap.signed_receipt["receipt"]["data"]["first_payment_date"] == "2026-12-01"
                assert any("FOR UPDATE" in q for q in sql_log)

                with pytest.raises(HTTPException) as conflict_tx:
                    await transfer_money(
                        TransferRequest(
                            from_account_id="acc-lock-1",
                            to_account_id="acc-lock-2",
                            amount=Decimal("5.00"),
                            transfer_type="account",
                            destination="40817810000000001002",
                            idempotency_key="ap-claim-shared",
                        )
                    )
                assert conflict_tx.value.status_code == 409

                with pytest.raises(HTTPException) as conflict_ap:
                    await create_autopayment(
                        "acc-lock-1",
                        AutoPaymentCreate(
                            amount=Decimal("80.00"),
                            recipient="Тест",
                            schedule="weekly",
                            next_payment_date=date(2026, 12, 1),
                            idempotency_key="race-tx-key",
                        ),
                    )
                assert conflict_ap.value.status_code == 409

                # Карточные операции и выпуск берут FOR UPDATE; reissue_card блокирует Account первым, затем Card
                sql_log.clear()
                await bank_router.issue_card("acc-lock-1")
                await bank_router.freeze_card("card-lock-1")
                await bank_router.block_card("card-lock-1")
                reissued_1 = await bank_router.reissue_card("card-lock-1")
                for_updates = [q for q in sql_log if "FOR UPDATE" in q]
                assert len(for_updates) == 5
                assert "FROM accounts" in for_updates[3]
                assert "FROM cards" in for_updates[4]

                # 5. Гонка X-Idempotency-Key в reissue_card: кэш перепроверяется под блокировкой Account
                with Session(engine) as s4:
                    wrapped3 = _LockSpySession(s4)
                    orig_scalar3 = wrapped3.scalar
                    raced_card_payload = json.dumps(
                        {
                            "id": "card-raced-new",
                            "account_id": "acc-lock-1",
                            "card_number": "4276000011112222",
                            "status": "active",
                            "old_card_id": str(reissued_1.id),
                        }
                    )
                    injected_reissue = False

                    async def _race_on_reissue_lock(stmt):
                        nonlocal injected_reissue
                        sql = compile_pg(stmt)
                        res = await orig_scalar3(stmt)
                        if not injected_reissue and "FROM accounts" in sql and "FOR UPDATE" in sql:
                            injected_reissue = True
                            with Session(engine) as writer:
                                old_c = writer.get(Card, str(reissued_1.id))
                                if old_c is not None:
                                    old_c.status = "blocked"
                                writer.add(
                                    Card(
                                        id="card-raced-new",
                                        account_id="acc-lock-1",
                                        card_number="4276000011112222",
                                        status="active",
                                    )
                                )
                                writer.add(
                                    IdempotencyRecord(
                                        key="race-reissue-key",
                                        operation_type="bank_card_reissue",
                                        from_account_id="acc-lock-1",
                                        to_account_id="acc-lock-1",
                                        amount=Decimal("0.00"),
                                        transaction_id=None,
                                        response_payload=raced_card_payload,
                                    )
                                )
                                writer.add(
                                    BankIdempotencyClaim(
                                        key="race-reissue-key",
                                        operation_type="bank_card_reissue",
                                        account_id="acc-lock-1",
                                        amount="0.00",
                                        direction="reissue",
                                    )
                                )
                                writer.commit()
                        return res

                    wrapped3.scalar = _race_on_reissue_lock  # type: ignore[method-assign]
                    monkeypatch.setattr(bank_router, "get_db", lambda: context(wrapped3))
                    reissue_resp = Response()
                    reissue_res = await bank_router.reissue_card(
                        str(reissued_1.id),
                        request=Request(
                            {
                                "type": "http",
                                "method": "POST",
                                "url": f"http://testserver/bank/cards/{reissued_1.id}/reissue",
                                "headers": [
                                    (b"x-idempotency-key", b"race-reissue-key"),
                                    (b"x-nonce", b"race-reissue-nonce"),
                                ],
                            }
                        ),
                        response=reissue_resp,
                    )
                    assert reissue_res.id == "card-raced-new"
                    assert reissue_res.signed_receipt["receipt"]["request_nonce"] == "race-reissue-nonce"
                    assert reissue_resp.headers.get("X-Bank-Signature") == reissue_res.signed_receipt["signature"]
                    assert len(s4.query(Card).filter_by(account_id="acc-lock-1").all()) == 4

                # 6. Гонка IntegrityError по разным счетам с одним ключом -> 409 и откат
                with Session(engine) as s5:
                    s5.add(
                        Card(
                            id="card-lock-2",
                            account_id="acc-lock-2",
                            card_number="4000000000002002",
                            status="active",
                        )
                    )
                    s5.commit()
                    wrapped4 = _LockSpySession(s5)
                    monkeypatch.setattr(bank_router, "get_db", lambda: context(wrapped4))
                    with pytest.raises(HTTPException) as conflict_reissue:
                        await bank_router.reissue_card("card-lock-2", x_idempotency_key="race-reissue-key")
                    assert conflict_reissue.value.status_code == 409
                    assert s5.get(Card, "card-lock-2").status == "active"

        asyncio.run(_check_races_and_claims())
    finally:
        engine.dispose()
