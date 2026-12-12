"""Регрессионные тесты банковских/инвестиционных маршрутов, EOD, миграций БД и admin_server."""

from __future__ import annotations

import asyncio
import hashlib
from contextlib import asynccontextmanager
from datetime import UTC, date, datetime, timedelta
from decimal import Decimal
from importlib import import_module
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, MagicMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from fastapi import HTTPException, Response
from pydantic import ValidationError
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.dialects import postgresql
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from src.simulations.api.routers import bank as bank_router
from src.simulations.api.routers import invest as invest_router
from src.simulations.db.bank.db.client import sync_bank_schema
from src.simulations.db.bank.db.database import Base as BankBase
from src.simulations.db.bank.db.models import (
    Account,
    BankIdempotencyClaim,
    Card,
    Tariff,
    Transaction,
)
from src.simulations.db.digital_ruble.db.client import sync_digital_ruble_schema
from src.simulations.db.digital_ruble.db.database import Base as RubleBase
from src.simulations.db.digital_ruble.db.models import RubleTransaction, SmartContract, Wallet
from src.simulations.db.invest.db.client import sync_invest_schema
from src.simulations.db.invest.db.database import Base as InvestBase
from src.simulations.db.invest.db.models import (
    Deposit,
    InvestmentCloseAttempt,
    InvestmentOpenIntent,
)
from src.simulations.workers.bank_eod import tasks as bank_eod
from src.simulations.workers.digital_eod import tasks as digital_eod
from src.simulations.workers.invest_eod import tasks as invest_eod
from tests.memory_redis import MemoryRedis


class _AsyncSessionWrapper:
    """Адаптирует синхронную сессию SQLite к асинхронному интерфейсу роутеров и воркеров."""

    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        """Открывает изолированную синхронную сессию."""
        self._session = session_factory()

    async def __aenter__(self) -> "_AsyncSessionWrapper":
        """Возвращает адаптер сессии при входе в контекст."""
        return self

    async def __aexit__(self, exc_type: Any, *_args: Any) -> None:
        """Откатывает незафиксированные изменения и закрывает сессию."""
        if exc_type is not None:
            self._session.rollback()
        self._session.close()

    def add(self, obj: object) -> None:
        """Добавляет ORM-объект в сессию."""
        self._session.add(obj)

    async def delete(self, obj: object) -> None:
        """Удаляет ORM-объект из сессии."""
        self._session.delete(obj)

    async def execute(self, stmt: Any) -> Any:
        """Выполняет запрос SQLAlchemy."""
        return self._session.execute(stmt)

    async def scalar(self, stmt: Any) -> Any:
        """Возвращает скалярное значение запроса."""
        return self._session.scalar(stmt)

    async def get(self, model: type[Any], key: Any, **kwargs: Any) -> Any:
        """Возвращает объект по первичному ключу."""
        return self._session.get(model, key, **kwargs)

    async def flush(self) -> None:
        """Синхронизирует изменения с базой внутри транзакции."""
        self._session.flush()

    async def commit(self) -> None:
        """Фиксирует транзакцию."""
        self._session.commit()

    async def rollback(self) -> None:
        """Откатывает транзакцию."""
        self._session.rollback()

    async def refresh(self, instance: Any) -> None:
        """Обновляет атрибуты ORM-объекта из БД."""
        self._session.refresh(instance)

    @asynccontextmanager
    async def begin_nested(self):
        """Открывает вложенную точку сохранения savepoint."""
        sp = self._session.begin_nested()
        try:
            yield sp
            if sp.is_active:
                sp.commit()
        except Exception:
            if sp.is_active:
                sp.rollback()
            raise


def _sqlite_session_factory(base: Any) -> tuple[Any, sessionmaker[Session]]:
    """Создаёт SQLite ``:memory:`` движок с таблицами переданного ``Base``."""
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    base.metadata.create_all(engine)
    return engine, sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)


def _issue_self_signed_cert(
    ca_key: rsa.RSAPrivateKey,
    ca_cert: x509.Certificate,
    *,
    cn: str,
    ou: str,
) -> tuple[x509.Certificate, rsa.RSAPrivateKey]:
    """Выпускает тестовый RSA X.509 сертификат с заданными CN и OU."""
    now = datetime.now(UTC)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=7))
        .sign(ca_key, hashes.SHA256())
    )
    return cert, key


def test_bank_router_precision_idempotency_card_states_and_close_retry(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет точность сумм, конфликт ключей, состояния карт/счетов и идемпотентный повтор close_account."""
    with pytest.raises(ValidationError):
        bank_router.TransferRequest(
            from_account_id="a1",
            amount=Decimal("10.123"),
            transfer_type="account",
            destination="40817810000000000002",
            idempotency_key="k1",
        )
    with pytest.raises(ValidationError):
        bank_router.AutoPaymentCreate(
            amount=Decimal("NaN"),
            recipient="ЖКУ",
            schedule="monthly",
            next_payment_date=date(2026, 12, 10),
        )
    with pytest.raises(ValidationError):
        bank_router.AutoPaymentCreate(
            amount=Decimal("100.00"),
            recipient="ЖКУ",
            schedule="daily",
            next_payment_date=date(2026, 12, 10),
        )

    engine, bank_factory = _sqlite_session_factory(BankBase)
    try:
        with bank_factory() as seed:
            tariff = Tariff(id="t1", name="Базовый")
            acc1 = Account(
                id="acc-1",
                client_id="c-1",
                account_number="40817810000000000001",
                balance=Decimal("1000.00"),
                currency="RUB",
                tariff_id="t1",
                status="active",
            )
            acc2 = Account(
                id="acc-2",
                client_id="c-2",
                account_number="40817810000000000002",
                balance=Decimal("100.00"),
                currency="RUB",
                tariff_id="t1",
                status="active",
            )
            acc_closed = Account(
                id="acc-closed",
                client_id="c-1",
                account_number="40817810000000000003",
                balance=Decimal("0.00"),
                currency="RUB",
                tariff_id="t1",
                status="closed",
            )
            acc_zero = Account(
                id="acc-zero",
                client_id="c-1",
                account_number="40817810000000000004",
                balance=Decimal("0.00"),
                currency="RUB",
                tariff_id="t1",
                status="active",
            )
            blocked_card = Card(
                id="card-blocked",
                account_id="acc-1",
                card_number="4276000000001111",
                status="blocked",
            )
            closed_card = Card(
                id="card-on-closed",
                account_id="acc-closed",
                card_number="4276000000002222",
                status="active",
            )
            zero_card = Card(
                id="card-on-zero",
                account_id="acc-zero",
                card_number="4276000000003333",
                status="frozen",
            )
            seed.add_all([tariff, acc1, acc2, acc_closed, acc_zero, blocked_card, closed_card, zero_card])
            seed.commit()

        monkeypatch.setattr(bank_router, "get_db", lambda: _AsyncSessionWrapper(bank_factory))

        async def _run_checks() -> None:
            """Выполняет набор проверок эндпоинтов банковского роутера."""
            # 1. Конфликт header X-Idempotency-Key и body.idempotency_key -> 409.
            with pytest.raises(HTTPException) as mismatch_exc:
                await bank_router.transfer_money(
                    bank_router.TransferRequest(
                        from_account_id="acc-1",
                        amount=Decimal("50.00"),
                        transfer_type="account",
                        destination="40817810000000000002",
                        idempotency_key="body-k",
                    ),
                    x_idempotency_key="header-k",
                )
            assert mismatch_exc.value.status_code == 409

            # 2. Перевод включает idempotency_key в signed_receipt.receipt.data и заголовки.
            resp = Response()
            tr = await bank_router.transfer_money(
                bank_router.TransferRequest(
                    from_account_id="acc-1",
                    amount=Decimal("50.00"),
                    transfer_type="account",
                    destination="40817810000000000002",
                    idempotency_key="tr-key-1",
                ),
                response=resp,
                x_idempotency_key="tr-key-1",
            )
            assert tr["signed_receipt"]["receipt"]["data"]["idempotency_key"] == "tr-key-1"
            assert resp.headers.get("X-Bank-Signature") == tr["signed_receipt"]["signature"]

            # 3. Автоплатёж, выпуск карты на закрытый/активный счёт и запрет заморозки blocked карты.
            with pytest.raises(HTTPException) as ap_closed:
                await bank_router.create_autopayment(
                    "acc-closed",
                    bank_router.AutoPaymentCreate(
                        amount=Decimal("100.00"),
                        recipient="ЖКУ",
                        schedule="monthly",
                        next_payment_date=date(2026, 12, 10),
                        idempotency_key="ap-closed",
                    ),
                )
            assert ap_closed.value.status_code == 400

            ap_resp = Response()
            ap = await bank_router.create_autopayment(
                "acc-1",
                bank_router.AutoPaymentCreate(
                    amount=Decimal("100.00"),
                    recipient="ЖКУ",
                    schedule="weekly",
                    next_payment_date=date(2026, 12, 10),
                    idempotency_key="ap-ok",
                ),
                response=ap_resp,
            )
            assert ap.signed_receipt is not None and ap_resp.headers.get("X-Bank-Signature")

            with pytest.raises(HTTPException) as card_closed:
                await bank_router.issue_card("acc-closed")
            assert card_closed.value.status_code == 400

            with pytest.raises(HTTPException) as freeze_blk:
                await bank_router.freeze_card("card-blocked")
            assert freeze_blk.value.status_code == 400

            # 3а. reissue_card: запрет на закрытом счёте (400), идемпотентный повтор с переподписью и конфликт 409.
            from starlette.requests import Request as StarletteRequest

            with pytest.raises(HTTPException) as reissue_closed:
                await bank_router.reissue_card("card-on-closed")
            assert reissue_closed.value.status_code == 400

            re_resp1 = Response()
            re_req1 = StarletteRequest(
                {
                    "type": "http",
                    "method": "POST",
                    "url": "http://testserver/bank/cards/card-on-zero/reissue",
                    "headers": [(b"x-idempotency-key", b"reissue-z-1"), (b"x-nonce", b"nonce-re-1")],
                }
            )
            reissued1 = await bank_router.reissue_card("card-on-zero", request=re_req1, response=re_resp1)
            assert reissued1.id != "card-on-zero"
            assert reissued1.account_id == "acc-zero"
            assert reissued1.signed_receipt is not None
            assert reissued1.signed_receipt["receipt"]["request_nonce"] == "nonce-re-1"
            assert re_resp1.headers.get("X-Bank-Signature") == reissued1.signed_receipt["signature"]

            re_resp2 = Response()
            re_req2 = StarletteRequest(
                {
                    "type": "http",
                    "method": "POST",
                    "url": "http://testserver/bank/cards/card-on-zero/reissue",
                    "headers": [(b"x-idempotency-key", b"reissue-z-1"), (b"x-nonce", b"nonce-re-2")],
                }
            )
            reissued2 = await bank_router.reissue_card("card-on-zero", request=re_req2, response=re_resp2)
            assert reissued2.id == reissued1.id
            assert reissued2.card_number == reissued1.card_number
            assert reissued2.signed_receipt is not None
            assert reissued2.signed_receipt["receipt"]["request_nonce"] == "nonce-re-2"
            assert re_resp2.headers.get("X-Bank-Signature") == reissued2.signed_receipt["signature"]
            cards_zero = await bank_router.get_cards("acc-zero")
            assert {c.id: c.status for c in cards_zero} == {"card-on-zero": "blocked", reissued1.id: "active"}

            with pytest.raises(HTTPException) as reissue_other_card:
                await bank_router.reissue_card("card-blocked", x_idempotency_key="reissue-z-1")
            assert reissue_other_card.value.status_code == 409

            with pytest.raises(HTTPException) as reissue_with_tr_key:
                await bank_router.reissue_card("card-blocked", x_idempotency_key="tr-key-1")
            assert reissue_with_tr_key.value.status_code == 409

            with pytest.raises(HTTPException) as reissue_with_ap_key:
                await bank_router.reissue_card("card-blocked", x_idempotency_key="ap-ok")
            assert reissue_with_ap_key.value.status_code == 409

            with pytest.raises(HTTPException) as close_with_reissue_key:
                await bank_router.close_account("acc-zero", x_idempotency_key="reissue-z-1")
            assert close_with_reissue_key.value.status_code == 409

            # 4. close_account с X-Idempotency-Key идемпотентен при повторе, а без ключа возвращает 400.
            c_resp = Response()
            closed1 = await bank_router.close_account("acc-zero", response=c_resp, x_idempotency_key="close-z-1")
            closed2 = await bank_router.close_account("acc-zero", x_idempotency_key="close-z-1")
            assert closed1 == closed2
            assert closed1["signed_receipt"]["receipt"]["data"]["idempotency_key"] == "close-z-1"
            with pytest.raises(HTTPException) as dup_key:
                await bank_router.close_account("acc-closed", x_idempotency_key="close-z-1")
            assert dup_key.value.status_code == 409
            with pytest.raises(HTTPException) as no_key_closed:
                await bank_router.close_account("acc-zero")
            assert no_key_closed.value.status_code == 400
            reissued_after_close = await bank_router.reissue_card("card-on-zero", x_idempotency_key="reissue-z-1")
            assert reissued_after_close.id == reissued1.id
            with pytest.raises(HTTPException) as reissue_new_on_closed_zero:
                await bank_router.reissue_card(reissued1.id, x_idempotency_key="reissue-z-new")
            assert reissue_new_on_closed_zero.value.status_code == 400

        asyncio.run(_run_checks())
    finally:
        engine.dispose()


def test_invest_prechecks_prevent_orphan_intent_and_attempt_on_early_rejections(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверяет, что отказ до движения средств не оставляет сиротские ``InvestmentOpenIntent`` и ``CloseAttempt``."""
    b_engine, bank_factory = _sqlite_session_factory(BankBase)
    i_engine, inv_factory = _sqlite_session_factory(InvestBase)
    try:
        with bank_factory() as seed:
            seed.add(Tariff(id="t1", name="Базовый"))
            seed.add(
                Account(
                    id="acc-alice",
                    client_id="alice",
                    account_number="40817810000000000101",
                    balance=Decimal("1000.00"),
                    currency="RUB",
                    tariff_id="t1",
                    status="active",
                )
            )
            seed.add(
                BankIdempotencyClaim(
                    key="used-by-bank",
                    operation_type="bank_transfer",
                    account_id="acc-alice",
                    amount=Decimal("10.00"),
                    direction="expense",
                )
            )
            seed.commit()

        with inv_factory() as seed:
            seed.add(
                Deposit(
                    id="dep-closed",
                    client_id="alice",
                    account_number="42301810000000000101",
                    balance=Decimal("0.00"),
                    interest_rate=Decimal("15.00"),
                    term_months=6,
                    status="closed",
                )
            )
            seed.commit()

        monkeypatch.setattr(invest_router, "bank_db", lambda: _AsyncSessionWrapper(bank_factory))
        monkeypatch.setattr(invest_router, "invest_db", lambda: _AsyncSessionWrapper(inv_factory))

        req_conflict = MagicMock()
        req_conflict.headers = {"X-Nonce": "n-1", "X-Idempotency-Key": "used-by-bank"}

        async def _run() -> None:
            """Выполняет вызовы open_deposit (409) и close_deposit (409) без фиксации намерения."""
            with pytest.raises(HTTPException) as exc_open:
                await invest_router.open_deposit(
                    invest_router.OpenProductRequest(
                        client_id="alice",
                        from_bank_account_id="acc-alice",
                        initial_amount=Decimal("200.00"),
                        term_months=6,
                        expected_rate=Decimal("15.00"),
                        idempotency_key="used-by-bank",
                    ),
                    request=req_conflict,
                    response=Response(),
                )
            assert exc_open.value.status_code == 409

            req_close = MagicMock()
            req_close.headers = {"X-Nonce": "n-2", "X-Idempotency-Key": "close-k-1"}
            with pytest.raises(HTTPException) as exc_close:
                await invest_router.close_deposit(
                    "dep-closed",
                    invest_router.CloseProductRequest(
                        client_id="alice",
                        to_bank_account_id="acc-alice",
                        idempotency_key="close-k-1",
                    ),
                    request=req_close,
                    response=Response(),
                )
            assert exc_close.value.status_code == 409

        asyncio.run(_run())
        with inv_factory() as check:
            assert check.scalar(select(InvestmentOpenIntent)) is None
            assert check.scalar(select(InvestmentCloseAttempt)) is None
    finally:
        b_engine.dispose()
        i_engine.dispose()


def test_eod_workers_catchup_maturity_deterministic_order_and_transient_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверяет догоняющее начисление и idempotency invest_eod, ORDER BY в bank_eod и сбой в digital_eod."""
    # 1. invest_eod catch-up, idempotency_key транзакции и сохранение payout_account_id при смене счёта.
    b_engine, bank_factory = _sqlite_session_factory(BankBase)
    i_engine, inv_factory = _sqlite_session_factory(InvestBase)
    try:
        with bank_factory() as seed:
            seed.add(Tariff(id="t1", name="Базовый"))
            seed.add(
                Account(
                    id="acc-first",
                    client_id="cl-cu",
                    account_number="40817810000000000201",
                    balance=Decimal("0.00"),
                    currency="RUB",
                    tariff_id="t1",
                    status="active",
                    created_at=datetime(2026, 1, 1),
                )
            )
            seed.commit()
        with inv_factory() as seed:
            seed.add(
                Deposit(
                    id="dep-cu",
                    client_id="cl-cu",
                    account_number="42301810000000000201",
                    balance=Decimal("1000.00"),
                    interest_rate=Decimal("12.00"),
                    term_months=3,
                    status="active",
                    opened_at=datetime(2026, 1, 1),
                    next_payment_date=datetime(2026, 3, 1),
                    next_payment_amount=Decimal("10.00"),
                )
            )
            seed.commit()

        monkeypatch.setattr(invest_eod, "get_bank_session_maker", lambda: lambda: _AsyncSessionWrapper(bank_factory))

        async def _run_catchup() -> None:
            """Проводит догоняющий EOD через 2 пропущенных месяца после срока окончания вклада."""
            async with _AsyncSessionWrapper(inv_factory) as isess:
                await invest_eod.process_deposits(isess, date(2026, 5, 10))

        asyncio.run(_run_catchup())
        with inv_factory() as ic, bank_factory() as bc:
            dep = ic.get(Deposit, "dep-cu")
            assert dep.status == "closed"
            assert dep.payout_account_id == "acc-first"
            tx = bc.scalar(select(Transaction).where(Transaction.idempotency_key == "eod-mature:dep-cu"))
            assert tx is not None
            assert tx.amount == Decimal("1020.10")
            assert bc.get(Account, "acc-first").balance == Decimal("1020.10")

            # Повтор return_deposit_to_bank после появления нового счёта с более ранним created_at не создаёт дубль.
            bc.add(
                Account(
                    id="acc-earlier",
                    client_id="cl-cu",
                    account_number="40817810000000000200",
                    balance=Decimal("0.00"),
                    currency="RUB",
                    tariff_id="t1",
                    status="active",
                    created_at=datetime(2025, 1, 1),
                )
            )
            bc.commit()

        ok_again = asyncio.run(
            invest_eod.return_deposit_to_bank(
                client_id="cl-cu",
                deposit_number="42301810000000000201",
                amount=Decimal("1020.10"),
                payout_key="eod-mature:dep-cu",
            )
        )
        assert ok_again is True
        with bank_factory() as bc:
            assert bc.get(Account, "acc-earlier").balance == Decimal("0.00")
            assert bc.get(Account, "acc-first").balance == Decimal("1020.10")
    finally:
        b_engine.dispose()
        i_engine.dispose()

    # 2. bank_eod использует ORDER BY перед блокировками/обходами.
    captured_sql: list[str] = []
    mock_res = MagicMock()
    mock_res.scalars.return_value.all.return_value = []
    mock_session = AsyncMock()

    async def _cap_exec(stmt: Any) -> Any:
        """Сохраняет скомпилированный SQL запросов bank_eod."""
        captured_sql.append(str(stmt.compile(dialect=postgresql.dialect())))
        return mock_res

    mock_session.execute = AsyncMock(side_effect=_cap_exec)
    mock_session.commit = AsyncMock()
    asyncio.run(bank_eod.process_auto_payments(mock_session, date(2026, 11, 2)))
    asyncio.run(bank_eod.process_tariff_fees(mock_session, date(2026, 11, 1)))
    asyncio.run(bank_eod.process_salaries(mock_session, date(2026, 11, 10)))
    assert any("ORDER BY auto_payments.account_id, auto_payments.id" in sql for sql in captured_sql)
    assert sum("ORDER BY accounts.id FOR UPDATE" in sql for sql in captured_sql) == 2

    # 3. digital_eod при временном OperationalError сохраняет контракт active без возврата.
    d_engine, ruble_factory = _sqlite_session_factory(RubleBase)
    try:
        with ruble_factory() as seed:
            seed.add_all(
                [
                    Wallet(
                        id="w-tr-1",
                        client_id="c-1",
                        wallet_number="5000000000000901",
                        balance=Decimal("100.00"),
                        frozen_balance=Decimal("50.00"),
                        status="active",
                    ),
                    Wallet(
                        id="w-tr-2",
                        client_id="c-2",
                        wallet_number="5000000000000902",
                        balance=Decimal("10.00"),
                        frozen_balance=Decimal("0.00"),
                        status="active",
                    ),
                    SmartContract(
                        id="sc-transient",
                        creator_wallet_id="w-tr-1",
                        receiver_wallet_id="w-tr-2",
                        amount=Decimal("50.00"),
                        condition_type="oracle_condition",
                        contract_code="def execute(ctx):\n    ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.amount)\n    ctx.complete()\n",
                        condition_status="fulfilled",
                        status="active",
                    ),
                ]
            )
            seed.commit()

        async def _boom(*_args: Any, **_kwargs: Any) -> str:
            """Имитирует временный обрыв соединения с PostgreSQL."""
            raise OperationalError("SELECT 1", {}, OSError("temporary DB hiccup"))

        monkeypatch.setattr(digital_eod, "process_single_contract", _boom)

        async def _run_dig() -> None:
            """Запускает обработку смарт-контрактов на сессии SQLite."""
            async with _AsyncSessionWrapper(ruble_factory) as dsess:
                await digital_eod.process_smart_contracts(dsess)

        asyncio.run(_run_dig())
        with ruble_factory() as dc:
            sc = dc.get(SmartContract, "sc-transient")
            wallet = dc.get(Wallet, "w-tr-1")
            assert sc.status == "active"
            assert wallet.frozen_balance == Decimal("50.00")
            assert wallet.balance == Decimal("100.00")
            assert dc.scalar(select(RubleTransaction)) is None
    finally:
        d_engine.dispose()


def test_simulation_schema_sync_upgrades_legacy_tables_without_seed() -> None:
    """Проверяет добавление недостающих таблиц и колонок в legacy БД симуляций без создания учебных данных."""
    bank_eng = create_engine("sqlite+pysqlite:///:memory:")
    invest_eng = create_engine("sqlite+pysqlite:///:memory:")
    ruble_eng = create_engine("sqlite+pysqlite:///:memory:")
    try:
        with bank_eng.begin() as conn:
            conn.execute(text("CREATE TABLE tariffs (id VARCHAR PRIMARY KEY, name VARCHAR NOT NULL)"))
            conn.execute(text("CREATE TABLE accounts (id VARCHAR PRIMARY KEY, client_id VARCHAR NOT NULL, account_number TEXT NOT NULL, tariff_id VARCHAR NOT NULL)"))
            conn.execute(
                text(
                    "CREATE TABLE auto_payments (id VARCHAR PRIMARY KEY, account_id VARCHAR NOT NULL, "
                    "amount TEXT NOT NULL, recipient TEXT NOT NULL, schedule VARCHAR NOT NULL, "
                    "next_payment_date DATE NOT NULL, is_active BOOLEAN)"
                )
            )
            conn.execute(
                text(
                    "CREATE TABLE idempotency_records (id VARCHAR PRIMARY KEY, key VARCHAR NOT NULL, "
                    "from_account_id VARCHAR NOT NULL, to_account_id VARCHAR NOT NULL, amount TEXT NOT NULL, "
                    "transaction_id VARCHAR)"
                )
            )
            sync_bank_schema(conn)
            sync_bank_schema(conn)
            insp = inspect(conn)
            assert "bank_idempotency_claims" in insp.get_table_names()
            ap_cols = {col["name"] for col in insp.get_columns("auto_payments")}
            assert {"first_payment_date", "idempotency_key"} <= ap_cols
            idem_cols = {col["name"] for col in insp.get_columns("idempotency_records")}
            assert {"operation_type", "response_payload"} <= idem_cols
            assert conn.execute(text("SELECT COUNT(*) FROM tariffs")).scalar() == 0
            assert conn.execute(text("SELECT COUNT(*) FROM accounts")).scalar() == 0

        with invest_eng.begin() as conn:
            conn.execute(
                text(
                    "CREATE TABLE deposits (id VARCHAR PRIMARY KEY, client_id VARCHAR NOT NULL, "
                    "account_number TEXT NOT NULL, balance TEXT)"
                )
            )
            sync_invest_schema(conn)
            sync_invest_schema(conn)
            insp = inspect(conn)
            assert {"investment_open_intents", "investment_close_attempts", "strategy_operations"} <= set(
                insp.get_table_names()
            )
            dep_cols = {col["name"] for col in insp.get_columns("deposits")}
            assert {"payout_account_id", "payout_key", "close_idempotency_key"} <= dep_cols

        with ruble_eng.begin() as conn:
            conn.execute(
                text(
                    "CREATE TABLE wallets (id VARCHAR PRIMARY KEY, client_id VARCHAR NOT NULL, "
                    "wallet_number TEXT NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "CREATE TABLE smart_contracts (id VARCHAR PRIMARY KEY, creator_wallet_id VARCHAR NOT NULL, "
                    "receiver_wallet_id VARCHAR NOT NULL, amount TEXT NOT NULL, condition_type VARCHAR NOT NULL)"
                )
            )
            conn.execute(
                text(
                    "INSERT INTO smart_contracts (id, creator_wallet_id, receiver_wallet_id, amount, condition_type) "
                    "VALUES ('sc-old', 'w1', 'w2', '10.00', 'date')"
                )
            )
            sync_digital_ruble_schema(conn)
            sync_digital_ruble_schema(conn)
            insp = inspect(conn)
            assert {"smart_contract_events", "ruble_cross_ledger_intents"} <= set(insp.get_table_names())
            sc_cols = {col["name"] for col in insp.get_columns("smart_contracts")}
            assert {"allow_cancel", "scheduled_at", "expires_at", "contract_hash"} <= sc_cols
            allow_cancel_val = conn.execute(
                text("SELECT allow_cancel FROM smart_contracts WHERE id = 'sc-old'")
            ).scalar()
            assert bool(allow_cancel_val) is True
    finally:
        bank_eng.dispose()
        invest_eng.dispose()
        ruble_eng.dispose()


def test_admin_server_ecdsa_receipt_rag_bytes_cert_scope_totp_suspended_and_worker(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Проверяет ECDSA sign_server_receipt, лимит байтов UTF-8 RAG, запрет reader-cert, TOTP и suspended."""
    security = import_module("security")
    crud = import_module("db.crud")
    models = import_module("db.models")
    database = import_module("db.database")
    server = import_module("server")
    rag_search_mod = import_module("routers.rag_search")
    rag_documents_mod = import_module("routers.rag_documents")

    # 1. ECDSA P-256 подпись квитанции и проверка подписи.
    ec_key = ec.generate_private_key(ec.SECP256R1())
    ec_priv_pem = ec_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode("utf-8")
    ec_pub_pem = ec_key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    payload = {"doc_id": 1, "sha256": "abc"}
    sig_b64, fp = security.sign_server_receipt(payload, private_key_pem=ec_priv_pem)
    assert fp == security.calculate_key_fingerprint(ec_pub_pem)
    assert security.verify_digital_signature(ec_pub_pem, sig_b64, b'{"doc_id": 1, "sha256": "abc"}')

    # 2. RAG лимит документа в UTF-8 байтах (PostgreSQL octet_length и SQLite runtime на кириллице).
    pg_sql = str(rag_search_mod._current_documents().compile(dialect=postgresql.dialect()))
    assert "octet_length" in pg_sql
    rag_eng = create_engine("sqlite+pysqlite:///:memory:")
    try:
        database.Base.metadata.create_all(rag_eng)
        max_doc_bytes = rag_search_mod._MAX_DOCUMENT_SIZE
        heavy_cyrillic = "А" * (max_doc_bytes // 2 + 100)  # < 1M символов, но > 1MiB UTF-8 байт.
        assert len(heavy_cyrillic) < max_doc_bytes
        assert len(heavy_cyrillic.encode("utf-8")) > max_doc_bytes
        with rag_eng.begin() as conn:
            conn.execute(
                models.Document.__table__.insert().values(
                    id=1,
                    filename="heavy.md",
                    file_hash=hashlib.sha256(heavy_cyrillic.encode("utf-8")).hexdigest(),
                    system_name="heavy_20261201",
                    short_name="heavy_20261201",
                    agent_name="main",
                    status="completed",
                    raw_content=heavy_cyrillic,
                    created_at=datetime(2026, 12, 1, tzinfo=UTC),
                )
            )
            row = conn.execute(rag_search_mod._current_documents()).mappings().first()
            assert row is not None and row["content"] is None
    finally:
        rag_eng.dispose()

    # 3. rag_client_fingerprint fallback из файла + отказ reader-сертификату и подмене mTLS fingerprint.
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rag-ca")])
    now = datetime.now(UTC)
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(hours=1))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    security.set_trusted_root_ca(ca_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8"))
    reader_cert, _ = _issue_self_signed_cert(ca_key, ca_cert, cn="rag-runtime", ou="Financial AI RAG Reader")
    reader_fp = reader_cert.fingerprint(hashes.SHA256()).hex()
    fp_file = tmp_path / "rag_runtime.sha256"
    fp_file.write_text(f"{reader_fp}\n", encoding="utf-8")
    monkeypatch.delenv("RAG_CLIENT_CERT_SHA256", raising=False)
    monkeypatch.setenv("RAG_CLIENT_CERT_SHA256_FILE", str(fp_file))
    assert security.rag_client_fingerprint() == reader_fp

    reader_b64 = reader_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    with pytest.raises(HTTPException) as exc_reader:
        rag_documents_mod._authorize_rag_write_certificate(
            raw_cert=reader_b64,
            x_enclave_cert=None,
            cert_identity={"verified": True, "fingerprint": reader_fp, "serial": str(reader_cert.serial_number)},
            redis_client=MemoryRedis(),
            action_label="upload",
        )
    assert exc_reader.value.status_code == 403

    admin_cert, _ = _issue_self_signed_cert(ca_key, ca_cert, cn="admin-server", ou="Security Operations")
    admin_pem = admin_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    with pytest.raises(HTTPException) as exc_fp_mismatch:
        rag_documents_mod._authorize_rag_write_certificate(
            raw_cert=admin_pem,
            x_enclave_cert=None,
            cert_identity={"verified": True, "fingerprint": "0" * 64, "serial": str(admin_cert.serial_number)},
            redis_client=MemoryRedis(),
            action_label="upload",
        )
    assert exc_fp_mismatch.value.status_code == 403

    # 4. check_totp_enrolled для не-admin и сохранение suspended статуса при регистрации/ротации.
    adm_eng, adm_factory = _sqlite_session_factory(database.Base)
    try:
        monkeypatch.setattr(server, "redis_client", None)

        async def _check_crud_and_totp() -> None:
            """Проверяет 2FA статус не-admin пользователя и сохранение suspended агента."""
            async with _AsyncSessionWrapper(adm_factory) as db:
                await crud.set_system_setting(
                    db,
                    key="AUDITOR_TOTP_SECRET",
                    value="JBSWY3DPEHPK3PXP",
                    description="Test auditor 2FA",
                )
                assert await server.check_totp_enrolled(db, username="auditor") is True
                assert await server.check_totp_enrolled(db, username="operator") is False

                k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
                ).decode("utf-8")
                k2 = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
                ).decode("utf-8")
                k3 = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key().public_bytes(
                    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
                ).decode("utf-8")
                agent = await crud.register_agent(db, "agent-susp", k1)
                agent.status = "suspended"
                await db.commit()
                agent_after_reg = await crud.register_agent(db, "agent-susp", k2)
                assert agent_after_reg.status == "suspended"
                agent_after_rot, _ = await crud.rotate_agent_key(db, "agent-susp", k3)
                assert agent_after_rot.status == "suspended"

        asyncio.run(_check_crud_and_totp())
    finally:
        adm_eng.dispose()

    # 5. vector_worker блокирует плейсхолдеры и plaintext Chroma при STRICT_SECURITY=true.
    from src.admin_server.vectors import vector_worker

    monkeypatch.setenv("STRICT_SECURITY", "true")
    monkeypatch.setenv("CHROMA_ENVELOPE_ENCRYPTION_ENABLED", "false")
    with pytest.raises(RuntimeError, match="STRICT_SECURITY"):
        vector_worker._validate_worker_security()
    monkeypatch.setattr(vector_worker, "reject_known_placeholder_secrets", lambda: None)
    with pytest.raises(RuntimeError, match="CHROMA_ENVELOPE_ENCRYPTION_ENABLED"):
        vector_worker._validate_worker_security()


def test_vector_worker_handles_idle_queue_and_redis_failures(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет запас времени ответа и атомарный опрос очереди через API redis-py."""
    from unittest.mock import Mock, create_autospec

    from redis import Redis
    from redis.exceptions import ResponseError, TimeoutError as RedisTimeoutError

    from src.admin_server.vectors import vector_worker

    monkeypatch.setenv("REDIS_CONNECT_TIMEOUT", "0.3")
    redis_client = create_autospec(Redis, instance=True)
    open_redis = Mock(return_value=redis_client)
    monkeypatch.setattr(vector_worker, "open_redis_or_none", open_redis)
    monkeypatch.setattr(vector_worker, "redis_client", vector_worker._open_queue_client())

    redis_client.blmove.return_value = None
    assert vector_worker.fetch_task_reliable() is None
    redis_client.blmove.assert_called_once_with(
        vector_worker.QUEUE_NAME,
        vector_worker.PROCESSING_QUEUE_NAME,
        timeout=5,
        src="RIGHT",
        dest="LEFT",
    )
    assert open_redis.call_args.kwargs["socket_connect_timeout"] == 0.3
    assert open_redis.call_args.kwargs["socket_timeout"] > redis_client.blmove.call_args.kwargs["timeout"]
    assert open_redis.call_args.kwargs["retry_on_timeout"] is False

    redis_client.blmove.side_effect = RedisTimeoutError("Timeout reading from socket")
    with pytest.raises(RedisTimeoutError):
        vector_worker.fetch_task_reliable()
    redis_client.brpoplpush.assert_not_called()

    redis_client.blmove.side_effect = ResponseError("unknown command 'BLMOVE', with args beginning with:")
    redis_client.brpoplpush.return_value = "task"
    assert vector_worker.fetch_task_reliable() == "task"
    redis_client.brpoplpush.assert_called_once_with(
        vector_worker.QUEUE_NAME,
        vector_worker.PROCESSING_QUEUE_NAME,
        timeout=5,
    )


def test_admin_llm_endpoints_and_vector_worker_sanitize_secrets_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Скрывает секреты шлюза и Bearer-токены в ответах admin API и статусах vector_worker."""
    import sys

    sys.path.insert(0, str(Path("src/admin_server").resolve()))
    sys.path.insert(0, str(Path("src/admin_server/fastapi").resolve()))
    server = import_module("server")
    schemas = server.schemas
    from src.admin_server.vectors import vector_worker

    secret_token = "ya29.leak-test-bearer-xyz"
    gw_secret = "gw-leak-secret-123"
    monkeypatch.setenv("GATEWAY_SECRET", gw_secret)

    async def _boom(*args, **kwargs):
        raise RuntimeError(f"upstream failed with Authorization: Bearer {secret_token} X-Gateway-Secret={gw_secret}")

    monkeypatch.setattr(server.default_llm_client, "acompletion", _boom)

    with pytest.raises(HTTPException) as exc_analyze:
        asyncio.run(server.llm_analyze(schemas.LLMAnalyzeRequest(text="Текст"), current_admin=None))
    assert exc_analyze.value.status_code == 500
    assert exc_analyze.value.detail == "LLM Error"
    assert secret_token not in str(exc_analyze.value.detail)
    assert gw_secret not in str(exc_analyze.value.detail)

    with pytest.raises(HTTPException) as exc_repealed:
        asyncio.run(server.llm_find_repealed(schemas.LLMRepealedRequest(snippets=["Текст"]), current_admin=None))
    assert exc_repealed.value.status_code == 500
    assert exc_repealed.value.detail == "LLM Error"

    logged_worker_errors: list[str] = []
    saved_statuses: list[tuple[str | None, str | None, str, str]] = []
    monkeypatch.setattr(vector_worker, "log_error", lambda src, msg: logged_worker_errors.append(f"{src}:{msg}"))
    monkeypatch.setattr(
        vector_worker,
        "update_document_status",
        lambda fh, ag, st, msg: saved_statuses.append((fh, ag, st, msg)),
    )
    mock_minio = MagicMock()
    mock_minio.get_object.return_value = MagicMock(
        read=lambda: b"Valid paragraph content for chunking.",
        close=lambda: None,
        release_conn=lambda: None,
    )
    monkeypatch.setattr(vector_worker, "minio_client", mock_minio)
    mock_collection = MagicMock()
    mock_chroma = MagicMock()
    mock_chroma.get_or_create_collection.return_value = mock_collection
    monkeypatch.setattr(vector_worker, "chroma_client", mock_chroma)
    monkeypatch.setattr(
        vector_worker.default_llm_client,
        "get_embeddings_batch",
        MagicMock(
            side_effect=RuntimeError(
                f"embed error Authorization: Bearer {secret_token} X-Gateway-Secret: {gw_secret}"
            )
        ),
    )

    vector_worker.process_task(
        {
            "action": "upsert",
            "agent": "main",
            "bucket": "knowledge-main",
            "file_path": "rag/doc.md",
            "file_hash": "a" * 64,
            "system_name": "law_01012026",
            "short_name": "law",
            "filename": "law.md",
            "metadata": {},
        }
    )

    assert saved_statuses and saved_statuses[-1][2] == "error"
    assert secret_token not in saved_statuses[-1][3]
    assert gw_secret not in saved_statuses[-1][3]
    assert all(secret_token not in entry and gw_secret not in entry for entry in logged_worker_errors)


def test_invest_validation_moscow_time_and_gateway_mtls_crl_checks(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверяет NaN/term_months в invest, время Москвы и проверку mTLS/Redis CRL в simulation API."""
    from cryptography.hazmat.primitives.asymmetric import padding
    from starlette.requests import Request as StarletteRequest

    from src.simulations.api import main as sim_main
    from src.simulations.api.core import auth as sim_auth
    from src.simulations.db.invest.db.models import BrokerAccount, InvestmentStrategy

    # 1. Валидация NaN/Inf и верхнего предела term_months
    with pytest.raises(ValidationError):
        invest_router.OpenProductRequest(
            client_id="c1",
            from_bank_account_id="acc1",
            initial_amount=Decimal("nan"),
        )
    with pytest.raises(ValidationError):
        invest_router.OpenProductRequest(
            client_id="c1",
            from_bank_account_id="acc1",
            initial_amount=Decimal("100.00"),
            expected_rate=Decimal("inf"),
        )
    with pytest.raises(ValidationError):
        invest_router.OpenProductRequest(
            client_id="c1",
            from_bank_account_id="acc1",
            initial_amount=Decimal("100.00"),
            term_months=1201,
        )
    with pytest.raises(ValidationError):
        invest_router.CloseProductRequest(
            to_bank_account_id="acc1",
            expected_returned_amount=Decimal("nan"),
        )

    # 2. _open_product_values и subscribe_strategy используют московское время вместо naive localhost time
    fixed_moscow = datetime(2026, 12, 1, 23, 30, 0)
    monkeypatch.setattr(invest_router, "get_moscow_now", lambda: fixed_moscow)
    vals = invest_router._open_product_values(
        invest_router._DEPOSIT,
        {"rate": "12.00", "term_months": 6},
        invest_router.OpenProductRequest(client_id="c1", from_bank_account_id="a1", initial_amount=Decimal("1000.00")),
    )
    assert vals["next_payment_date"] == datetime(2027, 1, 1, 23, 30, 0)

    # subscribe_strategy с fixed_moscow
    strat = InvestmentStrategy(
        id="s1", name="Test", risk_level="Low", expected_yield=Decimal("10.00"), commission_fee=Decimal("5.00")
    )
    br = BrokerAccount(
        id="b1",
        client_id="c1",
        account_number="40801",
        balance=Decimal("100.00"),
        monthly_income=Decimal("0.00"),
        status="active",
        next_commission_date=None,
    )
    inv_sess = MagicMock()
    inv_sess.__aenter__ = AsyncMock(return_value=inv_sess)
    inv_sess.__aexit__ = AsyncMock(return_value=None)
    inv_sess.get = AsyncMock(return_value=strat)
    inv_sess.scalar = AsyncMock(side_effect=[br, None])
    inv_sess.commit = AsyncMock()
    inv_sess.refresh = AsyncMock()
    monkeypatch.setattr(invest_router, "invest_db", lambda: inv_sess)
    sub_res = asyncio.run(
        invest_router.subscribe_strategy(
            "b1",
            invest_router.StrategySubscription(client_id="c1", strategy_id="s1", idempotency_key=None),
        )
    )
    assert sub_res["status"] == "success"
    assert br.next_commission_date == datetime(2027, 1, 1, 23, 30, 0)

    # 3. auth.py: несовпадение X-Agent-Cert с x-client-cert-fingerprint/serial -> 403
    ca_key = rsa.generate_private_key(65537, 2048)
    now_utc = datetime.now(UTC)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Sim Test CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(now_utc - timedelta(days=1))
        .not_valid_after(now_utc + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    agent_key = rsa.generate_private_key(65537, 2048)
    agent_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "bank-agent-1"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "bank_operator"),
        ]))
        .issuer_name(ca_name)
        .public_key(agent_key.public_key())
        .serial_number(4242)
        .not_valid_before(now_utc - timedelta(days=1))
        .not_valid_after(now_utc + timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )
    agent_pem = agent_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    fake_verifier = MagicMock()
    fake_verifier.nonce_cache.record_nonce_if_new.return_value = True
    fake_verifier.nonce_store.redis_client = MemoryRedis()
    fake_chain = MagicMock()
    fake_chain.parse_certificate.return_value = agent_cert
    fake_chain.validate_certificate_chain.return_value = (True, "")
    monkeypatch.setattr(sim_auth, "get_enclave_verifier", lambda: fake_verifier)
    monkeypatch.setattr(sim_auth, "get_chain_validator", lambda: fake_chain)

    mismatch_req = StarletteRequest(
        {
            "type": "http",
            "method": "POST",
            "url": "http://testserver/bank/transfers",
            "headers": [
                (b"x-agent-cert", agent_pem.encode("utf-8")),
                (b"x-signature", b"AAAA"),
                (b"x-nonce", b"n-1"),
                (b"x-timestamp", str(int(now_utc.timestamp())).encode("ascii")),
                (b"x-client-cert-fingerprint", b"0" * 64),
            ],
        }
    )
    with pytest.raises(HTTPException) as exc_mtls_fp:
        asyncio.run(sim_auth.check_enclave_or_token_auth(mismatch_req, ["AGENT_BANK_BOOTSTRAP_TOKEN"], "Bank"))
    assert exc_mtls_fp.value.status_code == 403

    mismatch_serial_req = StarletteRequest(
        {
            "type": "http",
            "method": "POST",
            "url": "http://testserver/bank/transfers",
            "headers": [
                (b"x-agent-cert", agent_pem.encode("utf-8")),
                (b"x-signature", b"AAAA"),
                (b"x-nonce", b"n-2"),
                (b"x-timestamp", str(int(now_utc.timestamp())).encode("ascii")),
                (b"x-client-cert-serial", b"99999"),
            ],
        }
    )
    with pytest.raises(HTTPException) as exc_mtls_sn:
        asyncio.run(sim_auth.check_enclave_or_token_auth(mismatch_serial_req, ["AGENT_BANK_BOOTSTRAP_TOKEN"], "Bank"))
    assert exc_mtls_sn.value.status_code == 403

    # 4. main.py rejected_revoked_client: проверка Redis CRL и _simulation_revoked_cache
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_name)
        .last_update(now_utc - timedelta(minutes=5))
        .next_update(now_utc + timedelta(days=1))
        .sign(ca_key, hashes.SHA256())
    )
    crl_path = tmp_path / "empty.crl"
    ca_path = tmp_path / "ca.crt"
    crl_path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    monkeypatch.setenv("CRL_PATH", str(crl_path))
    monkeypatch.setenv("ROOT_CA_CERT_PATH", str(ca_path))

    mem_redis = MemoryRedis()
    mem_redis.set("revoked:cert:serial:777", "1")
    fake_verifier.nonce_store.redis_client = mem_redis
    monkeypatch.setattr(sim_main, "get_enclave_verifier", lambda: fake_verifier)

    rev_req = StarletteRequest(
        {
            "type": "http",
            "method": "GET",
            "url": "http://testserver/health",
            "headers": [(b"x-client-cert-serial", b"0x309")],
        }
    )
    blocked = sim_main.rejected_revoked_client(rev_req)
    assert blocked is not None and blocked.status_code == 401

    sim_auth.update_simulation_revocation_cache("fp:sha256:abcd1234", True)
    try:
        fp_req = StarletteRequest(
            {
                "type": "http",
                "method": "GET",
                "url": "http://testserver/health",
                "headers": [(b"x-client-cert-fingerprint", b"ABCD1234")],
            }
        )
        blocked_fp = sim_main.rejected_revoked_client(fp_req)
        assert blocked_fp is not None and blocked_fp.status_code == 401
    finally:
        sim_auth.update_simulation_revocation_cache("fp:sha256:abcd1234", False)
    _ = padding  # keep unused import check clean if needed
