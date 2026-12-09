import asyncio
from contextlib import asynccontextmanager
from datetime import datetime
from decimal import Decimal
from unittest.mock import AsyncMock, MagicMock

import pytest
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.simulations.db.digital_ruble.db.database import Base as RubleBase
from src.simulations.db.digital_ruble.db.models import RubleTransaction, SmartContract, Wallet
from src.simulations.workers.digital_eod import tasks as digital_eod
from src.simulations.workers.digital_eod.tasks import process_single_contract, process_smart_contracts


class DummyWallet:
    def __init__(self, id, balance, frozen_balance):
        self.id = id
        self.balance = balance
        self.frozen_balance = frozen_balance


class DummyContract:
    def __init__(self, id, creator_wallet_id, receiver_wallet_id, amount, contract_code, condition_status="active"):
        self.id = id
        self.creator_wallet_id = creator_wallet_id
        self.receiver_wallet_id = receiver_wallet_id
        self.amount = amount
        self.contract_code = contract_code
        self.condition_status = condition_status
        self.status = "active"
        self.error_message = None
        self.executed_at = None


def test_process_contract_success_full_transfer():
    async def _test():
        creator = DummyWallet(id=1, balance=Decimal("100.00"), frozen_balance=Decimal("50.00"))
        receiver = DummyWallet(id=2, balance=Decimal("20.00"), frozen_balance=Decimal("0.00"))

        code = """def execute(context):
    if context.condition_status == 'active':
        context.transfer(from_wallet=context.creator_id, to_wallet=context.receiver_id, amount=Decimal('50.00'))
        context.complete()
"""
        contract = DummyContract(
            id=10,
            creator_wallet_id=1,
            receiver_wallet_id=2,
            amount=Decimal("50.00"),
            contract_code=code,
            condition_status="active"
        )

        mock_session = AsyncMock()
        mock_session.add = MagicMock()

        creator_res = MagicMock()
        creator_res.scalars.return_value.first.return_value = creator

        receiver_res = MagicMock()
        receiver_res.scalars.return_value.first.return_value = receiver

        mock_session.execute.side_effect = [creator_res, receiver_res]

        status = await process_single_contract(mock_session, contract)

        assert status == "executed"
        assert contract.status == "executed"
        assert contract.error_message is None
        # Проверяет списание замороженного баланса
        assert creator.frozen_balance == Decimal("0.00")
        # Баланс создателя не изменился (был 100, остался 100, так как 50 было во frozen)
        assert creator.balance == Decimal("100.00")
        # Получатель получил 50
        assert receiver.balance == Decimal("70.00")
        # Транзакция добавлена в сессию
        assert mock_session.add.called

    asyncio.run(_test())


def test_process_contract_success_partial_transfer_with_refund():
    async def _test():
        # Создатель заморозил 50, но контракт перевел только 30
        creator = DummyWallet(id=1, balance=Decimal("100.00"), frozen_balance=Decimal("50.00"))
        receiver = DummyWallet(id=2, balance=Decimal("20.00"), frozen_balance=Decimal("0.00"))

        code = """def execute(context):
    if context.condition_status == 'active':
        context.transfer(from_wallet=context.creator_id, to_wallet=context.receiver_id, amount=Decimal('30.00'))
        context.complete()
"""
        contract = DummyContract(
            id=11,
            creator_wallet_id=1,
            receiver_wallet_id=2,
            amount=Decimal("50.00"),
            contract_code=code,
            condition_status="active"
        )

        mock_session = AsyncMock()
        mock_session.add = MagicMock()
        creator_res = MagicMock()
        creator_res.scalars.return_value.first.return_value = creator
        receiver_res = MagicMock()
        receiver_res.scalars.return_value.first.return_value = receiver
        mock_session.execute.side_effect = [creator_res, receiver_res]

        status = await process_single_contract(mock_session, contract)

        assert status == "executed"
        assert contract.status == "executed"
        # 50 списано из frozen
        assert creator.frozen_balance == Decimal("0.00")
        # 20 неизрасходованного остатка возвращено создателю
        assert creator.balance == Decimal("120.00")
        # Получатель получил 30
        assert receiver.balance == Decimal("50.00")

    asyncio.run(_test())


def test_process_contract_waits_for_full_reserve_before_settlement() -> None:
    """Сохраняет остатки при неполном резерве и рассчитывает контракт после восстановления."""
    async def run() -> None:
        """Исполняет два такта с недостаточным и восстановленным резервом."""
        creator = DummyWallet(id=1, balance=Decimal("100.00"), frozen_balance=Decimal("49.00"))
        receiver = DummyWallet(id=2, balance=Decimal("20.00"), frozen_balance=Decimal("0.00"))
        code = """def execute(ctx):
    ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.amount)
    return True
"""
        contract = DummyContract(10, 1, 2, Decimal("50.00"), code)
        session = AsyncMock()
        session.add = MagicMock()
        wallet_rows = [MagicMock(), MagicMock()]
        for row, wallet in zip(wallet_rows, [creator, receiver], strict=True):
            row.scalars.return_value.first.return_value = wallet
        session.execute.side_effect = wallet_rows * 2

        assert await process_single_contract(session, contract) == "pending"
        assert contract.status == "active"
        assert creator.frozen_balance == Decimal("49.00")
        assert receiver.balance == Decimal("20.00")
        session.add.assert_not_called()

        creator.frozen_balance = Decimal("50.00")
        assert await process_single_contract(session, contract) == "executed"
        assert creator.frozen_balance == Decimal("0.00")
        assert receiver.balance == Decimal("70.00")
        assert contract.settled_paid_amount == Decimal("50.00")
        assert contract.settled_refund_amount == Decimal("0.00")
        session.add.assert_called_once()

    asyncio.run(run())


def test_structured_full_payment_cannot_settle_as_partial_payment() -> None:
    """Возвращает весь резерв, если расчёт не выполняет условие полной выплаты получателю."""
    async def run() -> None:
        """Проверяет остатки и зафиксированный итог при несовпадении суммы выплаты."""
        creator = DummyWallet(id=1, balance=Decimal("100.00"), frozen_balance=Decimal("50.00"))
        receiver = DummyWallet(id=2, balance=Decimal("20.00"), frozen_balance=Decimal("0.00"))
        code = """def execute(ctx):
    ctx.transfer(ctx.creator_id, ctx.receiver_id, Decimal('30.00'))
    return True
"""
        contract = DummyContract(10, 1, 2, Decimal("50.00"), code, condition_status="fulfilled")
        contract.contract_spec = {"on_execute": "transfer_to_receiver"}
        session = AsyncMock()
        session.add = MagicMock()
        wallet_rows = [MagicMock(), MagicMock()]
        for row, wallet in zip(wallet_rows, [creator, receiver], strict=True):
            row.scalars.return_value.first.return_value = wallet
        session.execute.side_effect = wallet_rows

        assert await process_single_contract(session, contract) == "failed"
        assert creator.frozen_balance == Decimal("0.00")
        assert creator.balance == Decimal("150.00")
        assert receiver.balance == Decimal("20.00")
        assert contract.settled_paid_amount == Decimal("0.00")
        assert contract.settled_refund_amount == Decimal("50.00")
        session.add.assert_not_called()

    asyncio.run(run())


def test_process_contract_failed_refunds_frozen_balance():
    async def _test():
        # Если контракт упал с ошибкой, замороженные 50 должны вернуться на balance
        creator = DummyWallet(id=1, balance=Decimal("100.00"), frozen_balance=Decimal("50.00"))
        receiver = DummyWallet(id=2, balance=Decimal("20.00"), frozen_balance=Decimal("0.00"))

        # Запрещенный код с __import__
        code = """def execute(context):
    __import__('os').system('ls')
"""
        contract = DummyContract(
            id=12,
            creator_wallet_id=1,
            receiver_wallet_id=2,
            amount=Decimal("50.00"),
            contract_code=code
        )

        mock_session = AsyncMock()
        mock_session.add = MagicMock()
        creator_res = MagicMock()
        creator_res.scalars.return_value.first.return_value = creator
        receiver_res = MagicMock()
        receiver_res.scalars.return_value.first.return_value = receiver
        mock_session.execute.side_effect = [creator_res, receiver_res]

        status = await process_single_contract(mock_session, contract)

        assert status == "failed"
        assert contract.status == "failed"
        assert "security violation" in contract.error_message.lower() or "запрещен" in contract.error_message.lower()
        # Замороженные деньги вернулись
        assert creator.frozen_balance == Decimal("0.00")
        assert creator.balance == Decimal("150.00")
        assert receiver.balance == Decimal("20.00")

    asyncio.run(_test())


def test_process_contract_condition_not_met_pending():
    async def _test():
        # Условие не выполнено -> контракт остается pending, деньги не трогаются
        creator = DummyWallet(id=1, balance=Decimal("100.00"), frozen_balance=Decimal("50.00"))
        receiver = DummyWallet(id=2, balance=Decimal("20.00"), frozen_balance=Decimal("0.00"))

        code = """def execute(context):
    if context.condition_status == 'delivered':
        context.transfer(from_wallet=context.creator_id, to_wallet=context.receiver_id, amount=Decimal('50.00'))
        context.complete()
"""
        contract = DummyContract(
            id=13,
            creator_wallet_id=1,
            receiver_wallet_id=2,
            amount=Decimal("50.00"),
            contract_code=code,
            condition_status="waiting"
        )

        mock_session = AsyncMock()
        mock_session.add = MagicMock()
        creator_res = MagicMock()
        creator_res.scalars.return_value.first.return_value = creator
        receiver_res = MagicMock()
        receiver_res.scalars.return_value.first.return_value = receiver
        mock_session.execute.side_effect = [creator_res, receiver_res]

        status = await process_single_contract(mock_session, contract)

        assert status == "pending"
        assert contract.status == "active"
        assert creator.frozen_balance == Decimal("50.00")
        assert creator.balance == Decimal("100.00")
        assert receiver.balance == Decimal("20.00")

    asyncio.run(_test())


def test_process_contract_exceeding_escrow_fails_and_refunds():
    """Тест защиты от превышения лимита залога смарт-контракта (эмиссия из воздуха блокируется)."""
    async def _test():
        creator = DummyWallet(id=1, balance=Decimal("100.00"), frozen_balance=Decimal("50.00"))
        receiver = DummyWallet(id=2, balance=Decimal("20.00"), frozen_balance=Decimal("0.00"))

        # Контракт пытается перевести 100 при залоге 50
        code = """def execute(context):
    context._requested_transfers.append({'from': context.creator_id, 'to': context.receiver_id, 'amount': Decimal('100.00')})
    context.complete()
"""
        contract = DummyContract(
            id=14,
            creator_wallet_id=1,
            receiver_wallet_id=2,
            amount=Decimal("50.00"),
            contract_code=code,
            condition_status="active"
        )

        mock_session = AsyncMock()
        mock_session.add = MagicMock()
        creator_res = MagicMock()
        creator_res.scalars.return_value.first.return_value = creator
        receiver_res = MagicMock()
        receiver_res.scalars.return_value.first.return_value = receiver
        mock_session.execute.side_effect = [creator_res, receiver_res]

        status = await process_single_contract(mock_session, contract)

        # Контракт должен завершиться failed из-за нарушения финансового инварианта
        assert status == "failed"
        assert contract.status == "failed"
        assert "Превышен лимит средств смарт-контракта" in contract.error_message or "запрещен" in contract.error_message.lower()
        # Замороженные средства безопасно возвращены создателю
        assert creator.frozen_balance == Decimal("0.00")
        assert creator.balance == Decimal("150.00")
        assert receiver.balance == Decimal("20.00")

    asyncio.run(_test())


class _SqliteAsyncSession:
    """Адаптирует синхронную сессию SQLite к асинхронному интерфейсу EOD-воркера."""

    def __init__(self, engine, *, autoflush: bool = True) -> None:
        self.session = Session(engine, expire_on_commit=False, autoflush=autoflush)

    async def execute(self, stmt):
        return self.session.execute(stmt)

    async def get(self, model, key, **kwargs):
        return self.session.get(model, key, **kwargs)

    async def refresh(self, row) -> None:
        self.session.refresh(row)

    async def flush(self) -> None:
        self.session.flush()

    def add(self, row) -> None:
        self.session.add(row)

    async def commit(self) -> None:
        self.session.commit()

    @asynccontextmanager
    async def begin_nested(self):
        with self.session.begin_nested():
            yield

    def close(self) -> None:
        self.session.close()


def _sqlite_engine():
    """Создаёт изолированную БД SQLite в памяти для тестов savepoint-отката."""
    return create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )


@pytest.mark.parametrize("refund_available", [True, False])
def test_process_smart_contracts_rolls_back_savepoint_and_refunds_on_sqlite(
    monkeypatch: pytest.MonkeyPatch, refund_available: bool,
) -> None:
    """Изолирует сбой начисления и возможный сбой сохранения возврата от других контрактов."""
    engine = _sqlite_engine()
    try:
        RubleBase.metadata.create_all(engine)
        fail_code = """def execute(ctx):
    if ctx.condition_status == 'fulfilled':
        ctx.transfer(ctx.creator_id, ctx.receiver_id, Decimal('60.00'))
        ctx.transfer(ctx.creator_id, ctx.receiver_id, Decimal('40.00'))
        ctx.complete()
"""
        ok_code = """def execute(ctx):
    if ctx.condition_status == 'fulfilled':
        ctx.transfer(ctx.creator_id, ctx.receiver_id, Decimal('50.00'))
        ctx.complete()
"""
        with Session(engine) as seed:
            seed.add_all(
                [
                    Wallet(
                        id="w-sp-creator",
                        client_id="c-sp-1",
                        wallet_number="5000000000000401",
                        balance=Decimal("100.00"),
                        frozen_balance=Decimal("150.00"),
                        status="active",
                    ),
                    Wallet(
                        id="w-sp-receiver",
                        client_id="c-sp-2",
                        wallet_number="5000000000000402",
                        balance=Decimal("20.00"),
                        frozen_balance=Decimal("0.00"),
                        status="active",
                    ),
                    SmartContract(
                        id="sc-sp-fail",
                        creator_wallet_id="w-sp-creator",
                        receiver_wallet_id="w-sp-receiver",
                        amount=Decimal("100.00"),
                        condition_type="oracle_condition",
                        contract_code=fail_code,
                        condition_status="fulfilled",
                        status="active",
                        executed_at=datetime(2026, 12, 1, 9, 0, 0),
                    ),
                    SmartContract(
                        id="sc-sp-ok",
                        creator_wallet_id="w-sp-creator",
                        receiver_wallet_id="w-sp-receiver",
                        amount=Decimal("50.00"),
                        condition_type="oracle_condition",
                        contract_code=ok_code,
                        condition_status="fulfilled",
                        status="active",
                    ),
                ]
            )
            seed.commit()

        if not refund_available:
            with engine.begin() as connection:
                connection.execute(text("""
                    CREATE TRIGGER simulated_refund_write_failure
                    BEFORE UPDATE OF status ON smart_contracts
                    WHEN NEW.id = 'sc-sp-fail' AND NEW.status = 'failed'
                    BEGIN
                        SELECT RAISE(ABORT, 'simulated refund write failure');
                    END
                """))

        failed_contract_sign_calls = 0

        class _FailingSigner:
            """Подменяет подпись для проверки отката нескольких переводов одного контракта."""

            def sign_transaction(self, *, contract_id: str, **_kwargs: object) -> str:
                """Прерывает второй перевод проблемного контракта независимо от порядка расчёта."""
                nonlocal failed_contract_sign_calls
                if contract_id == "sc-sp-fail":
                    failed_contract_sign_calls += 1
                    if failed_contract_sign_calls == 2:
                        raise RuntimeError("secret_private_key_leak_details")
                return "valid-sig"

        logged_errors: list[tuple[str, str]] = []
        monkeypatch.setattr(digital_eod, "get_digital_platform_signer", lambda: _FailingSigner())
        monkeypatch.setattr(digital_eod, "log_error", lambda src, msg: logged_errors.append((src, msg)))

        async def _run() -> None:
            """Запускает пакетный расчёт с производственной настройкой autoflush."""
            session = _SqliteAsyncSession(engine, autoflush=False)
            try:
                await process_smart_contracts(session)
            finally:
                session.close()

        asyncio.run(_run())

        with Session(engine) as check:
            sc_fail = check.get(SmartContract, "sc-sp-fail")
            sc_ok = check.get(SmartContract, "sc-sp-ok")
            creator = check.get(Wallet, "w-sp-creator")
            receiver = check.get(Wallet, "w-sp-receiver")
            txs = check.execute(select(RubleTransaction)).scalars().all()

            if refund_available:
                assert sc_fail.status == "failed"
                assert sc_fail.executed_at is None
                assert sc_fail.settled_paid_amount == Decimal("0.00")
                assert sc_fail.settled_refund_amount == Decimal("100.00")
                assert sc_fail.error_message == "Внутренний сбой обработчика (RuntimeError)"
                assert creator.balance == Decimal("200.00")
                assert creator.frozen_balance == Decimal("0.00")
            else:
                assert sc_fail.status == "active"
                assert sc_fail.settled_paid_amount is None
                assert sc_fail.settled_refund_amount is None
                assert creator.balance == Decimal("100.00")
                assert creator.frozen_balance == Decimal("100.00")

            assert sc_ok.status == "executed"
            assert sc_ok.settled_paid_amount == Decimal("50.00")
            assert sc_ok.settled_refund_amount == Decimal("0.00")

            assert receiver.balance == Decimal("70.00")
            assert len(txs) == 1
            assert txs[0].smart_contract_id == "sc-sp-ok"

        assert any("sc-sp-fail" in msg and "RuntimeError" in msg for _, msg in logged_errors)
        if not refund_available:
            assert any("sc-sp-fail" in msg and "IntegrityError" in msg for _, msg in logged_errors)
        assert all("secret_private_key_leak_details" not in msg for _, msg in logged_errors)
    finally:
        engine.dispose()


def test_process_smart_contracts_populates_existing_after_flush_failure(monkeypatch):
    """Перезагружает откаченный баланс из БД через populate_existing после сбоя flush внутри savepoint."""
    engine = _sqlite_engine()
    try:
        RubleBase.metadata.create_all(engine)
        code = """def execute(ctx):
    if ctx.condition_status == 'fulfilled':
        ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.amount)
        ctx.complete()
"""
        with Session(engine) as seed:
            seed.add_all(
                [
                    Wallet(
                        id="w-flush-creator",
                        client_id="c-fl-1",
                        wallet_number="5000000000000403",
                        balance=Decimal("100.00"),
                        frozen_balance=Decimal("80.00"),
                        status="active",
                    ),
                    Wallet(
                        id="w-flush-receiver",
                        client_id="c-fl-2",
                        wallet_number="5000000000000404",
                        balance=Decimal("10.00"),
                        frozen_balance=Decimal("0.00"),
                        status="active",
                    ),
                    SmartContract(
                        id="sc-flush-fail",
                        creator_wallet_id="w-flush-creator",
                        receiver_wallet_id="w-flush-receiver",
                        amount=Decimal("80.00"),
                        condition_type="oracle_condition",
                        contract_code=code,
                        condition_status="fulfilled",
                        status="active",
                    ),
                ]
            )
            seed.commit()

        class _OkSigner:
            def sign_transaction(self, **_kwargs) -> str:
                return "valid-sig"

        logged_errors: list[tuple[str, str]] = []
        monkeypatch.setattr(digital_eod, "get_digital_platform_signer", lambda: _OkSigner())
        monkeypatch.setattr(digital_eod, "log_error", lambda src, msg: logged_errors.append((src, msg)))

        async def _run() -> None:
            session = _SqliteAsyncSession(engine)
            should_fail = True

            @event.listens_for(session.session, "before_flush")
            def _fail_nested_flush(_sess, _flush_context, _instances) -> None:
                nonlocal should_fail
                if should_fail:
                    should_fail = False
                    raise ValueError("db_flush_internal_secret")

            try:
                await process_smart_contracts(session)
            finally:
                session.close()

        asyncio.run(_run())

        with Session(engine) as check:
            sc = check.get(SmartContract, "sc-flush-fail")
            creator = check.get(Wallet, "w-flush-creator")
            receiver = check.get(Wallet, "w-flush-receiver")
            txs = check.execute(select(RubleTransaction)).scalars().all()

            assert sc.status == "failed"
            assert sc.executed_at is None
            assert sc.settled_paid_amount == Decimal("0.00")
            assert sc.settled_refund_amount == Decimal("80.00")
            assert sc.error_message == "Внутренний сбой обработчика (ValueError)"
            assert "db_flush_internal_secret" not in sc.error_message
            assert creator.balance == Decimal("180.00")
            assert creator.frozen_balance == Decimal("0.00")
            assert receiver.balance == Decimal("10.00")
            assert txs == []

        assert all("db_flush_internal_secret" not in msg for _, msg in logged_errors)
    finally:
        engine.dispose()


def test_process_smart_contracts_refund_requires_valid_full_reserve(monkeypatch: pytest.MonkeyPatch) -> None:
    """Сохраняет остатки и возможность повторного расчёта при неполном или неверном резерве."""
    logged_errors: list[tuple[str, str]] = []
    monkeypatch.setattr(digital_eod, "log_error", lambda src, msg: logged_errors.append((src, msg)))

    async def _run() -> None:
        # 1. creator is None -> статус не меняется на failed
        c_missing = DummyContract(
            id="sc-missing-creator",
            creator_wallet_id="w-missing",
            receiver_wallet_id="w-r",
            amount=Decimal("50.00"),
            contract_code="",
        )
        s_missing = AsyncMock()
        res_missing = MagicMock()
        res_missing.scalars.return_value.all.return_value = [c_missing]
        s_missing.execute = AsyncMock(return_value=res_missing)
        s_missing.begin_nested = MagicMock(side_effect=[RuntimeError("sensitive_dsn_secret"), MagicMock()])
        s_missing.get = AsyncMock(return_value=None)
        s_missing.commit = AsyncMock()
        await process_smart_contracts(s_missing)
        assert c_missing.status == "active"

        # 2. frozen_balance < 0 -> баланс не меняется, статус остаётся active
        w_corrupt = DummyWallet(id="w-corrupt", balance=Decimal("100.00"), frozen_balance=Decimal("-5.00"))
        c_corrupt = DummyContract(
            id="sc-corrupt",
            creator_wallet_id="w-corrupt",
            receiver_wallet_id="w-r",
            amount=Decimal("50.00"),
            contract_code="",
        )
        s_corrupt = AsyncMock()
        res_corrupt = MagicMock()
        res_corrupt.scalars.return_value.all.return_value = [c_corrupt]
        s_corrupt.execute = AsyncMock(return_value=res_corrupt)
        s_corrupt.begin_nested = MagicMock(side_effect=[RuntimeError("sensitive_dsn_secret"), MagicMock()])
        s_corrupt.get = AsyncMock(return_value=w_corrupt)
        s_corrupt.commit = AsyncMock()
        await process_smart_contracts(s_corrupt)
        assert c_corrupt.status == "active"
        assert w_corrupt.balance == Decimal("100.00")
        assert w_corrupt.frozen_balance == Decimal("-5.00")

        # 3. session.get падает -> статус остаётся active, секрет не утекает в log_error
        c_get_err = DummyContract(
            id="sc-get-err",
            creator_wallet_id="w-err",
            receiver_wallet_id="w-r",
            amount=Decimal("50.00"),
            contract_code="",
        )
        s_get_err = AsyncMock()
        res_get_err = MagicMock()
        res_get_err.scalars.return_value.all.return_value = [c_get_err]
        s_get_err.execute = AsyncMock(return_value=res_get_err)
        s_get_err.begin_nested = MagicMock(side_effect=[RuntimeError("outer_secret"), MagicMock()])
        s_get_err.get = AsyncMock(side_effect=RuntimeError("inner_refund_secret"))
        s_get_err.commit = AsyncMock()
        await process_smart_contracts(s_get_err)
        assert c_get_err.status == "active"

        # Сохраняет доступный и замороженный остатки при недостаточном резерве.
        wallet_short = DummyWallet(id="w-short", balance=Decimal("100.00"), frozen_balance=Decimal("30.00"))
        contract_short = DummyContract(
            id="sc-short",
            creator_wallet_id="w-short",
            receiver_wallet_id="w-r",
            amount=Decimal("90.00"),
            contract_code="",
        )
        session_short = AsyncMock()
        results_short = MagicMock()
        results_short.scalars.return_value.all.return_value = [contract_short]
        session_short.execute = AsyncMock(return_value=results_short)
        session_short.begin_nested = MagicMock(side_effect=[RuntimeError("outer_secret"), MagicMock()])
        session_short.get = AsyncMock(return_value=wallet_short)
        await process_smart_contracts(session_short)
        assert contract_short.status == "active"
        assert contract_short.executed_at is None
        assert not hasattr(contract_short, "settled_paid_amount")
        assert not hasattr(contract_short, "settled_refund_amount")
        assert wallet_short.frozen_balance == Decimal("30.00")
        assert wallet_short.balance == Decimal("100.00")
        session_short.flush.assert_not_awaited()

    asyncio.run(_run())
    assert all("sensitive_dsn_secret" not in msg for _, msg in logged_errors)
    assert all("outer_secret" not in msg for _, msg in logged_errors)
    assert all("inner_refund_secret" not in msg for _, msg in logged_errors)


def test_process_smart_contracts_refunds_multiple_failures_same_creator_autoflush_false(monkeypatch) -> None:
    """Суммирует возвраты при сбое нескольких контрактов одного создателя с autoflush=False."""
    engine = _sqlite_engine()
    try:
        RubleBase.metadata.create_all(engine)
        code = """def execute(ctx):
    if ctx.condition_status == 'fulfilled':
        ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.amount)
        ctx.complete()
"""
        with Session(engine) as seed:
            seed.add_all(
                [
                    Wallet(
                        id="w-multi-creator",
                        client_id="c-multi-1",
                        wallet_number="5000000000000405",
                        balance=Decimal("100.00"),
                        frozen_balance=Decimal("100.00"),
                        status="active",
                    ),
                    Wallet(
                        id="w-multi-receiver",
                        client_id="c-multi-2",
                        wallet_number="5000000000000406",
                        balance=Decimal("20.00"),
                        frozen_balance=Decimal("0.00"),
                        status="active",
                    ),
                    SmartContract(
                        id="sc-multi-fail-1",
                        creator_wallet_id="w-multi-creator",
                        receiver_wallet_id="w-multi-receiver",
                        amount=Decimal("50.00"),
                        condition_type="oracle_condition",
                        contract_code=code,
                        condition_status="fulfilled",
                        status="active",
                    ),
                    SmartContract(
                        id="sc-multi-fail-2",
                        creator_wallet_id="w-multi-creator",
                        receiver_wallet_id="w-multi-receiver",
                        amount=Decimal("30.00"),
                        condition_type="oracle_condition",
                        contract_code=code,
                        condition_status="fulfilled",
                        status="active",
                    ),
                    SmartContract(
                        id="sc-multi-fail-3",
                        creator_wallet_id="w-multi-creator",
                        receiver_wallet_id="w-multi-receiver",
                        amount=Decimal("20.00"),
                        condition_type="oracle_condition",
                        contract_code=code,
                        condition_status="fulfilled",
                        status="active",
                    ),
                ]
            )
            seed.commit()

        class _OkSigner:
            def sign_transaction(self, **_kwargs) -> str:
                return "valid-sig"

        logged_errors: list[tuple[str, str]] = []
        monkeypatch.setattr(digital_eod, "get_digital_platform_signer", lambda: _OkSigner())
        monkeypatch.setattr(digital_eod, "log_error", lambda src, msg: logged_errors.append((src, msg)))

        async def _run() -> None:
            session = _SqliteAsyncSession(engine, autoflush=False)
            nested_calls = 0
            orig_begin_nested = session.begin_nested

            @asynccontextmanager
            async def _failing_first_nested():
                """Имитирует отказ открытия точки сохранения для первого исполнения."""
                nonlocal nested_calls
                nested_calls += 1
                if nested_calls == 1:
                    raise RuntimeError("savepoint_open_failure")
                async with orig_begin_nested():
                    yield

            session.begin_nested = _failing_first_nested  # type: ignore[method-assign]

            @event.listens_for(session.session, "before_flush")
            def _fail_nested_savepoints(sess, _flush_context, _instances) -> None:
                """Прерывает только запись результатов исполнения, оставляя возврат доступным."""
                if any(isinstance(row, RubleTransaction) for row in sess.new):
                    raise RuntimeError("nested_savepoint_failure")

            try:
                await process_smart_contracts(session)
            finally:
                session.close()

        asyncio.run(_run())

        with Session(engine) as check:
            sc1 = check.get(SmartContract, "sc-multi-fail-1")
            sc2 = check.get(SmartContract, "sc-multi-fail-2")
            sc3 = check.get(SmartContract, "sc-multi-fail-3")
            creator = check.get(Wallet, "w-multi-creator")
            receiver = check.get(Wallet, "w-multi-receiver")
            txs = check.execute(select(RubleTransaction)).scalars().all()

            assert sc1.status == "failed"
            assert sc2.status == "failed"
            assert sc3.status == "failed"
            assert sc1.settled_paid_amount == Decimal("0.00")
            assert sc2.settled_paid_amount == Decimal("0.00")
            assert sc3.settled_paid_amount == Decimal("0.00")
            assert sc1.settled_refund_amount == Decimal("50.00")
            assert sc2.settled_refund_amount == Decimal("30.00")
            assert sc3.settled_refund_amount == Decimal("20.00")
            assert creator.balance == Decimal("200.00")
            assert creator.frozen_balance == Decimal("0.00")
            assert receiver.balance == Decimal("20.00")
            assert txs == []

        assert len(logged_errors) == 3
    finally:
        engine.dispose()


def test_digital_eod_handles_refresh_and_final_commit_sqlalchemy_errors_without_cancelling(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Оставляет контракты активными при SQLAlchemyError в session.refresh и session.commit."""
    from sqlalchemy.exc import OperationalError

    logged_errors: list[tuple[str, str]] = []
    monkeypatch.setattr(digital_eod, "log_error", lambda src, msg: logged_errors.append((src, msg)))

    class _FakeInsp:
        persistent = True
        expired = True

    monkeypatch.setattr(digital_eod, "sa_inspect", lambda _obj, raiseerr=False: _FakeInsp())

    c1 = DummyContract(
        id="sc-refresh-err",
        creator_wallet_id="w1",
        receiver_wallet_id="w2",
        amount=Decimal("10.00"),
        contract_code="def execute(ctx):\n    return False",
    )

    class _RefreshAndCommitFailSession:
        def __init__(self) -> None:
            self.rolled_back = False

        async def execute(self, _stmt):
            res = MagicMock()
            res.scalars.return_value.all.return_value = [c1]
            return res

        async def refresh(self, _obj) -> None:
            raise OperationalError("SELECT 1", {}, Exception("db connection reset"))

        async def commit(self) -> None:
            raise OperationalError("COMMIT", {}, Exception("commit connection lost"))

        async def rollback(self) -> None:
            self.rolled_back = True

    async def _run() -> _RefreshAndCommitFailSession:
        sess = _RefreshAndCommitFailSession()
        await process_smart_contracts(sess)  # type: ignore[arg-type]
        return sess

    sess = asyncio.run(_run())
    assert sess.rolled_back is True
    assert c1.status == "active"
    assert len(logged_errors) == 2
