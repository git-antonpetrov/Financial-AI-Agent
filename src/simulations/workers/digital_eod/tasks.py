"""Выполняет фоновый расчёт активных смарт-контрактов цифрового рубля."""

import json
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal, InvalidOperation
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from sqlalchemy import inspect as sa_inspect
from sqlalchemy.exc import (
    DBAPIError,
    DisconnectionError,
    InterfaceError,
    OperationalError,
    SQLAlchemyError,
)
from sqlalchemy.exc import (
    TimeoutError as SQLAlchemyTimeoutError,
)
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from src.simulations.core.crypto import get_digital_platform_signer
from src.simulations.core.utils.console_logger import log_error, log_info
from src.simulations.db.digital_ruble.db.client import get_async_session_maker
from src.simulations.db.digital_ruble.db.models import (
    RubleTransaction,
    SmartContract,
    SmartContractEvent,
    Wallet,
)
from src.simulations.smart_contracts.dsl.context import ContractContext
from src.simulations.smart_contracts.oracle_policy import contract_oracle_sources
from src.simulations.smart_contracts.sandbox.executor import SmartContractSandbox
from src.simulations.workers.advisory_lock import acquire_advisory_lock, release_advisory_lock

AsyncSessionLocal = get_async_session_maker()


def get_moscow_now() -> datetime:
    """Возвращает текущее время по московскому поясу (UTC+3) без tzinfo."""
    return datetime.now(timezone(timedelta(hours=3))).replace(tzinfo=None)


def _normalize_utc(value: datetime | str | None, tz_name: str | None = None) -> datetime | None:
    """Приводит дату и время к UTC, считая naive-значение временем UTC или указанного пояса."""
    if value is None:
        return None
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        dt_val = datetime.fromisoformat(text.replace("Z", "+00:00"))
    else:
        dt_val = value
    if dt_val.tzinfo is None:
        if tz_name:
            try:
                return dt_val.replace(tzinfo=ZoneInfo(tz_name)).astimezone(UTC)
            except (ZoneInfoNotFoundError, ValueError):
                pass
        return dt_val.replace(tzinfo=UTC)
    return dt_val.astimezone(UTC)


def _safe_decimal(value: object) -> Decimal | None:
    """Преобразует значение в конечный Decimal или возвращает None при некорректных данных."""
    if value is None or isinstance(value, bool):
        return None
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value))
    except (InvalidOperation, ValueError, TypeError):
        return None
    return dec if dec.is_finite() else None


def _parse_contract_spec(contract: Any) -> dict[str, Any]:
    """Извлекает словарь спецификации, сохраняя ошибку повреждённого формата."""
    raw_spec = getattr(contract, "contract_spec", None)
    if raw_spec is None:
        return {}
    if isinstance(raw_spec, dict):
        return raw_spec
    if isinstance(raw_spec, str):
        parsed = json.loads(raw_spec)
        if isinstance(parsed, dict):
            return parsed
    raise ValueError("Спецификация смарт-контракта должна быть словарём")


def _close_with_refund(
    contract: SmartContract,
    creator: Wallet,
    amount: Decimal,
    status: str,
    error: str | None = None,
) -> str:
    """Возвращает полный резерв и фиксирует расчёт в той же транзакции."""
    creator.frozen_balance = Decimal(str(creator.frozen_balance)) - amount
    creator.balance = Decimal(str(creator.balance)) + amount
    contract.status = status
    contract.error_message = error
    contract.settled_paid_amount = Decimal("0.00")
    contract.settled_refund_amount = amount
    return status


async def _resolve_contract_events(
    session: AsyncSession,
    contract: Any,
    events: Sequence[Any] | None,
) -> list[Any]:
    """Возвращает события контракта из аргумента либо из БД только для ORM SmartContract."""
    if events is not None:
        return list(events)
    if not isinstance(contract, SmartContract):
        return []
    insp = sa_inspect(contract, raiseerr=False)
    unloaded = getattr(insp, "unloaded", set()) if insp is not None else set()
    if insp is not None and "events" not in unloaded:
        return list(contract.events or [])
    result = await session.execute(
        select(SmartContractEvent)
        .where(SmartContractEvent.contract_id == contract.id)
        .order_by(SmartContractEvent.occurred_at)
    )
    if result is None:
        return []
    return [ev for ev in result.scalars().all() if isinstance(ev, SmartContractEvent)]


async def process_single_contract(
    session: AsyncSession,
    contract: SmartContract,
    now: datetime | None = None,
    events: Sequence[Any] | None = None,
) -> str:
    """Обрабатывает один смарт-контракт в изолированном savepoint.

    Аргументы:
        session: Активная асинхронная сессия БД.
        contract: Смарт-контракт или его тестовый дубликат.
        now: Расчётное время проверки (по умолчанию текущее UTC).
        events: Явный список событий для детерминированного расчёта в тестах.

    Возвращает:
        Статус обработки: ``executed``, ``failed``, ``expired``, ``pending`` или ``skipped``.
    """
    if getattr(contract, "status", None) != "active":
        return "skipped"

    current_dt = _normalize_utc(now) or datetime.now(UTC)
    contract_amount = Decimal(str(contract.amount))

    # Блокирует строки кошельков участников в строго детерминированном (отсортированном) порядке для исключения deadlock
    first_id, second_id = sorted([contract.creator_wallet_id, contract.receiver_wallet_id])
    first_res = await session.execute(select(Wallet).where(Wallet.id == first_id).with_for_update())
    w1 = first_res.scalars().first()

    if first_id != second_id:
        second_res = await session.execute(select(Wallet).where(Wallet.id == second_id).with_for_update())
        w2 = second_res.scalars().first()
    else:
        w2 = w1

    creator = w1 if contract.creator_wallet_id == first_id else w2
    receiver = w2 if contract.receiver_wallet_id == second_id else w1

    if not creator or not receiver:
        contract.error_message = "Кошелек создателя или получателя не найден в базе данных"
        return "pending"

    creator_frozen = Decimal(str(creator.frozen_balance))
    if (
        not contract_amount.is_finite()
        or contract_amount <= 0
        or not creator_frozen.is_finite()
        or creator_frozen < contract_amount
    ):
        contract.error_message = "Полный резерв контракта не подтверждён"
        return "pending"

    try:
        spec = _parse_contract_spec(contract)
        oracle_sources = contract_oracle_sources(spec)
    except ValueError:
        return _close_with_refund(contract, creator, contract_amount, "failed", "Недопустимые условия контракта")
    tz_name = getattr(contract, "timezone", None) or (
        spec.get("timezone") if isinstance(spec.get("timezone"), str) else None
    )
    # Поля ORM уже содержат UTC. Пояс спецификации нужен только для её исходного текста.
    scheduled_at = _normalize_utc(getattr(contract, "scheduled_at", None)) or _normalize_utc(
        spec.get("scheduled_at"), tz_name
    )
    expires_at = _normalize_utc(getattr(contract, "expires_at", None)) or _normalize_utc(
        spec.get("expires_at"), tz_name
    )
    raw_required = spec.get("required_events")
    required_events = (
        tuple(str(ev).strip() for ev in raw_required if str(ev).strip())
        if isinstance(raw_required, (list, tuple))
        else ()
    )
    allow_cancel = getattr(contract, "allow_cancel", True)
    if allow_cancel is None:
        allow_cancel = True

    loaded_events = await _resolve_contract_events(session, contract, events)
    events_map: dict[str, dict[str, Any]] = {}
    trusted_statuses: dict[str, str] = {}
    for ev in loaded_events:
        if isinstance(ev, dict):
            ev_type = str(ev.get("event_type") or "").strip()
            ev_status = str(ev.get("status") or "pending").strip().lower()
            ev_oracle = ev.get("oracle_name")
            ev_at = ev.get("occurred_at")
        else:
            ev_type = str(getattr(ev, "event_type", "") or "").strip()
            ev_status = str(getattr(ev, "status", "pending") or "pending").strip().lower()
            ev_oracle = getattr(ev, "oracle_name", None)
            ev_at = getattr(ev, "occurred_at", None)
        if ev_type not in oracle_sources or ev_oracle not in oracle_sources[ev_type]:
            continue
        occurred_at = _normalize_utc(ev_at)
        if occurred_at is None or occurred_at > current_dt or (expires_at is not None and occurred_at >= expires_at):
            continue
        effective_ev_status = ev_status if ev_status in ("fulfilled", "failed") else "pending"
        events_map[ev_type] = {
            "status": effective_ev_status,
            "oracle_name": ev_oracle,
        }
        trusted_statuses[ev_type] = effective_ev_status

    raw_cond = str(getattr(contract, "condition_status", "pending") or "pending")
    if oracle_sources:
        if any(state == "failed" for state in trusted_statuses.values()):
            effective_condition_status = "failed"
        elif required_events and all(trusted_statuses.get(event) == "fulfilled" for event in required_events):
            effective_condition_status = "fulfilled"
        else:
            effective_condition_status = "pending"
    else:
        effective_condition_status = raw_cond

    confirmed_events = bool(required_events and effective_condition_status == "fulfilled")
    past_deadline = expires_at is not None and current_dt >= expires_at
    if effective_condition_status == "failed" or (past_deadline and not confirmed_events):
        return _close_with_refund(contract, creator, contract_amount, "expired")
    if scheduled_at is not None and current_dt < scheduled_at:
        return "pending"
    if required_events and not confirmed_events:
        return "pending"
    if spec and scheduled_at is None and not required_events and effective_condition_status != "fulfilled":
        return "pending"

    # Подготавливает контекст песочницы
    ctx = ContractContext(
        contract_id=contract.id,
        creator_id=contract.creator_wallet_id,
        receiver_id=contract.receiver_wallet_id,
        amount=contract_amount,
        condition_status=effective_condition_status,
        current_datetime=current_dt,
        scheduled_at=scheduled_at,
        expires_at=expires_at,
        events=events_map,
        required_events=required_events,
        allow_cancel=bool(allow_cancel),
    )

    # Исполняет код контракта в защищенной песочнице
    success, is_completed, transfers, error_msg = SmartContractSandbox.execute_contract(
        code=contract.contract_code or "",
        ctx=ctx,
    )

    if not success:
        # Контракт завершился ошибкой (синтаксис, запрещенный вызов, таймаут)
        return _close_with_refund(contract, creator, contract_amount, "failed", error_msg)

    if ctx._is_expired:
        return _close_with_refund(contract, creator, contract_amount, "expired")

    if is_completed:
        creator_bal = Decimal(str(creator.balance))
        receiver_bal = Decimal(str(receiver.balance))

        # Строгая проверка финансового инварианта: общий объем переводов не должен превышать залог контракта
        requested_total = sum((Decimal(str(tx.get("amount", "0"))) for tx in transfers), Decimal("0.00"))
        if requested_total > contract_amount:
            reason = (
                f"Превышен лимит средств смарт-контракта: запрошено {requested_total:.2f}, "
                f"доступно {contract_amount:.2f}"
            )
            return _close_with_refund(contract, creator, contract_amount, "failed", reason)
        if spec.get("on_execute") == "transfer_to_receiver" and (
            requested_total != contract_amount or any(str(tx["to"]) != str(receiver.id) for tx in transfers)
        ):
            return _close_with_refund(
                contract, creator, contract_amount, "failed", "Перевод полной суммы получателю не подтверждён"
            )

        transferred_total = Decimal("0.00")
        paid_to_receiver = Decimal("0.00")

        # Применяет переводы, списав средства из замороженного залога создателя
        for tx in transfers:
            amount_to_send = Decimal(str(tx["amount"]))
            to_wallet_id = tx["to"]

            if str(to_wallet_id) == str(receiver.id):
                receiver_bal += amount_to_send
                paid_to_receiver += amount_to_send
                to_wallet = receiver
            elif str(to_wallet_id) == str(creator.id):
                creator_bal += amount_to_send
                to_wallet = creator
            else:
                continue

            transferred_total += amount_to_send

            # Записывает операцию в историю транзакций с реальной криптографической подписью платформы
            sig_ts = int(datetime.now(UTC).timestamp())
            signature = get_digital_platform_signer().sign_transaction(
                sender_id=creator.id,
                receiver_id=to_wallet.id,
                amount=amount_to_send,
                contract_id=contract.id,
                timestamp=sig_ts,
            )
            new_tx = RubleTransaction(
                id=str(uuid.uuid4()),
                sender_wallet_id=creator.id,
                receiver_wallet_id=to_wallet.id,
                amount=amount_to_send,
                status="completed",
                smart_contract_id=contract.id,
                signature=signature,
                timestamp=get_moscow_now(),
            )
            session.add(new_tx)

        # Если контракт израсходовал не всю сумму залога, возвращает остаток на баланс создателя
        unspent_amount = contract_amount - transferred_total
        if unspent_amount > Decimal("0.00"):
            creator_bal += unspent_amount

        creator.balance = creator_bal
        creator.frozen_balance = creator_frozen - contract_amount
        receiver.balance = receiver_bal

        contract.status = "executed"
        contract.executed_at = get_moscow_now()
        contract.error_message = None
        contract.settled_paid_amount = paid_to_receiver
        contract.settled_refund_amount = contract_amount - paid_to_receiver
        return "executed"

    if past_deadline:
        return _close_with_refund(contract, creator, contract_amount, "expired")

    # Условие или расписание еще не наступили: контракт остается активным до следующего прогона
    return "pending"


def _is_transient_infrastructure_error(error: BaseException) -> bool:
    """Определяет временный сбой БД или транспорта, при котором контракт остаётся активным."""
    visited: set[int] = set()
    stack: list[BaseException | None] = [error]
    while stack:
        current = stack.pop()
        if current is None or id(current) in visited:
            continue
        visited.add(id(current))
        if isinstance(
            current,
            (
                OperationalError,
                InterfaceError,
                DisconnectionError,
                SQLAlchemyTimeoutError,
                TimeoutError,
                ConnectionError,
                OSError,
            ),
        ):
            return True
        if isinstance(current, DBAPIError) and getattr(current, "connection_invalidated", False):
            return True
        stack.append(current.__cause__)
        stack.append(current.__context__)
    return False


async def process_smart_contracts(session: AsyncSession, now: datetime | None = None) -> None:
    """Изолирует исполнение и аварийный возврат каждого контракта отдельными точками сохранения."""
    log_info("Ruble EOD", "Поиск активных смарт-контрактов для исполнения...")

    result = await session.execute(
        select(SmartContract)
        .where(SmartContract.status == "active")
        .order_by(SmartContract.id)
        .with_for_update(skip_locked=True)
    )
    contracts = result.scalars().all()

    processed = 0
    executed = 0
    expired = 0
    failed = 0
    pending = 0
    skipped = 0

    for contract in contracts:
        processed += 1
        contract_id = getattr(contract, "id", None)
        try:
            insp = sa_inspect(contract, raiseerr=False)
            if insp is not None and insp.persistent and insp.expired and hasattr(session, "refresh"):
                await session.refresh(contract)
        except Exception as refresh_err:
            if _is_transient_infrastructure_error(refresh_err) or isinstance(refresh_err, SQLAlchemyError):
                log_error(
                    "Ruble EOD",
                    f"Временный сбой обновления контракта {contract_id} ({type(refresh_err).__name__}); "
                    "контракт остаётся активным для повторной обработки",
                )
                continue
            raise
        contract_id = contract.id
        creator_wallet_id = contract.creator_wallet_id
        contract_amount = _safe_decimal(contract.amount)
        try:
            async with session.begin_nested():
                status = await process_single_contract(session, contract, now=now)
            if status == "executed":
                executed += 1
            elif status == "expired":
                expired += 1
            elif status == "failed":
                failed += 1
            elif status == "pending":
                pending += 1
            elif status == "skipped":
                skipped += 1
        except Exception as error:
            error_type = type(error).__name__
            if _is_transient_infrastructure_error(error):
                log_error(
                    "Ruble EOD",
                    f"Временный сбой инфраструктуры при обработке контракта {contract_id} ({error_type}); "
                    "контракт остаётся активным для повторной обработки",
                )
                try:
                    t_insp = sa_inspect(contract, raiseerr=False)
                    if (
                        t_insp is not None
                        and t_insp.persistent
                        and t_insp.expired
                        and hasattr(session, "refresh")
                    ):
                        await session.refresh(contract)
                except Exception as refresh_err:
                    log_error(
                        "Ruble EOD",
                        f"Не удалось обновить состояние контракта {contract_id} после сбоя "
                        f"({type(refresh_err).__name__})",
                    )
                continue
            log_error(
                "Ruble EOD",
                f"Внутренний сбой при обработке контракта {contract_id} ({error_type})",
            )
            try:
                async with session.begin_nested():
                    err_insp = sa_inspect(contract, raiseerr=False)
                    if (
                        err_insp is not None
                        and err_insp.persistent
                        and err_insp.expired
                        and hasattr(session, "refresh")
                    ):
                        await session.refresh(contract)
                        contract_amount = _safe_decimal(contract.amount)
                    creator = await session.get(
                        Wallet,
                        creator_wallet_id,
                        with_for_update=True,
                        populate_existing=True,
                    )
                    if creator is None:
                        log_error(
                            "Ruble EOD",
                            f"Не найден кошелек создателя для возврата по контракту {contract_id}",
                        )
                        continue

                    c_frozen = _safe_decimal(creator.frozen_balance)
                    c_bal = _safe_decimal(creator.balance)
                    if (
                        contract_amount is None
                        or contract_amount <= Decimal("0.00")
                        or c_frozen is None
                        or c_frozen < Decimal("0.00")
                        or c_bal is None
                        or c_bal < Decimal("0.00")
                    ):
                        log_error(
                            "Ruble EOD",
                            f"Некорректные суммы для аварийного возврата по контракту {contract_id}",
                        )
                        continue

                    if c_frozen < contract_amount:
                        log_error(
                            "Ruble EOD",
                            f"Недостаточно резерва для аварийного возврата по контракту {contract_id}",
                        )
                        continue

                    _close_with_refund(
                        contract, creator, contract_amount, "failed", f"Внутренний сбой обработчика ({error_type})"
                    )
                    contract.executed_at = None
                    await session.flush()
            except Exception as refund_err:
                log_error(
                    "Ruble EOD",
                    f"Не удалось разблокировать средства контракта {contract_id} ({type(refund_err).__name__})",
                )
                continue
            failed += 1

    try:
        await session.commit()
    except Exception as commit_err:
        if not (_is_transient_infrastructure_error(commit_err) or isinstance(commit_err, SQLAlchemyError)):
            raise
        log_error(
            "Ruble EOD",
            f"Ошибка фиксации транзакции EOD цифрового рубля ({type(commit_err).__name__}); "
            "активные контракты сохранены до следующего цикла",
        )
        if hasattr(session, "rollback"):
            try:
                await session.rollback()
            except Exception as rollback_err:
                log_error(
                    "Ruble EOD",
                    f"Ошибка отката сессии после сбоя фиксации ({type(rollback_err).__name__})",
                )
        return
    log_info(
        "Ruble EOD",
        f"Обработано контрактов: {processed}. Исполнено: {executed}. Истекло: {expired}. "
        f"В ожидании: {pending}. Пропущено: {skipped}. Ошибок: {failed}.",
    )


async def run_ruble_eod() -> None:
    """Запускает цикл закрытия дня цифрового рубля под распределённой блокировкой PostgreSQL."""
    async with AsyncSessionLocal() as session:
        lock_conn, locked = await acquire_advisory_lock(session, 84920483)
        if not locked:
            log_info("Ruble EOD", "Параллельный процесс Ruble EOD уже выполняется. Пропуск итерации.")
            return

        try:
            log_info("Ruble EOD", "=== НАЧАЛО EOD ЦИФРОВОГО РУБЛЯ ===")
            await process_smart_contracts(session)
            log_info("Ruble EOD", "=== EOD ЦИФРОВОГО РУБЛЯ ЗАВЕРШЕН ===")
        finally:
            await release_advisory_lock(lock_conn, session, 84920483)
