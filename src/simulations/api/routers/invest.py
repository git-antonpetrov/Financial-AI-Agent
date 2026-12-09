"""Обслуживает чтение портфеля и операции учебного инвестиционного контура."""

import asyncio
import json
import random
import uuid
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from typing import Any, TypeVar
from weakref import WeakValueDictionary

from dateutil.relativedelta import relativedelta
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy.exc import IntegrityError
from sqlalchemy.future import select

from src.simulations.api.core.auth import verify_invest_token
from src.simulations.api.schemas.responses import (
    AccountResponse,
    AnalyticsBrokerAccountResponse,
    AnalyticsDepositResponse,
    AnalyticsPortfolioResponse,
    AnalyticsSavingsAccountResponse,
    BrokerAccountResponse,
    DepositResponse,
    InvestmentStrategyResponse,
    PortfolioResponse,
    SavingsAccountResponse,
)
from src.simulations.core.bank_claims import (
    begin_bank_movement,
    canonical_amount,
    movement_state,
    release_bank_claim,
    remember_bank_movement,
    same_amount,
)
from src.simulations.core.crypto import get_receipt_signer
from src.simulations.core.utils.console_logger import log_error, log_info
from src.simulations.db.bank.db.client import (
    get_async_session_maker as get_bank_session,
)
from src.simulations.db.bank.db.models import Account, BankIdempotencyClaim, Transaction
from src.simulations.db.invest.db.client import (
    get_async_session_maker as get_invest_session,
)
from src.simulations.db.invest.db.models import (
    BrokerAccount,
    Deposit,
    InvestmentCloseAttempt,
    InvestmentOpenIntent,
    InvestmentStrategy,
    SavingsAccount,
    StrategyOperation,
    get_moscow_now,
)

router = APIRouter(dependencies=[Depends(verify_invest_token)])
_KEY_CONFLICT = "Ключ идемпотентности уже использован другой операцией"
_open_locks: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()


def invest_db():
    """Фабрика для получения сессии инвестиционной БД."""
    return get_invest_session()()


def bank_db():
    """Фабрика для получения сессии банковской БД."""
    return get_bank_session()()


def require_idempotency_key(request: Request | None, explicit: str | None) -> str:
    """Возвращает ключ идемпотентности из заголовка или тела запроса.

    Аргументы:
        request: HTTP-запрос. Может отсутствовать в модульном тесте.
        explicit: Значение поля idempotency_key, если заголовка нет.

    Возвращает:
        Непустой ключ идемпотентности.

    Вызывает:
        HTTPException: Ключ не передан.
    """
    header = None
    if request is not None:
        raw_header = request.headers.get("X-Idempotency-Key")
        if isinstance(raw_header, str) and raw_header.strip():
            header = raw_header.strip()
    body = explicit.strip() if isinstance(explicit, str) and explicit.strip() else None
    if header and body and header != body:
        raise HTTPException(400, "Ключ идемпотентности в заголовке и теле запроса различается")
    key = header or body
    if not key:
        raise HTTPException(400, "Требуется заголовок X-Idempotency-Key")
    return key


def signed_response(
    row: object,
    key: str,
    key_attr: str = "idempotency_key",
    payload_attr: str = "response_payload",
) -> dict | None:
    """Возвращает сохранённый подписанный ответ, если ключ совпадает.

    Аргументы:
        row: Строка продукта или транзакции. Пустое значение означает, что повтора нет.
        key: Ключ идемпотентности текущего запроса.
        key_attr: Имя поля ключа.
        payload_attr: Имя поля с JSON ответа.

    Возвращает:
        Словарь с полем signed_receipt либо None, если сохранённого ответа нет.

    Вызывает:
        ValueError: Сохранённый JSON не является подписанным ответом.
    """
    if getattr(row, key_attr, None) != key:
        return None
    raw = getattr(row, payload_attr, None)
    if not isinstance(raw, str) or not raw.strip():
        return None
    parsed = json.loads(raw)
    if not isinstance(parsed, dict) or not isinstance(parsed.get("signed_receipt"), dict):
        raise ValueError("Сохранённый ответ не содержит подписанный чек")
    return parsed


def _receipt_data(stored: dict) -> dict:
    """Возвращает поля операции из сохранённого чека продукта.

    Аргументы:
        stored: Ответ, в котором лежит signed_receipt.

    Возвращает:
        Словарь полей чека либо пустой словарь.
    """
    receipt = stored.get("signed_receipt")
    if not isinstance(receipt, dict):
        return {}
    nested = receipt.get("receipt")
    if isinstance(nested, dict) and isinstance(nested.get("data"), dict):
        return nested["data"]
    data = receipt.get("data")
    return data if isinstance(data, dict) else {}


def _open_receipt_matches(stored: dict, req: "OpenProductRequest", *, require_term: bool) -> bool:
    """Проверяет, что сохранённый ответ открытия описывает тот же запрос.

    Аргументы:
        stored: Сохранённый JSON ответа.
        req: Текущий запрос открытия продукта.
        require_term: Признак вклада с обязательным сроком.

    Возвращает:
        True, если реквизиты запроса совпадают с сохранённой квитанцией.
    """
    data = _receipt_data(stored)
    if str(data.get("client_id", "")) != str(req.client_id):
        return False
    if not same_amount(data.get("amount"), req.initial_amount):
        return False
    if data.get("from_bank_account_id") != req.from_bank_account_id:
        return False
    if require_term and data.get("term_months") != req.term_months:
        return False
    return req.expected_rate is None or same_amount(data.get("rate"), req.expected_rate)


def _close_receipt_matches(stored: dict, req: "CloseProductRequest", owner_client_id: str) -> bool:
    """Проверяет, что сохранённое закрытие вело на тот же счёт.

    Аргументы:
        stored: Сохранённый JSON закрытия.
        req: Реквизиты текущего запроса закрытия.
        owner_client_id: Владелец продукта в базе.

    Возвращает:
        True, если владелец, счёт и ожидаемая сумма совпадают.
    """
    data = _receipt_data(stored)
    matches_amount = req.expected_returned_amount is None or same_amount(
        data.get("returned_amount"), req.expected_returned_amount
    )
    return (
        data.get("to_bank_account_id") == req.to_bank_account_id
        and (req.client_id is None or req.client_id == data.get("client_id", owner_client_id))
        and matches_amount
    )


def apply_receipt_headers(response: Response | None, receipt: dict) -> None:
    """Копирует подпись сохранённого чека в заголовки ответа.

    Аргументы:
        response: HTTP-ответ. В модульном тесте может отсутствовать.
        receipt: Подписанный чек первого выполнения.
    """
    if response is None:
        return
    signature = receipt.get("signature")
    if isinstance(signature, str) and signature:
        response.headers["X-Bank-Signature"] = signature
    receipt_body = receipt.get("receipt")
    if isinstance(receipt_body, dict):
        receipt_id = receipt_body.get("receipt_id")
        if receipt_id:
            response.headers["X-Receipt-ID"] = str(receipt_id)


def _request_nonce(request: Request | None) -> str | None:
    """Возвращает nonce запроса, который подписывается в квитанции."""
    if request is None:
        return None
    return getattr(request.state, "enclave_nonce", None) or request.headers.get("X-Nonce")


async def assert_bank_funds(account_id: str, client_id: str, amount: Decimal, currency_error: str) -> None:
    """Проверяет банковский счёт и не фиксирует списание.

    Аргументы:
        account_id: Идентификатор счёта списания.
        client_id: Клиент, которому должен принадлежать счёт.
        amount: Сумма будущей проводки.
        currency_error: Текст отказа, если валюта счёта не RUB.

    Вызывает:
        HTTPException: Счёт не найден, чужой, неактивен или средств недостаточно.
    """
    async with bank_db() as bdb:
        acc = await bdb.scalar(select(Account).where(Account.id == account_id).with_for_update())
        if not acc:
            raise HTTPException(404, "Банковский счет не найден")
        if acc.client_id and client_id and str(acc.client_id) != str(client_id):
            raise HTTPException(403, "Банковский счет списания не принадлежит указанному клиенту")
        if acc.status and acc.status != "active":
            raise HTTPException(400, f"Банковский счет списания недоступен (статус: {acc.status})")
        if acc.currency and acc.currency != "RUB":
            raise HTTPException(400, currency_error)
        if Decimal(str(acc.balance)) < amount:
            raise HTTPException(400, "Недостаточно средств на банковском счете")


async def debit_bank_once(
    account_id: str,
    amount: Decimal,
    key: str,
    operation_type: str,
    description: str,
    *,
    client_id: str,
    currency_error: str,
) -> None:
    """Списывает сумму один раз для ключа идемпотентности.

    Повторный вызов с тем же ключом не меняет баланс.

    Аргументы:
        account_id: Счёт списания.
        amount: Сумма списания.
        key: Ключ идемпотентности проводки.
        operation_type: Тип банковской операции.
        description: Назначение проводки.
        client_id: Владелец банковского счёта.
        currency_error: Текст отказа при другой валюте.

    Вызывает:
        HTTPException: Счёт исчез или средств уже недостаточно.
    """
    async with bank_db() as bdb:
        should_post = await begin_bank_movement(
            bdb,
            key=key,
            operation_type=operation_type,
            account_id=account_id,
            amount=amount,
            direction="expense",
        )
        if not should_post:
            return
        acc = await bdb.scalar(select(Account).where(Account.id == account_id).with_for_update())
        if not acc:
            raise HTTPException(404, "Банковский счет не найден")
        if acc.client_id and str(acc.client_id) != client_id:
            raise HTTPException(403, "Банковский счет списания не принадлежит указанному клиенту")
        if acc.status and acc.status != "active":
            raise HTTPException(400, "Банковский счет списания недоступен")
        if acc.currency and acc.currency != "RUB":
            raise HTTPException(400, currency_error)
        balance = Decimal(str(acc.balance))
        if balance < amount:
            raise HTTPException(400, "Недостаточно средств на банковском счете")
        acc.balance = balance - amount
        bdb.add(
            Transaction(
                account_id=acc.id,
                category="expense",
                operation_type=operation_type,
                amount=amount,
                description=description,
                idempotency_key=key,
            )
        )
        remember_bank_movement(
            bdb,
            key=key,
            operation_type=operation_type,
            account_id=str(acc.id),
            amount=amount,
            direction="expense",
        )
        await bdb.commit()


class _FundedOpen:
    """Результат списания источника перед появлением активного продукта.

    Атрибуты:
        row_id: Идентификатор уже существующей строки. Пустое значение означает, что строку нужно создать.
        ready_row: Уже оплаченный активный продукт. Пустое значение означает, что актив ещё нужно записать.
    """

    def __init__(self, row_id: str | None, ready_row: object | None) -> None:
        self.row_id = row_id
        self.ready_row = ready_row


def _quiesce_unfunded(row: object) -> None:
    """Переводит продукт в неоплаченное состояние, в котором его нельзя тратить.

    Аргументы:
        row: Вклад, копилка или брокерский счёт.

    Побочные эффекты:
        Ставит статус ``unfunded``, обнуляет баланс и ближайшую выплату, если колонка есть.
    """
    row.status = "unfunded"
    row.balance = Decimal("0.00")
    if "next_payment_amount" in row.__table__.columns:
        row.next_payment_amount = Decimal("0.00")


async def _bank_movement_state(
    key: str,
    operation_type: str,
    account_id: str,
    amount: Decimal,
    direction: str,
    *,
    for_close_recovery: bool = False,
) -> str:
    """Читает состояние банковского движения, не меняя баланс.

    Аргументы:
        key: Ключ идемпотентности.
        operation_type: Тип операции.
        account_id: Счёт движения.
        amount: Сумма.
        direction: ``expense`` или ``income``.
        for_close_recovery: Дожидается банковской транзакции и возвращает её доказанный конфликт.

    Возвращает:
        ``posted``, ``absent`` или ``unknown``. При сверке закрытия также возвращает ``conflict``.

    Вызывает:
        HTTPException: Ключ уже занят другой операцией вне сверки закрытия.
    """
    async with bank_db() as bdb:
        claim_query = select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == key)
        if for_close_recovery:
            await bdb.scalar(select(Account.id).where(Account.id == account_id).with_for_update())
            claim_query = claim_query.with_for_update()
        row = await bdb.scalar(claim_query)
        if for_close_recovery and row is not None and not isinstance(row, BankIdempotencyClaim):
            return "unknown"
        state = movement_state(row, key, operation_type, account_id, amount, direction)
    if state == "conflict" and not for_close_recovery:
        raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")
    return state


async def _product_is_active(model_cls: type, key: str) -> bool:
    """Сообщает, что продукт с этим ключом уже активен.

    Аргументы:
        model_cls: Модель вклада, копилки или брокерского счёта.
        key: Ключ идемпотентности открытия.

    Возвращает:
        True, если строка с этим ключом имеет статус ``active``.
    """
    async with invest_db() as idb:
        row = await idb.scalar(select(model_cls).where(model_cls.idempotency_key == key))
        return getattr(row, "idempotency_key", None) == key and getattr(row, "status", None) == "active"


async def compensate_bank_debit(account_id: str, amount: Decimal, key: str) -> None:
    """Возвращает списание на банковский счёт, если актив после него не стал активным.

    Аргументы:
        account_id: Счёт, с которого списали открытие продукта.
        amount: Сумма списания.
        key: Ключ идемпотентности открытия.

    Вызывает:
        RuntimeError: Счёт не найден.

    Побочные эффекты:
        Увеличивает баланс, удаляет расходную проводку и снимает запись идемпотентности.
    """
    async with bank_db() as bdb:
        acc = await bdb.scalar(select(Account).where(Account.id == account_id).with_for_update())
        if acc is None:
            raise RuntimeError("Компенсация списания за продукт не выполнена: счёт не найден")
        acc.balance = Decimal(str(acc.balance))
        posted = await bdb.scalar(select(Transaction).where(Transaction.idempotency_key == key))
        claim = await bdb.scalar(select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == key))
        has_posted = getattr(posted, "idempotency_key", None) == key
        has_claim = getattr(claim, "key", None) == key
        if not has_posted and not has_claim:
            return
        acc.balance = Decimal(str(acc.balance)) + amount
        if has_posted:
            await bdb.delete(posted)
        await release_bank_claim(bdb, key)
        await bdb.commit()


async def take_source_funds(
    model_cls: type,
    *,
    invest_session,
    locked_intent: bool,
    prechecked_state: str | None,
    key: str,
    client_id: str,
    account_id: str,
    amount: Decimal,
    operation_type: str,
    description: str,
    currency_error: str,
) -> _FundedOpen:
    """Списывает банк и только потом разрешает сделать продукт активным.

    Повтор после списания и до записи продукта не списывает сумму второй раз.
    Активный продукт без списания переводится в статус ``unfunded`` и перестаёт быть доступен для выплаты.

    Аргументы:
        model_cls: Модель вклада, копилки или брокерского счёта.
        invest_session: Сессия, в которой записывается продукт.
        locked_intent: Признак удержания блокировки подписанного намерения.
        prechecked_state: Состояние после банковской проверки старого запроса, если она уже выполнена.
        key: Ключ идемпотентности открытия.
        client_id: Клиент, которому должен принадлежать счёт.
        account_id: Счёт списания.
        amount: Сумма открытия.
        operation_type: Тип банковской операции.
        description: Назначение проводки.
        currency_error: Текст отказа, если валюта счёта не RUB.

    Возвращает:
        Оплаченный активный продукт либо идентификатор строки, которую ещё нужно активировать.

    Вызывает:
        HTTPException: Счёт не прошёл проверку или ключ занят другой операцией.

    Побочные эффекты:
        Списывает банк один раз. Неоплаченный активный продукт перестаёт быть активным.
    """
    state = prechecked_state
    if state is None:
        state = await _bank_movement_state(key, operation_type, account_id, amount, "expense")
        if state != "posted":
            await assert_bank_funds(account_id, client_id, amount, currency_error)
    existing_id = None
    existing = await invest_session.scalar(select(model_cls).where(model_cls.idempotency_key == key))
    if getattr(existing, "idempotency_key", None) != key:
        existing = None
    if existing is not None:
        if str(existing.client_id) != client_id:
            raise HTTPException(409, _KEY_CONFLICT)
        if existing.id is None:
            existing.id = str(uuid.uuid4())
        existing_id = str(existing.id)
        if existing.status not in {"active", "unfunded"}:
            raise HTTPException(409, "Операция по этому ключу больше недоступна")
        if existing.status == "active" and state in {"posted", "unknown"}:
            return _FundedOpen(existing_id, existing)
        if existing.status == "active" and state == "absent":
            _quiesce_unfunded(existing)
            if locked_intent:
                raise HTTPException(409, "Списание для сохранённого продукта не подтверждено")
            await invest_session.commit()
    if state == "posted" and existing is None:
        await assert_bank_funds(account_id, client_id, Decimal("0.00"), currency_error)
    await debit_bank_once(
        account_id, amount, key, operation_type, description, client_id=client_id, currency_error=currency_error
    )
    return _FundedOpen(existing_id, None)


async def _commit_funded_product(session, row: object) -> None:
    """Фиксирует активный продукт. При сбое коммита продукт не остаётся активным.

    Аргументы:
        session: Сессия инвестиций, в которой собран продукт.
        row: Строка вклада, копилки или брокерского счёта.

    Вызывает:
        Exception: Коммит не сохранился. Статус строки при этом уже ``unfunded``.
    """
    try:
        await session.commit()
    except Exception:
        _quiesce_unfunded(row)
        raise


async def _open_failure(
    exc: Exception,
    *,
    active: bool,
    account_id: str,
    amount: Decimal,
    key: str,
    detail: str,
) -> None:
    """Компенсирует списание, если продукт после него не стал активным, и поднимает ошибку открытия.

    Аргументы:
        exc: Ошибка записи продукта.
        active: True, если продукт уже активен и компенсация запрещена.
        account_id: Счёт списания.
        amount: Сумма списания.
        key: Ключ идемпотентности.
        detail: Текст ответа, если ошибка не является HTTPException.

    Вызывает:
        HTTPException: Продукт не открыт. Исходный код ответа сохраняется.
    """
    if not active:
        await compensate_bank_debit(account_id, amount, key)
    if isinstance(exc, HTTPException):
        raise exc
    raise HTTPException(500, detail) from exc


async def generate_unique_invest_account_number(db, model_cls: type, prefix: str, max_attempts: int = 10) -> str:
    """Генерирует уникальный 20-значный номер счета с проверкой коллизий в базе данных."""
    for _ in range(max_attempts):
        candidate = f"{prefix}{random.randint(1000000000000000, 9999999999999999)}"
        exists = await db.scalar(select(model_cls.id).where(model_cls.account_number == candidate))
        if not exists:
            return candidate
    raise HTTPException(
        status_code=500,
        detail=f"Не удалось сгенерировать уникальный номер счета {model_cls.__name__}",
    )


# --- Схемы данных (Pydantic) ---


class OpenProductRequest(BaseModel):
    """Схема запроса для открытия инвестиционного продукта (вклад, копилка, брокерский счет)."""

    client_id: str
    from_bank_account_id: str
    initial_amount: Decimal = Field(
        ...,
        gt=0,
        decimal_places=2,
        allow_inf_nan=False,
        description="Начальная сумма в рублях",
    )
    term_months: int | None = Field(
        None,
        gt=0,
        le=1200,
        description="Срок вклада в месяцах (от 1 до 1200)",
    )
    expected_rate: Decimal | None = Field(None, ge=0, decimal_places=2, allow_inf_nan=False)
    idempotency_key: str | None = None


class StrategyClientRequest(BaseModel):
    """Описывает владельца и прежнее состояние каталожной подписки."""

    client_id: str | None = None
    previous_strategy_id: str | None = None
    idempotency_key: str | None = None


class StrategySubscription(StrategyClientRequest):
    """Добавляет идентификатор новой каталожной стратегии."""

    strategy_id: str | None = None
    expected_strategy_terms: InvestmentStrategyResponse | None = None


class CloseProductRequest(BaseModel):
    """Схема для закрытия продукта."""

    to_bank_account_id: str
    client_id: str | None = None
    expected_returned_amount: Decimal | None = Field(None, ge=0, decimal_places=2, allow_inf_nan=False)
    idempotency_key: str | None = None


# --- Эндпоинты ---


@router.get("/strategies", response_model=list[InvestmentStrategyResponse])
async def get_strategies() -> list[InvestmentStrategyResponse]:
    """Возвращает доступные инвестиционные стратегии."""
    async with invest_db() as db:
        result = await db.execute(select(InvestmentStrategy))
        return [InvestmentStrategyResponse.model_validate(s) for s in result.scalars().all()]


# Базовые параметры тарифной сетки финансовых продуктов
PRODUCT_CONDITIONS = {
    "key_rate": Decimal("15.00"),
    "deposit_rates": {
        "6_months": Decimal("15.00"),
        "12_months": Decimal("15.00"),
    },
    "default_deposit_rate": Decimal("15.00"),
    "savings_account_rate": Decimal("10.00"),
}


def get_product_terms() -> dict:
    """Возвращает актуальные тарифные условия банка по депозитам и накопительным счетам."""
    return {
        "key_rate": PRODUCT_CONDITIONS["key_rate"],
        "deposit_rates": {k: v for k, v in PRODUCT_CONDITIONS["deposit_rates"].items()},
        "supported_deposit_terms": [int(key.removesuffix("_months")) for key in PRODUCT_CONDITIONS["deposit_rates"]],
        "default_deposit_rate": PRODUCT_CONDITIONS["default_deposit_rate"],
        "savings_account_rate": PRODUCT_CONDITIONS["savings_account_rate"],
    }


def calculate_deposit_rate(term_months: int | None) -> Decimal:
    """Рассчитывает процентную ставку по вкладу в зависимости от выбранного срока."""
    if term_months == 6 and "6_months" in PRODUCT_CONDITIONS["deposit_rates"]:
        return PRODUCT_CONDITIONS["deposit_rates"]["6_months"]
    if term_months == 12 and "12_months" in PRODUCT_CONDITIONS["deposit_rates"]:
        return PRODUCT_CONDITIONS["deposit_rates"]["12_months"]
    return PRODUCT_CONDITIONS["default_deposit_rate"]


def calculate_savings_rate() -> Decimal:
    """Возвращает актуальную процентную ставку для накопительного счета."""
    return PRODUCT_CONDITIONS["savings_account_rate"]


@router.get("/products/terms")
async def get_terms() -> dict:
    """Возвращает текущие ставки и сроки продуктов."""
    return get_product_terms()


@router.get("/clients/{client_id}/bank-accounts", response_model=list[AccountResponse])
async def get_funding_accounts(client_id: str) -> list[AccountResponse]:
    """Возвращает счета указанного клиента для проверки источника и получателя средств."""
    async with bank_db() as db:
        accounts = (await db.execute(select(Account).where(Account.client_id == client_id))).scalars().all()
        return [AccountResponse.model_validate(account) for account in accounts]


def _safe_str(value: object) -> str | None:
    """Возвращает непустую очищенную строку или None при нестроковых/пустых данных."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned or None


def _safe_decimal(value: object) -> Decimal | None:
    """Безопасно преобразует денежное значение в конечный Decimal или возвращает None."""
    if value is None or isinstance(value, bool):
        return None
    if not isinstance(value, (Decimal, int, float, str)):
        return None
    try:
        dec = value if isinstance(value, Decimal) else Decimal(str(value).strip())
    except (InvalidOperation, ValueError):
        return None
    return dec if dec.is_finite() else None


def _stored_completed_receipt(raw: str | None, action: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """Разбирает только завершённую квитанцию указанного типа из сохранённого ответа."""
    if not isinstance(raw, str) or not raw.strip():
        return {}, {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        return {}, {}
    receipt = parsed.get("signed_receipt") if isinstance(parsed, dict) and parsed.get("status") != "rejected" else None
    if not isinstance(receipt, dict):
        return {}, {}
    body = receipt.get("receipt", receipt)
    if not isinstance(body, dict) or body.get("status") != "completed" or body.get("action") != action:
        return {}, {}
    data = body.get("data")
    return body, data if isinstance(data, dict) else {}


_PortfolioItem = TypeVar("_PortfolioItem", AnalyticsSavingsAccountResponse,
                         AnalyticsDepositResponse, AnalyticsBrokerAccountResponse)


def _serialize_portfolio_item(
    row: SavingsAccount | Deposit | BrokerAccount,
    model_cls: type[_PortfolioItem],
    base: SavingsAccountResponse | DepositResponse | BrokerAccountResponse,
    client_id: str,
    kind: str,
) -> _PortfolioItem:
    """Формирует элемент портфеля с проверенными по владельцу связующими полями."""
    fields = base.model_dump(exclude={"signed_receipt"})
    if row.client_id != client_id:
        raise HTTPException(403, "Продукт не принадлежит указанному клиенту")

    open_key = _safe_str(row.idempotency_key)
    _, opening = _stored_completed_receipt(row.response_payload, f"invest_{kind}_open")
    if (
        open_key is not None
        and opening.get("client_id") == client_id
        and opening.get("idempotency_key") == open_key
        and opening.get(f"{kind}_id") == row.id
    ):
        fields["idempotency_key"] = open_key
        fields["source_bank_account_id"] = _safe_str(opening.get("from_bank_account_id"))
        fields["initial_amount"] = _safe_decimal(opening.get("amount"))

    if isinstance(row, (SavingsAccount, Deposit)) and row.status == "closed":
        _add_portfolio_payout(fields, row, kind)
    return model_cls.model_validate(fields)


def _add_portfolio_payout(fields: dict[str, Any], row: SavingsAccount | Deposit, kind: str) -> None:
    """Добавляет связь только для завершённой выплаты закрытого продукта."""
    payout_key = _safe_str(row.payout_key)
    bank_account_id = _safe_str(row.payout_account_id)
    amount = _safe_decimal(row.payout_amount)
    close_key = _safe_str(row.close_idempotency_key)
    closing, payout = _stored_completed_receipt(row.close_response_payload, f"invest_{kind}_close")
    if closing and (
        payout.get("client_id") != row.client_id
        or payout.get(f"{kind}_id") != row.id
        or payout.get("idempotency_key") != (close_key or payout_key)
        or payout.get("to_bank_account_id") != bank_account_id
        or not same_amount(payout.get("returned_amount"), amount)
    ):
        return
    if bank_account_id is None or amount is None or (payout_key is None and not closing):
        return
    fields.update(
        close_idempotency_key=close_key if closing else None,
        payout_key=payout_key,
        payout_account_id=bank_account_id,
        returned_amount=amount,
        closed_at=_safe_str(closing.get("timestamp")),
    )


@router.get("/portfolio/{client_id}", response_model=PortfolioResponse)
async def get_portfolio(client_id: str) -> PortfolioResponse:
    """Возвращает копилки, вклады и брокерские счета клиента."""
    async with invest_db() as db:
        savings = (
            (await db.execute(select(SavingsAccount).where(SavingsAccount.client_id == client_id))).scalars().all()
        )
        deposits = (await db.execute(select(Deposit).where(Deposit.client_id == client_id))).scalars().all()
        brokers = (await db.execute(select(BrokerAccount).where(BrokerAccount.client_id == client_id))).scalars().all()

        log_info("InvestAPI", f"Собран портфель для клиента {client_id}")
        return PortfolioResponse(
            savings_accounts=[SavingsAccountResponse.model_validate(s) for s in savings],
            deposits=[DepositResponse.model_validate(d) for d in deposits],
            broker_accounts=[BrokerAccountResponse.model_validate(b) for b in brokers],
        )


@router.get("/clients/{client_id}/analytics-portfolio", response_model=AnalyticsPortfolioResponse)
async def get_analytics_portfolio(client_id: str) -> AnalyticsPortfolioResponse:
    """Читает продукты владельца и реквизиты связи с денежными проводками."""
    async with invest_db() as db:
        savings = (
            (await db.execute(select(SavingsAccount).where(SavingsAccount.client_id == client_id))).scalars().all()
        )
        deposits = (await db.execute(select(Deposit).where(Deposit.client_id == client_id))).scalars().all()
        brokers = (await db.execute(select(BrokerAccount).where(BrokerAccount.client_id == client_id))).scalars().all()
        return AnalyticsPortfolioResponse(
            savings_accounts=[
                _serialize_portfolio_item(
                    s, AnalyticsSavingsAccountResponse, SavingsAccountResponse.model_validate(s), client_id, "savings"
                )
                for s in savings
            ],
            deposits=[
                _serialize_portfolio_item(
                    d, AnalyticsDepositResponse, DepositResponse.model_validate(d), client_id, "deposit"
                )
                for d in deposits
            ],
            broker_accounts=[
                _serialize_portfolio_item(
                    b, AnalyticsBrokerAccountResponse, BrokerAccountResponse.model_validate(b), client_id, "broker"
                )
                for b in brokers
            ],
        )


@dataclass(frozen=True)
class _OpenProduct:
    """Описывает модель, способ оплаты и формат результата открытия."""

    model: type[Deposit] | type[SavingsAccount] | type[BrokerAccount]
    response_model: type[DepositResponse] | type[SavingsAccountResponse] | type[BrokerAccountResponse]
    kind: str
    number_prefix: str
    operation_type: str
    description: str
    failure_detail: str

    @property
    def action(self) -> str:
        """Возвращает имя действия в подписанной квитанции."""
        return f"invest_{self.kind}_open"


_DEPOSIT = _OpenProduct(Deposit, DepositResponse, "deposit", "4230", "transfer_out_invest",
                        "Открытие вклада", "Ошибка создания вклада")
_SAVINGS = _OpenProduct(SavingsAccount, SavingsAccountResponse, "savings", "4081", "transfer_out_savings",
                        "Открытие накопительного счета", "Ошибка создания накопительного счета")
_BROKER = _OpenProduct(BrokerAccount, BrokerAccountResponse, "broker", "3060", "transfer_out_broker",
                       "Пополнение брокерского счета", "Ошибка создания брокерского счета")


def _open_terms(spec: _OpenProduct, req: OpenProductRequest) -> dict:
    """Фиксирует ставку и срок, которые использует последующее открытие."""
    if spec is _BROKER:
        return {}
    rate = calculate_deposit_rate(req.term_months) if spec is _DEPOSIT else calculate_savings_rate()
    terms = {"rate": canonical_amount(rate)}
    if spec is _DEPOSIT:
        terms["term_months"] = req.term_months
    return terms


def _rate_matches_confirmation(req: OpenProductRequest, terms: dict) -> bool:
    """Проверяет ставку из банковского снимка против согласованной ставки."""
    return req.expected_rate is None or same_amount(terms.get("rate"), req.expected_rate)


def _open_parameters(spec: _OpenProduct, req: OpenProductRequest) -> dict:
    """Канонизирует поля, определяющие неизменность намерения."""
    return {
        "action": spec.action,
        "client_id": req.client_id,
        "from_bank_account_id": req.from_bank_account_id,
        "amount": canonical_amount(req.initial_amount),
        "term_months": req.term_months,
        "expected_rate": canonical_amount(req.expected_rate) if req.expected_rate is not None else None,
    }


async def _store_open_intent(spec: _OpenProduct, req: OpenProductRequest, key: str, nonce: str) -> None:
    """Фиксирует подписанное намерение раньше банковской проводки."""
    try:
        async with invest_db() as idb:
            existing = await idb.scalar(
                select(InvestmentOpenIntent).where(InvestmentOpenIntent.idempotency_key == key)
            )
            if existing is not None:
                return
            idb.add(
                InvestmentOpenIntent(
                    idempotency_key=key,
                    request_payload=json.dumps(
                        {"parameters": _open_parameters(spec, req), "terms": _open_terms(spec, req)},
                        ensure_ascii=False,
                    ),
                    request_nonce=nonce,
                )
            )
            await idb.commit()
    except IntegrityError:
        # Победившее намерение и его реквизиты сверяются под блокировкой ниже.
        return


async def _locked_open_intent(idb, key: str) -> InvestmentOpenIntent | None:
    """Блокирует устойчивое намерение до окончания продуктовой транзакции."""
    return await idb.scalar(
        select(InvestmentOpenIntent).where(InvestmentOpenIntent.idempotency_key == key).with_for_update()
    )


async def _open_payment_state(spec: _OpenProduct, req: OpenProductRequest, key: str) -> str:
    """Сверяет доказательство точного уже проведённого списания."""
    return await _bank_movement_state(key, spec.operation_type, req.from_bank_account_id, req.initial_amount, "expense")


def _open_product_values(spec: _OpenProduct, terms: dict, req: OpenProductRequest) -> dict:
    """Рассчитывает даты и начисления по зафиксированным условиям."""
    next_date = get_moscow_now() + relativedelta(months=1)
    if spec is _BROKER:
        return {"next_commission_date": next_date, "monthly_income": Decimal("0.00")}
    rate = Decimal(terms["rate"])
    first_payment = (req.initial_amount * rate / Decimal(1200)).quantize(Decimal("0.01"))
    values = {
        "interest_rate": rate,
        "next_payment_date": next_date,
        "next_payment_amount": first_payment,
    }
    if spec is _DEPOSIT:
        values["term_months"] = terms["term_months"]
    return values


def _signed_open_payload(
    spec: _OpenProduct, req: OpenProductRequest, key: str, terms: dict, result: BaseModel, nonce: str | None
) -> dict:
    """Подписывает клиентские реквизиты, параметры продукта и ключ открытия."""
    receipt = get_receipt_signer().create_and_sign_receipt(
        action=spec.action,
        data={
            "idempotency_key": key,
            "client_id": req.client_id,
            "from_bank_account_id": req.from_bank_account_id,
            "amount": canonical_amount(req.initial_amount),
            f"{spec.kind}_id": result.id,
            "account_number": result.account_number,
            **terms,
        },
        request_nonce=nonce,
    )
    return {"body": result.model_dump(mode="json", exclude={"signed_receipt"}), "signed_receipt": receipt}


def _emit_open_response(spec: _OpenProduct, payload: dict, response: Response | None) -> BaseModel:
    """Возвращает тело первой операции и переносит её подпись в заголовки."""
    receipt = payload["signed_receipt"]
    apply_receipt_headers(response, receipt)
    return spec.response_model.model_validate({**payload["body"], "signed_receipt": receipt})


async def _recover_open_response(
    idb, row, spec: _OpenProduct, req: OpenProductRequest, key: str, nonce: str | None
) -> dict:
    """Достраивает старую квитанцию только для продукта с доказанным списанием."""
    if await _open_payment_state(spec, req, key) != "posted":
        raise HTTPException(409, "Списание для сохранённого продукта не подтверждено")
    if row.client_id != req.client_id or row.status != "active":
        raise HTTPException(409, _KEY_CONFLICT)
    terms = {}
    if spec is not _BROKER:
        if req.expected_rate is not None and row.interest_rate != req.expected_rate:
            raise HTTPException(409, _KEY_CONFLICT)
        terms["rate"] = str(row.interest_rate)
    if spec is _DEPOSIT:
        if row.term_months != req.term_months:
            raise HTTPException(409, _KEY_CONFLICT)
        terms["term_months"] = req.term_months
    result = spec.response_model.model_validate(row)
    payload = _signed_open_payload(spec, req, key, terms, result, nonce)
    row.response_payload = json.dumps(payload, ensure_ascii=False)
    await idb.commit()
    return payload


async def _persist_open_product(
    idb, spec: _OpenProduct, req: OpenProductRequest, key: str, terms: dict, nonce: str | None, row_id: str | None
) -> dict:
    """Создаёт оплаченный продукт и квитанцию в одной транзакции инвестиций."""
    row = None
    if row_id:
        row = await idb.scalar(select(spec.model).where(spec.model.id == row_id).with_for_update())
    values = _open_product_values(spec, terms, req)
    if row is None:
        row = spec.model(
            id=str(uuid.uuid4()),
            client_id=req.client_id,
            account_number=await generate_unique_invest_account_number(idb, spec.model, spec.number_prefix),
            idempotency_key=key,
            opened_at=get_moscow_now(),
        )
        idb.add(row)
    row.status = "active"
    row.balance = req.initial_amount
    for name, value in values.items():
        setattr(row, name, value)
    result = spec.response_model.model_validate(row)
    payload = _signed_open_payload(spec, req, key, terms, result, nonce)
    row.response_payload = json.dumps(payload, ensure_ascii=False)
    await _commit_funded_product(idb, row)
    return payload


async def _has_open_intent(key: str) -> bool:
    """Сообщает, что устойчивое намерение открытия уже записано по ключу."""
    async with invest_db() as idb:
        existing = await idb.scalar(
            select(InvestmentOpenIntent.idempotency_key).where(InvestmentOpenIntent.idempotency_key == key)
        )
        return existing == key


async def _ensure_open_prechecks(
    spec: _OpenProduct, req: OpenProductRequest, key: str, currency_error: str
) -> None:
    """Проверяет конфликт ключа, ставку, статус и средства до записи ``InvestmentOpenIntent``."""
    state = await _open_payment_state(spec, req, key)
    async with invest_db() as idb:
        existing = await idb.scalar(select(spec.model).where(spec.model.idempotency_key == key))
        if getattr(existing, "idempotency_key", None) == key:
            if str(existing.client_id) != req.client_id:
                raise HTTPException(409, _KEY_CONFLICT)
            if existing.status not in {"active", "unfunded"}:
                raise HTTPException(409, "Операция по этому ключу больше недоступна")
            if existing.status == "active" and state == "absent":
                _quiesce_unfunded(existing)
                await idb.commit()
                raise HTTPException(409, "Списание для сохранённого продукта не подтверждено")
    if state != "posted":
        terms = _open_terms(spec, req)
        if not _rate_matches_confirmation(req, terms):
            raise HTTPException(412, "Условия изменились после подтверждения")
        await assert_bank_funds(req.from_bank_account_id, req.client_id, req.initial_amount, currency_error)


async def _open_product(
    spec: _OpenProduct, req: OpenProductRequest, request: Request | None, response: Response | None
) -> BaseModel:
    """Проверяет повтор, списывает средства и сохраняет продукт с квитанцией."""
    key = require_idempotency_key(request, req.idempotency_key)
    nonce = _request_nonce(request)
    durable = nonce is not None and req.idempotency_key is not None
    lock = _open_locks.setdefault(key, asyncio.Lock())
    async with lock:
        currency_error = "Открытие продукта возможно только со счета в валюте RUB"
        prechecked_state = None
        if durable:
            if not await _has_open_intent(key):
                await _ensure_open_prechecks(spec, req, key, currency_error)
            await _store_open_intent(spec, req, key, nonce)
        else:
            prechecked_state = await _open_payment_state(spec, req, key)
            if prechecked_state != "posted":
                await assert_bank_funds(req.from_bank_account_id, req.client_id, req.initial_amount, currency_error)

        funding = None
        try:
            async with invest_db() as idb:
                if durable:
                    intent = await _locked_open_intent(idb, key)
                    if intent is None:
                        raise HTTPException(503, "Не удалось зафиксировать намерение открытия")
                    initial = json.loads(intent.request_payload)
                    if initial["parameters"] != _open_parameters(spec, req):
                        raise HTTPException(409, _KEY_CONFLICT)
                    original_nonce = intent.request_nonce
                else:
                    original_nonce = nonce

                existing = await idb.scalar(select(spec.model).where(spec.model.idempotency_key == key))
                stored = signed_response(existing, key)
                if stored is not None:
                    if not _open_receipt_matches(stored, req, require_term=spec is _DEPOSIT):
                        raise HTTPException(409, _KEY_CONFLICT)
                    return _emit_open_response(spec, stored, response)

                if durable:
                    terms = initial["terms"]
                    state = await _open_payment_state(spec, req, key)
                    if state != "posted":
                        if _open_terms(spec, req) != terms or not _rate_matches_confirmation(req, terms):
                            code = 412 if state == "absent" else 409
                            raise HTTPException(code, "Условия изменились после подтверждения")
                    elif not _rate_matches_confirmation(req, terms):
                        raise HTTPException(409, _KEY_CONFLICT)
                else:
                    terms = _open_terms(spec, req)
                    if not _rate_matches_confirmation(req, terms):
                        raise HTTPException(409, "Ставка изменилась после подтверждения")
                funding = await take_source_funds(
                    spec.model,
                    invest_session=idb,
                    locked_intent=durable,
                    prechecked_state=prechecked_state,
                    key=key,
                    client_id=req.client_id,
                    account_id=req.from_bank_account_id,
                    amount=req.initial_amount,
                    operation_type=spec.operation_type,
                    description=spec.description,
                    currency_error=currency_error,
                )
                if funding.ready_row is not None:
                    payload = await _recover_open_response(idb, funding.ready_row, spec, req, key, original_nonce)
                else:
                    payload = await _persist_open_product(idb, spec, req, key, terms, original_nonce, funding.row_id)
        except Exception as exc:
            if isinstance(exc, HTTPException) and (funding is None or funding.ready_row is not None):
                raise
            log_error("InvestAPI", spec.failure_detail)
            if funding is None or funding.ready_row is not None or durable:
                raise HTTPException(503, "Результат открытия продукта требует сверки") from exc
            await _open_failure(
                exc,
                active=await _product_is_active(spec.model, key),
                account_id=req.from_bank_account_id,
                amount=req.initial_amount,
                key=key,
                detail=spec.failure_detail,
            )
    return _emit_open_response(spec, payload, response)


@router.post("/deposits/open", response_model=DepositResponse)
async def open_deposit(
    req: OpenProductRequest, request: Request = None, response: Response = None
) -> DepositResponse:
    """Открывает вклад с указанным сроком и возвращает подписанную квитанцию."""
    if not req.term_months:
        raise HTTPException(400, "Для вклада необходимо указать срок (term_months)")
    return await _open_product(_DEPOSIT, req, request, response)


@router.post("/savings/open", response_model=SavingsAccountResponse)
async def open_savings(
    req: OpenProductRequest, request: Request = None, response: Response = None
) -> SavingsAccountResponse:
    """Открывает накопительный счёт и возвращает подписанную квитанцию."""
    return await _open_product(_SAVINGS, req, request, response)


@router.post("/broker-accounts/open", response_model=BrokerAccountResponse)
async def open_broker_account(
    req: OpenProductRequest, request: Request = None, response: Response = None
) -> BrokerAccountResponse:
    """Открывает брокерский счёт и возвращает подписанную квитанцию."""
    return await _open_product(_BROKER, req, request, response)


async def _bank_claim_exists(key: str) -> bool:
    """Сообщает, что банковская заявка с этим ключом уже записана.

    Аргументы:
        key: Ключ идемпотентности выплаты.

    Возвращает:
        True, если строка заявки принадлежит этому ключу.
        False, если заявки нет или банк не ответил.
    """
    try:
        async with bank_db() as bdb:
            existing = await bdb.scalar(select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == key))
    except Exception:
        return False
    return getattr(existing, "key", None) == key


async def _income_claim_matches(key: str, account_id: str, amount: Decimal) -> bool:
    """Сообщает, что по ключу уже зачислена та же сумма.

    Аргументы:
        key: Ключ идемпотентности выплаты.
        account_id: Счёт, на который должна быть отправлена выплата.
        amount: Сумма, которую закрытие собиралось вернуть.

    Возвращает:
        True, если заявка доходная и сумма совпадает.
    """
    try:
        async with bank_db() as bdb:
            existing = await bdb.scalar(select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == key))
    except Exception:
        return False
    if getattr(existing, "key", None) != key or getattr(existing, "direction", None) != "income":
        return False
    return (
        getattr(existing, "operation_type", None) == "eod_deposit_return"
        and getattr(existing, "account_id", None) == account_id
        and same_amount(getattr(existing, "amount", None), amount)
    )


async def _eod_deposit_already_paid(deposit_id: str) -> bool:
    """Сообщает, что EOD уже записал выплату этого вклада.

    Аргументы:
        deposit_id: Идентификатор вклада.

    Возвращает:
        True, если в банке есть заявка ``eod-mature`` на этот вклад.
    """
    from src.simulations.db.bank.db.models import BankIdempotencyClaim

    eod_key = f"eod-mature:{deposit_id}"
    async with bank_db() as bdb:
        existing = await bdb.scalar(select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == eod_key))
    return getattr(existing, "key", None) == eod_key


async def _clear_payout_intent(model_cls: type, row_id: str, key: str) -> None:
    """Снимает намерение выплаты, если деньги ещё не ушли.

    Аргументы:
        model_cls: Модель вклада или копилки.
        row_id: Идентификатор строки.
        key: Ключ, которым отмечено намерение.

    Побочные эффекты:
        Очищает payout_key, если продукт ещё не закрыт.
    """
    async with invest_db() as idb:
        row = await idb.scalar(select(model_cls).where(model_cls.id == row_id))
        if await _bank_claim_exists(key):
            return
        if getattr(row, "payout_key", None) == key and getattr(row, "status", None) != "closed":
            _release_payout_intent(row)
            await idb.commit()


def _release_payout_intent(row: Deposit | SavingsAccount) -> None:
    """Освобождает продукт после доказанного отсутствия банковской выплаты."""
    row.payout_key = None
    row.close_idempotency_key = None
    row.payout_amount = None
    row.payout_account_id = None
    row.payout_nonce = None


def emit_close_response(payload: dict, response: Response | None) -> dict:
    """Возвращает подписанный исход закрытия, сохраняя Decimal успешного ответа.

    Аргументы:
        payload: JSON первого выполнения. Сумма в нём хранится строкой.
        response: HTTP-ответ для подписи чека.

    Возвращает:
        Статус, сумма возврата и подписанный чек.
    """
    apply_receipt_headers(response, payload["signed_receipt"])
    if payload.get("status") == "rejected":
        return payload
    return {
        "status": "success",
        "returned_amount": Decimal(str(payload["returned_amount"])),
        "signed_receipt": payload["signed_receipt"],
    }


def _signed_close_payload(
    kind: str, product_id: str, owner: str, account_id: str, amount: Decimal, key: str, nonce: str | None,
    *,
    rejection_reason: str | None = None,
) -> dict:
    """Подписывает результат выплаты либо подтверждённое отсутствие движения."""
    rejected = rejection_reason is not None
    value = canonical_amount(amount)
    amount_field = "requested_amount" if rejected else "returned_amount"
    data = {
        "idempotency_key": key,
        "client_id": owner,
        f"{kind}_id": product_id,
        amount_field: value,
        "to_bank_account_id": account_id,
    }
    if rejection_reason is not None:
        data["reason"] = rejection_reason
    receipt = get_receipt_signer().create_and_sign_receipt(
        action=f"invest_{kind}_close",
        data=data,
        request_nonce=nonce,
        status="rejected" if rejected else "completed",
    )
    return {"status": "rejected" if rejected else "success", amount_field: value, "signed_receipt": receipt}


async def credit_deposit_return(
    account_id: str,
    amount: Decimal,
    key: str,
    owner_client_id: str,
    forbidden_detail: str = "Банковский счет зачисления не принадлежит владельцу вклада",
    currency_error: str = "Возврат средств по вкладу возможен только на счет в валюте RUB",
    description: str = "Закрытие вклада",
    operation_type: str = "transfer_in_invest",
) -> bool:
    """Зачисляет возврат продукта на банковский счёт один раз.

    Аргументы:
        account_id: Счёт зачисления.
        amount: Сумма, снятая с продукта до закрытия сессии.
        key: Ключ идемпотентности закрытия.
        owner_client_id: Владелец продукта строкой.
        forbidden_detail: Текст отказа, если счёт чужой.
        currency_error: Текст отказа, если счёт не в рублях.
        description: Назначение проводки.
        operation_type: Тип операции, который входит в отпечаток ключа.

    Возвращает:
        True, если проводка создана этим вызовом. False, если это точный повтор.

    Вызывает:
        HTTPException: Счёт не найден, чужой, неактивен или не в рублях.

    Побочные эффекты:
        Увеличивает баланс и пишет доходную проводку.
    """
    async with bank_db() as bdb:
        should_post = await begin_bank_movement(
            bdb,
            key=key,
            operation_type=operation_type,
            account_id=account_id,
            amount=amount,
            direction="income",
        )
        if not should_post:
            return False
        acc = await bdb.scalar(select(Account).where(Account.id == account_id).with_for_update())
        if not acc:
            raise HTTPException(404, "Банковский счет не найден")
        if acc.client_id and owner_client_id and str(acc.client_id) != owner_client_id:
            raise HTTPException(403, forbidden_detail)
        if acc.status and acc.status != "active":
            raise HTTPException(400, f"Банковский счет зачисления недоступен (статус: {acc.status})")
        if acc.currency and acc.currency != "RUB":
            raise HTTPException(400, currency_error)
        acc.balance = Decimal(str(acc.balance)) + amount
        bdb.add(
            Transaction(
                account_id=acc.id,
                category="income",
                operation_type=operation_type,
                amount=amount,
                description=description,
                idempotency_key=key,
            )
        )
        remember_bank_movement(
            bdb,
            key=key,
            operation_type=operation_type,
            account_id=str(acc.id),
            amount=amount,
            direction="income",
        )
        await bdb.commit()
        return True


async def reverse_deposit_credit(
    account_id: str,
    amount: Decimal,
    key: str,
    operation_type: str = "compensation_deposit_close",
    description: str = "Откат зачисления: закрытие вклада не зафиксировано",
) -> None:
    """Снимает зачисление, если закрытие продукта после него не зафиксировано.

    Аргументы:
        account_id: Счёт, на который только что зачислили возврат.
        amount: Сумма отката.
        key: Ключ закрытия. Откат получает отдельный ключ проводки.
        operation_type: Тип проводки отката.
        description: Назначение отката.

    Вызывает:
        RuntimeError: Счёт не найден или баланса не хватает на откат.

    Побочные эффекты:
        Уменьшает баланс банка и не создаёт второе зачисление.
    """
    async with bank_db() as bdb:
        acc = await bdb.scalar(select(Account).where(Account.id == account_id).with_for_update())
        if acc is None:
            raise RuntimeError("Откат зачисления не выполнен: счёт не найден")
        balance = Decimal(str(acc.balance))
        claim = await bdb.scalar(select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == key))
        if getattr(claim, "key", None) != key:
            return
        if balance < amount:
            raise RuntimeError("Откат зачисления не выполнен: на счёте меньше суммы возврата")
        acc.balance = balance - amount
        await release_bank_claim(bdb, key)
        bdb.add(
            Transaction(
                account_id=acc.id,
                category="expense",
                operation_type=operation_type,
                amount=amount,
                description=description,
            )
        )
        await bdb.commit()


def _is_recorded_close_error(exc: HTTPException) -> bool:
    """Сообщает, что ошибка означает уже закрытый продукт.

    Аргументы:
        exc: Исключение из фиксации закрытия.

    Возвращает:
        True, если текст отказа говорит, что продукт уже закрыт.
    """
    detail = exc.detail if isinstance(exc.detail, str) else str(exc.detail)
    return exc.status_code in {400, 409} and "уже закрыт" in detail


async def _recorded_close_result(
    model_cls: type, row_id: str, key: str, req: CloseProductRequest, response: Response | None
) -> dict | None:
    """Возвращает сохранённый ответ, если продукт уже закрыт.

    Аргументы:
        model_cls: Модель вклада или копилки.
        row_id: Идентификатор строки.
        key: Ключ идемпотентности закрытия.
        req: Реквизиты, которые должен подтверждать сохранённый ответ.
        response: HTTP-ответ для подписи чека.

    Возвращает:
        Сохранённый ответ этого ключа либо None, если продукт не закрыт.

    Вызывает:
        HTTPException: Продукт закрыт, а чека этого ключа нет. Баланс банка не меняет.
    """
    async with invest_db() as idb:
        row = await idb.scalar(select(model_cls).where(model_cls.id == row_id))
        if getattr(row, "status", None) != "closed":
            return None
        stored = signed_response(row, key, "close_idempotency_key", "close_response_payload")
        if stored is not None:
            if not _close_receipt_matches(stored, req, str(row.client_id or "")):
                raise HTTPException(409, _KEY_CONFLICT)
            return emit_close_response(stored, response)
    raise HTTPException(409, "Продукт уже закрыт, выплата не повторяется")


async def _commit_product_close(session, row: object, key: str, payload: dict) -> None:
    """Фиксирует закрытие продукта. При сбое коммита поля закрытия возвращает назад.

    Аргументы:
        session: Сессия инвестиций.
        row: Вклад или копилка.
        key: Ключ идемпотентности закрытия.
        payload: Ответ, который получит клиент.

    Вызывает:
        Exception: Коммит не сохранился. Статус строки при этом прежний.
    """
    previous = (
        row.status,
        row.balance,
        row.close_idempotency_key,
        row.close_response_payload,
    )
    row.status = "closed"
    row.balance = Decimal("0.00")
    row.close_idempotency_key = key
    row.close_response_payload = json.dumps(payload, ensure_ascii=False)
    try:
        await session.commit()
    except Exception:
        row.status, row.balance, row.close_idempotency_key, row.close_response_payload = previous
        raise


async def _settle_failed_close(
    exc: Exception,
    *,
    inserted: bool,
    account_id: str,
    amount: Decimal,
    key: str,
    model_cls: type,
    row_id: str,
    req: CloseProductRequest,
    response: Response | None,
    operation_type: str,
    description: str,
    failure_detail: str,
) -> dict:
    """Завершает неудачное закрытие, не откатывая уже сохранённую выплату.

    Откат допустим только если этот запрос зачислил деньги, а закрытие после этого не сохранилось.
    Уже закрытый продукт с выплатой возвращает сохранённый ответ или 409.

    Аргументы:
        exc: Ошибка фиксации закрытия.
        inserted: True, если этот запрос сам зачислил выплату.
        account_id: Счёт зачисления.
        amount: Сумма зачисления.
        key: Ключ идемпотентности закрытия.
        model_cls: Модель вклада или копилки.
        row_id: Идентификатор продукта.
        req: Реквизиты исходного закрытия.
        response: HTTP-ответ для подписи чека.
        operation_type: Тип проводки отката.
        description: Назначение отката.
        failure_detail: Текст ответа, если закрытие не сохранилось.

    Возвращает:
        Сохранённый ответ, если продукт уже закрыт и чек есть.

    Вызывает:
        HTTPException: Закрытие не сохранилось либо продукт уже закрыт без чека этого ключа.

    Побочные эффекты:
        Уменьшает баланс банка только когда выплата этого запроса не закреплена закрытием.
    """
    if isinstance(exc, HTTPException) and _is_recorded_close_error(exc):
        recorded = await _recorded_close_result(model_cls, row_id, key, req, response)
        if recorded is not None:
            return recorded
        if inserted:
            await reverse_deposit_credit(
                account_id,
                amount,
                key,
                operation_type=operation_type,
                description=description,
            )
        raise exc
    try:
        recorded = await _recorded_close_result(model_cls, row_id, key, req, response)
    except HTTPException:
        raise
    if recorded is not None:
        return recorded
    if inserted:
        await reverse_deposit_credit(
            account_id,
            amount,
            key,
            operation_type=operation_type,
            description=description,
        )
    if isinstance(exc, HTTPException):
        raise exc
    raise HTTPException(500, failure_detail) from exc


def _prepare_close_intent(
    row: Deposit | SavingsAccount, req: CloseProductRequest, key: str, request: Request | None
) -> Decimal:
    """Привязывает выплату к реквизитам под блокировкой строки продукта."""
    nonce = _request_nonce(request) if req.client_id is not None else None
    if row.payout_nonce is not None and (nonce is None or req.client_id is None):
        raise HTTPException(409, _KEY_CONFLICT)
    if row.payout_account_id and row.payout_account_id != req.to_bank_account_id:
        raise HTTPException(409, _KEY_CONFLICT)
    amount = Decimal(str(row.balance if row.payout_amount is None else row.payout_amount))
    if req.expected_returned_amount is not None and req.expected_returned_amount != amount:
        code = 412 if req.client_id is not None and row.payout_key is None else 409
        raise HTTPException(code, "Сумма возврата изменилась после подтверждения")
    row.payout_key = key
    row.close_idempotency_key = key
    row.payout_amount = canonical_amount(amount)
    row.payout_account_id = req.to_bank_account_id
    if row.payout_nonce is None:
        row.payout_nonce = nonce
    return amount


async def _commit_close_intent(session) -> None:
    """Резервирует ключ за одним продуктом до проводки возврата в банке."""
    try:
        await session.commit()
    except IntegrityError as exc:
        raise HTTPException(409, _KEY_CONFLICT) from exc


async def _read_close_attempt(idb, key: str) -> InvestmentCloseAttempt | None:
    """Читает постоянную привязку ключа закрытия к продукту."""
    row = await idb.scalar(select(InvestmentCloseAttempt).where(InvestmentCloseAttempt.idempotency_key == key))
    return row if isinstance(row, InvestmentCloseAttempt) else None


def _rejected_close_replay(
    attempt: InvestmentCloseAttempt | None, kind: str, product_id: str, req: CloseProductRequest, *, signed: bool
) -> dict | None:
    """Возвращает отказ при точном повторе и запрещает повторное использование ключа."""
    if attempt is None:
        return None
    if (
        not signed
        or attempt.client_id != req.client_id
        or attempt.product_id != product_id
        or attempt.action != f"invest_{kind}_close"
    ):
        raise HTTPException(409, _KEY_CONFLICT)
    payload = signed_response(attempt, attempt.idempotency_key, payload_attr="rejection_payload")
    if payload is None:
        return None
    data = _receipt_data(payload)
    if data.get("to_bank_account_id") != req.to_bank_account_id or (
        req.expected_returned_amount is not None
        and not same_amount(data.get("requested_amount"), req.expected_returned_amount)
    ):
        raise HTTPException(409, _KEY_CONFLICT)
    return payload


def _reserve_close_attempt(idb, kind: str, product_id: str, owner: str, key: str) -> None:
    """Резервирует подписанный ключ до фиксации намерения выплаты."""
    idb.add(InvestmentCloseAttempt(
        idempotency_key=key, client_id=owner, product_id=product_id, action=f"invest_{kind}_close"
    ))


async def _settle_signed_close(
    model: type[Deposit] | type[SavingsAccount], product_id: str, key: str, req: CloseProductRequest,
    response: Response | None,
) -> dict:
    """Удерживает блокировку намерения до банковской проводки и записи квитанции."""
    async with invest_db() as idb:
        row = await idb.scalar(select(model).where(model.id == product_id).with_for_update())
        if row is None:
            raise HTTPException(404, "Инвестиционный продукт не найден")
        owner = str(row.client_id)
        kind = "deposit" if model is Deposit else "savings"
        attempt = await _read_close_attempt(idb, key)
        rejection = _rejected_close_replay(attempt, kind, product_id, req, signed=True)
        if rejection is not None:
            return emit_close_response(rejection, response)
        stored = signed_response(row, key, "close_idempotency_key", "close_response_payload")
        if stored is not None:
            if not _close_receipt_matches(stored, req, owner):
                raise HTTPException(409, _KEY_CONFLICT)
            return emit_close_response(stored, response)
        if row.status != "active" or row.payout_key != key or row.payout_nonce is None or owner != req.client_id:
            raise HTTPException(409, "Исходное намерение закрытия недоступно")
        if row.payout_account_id != req.to_bank_account_id or row.payout_amount is None:
            raise HTTPException(409, _KEY_CONFLICT)
        amount = Decimal(str(row.payout_amount))
        if req.expected_returned_amount is not None and req.expected_returned_amount != amount:
            raise HTTPException(409, _KEY_CONFLICT)

        if model is Deposit and await _eod_deposit_already_paid(product_id):
            raise HTTPException(503, "Результат закрытия продукта требует сверки")
        operation_type = "transfer_in_invest" if model is Deposit else "transfer_in_savings"
        description = "Закрытие вклада" if model is Deposit else "Закрытие накопительного счета"
        try:
            await credit_deposit_return(
                req.to_bank_account_id, amount, key, owner, description=description, operation_type=operation_type
            )
        except Exception as exc:
            raise HTTPException(503, "Банковское зачисление требует сверки") from exc

        try:
            payload = _signed_close_payload(
                kind, product_id, owner, req.to_bank_account_id, amount, key, row.payout_nonce
            )
            await _commit_product_close(idb, row, key, payload)
        except Exception as exc:
            raise HTTPException(503, "Результат закрытия продукта требует сверки") from exc
    return emit_close_response(payload, response)


@router.post("/deposits/{deposit_id}/close")
async def close_deposit(
    deposit_id: str,
    req: CloseProductRequest,
    request: Request = None,
    response: Response = None,
):
    """Зачисляет остаток вклада на банковский счёт и только затем фиксирует закрытие.

    Повтор с тем же ключом возвращает сохранённый чек и не зачисляет сумму второй раз.
    Откат выплаты выполняется только если этот запрос зачислил деньги, а закрытие после этого не сохранилось.
    Уже закрытый вклад с выплатой возвращает сохранённый чек или 409 и баланс банка повторно не уменьшает.

    Аргументы:
        deposit_id: Идентификатор вклада.
        req: Счёт зачисления и ключ идемпотентности.
        request: HTTP-запрос. В модульном тесте может отсутствовать.
        response: Ответ, в заголовки которого записывается подпись чека.

    Возвращает:
        Статус, сумма возврата и подписанный чек первого выполнения.

    Вызывает:
        HTTPException: Нет ключа, вклад не найден, уже закрыт или банк отклонил зачисление.

    Побочные эффекты:
        Создаёт доходную проводку банка и переводит вклад в статус closed.
    """
    idem_key = require_idempotency_key(request, req.idempotency_key)
    signed = req.client_id is not None and _request_nonce(request) is not None
    async with invest_db() as idb:
        dep = await idb.scalar(select(Deposit).where(Deposit.id == deposit_id).with_for_update())
        if not dep:
            raise HTTPException(404, "Вклад не найден")
        owner_client_id = str(dep.client_id or "")
        attempt = await _read_close_attempt(idb, idem_key)
        rejection = _rejected_close_replay(attempt, "deposit", deposit_id, req, signed=signed)
        if rejection is not None:
            return emit_close_response(rejection, response)
        stored = signed_response(dep, idem_key, "close_idempotency_key", "close_response_payload")
        if stored is not None:
            if not _close_receipt_matches(stored, req, owner_client_id):
                raise HTTPException(409, _KEY_CONFLICT)
            return emit_close_response(stored, response)
        if req.client_id is not None and owner_client_id != req.client_id:
            raise HTTPException(403, "Вклад не принадлежит указанному клиенту")
        if dep.status == "closed":
            raise HTTPException(409, "Вклад уже закрыт, выплата не повторяется")
        if dep.status != "active":
            raise HTTPException(409, "Вклад не оплачен")
        if await _eod_deposit_already_paid(deposit_id):
            raise HTTPException(409, "Выплата по вкладу уже выполнена при закрытии дня")
        if dep.payout_key and dep.payout_key != idem_key:
            unpaid_eod = (
                dep.payout_account_id is None
                and str(dep.payout_key).startswith("eod-mature:")
                and not await _bank_claim_exists(dep.payout_key)
            )
            if not unpaid_eod:
                raise HTTPException(409, "Выплата по вкладу уже начата другим ключом")
        amount_to_return = _prepare_close_intent(dep, req, idem_key, request)
        if signed and attempt is None:
            _reserve_close_attempt(idb, "deposit", deposit_id, owner_client_id, idem_key)
        await _commit_close_intent(idb)

    if signed:
        return await _settle_signed_close(Deposit, deposit_id, idem_key, req, response)

    if await _eod_deposit_already_paid(deposit_id):
        if req.client_id is not None:
            await _clear_payout_intent(Deposit, deposit_id, idem_key)
            raise HTTPException(409, "Выплата по вкладу уже выполнена при закрытии дня")
        inserted = False
    else:
        inserted = False
        try:
            inserted = await credit_deposit_return(
                req.to_bank_account_id,
                amount_to_return,
                idem_key,
                owner_client_id,
            )
        except HTTPException as exc:
            if (
                req.client_id is None
                and exc.status_code == 409
                and await _income_claim_matches(idem_key, req.to_bank_account_id, amount_to_return)
            ):
                inserted = False
            else:
                if exc.status_code != 409 or not await _bank_claim_exists(idem_key):
                    await _clear_payout_intent(Deposit, deposit_id, idem_key)
                raise
        except Exception as exc:
            if not await _bank_claim_exists(idem_key):
                await _clear_payout_intent(Deposit, deposit_id, idem_key)
            raise HTTPException(500, f"Зачисление закрытия вклада не выполнено: {exc}") from exc

    try:
        async with invest_db() as idb:
            dep = await idb.scalar(select(Deposit).where(Deposit.id == deposit_id).with_for_update())
            if not dep:
                raise HTTPException(404, "Вклад не найден")
            stored = signed_response(dep, idem_key, "close_idempotency_key", "close_response_payload")
            if stored is not None:
                if not _close_receipt_matches(stored, req, str(dep.client_id or "")):
                    raise HTTPException(409, _KEY_CONFLICT)
                return emit_close_response(stored, response)
            if dep.status == "closed":
                raise HTTPException(409, "Вклад уже закрыт, выплата не повторяется")
            if dep.status != "active":
                raise HTTPException(409, "Вклад не оплачен")
            if dep.payout_key != idem_key and not await _eod_deposit_already_paid(deposit_id):
                raise HTTPException(409, "Выплата по вкладу уже начата другим ключом")
            amount_now = Decimal(str(dep.balance if dep.payout_amount is None else dep.payout_amount))
            payload = _signed_close_payload(
                "deposit", deposit_id, owner_client_id, req.to_bank_account_id, amount_now, idem_key,
                dep.payout_nonce or _request_nonce(request),
            )
            await _commit_product_close(idb, dep, idem_key, payload)
    except Exception as exc:
        return await _settle_failed_close(
            exc,
            inserted=inserted,
            account_id=req.to_bank_account_id,
            amount=amount_to_return,
            key=idem_key,
            model_cls=Deposit,
            row_id=deposit_id,
            req=req,
            response=response,
            operation_type="compensation_deposit_close",
            description="Откат зачисления: закрытие вклада не зафиксировано",
            failure_detail=f"Закрытие вклада не зафиксировано, зачисление отменено: {exc}",
        )

    log_info("InvestAPI", f"Вклад {deposit_id} закрыт. На счет возвращено: {amount_to_return}")
    return emit_close_response(payload, response)


@router.post("/savings/{savings_id}/close")
async def close_savings(
    savings_id: str,
    req: CloseProductRequest,
    request: Request = None,
    response: Response = None,
):
    """Зачисляет остаток копилки на банковский счёт и только затем фиксирует закрытие.

    Повтор с тем же ключом возвращает сохранённый чек и не зачисляет сумму второй раз.
    Откат выплаты выполняется только если этот запрос зачислил деньги, а закрытие после этого не сохранилось.
    Уже закрытая копилка с выплатой возвращает сохранённый чек или 409 и баланс банка повторно не уменьшает.

    Аргументы:
        savings_id: Идентификатор накопительного счёта.
        req: Счёт зачисления и ключ идемпотентности.
        request: HTTP-запрос. В модульном тесте может отсутствовать.
        response: Ответ, в заголовки которого записывается подпись чека.

    Возвращает:
        Статус, сумма возврата и подписанный чек первого выполнения.

    Вызывает:
        HTTPException: Нет ключа, копилка не найдена, уже закрыта или банк отклонил зачисление.

    Побочные эффекты:
        Создаёт доходную проводку банка и переводит копилку в статус closed.
    """
    idem_key = require_idempotency_key(request, req.idempotency_key)
    signed = req.client_id is not None and _request_nonce(request) is not None
    async with invest_db() as idb:
        sav = await idb.scalar(select(SavingsAccount).where(SavingsAccount.id == savings_id).with_for_update())
        if not sav:
            raise HTTPException(404, "Накопительный счет не найден")
        owner_client_id = str(sav.client_id or "")
        attempt = await _read_close_attempt(idb, idem_key)
        rejection = _rejected_close_replay(attempt, "savings", savings_id, req, signed=signed)
        if rejection is not None:
            return emit_close_response(rejection, response)
        stored = signed_response(sav, idem_key, "close_idempotency_key", "close_response_payload")
        if stored is not None:
            if not _close_receipt_matches(stored, req, owner_client_id):
                raise HTTPException(409, _KEY_CONFLICT)
            return emit_close_response(stored, response)
        if req.client_id is not None and owner_client_id != req.client_id:
            raise HTTPException(403, "Накопительный счет не принадлежит указанному клиенту")
        if sav.status == "closed":
            raise HTTPException(409, "Счет уже закрыт, выплата не повторяется")
        if sav.status != "active":
            raise HTTPException(409, "Копилка не оплачена")
        if sav.payout_key and sav.payout_key != idem_key:
            raise HTTPException(409, "Выплата по копилке уже начата другим ключом")
        amount_to_return = _prepare_close_intent(sav, req, idem_key, request)
        if signed and attempt is None:
            _reserve_close_attempt(idb, "savings", savings_id, owner_client_id, idem_key)
        await _commit_close_intent(idb)

    if signed:
        return await _settle_signed_close(SavingsAccount, savings_id, idem_key, req, response)

    inserted = False
    try:
        inserted = await credit_deposit_return(
            req.to_bank_account_id,
            amount_to_return,
            idem_key,
            owner_client_id,
            forbidden_detail="Банковский счет зачисления не принадлежит владельцу накопительного счета",
            currency_error="Возврат средств по накопительному счету возможен только на счет в валюте RUB",
            description="Закрытие накопительного счета",
            operation_type="transfer_in_savings",
        )
    except HTTPException as exc:
        if exc.status_code != 409 or not await _bank_claim_exists(idem_key):
            await _clear_payout_intent(SavingsAccount, savings_id, idem_key)
        raise
    except Exception as exc:
        if not await _bank_claim_exists(idem_key):
            await _clear_payout_intent(SavingsAccount, savings_id, idem_key)
        raise HTTPException(500, f"Зачисление закрытия копилки не выполнено: {exc}") from exc

    try:
        async with invest_db() as idb:
            sav = await idb.scalar(select(SavingsAccount).where(SavingsAccount.id == savings_id).with_for_update())
            if not sav:
                raise HTTPException(404, "Накопительный счет не найден")
            stored = signed_response(sav, idem_key, "close_idempotency_key", "close_response_payload")
            if stored is not None:
                if not _close_receipt_matches(stored, req, str(sav.client_id or "")):
                    raise HTTPException(409, _KEY_CONFLICT)
                return emit_close_response(stored, response)
            if sav.status == "closed":
                raise HTTPException(409, "Счет уже закрыт, выплата не повторяется")
            if sav.status != "active":
                raise HTTPException(409, "Копилка не оплачена")
            if sav.payout_key != idem_key:
                raise HTTPException(409, "Выплата по копилке уже начата другим ключом")
            amount_now = Decimal(str(sav.balance if sav.payout_amount is None else sav.payout_amount))
            payload = _signed_close_payload(
                "savings", savings_id, owner_client_id, req.to_bank_account_id, amount_now, idem_key,
                sav.payout_nonce or _request_nonce(request),
            )
            await _commit_product_close(idb, sav, idem_key, payload)
    except Exception as exc:
        return await _settle_failed_close(
            exc,
            inserted=inserted,
            account_id=req.to_bank_account_id,
            amount=amount_to_return,
            key=idem_key,
            model_cls=SavingsAccount,
            row_id=savings_id,
            req=req,
            response=response,
            operation_type="compensation_savings_close",
            description="Откат зачисления: закрытие копилки не зафиксировано",
            failure_detail=f"Закрытие копилки не зафиксировано, зачисление отменено: {exc}",
        )

    log_info("InvestAPI", f"Копилка {savings_id} закрыта. На счет возвращено: {amount_to_return}")
    return emit_close_response(payload, response)


def _strategy_snapshot(strategy: InvestmentStrategy) -> dict:
    """Сериализует условия каталога для сверки и квитанции подписки."""
    return InvestmentStrategyResponse.model_validate(strategy).model_dump(mode="json")


def _strategy_replay(
    row: StrategyOperation, req: StrategyClientRequest, account_id: str, action: str, strategy_id: str | None
) -> dict:
    """Проверяет реквизиты повтора каталожной операции."""
    stored = signed_response(row, str(row.idempotency_key))
    data = _receipt_data(stored)
    receipt = stored["signed_receipt"].get("receipt", {})
    expected_previous = "previous_strategy_id" in req.model_fields_set
    expected_terms = getattr(req, "expected_strategy_terms", None)
    if (
        receipt.get("action") != action
        or data.get("client_id") != req.client_id
        or data.get("broker_id") != account_id
        or data.get("strategy_id") != strategy_id
        or (expected_previous and data.get("previous_strategy_id") != req.previous_strategy_id)
        or (
            expected_terms is not None
            and InvestmentStrategyResponse.model_validate(data.get("strategy_terms")) != expected_terms
        )
    ):
        raise HTTPException(409, _KEY_CONFLICT)
    return stored


async def _change_strategy(
    account_id: str,
    req: StrategyClientRequest,
    strategy_id: str | None,
    request: Request | None,
    response: Response | None,
) -> dict:
    """Меняет каталожную подписку и сохраняет квитанцию в той же транзакции."""
    key = None
    if req.idempotency_key is not None or (request is not None and request.headers.get("X-Idempotency-Key")):
        key = require_idempotency_key(request, req.idempotency_key)
        if not req.client_id:
            raise HTTPException(400, "Для подписанной операции требуется client_id")

    action = "invest_strategy_subscribe" if strategy_id is not None else "invest_strategy_unsubscribe"
    async with invest_db() as idb:
        acc = await idb.scalar(select(BrokerAccount).where(BrokerAccount.id == account_id).with_for_update())
        if not acc:
            raise HTTPException(404, "Брокерский счет не найден")
        if key is not None:
            previous = await idb.scalar(select(StrategyOperation).where(StrategyOperation.idempotency_key == key))
            if previous is not None:
                payload = _strategy_replay(previous, req, account_id, action, strategy_id)
                apply_receipt_headers(response, payload["signed_receipt"])
                return payload
        if req.client_id is not None and str(acc.client_id or "") != req.client_id:
            raise HTTPException(403, "Брокерский счет не принадлежит указанному клиенту")
        if acc.status not in {None, "active"}:
            raise HTTPException(409, "Брокерский счет неактивен")
        previous_strategy_id = acc.strategy_id
        if "previous_strategy_id" in req.model_fields_set and previous_strategy_id != req.previous_strategy_id:
            raise HTTPException(412 if key is not None else 409, "Каталожная подписка изменилась после подтверждения")

        terms = None
        if strategy_id is not None:
            strat = await idb.get(InvestmentStrategy, strategy_id, with_for_update=True)
            if strat is None:
                raise HTTPException(404, "Инвестиционная стратегия не найдена")
            if key is not None:
                terms = _strategy_snapshot(strat)
                expected_terms = getattr(req, "expected_strategy_terms", None)
                if expected_terms is not None and InvestmentStrategyResponse.model_validate(terms) != expected_terms:
                    raise HTTPException(412, "Условия каталожной стратегии изменились после подтверждения")
            if not acc.next_commission_date:
                acc.next_commission_date = get_moscow_now() + relativedelta(months=1)

        acc.strategy_id = strategy_id
        payload = {"status": "success"}
        if key is not None:
            receipt = get_receipt_signer().create_and_sign_receipt(
                action=action,
                data={
                    "idempotency_key": key,
                    "client_id": req.client_id,
                    "broker_id": account_id,
                    "strategy_id": strategy_id,
                    "previous_strategy_id": previous_strategy_id,
                    "strategy_terms": terms,
                },
                request_nonce=_request_nonce(request),
            )
            payload["signed_receipt"] = receipt
            idb.add(
                StrategyOperation(
                    idempotency_key=key,
                    client_id=req.client_id,
                    response_payload=json.dumps(payload, ensure_ascii=False),
                )
            )
        try:
            await idb.commit()
        except IntegrityError as exc:
            raise HTTPException(409, _KEY_CONFLICT) from exc
    if key is not None:
        apply_receipt_headers(response, payload["signed_receipt"])
    return payload


@router.post("/broker-accounts/{account_id}/strategy/subscribe")
async def subscribe_strategy(
    account_id: str, req: StrategySubscription, request: Request = None, response: Response = None
) -> dict:
    """Подключает указанный брокерский счёт к существующей стратегии каталога."""
    if not req.strategy_id:
        raise HTTPException(400, "Требуется идентификатор каталожной стратегии")
    return await _change_strategy(account_id, req, req.strategy_id, request, response)


@router.post("/broker-accounts/{account_id}/strategy/unsubscribe")
async def unsubscribe_strategy(
    account_id: str, req: StrategyClientRequest | None = None, request: Request = None, response: Response = None
) -> dict:
    """Отключает счёт от текущей стратегии каталога."""
    return await _change_strategy(account_id, req or StrategyClientRequest(), None, request, response)


_OPERATION_STORAGE = {
    _DEPOSIT.action: (Deposit, "idempotency_key", "response_payload"),
    _SAVINGS.action: (SavingsAccount, "idempotency_key", "response_payload"),
    _BROKER.action: (BrokerAccount, "idempotency_key", "response_payload"),
    "invest_deposit_close": (Deposit, "close_idempotency_key", "close_response_payload"),
    "invest_savings_close": (SavingsAccount, "close_idempotency_key", "close_response_payload"),
    "invest_strategy_subscribe": (StrategyOperation, "idempotency_key", "response_payload"),
    "invest_strategy_unsubscribe": (StrategyOperation, "idempotency_key", "response_payload"),
}

_OPEN_BY_ACTION = {spec.action: spec for spec in (_DEPOSIT, _SAVINGS, _BROKER)}
_CLOSE_BY_ACTION = {
    "invest_deposit_close": (Deposit, "deposit", "transfer_in_invest"),
    "invest_savings_close": (SavingsAccount, "savings", "transfer_in_savings"),
}


@router.get("/clients/{client_id}/operations/{action}/{idempotency_key}")
async def get_operation_receipt(client_id: str, action: str, idempotency_key: str, response: Response) -> dict:
    """Возвращает сохранённую квитанцию одного клиента без повторного движения."""
    async with invest_db() as idb:
        receipt = await _find_operation_receipt(idb, client_id, action, idempotency_key)
    return _operation_receipt_response(receipt, response)


async def _find_operation_receipt(idb, client_id: str, action: str, key: str) -> dict | None:
    """Читает завершённую квитанцию ровно с указанными владельцем и действием."""
    storage = _OPERATION_STORAGE.get(action)
    if storage is None:
        return None
    model, key_attr, payload_attr = storage
    stmt = select(model).where(getattr(model, key_attr) == key, model.client_id == client_id)
    row = await idb.scalar(stmt)
    stored = signed_response(row, key, key_attr, payload_attr)
    if stored is None and action in _CLOSE_BY_ACTION:
        attempt = await _read_close_attempt(idb, key)
        if attempt is not None and attempt.client_id == client_id and attempt.action == action:
            stored = signed_response(attempt, key, payload_attr="rejection_payload")
    if stored is None:
        return None
    receipt = stored["signed_receipt"]
    data = _receipt_data(stored)
    if (
        receipt.get("receipt", {}).get("action") != action
        or data.get("client_id") != client_id
        or data.get("idempotency_key") != key
    ):
        return None
    return receipt


def _operation_receipt_response(receipt: dict | None, response: Response) -> dict:
    """Возвращает доказательство либо нейтральное отсутствие результата."""
    if receipt is None:
        raise HTTPException(404, "Подписанная квитанция операции не найдена")
    apply_receipt_headers(response, receipt)
    return {"signed_receipt": receipt}


async def _complete_posted_open(idb, spec: _OpenProduct, client_id: str, key: str) -> dict | None:
    """Доводит оплаченное открытие под блокировкой без команды списания."""
    intent = await _locked_open_intent(idb, key)
    if intent is None:
        return None
    initial = json.loads(intent.request_payload)
    params = initial["parameters"]
    if params["client_id"] != client_id or params["action"] != spec.action:
        return None
    receipt = await _find_operation_receipt(idb, client_id, spec.action, key)
    if receipt is not None:
        return receipt
    req = OpenProductRequest(
        client_id=params["client_id"],
        from_bank_account_id=params["from_bank_account_id"],
        initial_amount=params["amount"],
        term_months=params["term_months"],
        expected_rate=params["expected_rate"],
        idempotency_key=key,
    )
    if not _rate_matches_confirmation(req, initial["terms"]) or await _open_payment_state(spec, req, key) != "posted":
        return None
    row = await idb.scalar(select(spec.model).where(spec.model.idempotency_key == key).with_for_update())
    if row is not None and row.client_id != client_id:
        raise HTTPException(409, _KEY_CONFLICT)
    if row is not None and row.status == "active":
        payload = await _recover_open_response(idb, row, spec, req, key, intent.request_nonce)
    elif row is None or row.status == "unfunded":
        payload = await _persist_open_product(
            idb, spec, req, key, initial["terms"], intent.request_nonce, row.id if row is not None else None
        )
    else:
        return None
    return payload["signed_receipt"]


async def _resolve_close_attempt(idb, action: str, client_id: str, key: str) -> dict | None:
    """Фиксирует доказанный исход закрытия под блокировкой продукта."""
    model, kind, operation_type = _CLOSE_BY_ACTION[action]
    stmt = select(model).where(model.close_idempotency_key == key, model.client_id == client_id).with_for_update()
    row = await idb.scalar(stmt)
    if row is None or row.status == "closed":
        return await _find_operation_receipt(idb, client_id, action, key)
    if (
        row.status != "active"
        or row.payout_key != key
        or row.payout_account_id is None
        or row.payout_nonce is None
        or row.payout_amount is None
    ):
        return None
    amount = Decimal(str(row.payout_amount))
    state = await _bank_movement_state(
        key, operation_type, row.payout_account_id, amount, "income", for_close_recovery=True
    )
    if state == "posted":
        payload = _signed_close_payload(kind, row.id, client_id, row.payout_account_id, amount, key, row.payout_nonce)
        await _commit_product_close(idb, row, key, payload)
        return payload["signed_receipt"]
    if state in {"absent", "conflict"}:
        attempt = await _read_close_attempt(idb, key)
        if attempt is None or (attempt.action, attempt.client_id, attempt.product_id) != (action, client_id, row.id):
            return None
        reason = "bank_idempotency_conflict" if state == "conflict" else "bank_movement_absent"
        payload = _signed_close_payload(
            kind, row.id, client_id, row.payout_account_id, amount, key, row.payout_nonce, rejection_reason=reason
        )
        attempt.rejection_payload = json.dumps(payload, ensure_ascii=False)
        _release_payout_intent(row)
        await idb.commit()
        return payload["signed_receipt"]
    return None


@router.post("/clients/{client_id}/operations/{action}/{idempotency_key}/recover")
async def recover_operation(
    client_id: str, action: str, idempotency_key: str, request: Request, response: Response
) -> dict:
    """Фиксирует доказанный результат исходного намерения без нового движения."""
    if not getattr(request.state, "enclave_nonce", None):
        raise HTTPException(403, "Для восстановления инвестиционной операции требуется подписанный запрос")
    async with invest_db() as idb:
        receipt = await _find_operation_receipt(idb, client_id, action, idempotency_key)
        if receipt is None and action in _OPEN_BY_ACTION:
            receipt = await _complete_posted_open(idb, _OPEN_BY_ACTION[action], client_id, idempotency_key)
        elif receipt is None and action in _CLOSE_BY_ACTION:
            receipt = await _resolve_close_attempt(idb, action, client_id, idempotency_key)
    return _operation_receipt_response(receipt, response)
