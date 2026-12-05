"""Обслуживает кошельки, переводы, пополнение/вывод и смарт-контракты цифрового рубля."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import uuid
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from decimal import Decimal
from threading import Lock
from typing import Annotated, Any
from weakref import WeakValueDictionary
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select
from sqlalchemy.orm import selectinload

from src.simulations.api.core.auth import verify_digital_token, verify_oracle_token
from src.simulations.api.schemas.responses import (
    AccountResponse,
    RubleAnalyticsTransactionResponse,
    RubleTransactionResponse,
    SmartContractResponse,
    WalletLookupResponse,
    WalletResponse,
)
from src.simulations.core.bank_claims import (
    begin_bank_movement,
    canonical_amount,
    movement_state,
    release_bank_claim,
    remember_bank_movement,
    same_amount,
)
from src.simulations.core.crypto import (
    get_digital_platform_signer,
    get_oracle_verifier,
    get_receipt_signer,
)
from src.simulations.core.crypto.enclave_verifier import NonceStoreUnavailable
from src.simulations.core.utils.console_logger import log_error, log_info, log_success
from src.simulations.db.bank.db.client import (
    get_async_session_maker as get_bank_session,
)
from src.simulations.db.bank.db.models import Account, BankIdempotencyClaim, Transaction
from src.simulations.db.digital_ruble.db.client import (
    get_async_session_maker as get_ruble_session,
)
from src.simulations.db.digital_ruble.db.models import (
    RubleCrossLedgerIntent,
    RubleTransaction,
    SmartContract,
    SmartContractEvent,
    Wallet,
    get_moscow_now,
)
from src.simulations.smart_contracts.oracle_policy import (
    contract_event_name,
    contract_oracle_name,
    contract_oracle_sources,
)
from src.simulations.smart_contracts.sandbox.executor import (
    SandboxExecutionError,
    SmartContractSandbox,
)

router = APIRouter()
_DIGITAL_DEPS = [Depends(verify_digital_token)]

_KEY_CONFLICT = "Ключ идемпотентности уже использован другой операцией"
_SUPPORTED_ACTIONS = frozenset(
    {
        "ruble_wallet_fund",
        "ruble_wallet_withdraw",
        "ruble_transfer",
        "ruble_smart_contract_create",
        "ruble_smart_contract_cancel",
    }
)


def ruble_db():
    """Фабрика для получения сессии БД цифрового рубля."""
    return get_ruble_session()()


def bank_db():
    """Фабрика для получения сессии банковской БД."""
    return get_bank_session()()


_guard_slots = asyncio.Semaphore(4)
_local_guard_mutex = Lock()
_local_guards: WeakValueDictionary[str, Any] = WeakValueDictionary()
_KEY_BUSY = "Операция с этим ключом выполняется. Повтори сверку позже."


@asynccontextmanager
async def _ruble_key_guard(key: str) -> AsyncIterator[None]:
    """Удерживает один ключ на время проводок, компенсации и записи окончательного исхода."""
    async with ruble_db() as session:
        if isinstance(session, AsyncSession) and session.get_bind().dialect.name == "postgresql":
            try:
                await asyncio.wait_for(_guard_slots.acquire(), timeout=3)
            except TimeoutError as error:
                raise HTTPException(503, _KEY_BUSY) from error
            lock_id = int.from_bytes(hashlib.sha256(f"ruble:{key}".encode()).digest()[:8], "big", signed=True)
            try:
                async with session.begin():
                    acquired = await session.scalar(
                        text("SELECT pg_try_advisory_xact_lock(:lock_id)"), {"lock_id": lock_id}
                    )
                    if not acquired:
                        raise HTTPException(503, _KEY_BUSY)
                    yield
            finally:
                _guard_slots.release()
            return

    with _local_guard_mutex:
        lock = _local_guards.setdefault(key, Lock())
    if not lock.acquire(blocking=False):
        raise HTTPException(503, _KEY_BUSY)
    try:
        yield
    finally:
        lock.release()


def _require_ruble_key(request: Request | None, explicit: str | None) -> str:
    """Возвращает ключ идемпотентности рублёвой операции.

    Аргументы:
        request: HTTP-запрос. В модульном тесте может отсутствовать.
        explicit: Ключ из тела запроса, если заголовка нет.

    Возвращает:
        Непустой ключ.

    Вызывает:
        HTTPException: Ключ не передан либо в заголовке и теле переданы разные ключи.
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


def _signed_ruble_response(
    row: object,
    key: str,
    *,
    key_attr: str = "idempotency_key",
    payload_attr: str = "response_payload",
) -> dict | None:
    """Возвращает сохранённый подписанный ответ рублёвой операции.

    Аргументы:
        row: Строка транзакции или контракта. Несовпадающий ключ означает отсутствие повтора.
        key: Ключ текущего запроса.
        key_attr: Имя атрибута ключа идемпотентности.
        payload_attr: Имя атрибута с сохранённым JSON ответа.

    Возвращает:
        Словарь ответа с полем signed_receipt либо None.

    Вызывает:
        ValueError: Сохранённый JSON не содержит подписанный чек.
    """
    if getattr(row, key_attr, None) != key:
        return None
    raw = getattr(row, payload_attr, None)
    if not isinstance(raw, str) or not raw.strip():
        return None
    parsed = json.loads(raw)
    if not isinstance(parsed, dict):
        raise ValueError("Сохранённый ответ не содержит подписанный чек")
    if "intent" in parsed and not isinstance(parsed.get("signed_receipt"), dict):
        return None
    if not isinstance(parsed.get("signed_receipt"), dict):
        raise ValueError("Сохранённый ответ не содержит подписанный чек")
    return parsed


def _receipt_fields(receipt: object) -> dict:
    """Возвращает поля операции из подписанного чека.

    Аргументы:
        receipt: Чек банка. Данные лежат в ``receipt.data``.

    Возвращает:
        Словарь полей. Пустой словарь означает, что чек не содержит данных.
    """
    if not isinstance(receipt, dict):
        return {}
    nested = receipt.get("receipt")
    if isinstance(nested, dict) and isinstance(nested.get("data"), dict):
        return nested["data"]
    data = receipt.get("data")
    if isinstance(data, dict):
        return data
    return {}


def _receipt_action(receipt: object) -> str | None:
    """Возвращает имя операции из подписанного чека.

    Аргументы:
        receipt: Чек банка.

    Возвращает:
        Имя операции либо None, если чек его не содержит.
    """
    if not isinstance(receipt, dict):
        return None
    nested = receipt.get("receipt")
    if isinstance(nested, dict) and isinstance(nested.get("action"), str):
        return nested["action"]
    action = receipt.get("action")
    if isinstance(action, str):
        return action
    return None


def _receipt_matches(stored: dict, expected: dict[str, object]) -> bool:
    """Проверяет, что сохранённый чек описывает тот же запрос.

    Аргументы:
        stored: Ответ с полем signed_receipt.
        expected: Поля чека, которые текущий запрос обязан повторить.
            Поле ``action`` сравнивается с операцией чека, а не с телом данных.

    Возвращает:
        True, если каждое ожидаемое поле совпадает.
    """
    receipt = stored.get("signed_receipt")
    data = _receipt_fields(receipt)
    if not data:
        return False
    if "action" in expected and _receipt_action(receipt) != str(expected["action"]):
        return False
    for field, value in expected.items():
        if field == "action":
            continue
        if field == "amount":
            if not same_amount(data.get(field), Decimal(str(value))):
                return False
        elif field == "client_id":
            exp_client = str(value).strip() if value is not None else ""
            got_client = str(data.get(field) or "").strip()
            if not exp_client or got_client != exp_client:
                return False
        elif str(data.get(field) or "") != str(value or ""):
            return False
    return True


def _ruble_intent(
    action: str,
    wallet_id: str,
    bank_account_id: str,
    amount: Decimal,
    *,
    client_id: str | None = None,
    request_nonce: str | None = None,
) -> str:
    """Возвращает JSON намерения межкнижной операции до появления финальной квитанции."""
    return json.dumps(
        {
            "intent": {
                "action": action,
                "wallet_id": str(wallet_id),
                "bank_account_id": str(bank_account_id),
                "amount": canonical_amount(amount),
                "client_id": client_id,
                "request_nonce": request_nonce,
            }
        },
        ensure_ascii=False,
    )


def _withdraw_intent(
    wallet_id: str,
    bank_account_id: str,
    amount: Decimal,
    *,
    client_id: str | None = None,
    request_nonce: str | None = None,
) -> str:
    """Возвращает JSON намерения вывода до появления банковского чека."""
    return _ruble_intent(
        "ruble_wallet_withdraw",
        wallet_id,
        bank_account_id,
        amount,
        client_id=client_id,
        request_nonce=request_nonce,
    )


def _read_intent(raw: object) -> dict[str, Any] | None:
    """Извлекает словарь намерения из response_payload, если оно сохранено."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    parsed = json.loads(raw)
    intent = parsed.get("intent") if isinstance(parsed, dict) else None
    return intent if isinstance(intent, dict) else None


def _intent_matches(
    raw: object,
    wallet_id: str,
    bank_account_id: str,
    amount: Decimal,
    *,
    action: str | None = None,
    client_id: str | None = None,
) -> bool:
    """Проверяет намерение межкнижной операции, сохранённое до финальной квитанции.

    Аргументы:
        raw: Текст response_payload. Пустое значение означает старую строку без намерения.
        wallet_id: Кошелёк текущего запроса.
        bank_account_id: Счёт текущего запроса.
        amount: Сумма текущего запроса.
        action: Ожидаемое действие (если проверяется).
        client_id: Ожидаемый клиент (если передан в запросе).

    Возвращает:
        True, если намерения нет или оно описывает эту же операцию.
    """
    intent = _read_intent(raw)
    if intent is None:
        return True
    if action is not None and intent.get("action") and str(intent.get("action")) != action:
        return False
    if client_id is not None:
        clean_client = str(client_id).strip()
        stored_client = str(intent.get("client_id") or "").strip()
        if not clean_client or stored_client != clean_client:
            return False
    return (
        str(intent.get("wallet_id")) == str(wallet_id)
        and str(intent.get("bank_account_id")) == str(bank_account_id)
        and same_amount(intent.get("amount"), amount)
    )


def _apply_ruble_receipt(response: Response | None, receipt: dict) -> None:
    """Записывает подпись и идентификатор сохранённого чека в заголовки ответа.

    Аргументы:
        response: HTTP-ответ. В модульном тесте может отсутствовать.
        receipt: Чек первого выполнения.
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


def _mask_wallet_number(wallet_number: str | None) -> str | None:
    """Маскирует среднюю часть номера кошелька при публичном поиске получателя."""
    if wallet_number is None:
        return None
    raw = str(wallet_number).strip()
    if len(raw) >= 8:
        stars = "*" * max(4, len(raw) - 8)
        return f"{raw[:4]}{stars}{raw[-4:]}"
    return "****"


def _canonical_spec_json_and_hash(contract_spec: dict[str, Any]) -> tuple[str, str]:
    """Сериализует спецификацию контракта канонически и вычисляет её SHA-256 хеш."""
    try:
        spec_json = json.dumps(
            contract_spec,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except ValueError as exc:
        raise HTTPException(400, f"Некорректные числовые значения в contract_spec: {exc}") from exc
    digest = hashlib.sha256(spec_json.encode("utf-8")).hexdigest()
    return spec_json, digest


def _normalize_client_id(value: str | None) -> str | None:
    """Проверяет необязательный client_id запроса и отклоняет пустую строку с HTTP 400."""
    if value is None:
        return None
    clean = value.strip()
    if not clean:
        raise HTTPException(400, "Идентификатор клиента client_id не может быть пустым")
    return clean


def _model_client_id(obj: object, entity_label: str) -> str | None:
    """Извлекает непустой client_id модели или отклоняет пустую строку с HTTP 403."""
    raw = getattr(obj, "client_id", None)
    if raw is None:
        return None
    clean = str(raw).strip()
    if not clean:
        raise HTTPException(403, f"{entity_label} не привязан к клиенту")
    return clean


def _assert_matching_owners(bank_client_id: str | None, wallet_client_id: str | None) -> None:
    """Сверяет владельцев банковского счёта и кошелька по принципу fail-closed."""
    if bank_client_id is None and wallet_client_id is None:
        return
    if not bank_client_id or not wallet_client_id or bank_client_id != wallet_client_id:
        raise HTTPException(403, "Банковский счет и кошелек принадлежат разным клиентам")


def _validate_timezone_name(tz_name: str) -> str:
    """Проверяет имя часового пояса IANA и возвращает очищенную строку."""
    clean_tz = tz_name.strip()
    if not clean_tz:
        raise HTTPException(400, "Часовой пояс timezone не может быть пустым")
    try:
        ZoneInfo(clean_tz)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise HTTPException(400, f"Неизвестный часовой пояс: {tz_name}") from exc
    return clean_tz


def _normalize_contract_dt(value: datetime | str | None, tz_name: str | None) -> datetime | None:
    """Приводит дату и время контракта к UTC с проверкой часового пояса и переходов DST."""
    if value is None:
        return None
    if tz_name is not None:
        tz_name = _validate_timezone_name(tz_name)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            dt_val = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError as exc:
            raise HTTPException(400, f"Некорректный формат даты и времени: {value}") from exc
    elif isinstance(value, datetime):
        dt_val = value
    else:
        raise HTTPException(400, "Дата и время контракта должны быть строкой ISO 8601 или datetime")
    if dt_val.tzinfo is None:
        if tz_name is None:
            return dt_val.replace(tzinfo=UTC)
        tz = ZoneInfo(tz_name)
        first = dt_val.replace(tzinfo=tz, fold=0)
        second = dt_val.replace(tzinfo=tz, fold=1)
        if first.utcoffset() != second.utcoffset():
            first_round_trip = first.astimezone(UTC).astimezone(tz).replace(tzinfo=None)
            if first_round_trip != dt_val:
                raise HTTPException(
                    400,
                    "Местное время пропущено при переходе часового пояса. Укажи другое время.",
                )
            raise HTTPException(
                400,
                "Местное время неоднозначно из-за перехода DST. Укажи смещение в ISO 8601.",
            )
        return first.astimezone(UTC)
    return dt_val.astimezone(UTC)


def _dt_equal(
    left: datetime | str | None,
    right: datetime | None,
    *,
    tz_name: str | None = None,
) -> bool:
    """Сравнивает две отметки времени после приведения к UTC в указанном часовом поясе."""
    if left is None and right is None:
        return True
    if left is None or right is None:
        return False
    norm_left = _normalize_contract_dt(left, tz_name)
    norm_right = _normalize_contract_dt(right, tz_name)
    return norm_left == norm_right


async def _store_ruble_response(key: str, payload: dict) -> None:
    """Сохраняет подписанный ответ на рублёвой транзакции с этим ключом.

    Аргументы:
        key: Ключ идемпотентности.
        payload: Ответ, который получит клиент.

    Побочные эффекты:
        Обновляет response_payload. Не записывает чужую строку, если повторная загрузка её не находит.
    """
    raw = json.dumps(payload, ensure_ascii=False)
    async with ruble_db() as rdb:
        row = await rdb.scalar(select(RubleTransaction).where(RubleTransaction.idempotency_key == key))
        if getattr(row, "idempotency_key", None) != key:
            return
        row.response_payload = raw
        await rdb.commit()


async def _load_ruble_receipt(key: str) -> dict | None:
    """Возвращает сохранённый чек рублёвой проводки с этим ключом.

    Аргументы:
        key: Ключ идемпотентности.

    Возвращает:
        Словарь ответа либо None, если чек ещё не сохранён.
    """
    async with ruble_db() as rdb:
        row = await rdb.scalar(select(RubleTransaction).where(RubleTransaction.idempotency_key == key))
        return _signed_ruble_response(row, key)


async def _cross_intent(key: str) -> RubleCrossLedgerIntent | None:
    """Читает сохранённое до списания намерение межкнижной операции."""
    async with ruble_db() as db:
        row = await db.get(RubleCrossLedgerIntent, key)
        return row if isinstance(row, RubleCrossLedgerIntent) else None


async def _bind_cross_request(
    key: str,
    action: str,
    wallet_id: str,
    req: FundWithdrawRequest,
    nonce: str | None,
) -> RubleCrossLedgerIntent | None:
    """Сверяет реквизиты подписанного повтора с сохранённым намерением."""
    clean_client = _normalize_client_id(req.client_id)
    row = await _cross_intent(key)
    if row is not None and (nonce is None or clean_client is None or not _intent_matches(
        row.intent_payload,
        wallet_id,
        req.bank_account_id,
        req.amount,
        action=action,
        client_id=clean_client,
    )):
        raise HTTPException(409, _KEY_CONFLICT)
    return row


async def _remember_cross_request(
    key: str,
    action: str,
    wallet_id: str,
    req: FundWithdrawRequest,
    nonce: str | None,
) -> None:
    """Фиксирует исходный nonce и проверенные реквизиты до первой проводки."""
    clean_client = _normalize_client_id(req.client_id)
    if nonce is None or clean_client is None:
        return
    async with ruble_db() as db:
        if await db.get(RubleCrossLedgerIntent, key) is not None:
            return
        db.add(
            RubleCrossLedgerIntent(
                idempotency_key=key,
                intent_payload=_ruble_intent(
                    action,
                    wallet_id,
                    req.bank_account_id,
                    req.amount,
                    client_id=clean_client,
                    request_nonce=nonce,
                ),
            )
        )
        await db.commit()


async def _load_ruble_intent_row(key: str) -> tuple[object | None, dict[str, Any] | None]:
    """Читает строку рублёвой транзакции и извлечённое из неё намерение, если они совпадают с ключом."""
    async with ruble_db() as rdb:
        row = await rdb.scalar(select(RubleTransaction).where(RubleTransaction.idempotency_key == key))
        if getattr(row, "idempotency_key", None) != key:
            return None, None
        return row, _read_intent(getattr(row, "response_payload", None))


async def _ruble_movement_exists(key: str) -> bool:
    """Сообщает, что рублёвая проводка с этим ключом уже записана.

    Аргументы:
        key: Ключ идемпотентности.

    Возвращает:
        True, если строка транзакции принадлежит этому ключу.
    """
    async with ruble_db() as rdb:
        row = await rdb.scalar(select(RubleTransaction).where(RubleTransaction.idempotency_key == key))
        return getattr(row, "idempotency_key", None) == key


async def _bank_movement_state(
    key: str,
    operation_type: str,
    account_id: str,
    amount: Decimal,
    direction: str,
    *,
    allow_conflict: bool = False,
) -> str:
    """Читает состояние банковского движения, не меняя баланс.

    Аргументы:
        key: Ключ идемпотентности.
        operation_type: Тип операции.
        account_id: Счёт движения.
        amount: Сумма.
        direction: ``expense`` или ``income``.
        allow_conflict: Возвращает ``conflict`` вместо HTTP 409 при сверке восстановления.

    Возвращает:
        ``posted``, ``absent``, ``unknown`` либо ``conflict`` при ``allow_conflict=True``.

    Вызывает:
        HTTPException: Ключ уже занят другой операцией при ``allow_conflict=False``.
    """
    async with bank_db() as bdb:
        row = await bdb.scalar(select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == key))
        state = movement_state(row, key, operation_type, account_id, amount, direction)
    if state == "conflict" and not allow_conflict:
        raise HTTPException(409, _KEY_CONFLICT)
    return state


async def _debit_bank_for_ruble(
    account_id: str,
    amount: Decimal,
    key: str,
    owner_client_id: str | None,
    wallet_id: str,
) -> None:
    """Списывает банк один раз и фиксирует это до зачисления на кошелёк.

    Аргументы:
        account_id: Счёт списания.
        amount: Сумма.
        key: Ключ идемпотентности.
        owner_client_id: Клиент счёта, сверенный до закрытия сессии проверки.
        wallet_id: Кошелёк, для которого зарезервировано это списание.

    Вызывает:
        HTTPException: Счёт не найден, чужой или средств не хватает.
    """
    expected_owner = _normalize_client_id(owner_client_id)
    operation_type = f"transfer_out_ruble:{wallet_id}"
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
        bank_client_id = _model_client_id(acc, "Банковский счет")
        _assert_matching_owners(bank_client_id, expected_owner)
        if acc.status is not None and acc.status != "active":
            raise HTTPException(400, f"Банковский счет недоступен (статус: {acc.status})")
        if acc.currency is not None and acc.currency != "RUB":
            raise HTTPException(400, "Пополнение кошелька цифрового рубля возможно только с рублевого счета")
        balance = Decimal(str(acc.balance))
        if balance < amount:
            raise HTTPException(400, "Недостаточно средств на банковском счете")
        acc.balance = balance - amount
        bdb.add(
            Transaction(
                account_id=acc.id,
                category="expense",
                operation_type="transfer_out_ruble",
                amount=amount,
                description="Пополнение кошелька цифрового рубля",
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


async def _credit_bank_for_ruble(
    account_id: str,
    amount: Decimal,
    key: str,
    wallet_client_id: str | None,
) -> None:
    """Зачисляет вывод на банковский счёт один раз после списания с кошелька.

    Аргументы:
        account_id: Счёт зачисления.
        amount: Сумма.
        key: Ключ идемпотентности.
        wallet_client_id: Владелец кошелька, снятый до закрытия сессии кошелька.

    Вызывает:
        HTTPException: Счёт не найден, чужой или не в рублях.
    """
    expected_owner = _normalize_client_id(wallet_client_id)
    async with bank_db() as bdb:
        should_post = await begin_bank_movement(
            bdb,
            key=key,
            operation_type="transfer_in_ruble",
            account_id=account_id,
            amount=amount,
            direction="income",
        )
        if not should_post:
            return
        acc = await bdb.scalar(select(Account).where(Account.id == account_id).with_for_update())
        if not acc:
            raise HTTPException(404, "Банковский счет не найден")
        bank_client_id = _model_client_id(acc, "Банковский счет")
        if acc.status is not None and acc.status != "active":
            raise HTTPException(400, f"Банковский счет недоступен (статус: {acc.status})")
        if acc.currency is not None and acc.currency != "RUB":
            raise HTTPException(400, "Вывод цифрового рубля возможен только на рублевый банковский счет")
        _assert_matching_owners(bank_client_id, expected_owner)
        acc.balance = Decimal(str(acc.balance)) + amount
        bdb.add(
            Transaction(
                account_id=acc.id,
                category="income",
                operation_type="transfer_in_ruble",
                amount=amount,
                description="Вывод из кошелька цифрового рубля",
                idempotency_key=key,
            )
        )
        remember_bank_movement(
            bdb,
            key=key,
            operation_type="transfer_in_ruble",
            account_id=str(acc.id),
            amount=amount,
            direction="income",
        )
        await bdb.commit()


# --- Схемы данных (Pydantic) ---


_RubleAmount = Annotated[Decimal, Field(gt=Decimal("0"), max_digits=24, decimal_places=2, allow_inf_nan=False)]


class FundWithdrawRequest(BaseModel):
    """Схема запроса для пополнения и вывода средств из кошелька цифрового рубля."""

    bank_account_id: str
    amount: _RubleAmount
    client_id: str | None = None
    idempotency_key: str | None = None


class RubleTransferRequest(BaseModel):
    """Схема запроса для P2P перевода цифровых рублей."""

    to_wallet_id: str
    amount: _RubleAmount
    client_id: str | None = None
    idempotency_key: str | None = None


class CreateContractRequest(BaseModel):
    """Схема запроса для создания смарт-контракта."""

    receiver_wallet_id: str
    amount: _RubleAmount
    condition_type: str
    contract_code: str
    client_id: str | None = None
    contract_spec: dict[str, Any] | None = None
    contract_hash: str | None = None
    template_id: str | None = None
    template_version: str | None = None
    timezone: str | None = None
    scheduled_at: datetime | None = None
    expires_at: datetime | None = None
    allow_cancel: bool = True
    idempotency_key: str | None = None


class CancelContractRequest(BaseModel):
    """Схема запроса для идемпотентной отмены активного смарт-контракта."""

    client_id: str | None = None
    reason: str | None = None
    idempotency_key: str | None = None


class ConditionUpdateRequest(BaseModel):
    """Схема запроса для обновления внешнего условия или события смарт-контракта оракулом."""

    status: str
    oracle_name: str | None = "default_oracle"
    reason: str | None = None
    signature: str | None = None
    nonce: str | None = None
    timestamp: float | int | str | None = None
    event_type: str | None = None


# --- Вспомогательные функции компенсации (Saga pattern) ---


async def _reverse_bank_credit(account_id: str, amount: Decimal, key: str) -> None:
    """Снимает зачисление банка, если списание кошелька после него не прошло.

    Кошелёк не меняет.

    Аргументы:
        account_id: Счёт, на который только что зачислили вывод.
        amount: Сумма этого зачисления.
        key: Ключ идемпотентности вывода.

    Вызывает:
        RuntimeError: Счёт не найден или баланса не хватает на откат.

    Побочные эффекты:
        Уменьшает баланс на сумму зачисления и удаляет проводку с этим ключом.
    """
    async with bank_db() as bdb:
        acc = await bdb.scalar(select(Account).where(Account.id == account_id).with_for_update())
        if acc is None:
            raise RuntimeError("Откат зачисления вывода не выполнен: счёт не найден")
        balance = Decimal(str(acc.balance))
        posted = await bdb.scalar(select(Transaction).where(Transaction.idempotency_key == key))
        claim = await bdb.scalar(select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == key))
        has_posted = getattr(posted, "idempotency_key", None) == key
        has_claim = getattr(claim, "key", None) == key
        if not has_posted and not has_claim:
            return
        if balance < amount:
            raise RuntimeError("Откат зачисления вывода не выполнен: на счёте меньше суммы зачисления")
        acc.balance = balance - amount
        if has_posted:
            await bdb.delete(posted)
        await release_bank_claim(bdb, key)
        await bdb.commit()


async def _reverse_wallet_funding(wallet_id: str, amount: Decimal, key: str) -> None:
    """Возвращает кошелёк к состоянию до этого пополнения.

    Банк не меняет: списание с банковского счёта не прошло.

    Аргументы:
        wallet_id: Кошелёк, на который только что зачислили сумму.
        amount: Сумма этого пополнения.
        key: Ключ идемпотентности пополнения.

    Вызывает:
        RuntimeError: Кошелёк не найден или баланса не хватает, чтобы снять пополнение.

    Побочные эффекты:
        Уменьшает баланс кошелька на сумму пополнения и удаляет рублёвую проводку с этим ключом.
    """
    async with ruble_db() as rdb:
        wallet = await rdb.scalar(select(Wallet).where(Wallet.id == wallet_id).with_for_update())
        if wallet is None:
            raise RuntimeError("Откат пополнения кошелька не выполнен: кошелёк не найден")
        balance = Decimal(str(wallet.balance))
        existing = await rdb.scalar(select(RubleTransaction).where(RubleTransaction.idempotency_key == key))
        if getattr(existing, "idempotency_key", None) != key:
            return
        if getattr(existing, "sender_wallet_id", None) not in (None, ""):
            raise RuntimeError("Откат пополнения отклонён: ключ принадлежит другому движению")
        if str(getattr(existing, "receiver_wallet_id", "")) != str(wallet_id) or not same_amount(
            getattr(existing, "amount", None),
            amount,
        ):
            raise RuntimeError("Откат пополнения отклонён: ключ принадлежит другой сумме или кошельку")
        if balance < amount:
            raise RuntimeError("Откат пополнения кошелька не выполнен: на кошельке меньше суммы пополнения")
        wallet.balance = balance - amount
        await rdb.delete(existing)
        await rdb.commit()


async def _compensate_bank_debit(account_id: str, amount: Decimal, key: str) -> None:
    """Возвращает списание на банковский счёт, если зачисление кошелька не сохранилось.

    Аргументы:
        account_id: Счёт, с которого списали пополнение.
        amount: Сумма списания.
        key: Ключ идемпотентности пополнения.

    Вызывает:
        RuntimeError: Счёт не найден.

    Побочные эффекты:
        Увеличивает баланс, удаляет расходную проводку и снимает запись идемпотентности.
    """
    async with bank_db() as bdb:
        acc = await bdb.scalar(select(Account).where(Account.id == account_id).with_for_update())
        if acc is None:
            raise RuntimeError("Компенсация списания за пополнение не выполнена: счёт не найден")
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


async def _compensate_wallet_debit(wallet_id: str, amount: Decimal, key: str) -> None:
    """Возвращает списание на кошелёк, если зачисление в банк не сохранилось.

    Аргументы:
        wallet_id: Кошелёк, с которого списали вывод.
        amount: Сумма списания.
        key: Ключ идемпотентности вывода.

    Вызывает:
        RuntimeError: Кошелёк не найден.

    Побочные эффекты:
        Увеличивает баланс кошелька и удаляет рублёвую проводку с этим ключом.
    """
    async with ruble_db() as rdb:
        wallet = await rdb.scalar(select(Wallet).where(Wallet.id == wallet_id).with_for_update())
        if wallet is None:
            raise RuntimeError("Компенсация списания с кошелька не выполнена: кошелёк не найден")
        wallet.balance = Decimal(str(wallet.balance))
        existing = await rdb.scalar(select(RubleTransaction).where(RubleTransaction.idempotency_key == key))
        if getattr(existing, "idempotency_key", None) != key:
            return
        wallet.balance = Decimal(str(wallet.balance)) + amount
        await rdb.delete(existing)
        await rdb.commit()


async def _assert_fund_parties(
    wallet_id: str,
    account_id: str,
    amount: Decimal,
    *,
    expected_client_id: str | None = None,
) -> str | None:
    """Проверяет счёт и кошелёк до списания и не меняет балансы.

    Аргументы:
        wallet_id: Кошелёк получателя.
        account_id: Банковский счёт источника.
        amount: Сумма будущего списания.
        expected_client_id: Клиент из запроса для проверки принадлежности.

    Возвращает:
        Идентификатор клиента счёта или кошелька либо None, если он не задан.

    Вызывает:
        HTTPException: Счёт или кошелёк недоступны, чужие или средств не хватает.
    """
    expected = _normalize_client_id(expected_client_id)
    async with bank_db() as bdb:
        acc = await bdb.scalar(select(Account).where(Account.id == account_id).with_for_update())
        if not acc:
            raise HTTPException(404, "Банковский счет не найден")
        bank_client_id = _model_client_id(acc, "Банковский счет")
        if expected is not None and bank_client_id != expected:
            raise HTTPException(403, "Банковский счет не принадлежит указанному клиенту")
        if acc.status is not None and acc.status != "active":
            raise HTTPException(400, f"Банковский счет недоступен (статус: {acc.status})")
        if acc.currency is not None and acc.currency != "RUB":
            raise HTTPException(400, "Пополнение кошелька цифрового рубля возможно только с рублевого счета")
        if Decimal(str(acc.balance)) < amount:
            raise HTTPException(400, "Недостаточно средств на банковском счете")
    async with ruble_db() as rdb:
        wallet = await rdb.scalar(select(Wallet).where(Wallet.id == wallet_id).with_for_update())
        if not wallet:
            raise HTTPException(404, "Кошелек не найден")
        wallet_client_id = _model_client_id(wallet, "Кошелек")
        if expected is not None and wallet_client_id != expected:
            raise HTTPException(403, "Кошелек не принадлежит указанному клиенту")
        if wallet.status is not None and wallet.status != "active":
            raise HTTPException(400, f"Кошелек недоступен (статус: {wallet.status})")
        _assert_matching_owners(bank_client_id, wallet_client_id)
    return bank_client_id or wallet_client_id


async def _assert_withdraw_parties(
    wallet_id: str,
    account_id: str,
    amount: Decimal,
    *,
    expected_client_id: str | None = None,
) -> str | None:
    """Проверяет кошелёк и счёт до списания вывода и не меняет балансы.

    Аргументы:
        wallet_id: Кошелёк источника.
        account_id: Банковский счёт получателя.
        amount: Сумма будущего списания.
        expected_client_id: Клиент из запроса для проверки принадлежности.

    Возвращает:
        Идентификатор клиента кошелька либо None, если он не задан.

    Вызывает:
        HTTPException: Кошелёк или счёт недоступны, чужие или цифровых рублей не хватает.
    """
    expected = _normalize_client_id(expected_client_id)
    async with ruble_db() as rdb:
        wallet = await rdb.scalar(select(Wallet).where(Wallet.id == wallet_id).with_for_update())
        if not wallet:
            raise HTTPException(404, "Кошелек не найден")
        wallet_client_id = _model_client_id(wallet, "Кошелек")
        if expected is not None and wallet_client_id != expected:
            raise HTTPException(403, "Кошелек не принадлежит указанному клиенту")
        if wallet.status is not None and wallet.status != "active":
            raise HTTPException(400, f"Кошелек недоступен (статус: {wallet.status})")
        if Decimal(str(wallet.balance)) < amount:
            raise HTTPException(400, "Недостаточно цифровых рублей")
    async with bank_db() as bdb:
        acc = await bdb.scalar(select(Account).where(Account.id == account_id).with_for_update())
        if not acc:
            raise HTTPException(404, "Банковский счет не найден")
        bank_client_id = _model_client_id(acc, "Банковский счет")
        if expected is not None and bank_client_id != expected:
            raise HTTPException(403, "Банковский счет не принадлежит указанному клиенту")
        if acc.status is not None and acc.status != "active":
            raise HTTPException(400, f"Банковский счет недоступен (статус: {acc.status})")
        if acc.currency is not None and acc.currency != "RUB":
            raise HTTPException(400, "Вывод цифрового рубля возможен только на рублевый банковский счет")
        _assert_matching_owners(bank_client_id, wallet_client_id)
    return wallet_client_id


async def _credit_wallet_from_bank(
    wallet_id: str,
    amount: Decimal,
    key: str,
    owner_client_id: str | None,
    *,
    bank_account_id: str = "",
    expected_client_id: str | None = None,
    request_nonce: str | None = None,
) -> str | None:
    """Зачисляет пополнение на кошелёк один раз после списания банка.

    Аргументы:
        wallet_id: Кошелёк получателя.
        amount: Сумма зачисления.
        key: Ключ идемпотентности.
        owner_client_id: Клиент банковского счёта.
        bank_account_id: Банковский счёт источника для сохранения намерения.
        expected_client_id: Клиент из запроса для проверки принадлежности.
        request_nonce: Nonce исходного запроса для восстановления квитанции.

    Возвращает:
        Идентификатор клиента кошелька либо None.

    Вызывает:
        HTTPException: Кошелёк не найден, недоступен или принадлежит другому клиенту.

    Побочные эффекты:
        Увеличивает баланс кошелька и пишет рублёвую проводку с намерением.
    """
    expected = _normalize_client_id(expected_client_id)
    owner = _normalize_client_id(owner_client_id)
    async with ruble_db() as rdb:
        existing = await rdb.scalar(select(RubleTransaction).where(RubleTransaction.idempotency_key == key))
        if getattr(existing, "idempotency_key", None) == key:
            if str(getattr(existing, "receiver_wallet_id", "")) != str(wallet_id):
                raise HTTPException(409, "Ключ идемпотентности уже использован для другого кошелька")
            wallet = await rdb.scalar(select(Wallet).where(Wallet.id == wallet_id).with_for_update())
            if not wallet:
                raise HTTPException(404, "Кошелек не найден")
            wallet_client_id = _model_client_id(wallet, "Кошелек")
            if expected is not None and wallet_client_id != expected:
                raise HTTPException(409, _KEY_CONFLICT)
            _assert_matching_owners(owner, wallet_client_id)
            if wallet.status is not None and wallet.status != "active":
                raise HTTPException(400, f"Кошелек недоступен (статус: {wallet.status})")
            return wallet_client_id or owner
        wallet = await rdb.scalar(select(Wallet).where(Wallet.id == wallet_id).with_for_update())
        if not wallet:
            raise HTTPException(404, "Кошелек не найден")
        wallet_client_id = _model_client_id(wallet, "Кошелек")
        if expected is not None and wallet_client_id != expected:
            raise HTTPException(403, "Кошелек не принадлежит указанному клиенту")
        if wallet.status is not None and wallet.status != "active":
            raise HTTPException(400, f"Кошелек недоступен (статус: {wallet.status})")
        _assert_matching_owners(owner, wallet_client_id)
        effective_client_id = expected or wallet_client_id or owner
        wallet.balance = Decimal(str(wallet.balance)) + amount
        rdb.add(
            RubleTransaction(
                id=str(uuid.uuid4()),
                receiver_wallet_id=wallet.id,
                amount=amount,
                idempotency_key=key,
                status="completed",
                timestamp=get_moscow_now(),
                response_payload=_ruble_intent(
                    "ruble_wallet_fund",
                    wallet_id,
                    bank_account_id,
                    amount,
                    client_id=effective_client_id,
                    request_nonce=request_nonce,
                ),
            )
        )
        await rdb.commit()
        return effective_client_id


async def _debit_wallet_for_withdraw(
    wallet_id: str,
    amount: Decimal,
    key: str,
    bank_account_id: str,
    *,
    expected_client_id: str | None = None,
    request_nonce: str | None = None,
) -> str | None:
    """Списывает кошелёк один раз и фиксирует намерение до зачисления в банк.

    Аргументы:
        wallet_id: Кошелёк источника.
        amount: Сумма списания.
        key: Ключ идемпотентности.
        bank_account_id: Счёт, на который разрешено зачислить эту сумму.
        expected_client_id: Клиент из запроса.
        request_nonce: Nonce исходного запроса.

    Возвращает:
        Идентификатор клиента кошелька либо None, если он не задан.
        Повтор с тем же ключом проверяет активность кошелька под блокировкой и баланс не меняет.

    Вызывает:
        HTTPException: Кошелёк не найден, недоступен, цифровых рублей не хватает или ключ занят другой операцией.
    """
    expected = _normalize_client_id(expected_client_id)
    async with ruble_db() as rdb:
        existing = await rdb.scalar(select(RubleTransaction).where(RubleTransaction.idempotency_key == key))
        if getattr(existing, "idempotency_key", None) == key:
            if str(getattr(existing, "sender_wallet_id", "")) != str(wallet_id):
                raise HTTPException(409, "Ключ идемпотентности уже использован для другого кошелька")
            if not same_amount(getattr(existing, "amount", None), amount):
                raise HTTPException(409, "Ключ идемпотентности уже использован для другой суммы")
            if not _intent_matches(
                getattr(existing, "response_payload", None),
                wallet_id,
                bank_account_id,
                amount,
                action="ruble_wallet_withdraw",
                client_id=expected,
            ):
                raise HTTPException(409, "Ключ идемпотентности уже использован для другого счёта")
            wallet = await rdb.scalar(select(Wallet).where(Wallet.id == wallet_id).with_for_update())
            if wallet is None or str(getattr(wallet, "id", "")) != str(wallet_id):
                raise HTTPException(404, "Кошелек не найден")
            wallet_client_id = _model_client_id(wallet, "Кошелек")
            if expected is not None and wallet_client_id != expected:
                raise HTTPException(409, _KEY_CONFLICT)
            if wallet.status is not None and wallet.status != "active":
                raise HTTPException(400, f"Кошелек недоступен (статус: {wallet.status})")
            return wallet_client_id
        wallet = await rdb.scalar(select(Wallet).where(Wallet.id == wallet_id).with_for_update())
        if not wallet:
            raise HTTPException(404, "Кошелек не найден")
        wallet_client_id = _model_client_id(wallet, "Кошелек")
        if expected is not None and wallet_client_id != expected:
            raise HTTPException(403, "Кошелек не принадлежит указанному клиенту")
        if wallet.status is not None and wallet.status != "active":
            raise HTTPException(400, f"Кошелек недоступен (статус: {wallet.status})")
        balance = Decimal(str(wallet.balance))
        if balance < amount:
            raise HTTPException(400, "Недостаточно цифровых рублей")
        effective_client_id = expected or wallet_client_id
        wallet.balance = balance - amount
        rdb.add(
            RubleTransaction(
                id=str(uuid.uuid4()),
                sender_wallet_id=wallet.id,
                receiver_wallet_id=wallet.id,
                amount=amount,
                idempotency_key=key,
                status="completed",
                timestamp=get_moscow_now(),
                response_payload=_withdraw_intent(
                    wallet_id,
                    bank_account_id,
                    amount,
                    client_id=effective_client_id,
                    request_nonce=request_nonce,
                ),
            )
        )
        await rdb.commit()
        return effective_client_id


def _ruble_request_nonce(request: Request | None) -> str | None:
    """Возвращает nonce запроса для подписи чека.

    Аргументы:
        request: HTTP-запрос. В модульном тесте может отсутствовать.

    Возвращает:
        Nonce анклава или заголовка либо None.
    """
    if request is None:
        return None
    return getattr(request.state, "enclave_nonce", None) or request.headers.get("X-Nonce")


# --- Эндпоинты ---


@router.get("/clients/{client_id}/bank-accounts", response_model=list[AccountResponse], dependencies=_DIGITAL_DEPS)
async def get_ruble_funding_accounts(client_id: str) -> list[AccountResponse]:
    """Возвращает банковские счета клиента для операций пополнения и вывода цифрового рубля."""
    async with bank_db() as db:
        accounts = (await db.execute(select(Account).where(Account.client_id == client_id))).scalars().all()
        return [AccountResponse.model_validate(account) for account in accounts]


@router.get("/wallets/lookup/{identifier}", response_model=WalletLookupResponse, dependencies=_DIGITAL_DEPS)
async def lookup_wallet(identifier: str) -> WalletLookupResponse:
    """Ищет кошелёк по ID, client_id или номеру кошелька без раскрытия баланса."""
    clean_identifier = identifier.strip()
    if not clean_identifier:
        raise HTTPException(404, "Кошелек не найден")
    async with ruble_db() as db:
        result = await db.execute(
            select(Wallet).where(
                (Wallet.id == clean_identifier)
                | (Wallet.client_id == clean_identifier)
                | (Wallet.wallet_number == clean_identifier)
            )
        )
        unique_wallets: dict[str, Wallet] = {}
        for wallet in result.scalars().all():
            unique_wallets[str(wallet.id)] = wallet
        if not unique_wallets:
            raise HTTPException(404, "Кошелек не найден")
        if len(unique_wallets) > 1:
            raise HTTPException(409, "Идентификатор кошелька неоднозначен")
        found = next(iter(unique_wallets.values()))
        return WalletLookupResponse(
            id=found.id,
            client_id=found.client_id,
            wallet_number=_mask_wallet_number(found.wallet_number),
            status=found.status,
        )


@router.get("/wallets/{client_id}", response_model=WalletResponse, dependencies=_DIGITAL_DEPS)
async def get_wallet(client_id: str) -> WalletResponse:
    """Возвращает кошелёк цифрового рубля клиента."""
    async with ruble_db() as db:
        wallet = await db.scalar(select(Wallet).where(Wallet.client_id == client_id))
        if not wallet:
            log_error("RubleAPI", f"Кошелек для клиента {client_id} не найден")
            raise HTTPException(404, "Кошелек не найден")
        return WalletResponse.model_validate(wallet)


def _safe_ruble_str(value: object) -> str | None:
    """Возвращает непустую очищенную строку или None при нестроковых/пустых значениях."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned or None


def _ruble_operation_type(tx: object, wallet_id: str) -> str:
    """Определяет тип рублёвой транзакции относительно указанного кошелька."""
    sender = _safe_ruble_str(getattr(tx, "sender_wallet_id", None))
    receiver = _safe_ruble_str(getattr(tx, "receiver_wallet_id", None))
    contract_id = _safe_ruble_str(getattr(tx, "smart_contract_id", None))
    if contract_id is not None:
        return "smart_contract"
    if sender is None and receiver == wallet_id:
        return "fund"
    if sender == wallet_id and receiver == wallet_id:
        return "withdraw"
    return "transfer"


def _extract_bank_link_from_payload(
    transaction: RubleTransaction,
    *,
    wallet_id: str,
    operation_type: str,
) -> tuple[str | None, str | None]:
    """Читает связь из сохранённой записи и сверяет реквизиты рублёвой проводки."""
    if operation_type not in ("fund", "withdraw"):
        return None, None
    raw_payload = transaction.response_payload
    if not isinstance(raw_payload, str) or not raw_payload.strip():
        return None, None
    try:
        parsed = json.loads(raw_payload)
    except (ValueError, TypeError):
        return None, None
    if not isinstance(parsed, dict):
        return None, None

    expected_action = "ruble_wallet_fund" if operation_type == "fund" else "ruble_wallet_withdraw"
    source: dict[str, Any] = {}
    receipt = parsed.get("signed_receipt")
    if isinstance(receipt, dict):
        nested = receipt.get("receipt")
        receipt_status = nested.get("status") if isinstance(nested, dict) else receipt.get("status")
        if parsed.get("status") == "rejected" or receipt_status != "completed":
            return None, None
        action = _receipt_action(receipt)
        if action != expected_action:
            return None, None
        source = _receipt_fields(receipt)
    elif isinstance(parsed.get("intent"), dict):
        intent_dict = parsed["intent"]
        intent_action = _safe_ruble_str(intent_dict.get("action"))
        if intent_action is not None and intent_action != expected_action:
            return None, None
        source = intent_dict

    if not source:
        return None, None
    if source.get("wallet_id") != wallet_id or not same_amount(source.get("amount"), transaction.amount):
        return None, None
    if receipt is not None and source.get("idempotency_key") != transaction.idempotency_key:
        return None, None
    return _safe_ruble_str(source.get("bank_account_id")), _safe_ruble_str(source.get("client_id"))


@router.get(
    "/clients/{client_id}/wallets/{wallet_id}/transactions",
    response_model=list[RubleAnalyticsTransactionResponse],
    dependencies=_DIGITAL_DEPS,
)
async def get_client_transactions(client_id: str, wallet_id: str) -> list[RubleAnalyticsTransactionResponse]:
    """Возвращает движения и связи собственных счетов подтверждённого владельца."""
    async with ruble_db() as db:
        wallet = await db.scalar(select(Wallet).where(Wallet.id == wallet_id))
        if wallet is None:
            raise HTTPException(404, "Кошелёк не найден")
        if wallet.client_id != client_id:
            raise HTTPException(403, "Кошелёк не принадлежит указанному клиенту")
        rows = await _wallet_transactions(db, wallet_id)

    bank_account_ids: set[str] = set()
    extracted_links: list[tuple[str, str | None]] = []
    for tx in rows:
        op_type = _ruble_operation_type(tx, wallet_id)
        cand_bank_id, payload_client_id = _extract_bank_link_from_payload(
            tx,
            wallet_id=wallet_id,
            operation_type=op_type,
        )
        if cand_bank_id is not None and payload_client_id in (None, client_id):
            bank_account_ids.add(cand_bank_id)
            extracted_links.append((op_type, cand_bank_id))
        else:
            extracted_links.append((op_type, None))

    owned_bank_accounts: set[str] = set()
    if bank_account_ids:
        try:
            async with bank_db() as bdb:
                result = await bdb.execute(
                    select(Account.id).where(Account.id.in_(bank_account_ids), Account.client_id == client_id)
                )
                owned_bank_accounts = set(result.scalars().all())
        except SQLAlchemyError:
            log_error("RubleAPI", "Банк недоступен для проверки связей в аналитической выписке.")

    return [
        RubleAnalyticsTransactionResponse(
            **RubleTransactionResponse.model_validate(tx).model_dump(exclude={"signature", "signed_receipt"}),
            client_id=client_id,
            operation_type=op_type,
            idempotency_key=tx.idempotency_key,
            bank_account_id=bank_id if bank_id in owned_bank_accounts else None,
        )
        for tx, (op_type, bank_id) in zip(rows, extracted_links, strict=True)
    ]


async def _wallet_transactions(db: AsyncSession, wallet_id: str) -> list[RubleTransaction]:
    """Возвращает проводки, в которых указанный кошелёк является стороной."""
    result = await db.execute(
        select(RubleTransaction)
        .where((RubleTransaction.sender_wallet_id == wallet_id) | (RubleTransaction.receiver_wallet_id == wallet_id))
        .order_by(RubleTransaction.timestamp.desc())
    )
    return list(result.scalars().all())


@router.get(
    "/wallets/{wallet_id}/transactions",
    response_model=list[RubleTransactionResponse],
    dependencies=_DIGITAL_DEPS,
)
async def get_transactions(wallet_id: str) -> list[RubleTransactionResponse]:
    """Возвращает транзакции кошелька цифрового рубля."""
    async with ruble_db() as db:
        return [RubleTransactionResponse.model_validate(tx) for tx in await _wallet_transactions(db, wallet_id)]


@router.post("/wallets/{wallet_id}/fund", dependencies=_DIGITAL_DEPS)
async def fund_wallet(
    wallet_id: str,
    req: FundWithdrawRequest,
    request: Request = None,
    response: Response = None,
):
    """Пополняет кошелёк с блокировкой по ключу межкнижной операции."""
    key = _require_ruble_key(request, req.idempotency_key)
    async with _ruble_key_guard(key):
        return await _fund_wallet(wallet_id, req, key, _ruble_request_nonce(request), response)


async def _fund_wallet(
    wallet_id: str,
    req: FundWithdrawRequest,
    idem_key: str,
    nonce: str | None,
    response: Response | None,
) -> dict:
    """Списывает банковский счёт и только затем зачисляет кошелёк.

    Повтор с тем же ключом после списания и до зачисления только зачисляет кошелёк
    и не списывает сумму второй раз. Если зачисление не сохранилось, списание компенсируется.
    Кошелёк не становится доступен для траты, пока списание источника не зафиксировано.
    Повтор после полного успеха возвращает сохранённый чек и деньги не двигает.

    Аргументы:
        wallet_id: Кошелёк получателя.
        req: Счёт списания, сумма, владелец и ключ идемпотентности.
        idem_key: Проверенный ключ идемпотентности.
        nonce: Nonce исходного HTTP-запроса.
        response: Ответ, в заголовки которого записывается подпись и идентификатор чека.

    Возвращает:
        Статус и подписанный чек первого успешного выполнения.

    Вызывает:
        HTTPException: Нет ключа, счёт или кошелёк недоступны, либо проводка не сохранилась.

    Побочные эффекты:
        Уменьшает баланс банка и увеличивает баланс кошелька на одну и ту же сумму.
    """
    clean_client_id = _normalize_client_id(req.client_id)
    bound = await _bind_cross_request(idem_key, "ruble_wallet_fund", wallet_id, req, nonce)
    bound_data = _read_intent(bound.intent_payload) if bound is not None else None
    orig_nonce = (bound_data or {}).get("request_nonce") or nonce
    stored = _signed_ruble_response(bound, idem_key) or await _load_ruble_receipt(idem_key)
    if stored is not None:
        expected: dict[str, object] = {
            "action": "ruble_wallet_fund",
            "wallet_id": wallet_id,
            "bank_account_id": req.bank_account_id,
            "amount": req.amount,
        }
        if clean_client_id is not None:
            expected["client_id"] = clean_client_id
        if not _receipt_matches(stored, expected):
            raise HTTPException(409, _KEY_CONFLICT)
        _apply_ruble_receipt(response, stored["signed_receipt"])
        return stored

    state = await _bank_movement_state(
        idem_key,
        f"transfer_out_ruble:{wallet_id}",
        req.bank_account_id,
        req.amount,
        "expense",
    )
    existing_row, existing_intent = await _load_ruble_intent_row(idem_key)
    credited = existing_row is not None
    if credited and (
        getattr(existing_row, "sender_wallet_id", None) is not None
        or str(getattr(existing_row, "receiver_wallet_id", "")) != wallet_id
        or not same_amount(existing_row.amount, req.amount)
        or not _intent_matches(
            getattr(existing_row, "response_payload", None),
            wallet_id,
            req.bank_account_id,
            req.amount,
            action="ruble_wallet_fund",
            client_id=clean_client_id,
        )
    ):
        raise HTTPException(409, _KEY_CONFLICT)

    if credited and state == "absent":
        try:
            await _reverse_wallet_funding(wallet_id, req.amount, idem_key)
        except RuntimeError as exc:
            raise HTTPException(409, str(exc)) from exc
        credited = False
        existing_intent = None
        state = "absent"

    owner_client_id = None
    if not credited and state != "posted":
        owner_client_id = await _assert_fund_parties(
            wallet_id,
            req.bank_account_id,
            req.amount,
            expected_client_id=clean_client_id,
        )
        await _remember_cross_request(idem_key, "ruble_wallet_fund", wallet_id, req, orig_nonce)
        await _debit_bank_for_ruble(req.bank_account_id, req.amount, idem_key, owner_client_id, wallet_id)
    elif not credited:
        owner_client_id = _normalize_client_id((bound_data or {}).get("client_id"))
        if owner_client_id is None:
            async with bank_db() as bdb:
                acc_owner = await bdb.scalar(select(Account).where(Account.id == req.bank_account_id))
                if acc_owner is not None:
                    owner_client_id = _model_client_id(acc_owner, "Банковский счет")

    orig_nonce = (existing_intent or {}).get("request_nonce") or orig_nonce
    orig_client_id = (existing_intent or {}).get("client_id") or clean_client_id or owner_client_id
    if not credited:
        try:
            credited_client_id = await _credit_wallet_from_bank(
                wallet_id,
                req.amount,
                idem_key,
                owner_client_id,
                bank_account_id=req.bank_account_id,
                expected_client_id=clean_client_id,
                request_nonce=orig_nonce,
            )
            orig_client_id = orig_client_id or credited_client_id
        except Exception as exc:
            if not await _ruble_movement_exists(idem_key):
                await _compensate_bank_debit(req.bank_account_id, req.amount, idem_key)
                if nonce is not None and clean_client_id is not None:
                    await _recover_unposted_cross_intent(clean_client_id, "ruble_wallet_fund", idem_key)
            log_error("RubleAPI", f"Зачисление на кошелёк {wallet_id} после списания не выполнено: {exc}")
            if isinstance(exc, HTTPException):
                raise exc
            raise HTTPException(500, f"Ошибка пополнения цифрового кошелька: {exc}") from exc

    log_success(
        "RubleAPI",
        f"Кошелек {wallet_id} пополнен на {req.amount} со счета {req.bank_account_id}",
    )
    receipt = get_receipt_signer().create_and_sign_receipt(
        action="ruble_wallet_fund",
        data={
            "idempotency_key": idem_key,
            "client_id": orig_client_id,
            "wallet_id": wallet_id,
            "bank_account_id": req.bank_account_id,
            "amount": canonical_amount(req.amount),
        },
        request_nonce=orig_nonce,
    )
    payload = {"status": "success", "signed_receipt": receipt}
    await _store_ruble_response(idem_key, payload)
    _apply_ruble_receipt(response, receipt)
    return payload


@router.post("/wallets/{wallet_id}/withdraw", dependencies=_DIGITAL_DEPS)
async def withdraw_wallet(
    wallet_id: str,
    req: FundWithdrawRequest,
    request: Request = None,
    response: Response = None,
):
    """Выводит средства с блокировкой по ключу межкнижной операции."""
    key = _require_ruble_key(request, req.idempotency_key)
    async with _ruble_key_guard(key):
        return await _withdraw_wallet(wallet_id, req, key, _ruble_request_nonce(request), response)


async def _withdraw_wallet(
    wallet_id: str,
    req: FundWithdrawRequest,
    idem_key: str,
    nonce: str | None,
    response: Response | None,
) -> dict:
    """Списывает кошелёк и только затем зачисляет банковский счёт.

    Повтор с тем же ключом после списания и до зачисления только зачисляет банк
    и не списывает кошелёк второй раз. Если зачисление не сохранилось, списание компенсируется.
    Банковский счёт не получает сумму, пока кошелёк не списан.
    Повтор после полного успеха возвращает сохранённый чек и деньги не двигает.

    Аргументы:
        wallet_id: Кошелёк источника.
        req: Счёт зачисления, сумма, владелец и ключ идемпотентности.
        idem_key: Проверенный ключ идемпотентности.
        nonce: Nonce исходного HTTP-запроса.
        response: Ответ, в заголовки которого записывается подпись и идентификатор чека.

    Возвращает:
        Статус и подписанный чек первого успешного выполнения.

    Вызывает:
        HTTPException: Нет ключа, кошелёк или счёт недоступны, либо проводка не сохранилась.

    Побочные эффекты:
        Уменьшает баланс кошелька и увеличивает баланс банка на одну и ту же сумму.
    """
    clean_client_id = _normalize_client_id(req.client_id)
    bound = await _bind_cross_request(idem_key, "ruble_wallet_withdraw", wallet_id, req, nonce)
    bound_data = _read_intent(bound.intent_payload) if bound is not None else None
    orig_nonce = (bound_data or {}).get("request_nonce") or nonce
    stored = _signed_ruble_response(bound, idem_key) or await _load_ruble_receipt(idem_key)
    if stored is not None:
        expected: dict[str, object] = {
            "action": "ruble_wallet_withdraw",
            "wallet_id": wallet_id,
            "bank_account_id": req.bank_account_id,
            "amount": req.amount,
        }
        if clean_client_id is not None:
            expected["client_id"] = clean_client_id
        if not _receipt_matches(stored, expected):
            raise HTTPException(409, _KEY_CONFLICT)
        _apply_ruble_receipt(response, stored["signed_receipt"])
        return stored

    state = await _bank_movement_state(
        idem_key,
        "transfer_in_ruble",
        req.bank_account_id,
        req.amount,
        "income",
    )
    existing_row, existing_intent = await _load_ruble_intent_row(idem_key)
    debited = existing_row is not None
    if debited and (
        str(getattr(existing_row, "sender_wallet_id", "")) != wallet_id
        or str(getattr(existing_row, "receiver_wallet_id", "")) != wallet_id
        or not same_amount(existing_row.amount, req.amount)
    ):
        raise HTTPException(409, _KEY_CONFLICT)
    if state == "posted" and not debited:
        try:
            await _reverse_bank_credit(req.bank_account_id, req.amount, idem_key)
        except RuntimeError as exc:
            raise HTTPException(409, str(exc)) from exc
        state = "absent"

    wallet_client_id = None
    if not debited:
        wallet_client_id = await _assert_withdraw_parties(
            wallet_id,
            req.bank_account_id,
            req.amount,
            expected_client_id=clean_client_id,
        )
        await _remember_cross_request(idem_key, "ruble_wallet_withdraw", wallet_id, req, orig_nonce)
        wallet_client_id = (
            await _debit_wallet_for_withdraw(
                wallet_id,
                req.amount,
                idem_key,
                req.bank_account_id,
                expected_client_id=clean_client_id,
                request_nonce=orig_nonce,
            )
            or wallet_client_id
        )
    elif state != "posted":
        wallet_client_id = await _debit_wallet_for_withdraw(
            wallet_id,
            req.amount,
            idem_key,
            req.bank_account_id,
            expected_client_id=clean_client_id,
            request_nonce=orig_nonce,
        )
        async with bank_db() as bdb:
            acc = await bdb.scalar(select(Account).where(Account.id == req.bank_account_id).with_for_update())
            if not acc:
                await _compensate_wallet_debit(wallet_id, req.amount, idem_key)
                if nonce is not None and clean_client_id is not None:
                    await _recover_unposted_cross_intent(clean_client_id, "ruble_wallet_withdraw", idem_key)
                raise HTTPException(404, "Банковский счет не найден")
            bank_client_id = _model_client_id(acc, "Банковский счет")
            try:
                if acc.status is not None and acc.status != "active":
                    raise HTTPException(400, f"Банковский счет недоступен (статус: {acc.status})")
                if acc.currency is not None and acc.currency != "RUB":
                    raise HTTPException(400, "Вывод цифрового рубля возможен только на рублевый банковский счет")
                _assert_matching_owners(bank_client_id, wallet_client_id)
            except HTTPException:
                await _compensate_wallet_debit(wallet_id, req.amount, idem_key)
                if nonce is not None and clean_client_id is not None:
                    await _recover_unposted_cross_intent(clean_client_id, "ruble_wallet_withdraw", idem_key)
                raise
    else:
        if not _intent_matches(
            getattr(existing_row, "response_payload", None),
            wallet_id,
            req.bank_account_id,
            req.amount,
            action="ruble_wallet_withdraw",
            client_id=clean_client_id,
        ):
            raise HTTPException(409, _KEY_CONFLICT)
        async with ruble_db() as rdb:
            wallet = await rdb.scalar(select(Wallet).where(Wallet.id == wallet_id))
            if wallet is not None:
                wallet_client_id = _model_client_id(wallet, "Кошелек")
                if clean_client_id is not None and wallet_client_id != clean_client_id:
                    raise HTTPException(409, _KEY_CONFLICT)

    orig_nonce = (existing_intent or {}).get("request_nonce") or orig_nonce
    orig_client_id = (existing_intent or {}).get("client_id") or clean_client_id or wallet_client_id

    if state != "posted":
        try:
            await _credit_bank_for_ruble(req.bank_account_id, req.amount, idem_key, orig_client_id)
        except Exception as exc:
            bank_state = await _bank_movement_state(
                idem_key,
                "transfer_in_ruble",
                req.bank_account_id,
                req.amount,
                "income",
                allow_conflict=True,
            )
            if await _ruble_movement_exists(idem_key) and bank_state in {"absent", "conflict"}:
                await _compensate_wallet_debit(wallet_id, req.amount, idem_key)
                if nonce is not None and clean_client_id is not None:
                    await _recover_unposted_cross_intent(clean_client_id, "ruble_wallet_withdraw", idem_key)
            if isinstance(exc, HTTPException):
                raise exc
            raise HTTPException(500, f"Зачисление вывода на банковский счёт не выполнено: {exc}") from exc

    log_success(
        "RubleAPI",
        f"С кошелька {wallet_id} выведено {req.amount} на счет {req.bank_account_id}",
    )
    receipt = get_receipt_signer().create_and_sign_receipt(
        action="ruble_wallet_withdraw",
        data={
            "idempotency_key": idem_key,
            "client_id": orig_client_id,
            "wallet_id": wallet_id,
            "bank_account_id": req.bank_account_id,
            "amount": canonical_amount(req.amount),
        },
        request_nonce=orig_nonce,
    )
    payload = {"status": "success", "signed_receipt": receipt}
    await _store_ruble_response(idem_key, payload)
    _apply_ruble_receipt(response, receipt)
    return payload


@router.post("/wallets/{wallet_id}/transfers", response_model=RubleTransactionResponse, dependencies=_DIGITAL_DEPS)
async def transfer_rubles(
    wallet_id: str,
    req: RubleTransferRequest,
    request: Request = None,
    response: Response = None,
) -> RubleTransactionResponse:
    """Выполняет перевод под общим ключом идемпотентности денежных операций кошелька."""
    if str(wallet_id) == str(req.to_wallet_id):
        raise HTTPException(400, "Перевод на тот же самый кошелек невозможен")
    idem_key = _require_ruble_key(request, req.idempotency_key)
    async with _ruble_key_guard(idem_key):
        return await _transfer_rubles(wallet_id, req, idem_key, request, response)


async def _transfer_rubles(
    wallet_id: str,
    req: RubleTransferRequest,
    idem_key: str,
    request: Request | None,
    response: Response | None,
) -> RubleTransactionResponse:
    """Блокирует оба кошелька в заданном порядке и сразу фиксирует проводку с квитанцией."""
    clean_client_id = _normalize_client_id(req.client_id)
    async with ruble_db() as db:
        intent = await db.get(RubleCrossLedgerIntent, idem_key)
        if isinstance(intent, RubleCrossLedgerIntent):
            raise HTTPException(409, _KEY_CONFLICT)
        existing = await db.scalar(select(RubleTransaction).where(RubleTransaction.idempotency_key == idem_key))
        if getattr(existing, "idempotency_key", None) == idem_key:
            stored = _signed_ruble_response(existing, idem_key)
            if stored is None:
                raise HTTPException(409, _KEY_CONFLICT)
            body = stored.get("body") if isinstance(stored.get("body"), dict) else {}
            receipt = stored["signed_receipt"]
            receipt_data = _receipt_fields(receipt)
            if (
                _receipt_action(receipt) != "ruble_transfer"
                or str(body.get("sender_wallet_id")) != str(wallet_id)
                or str(body.get("receiver_wallet_id")) != str(req.to_wallet_id)
                or not same_amount(body.get("amount"), req.amount)
                or (
                    clean_client_id is not None
                    and str(receipt_data.get("client_id") or "").strip() != clean_client_id
                )
            ):
                raise HTTPException(409, _KEY_CONFLICT)
            _apply_ruble_receipt(response, receipt)
            return RubleTransactionResponse.model_validate({**body, "signed_receipt": receipt})

        lock_ids = sorted([str(wallet_id), str(req.to_wallet_id)])
        wallets_res = await db.execute(
            select(Wallet).where(Wallet.id.in_(lock_ids)).order_by(Wallet.id).with_for_update()
        )
        wallets_map = {str(w.id): w for w in wallets_res.scalars().all()}

        sender = wallets_map.get(str(wallet_id))
        if not sender:
            raise HTTPException(404, "Отправитель не найден")
        sender_client_id = _model_client_id(sender, "Кошелек отправителя")
        if clean_client_id is not None and sender_client_id != clean_client_id:
            raise HTTPException(403, "Кошелек отправителя не принадлежит указанному клиенту")
        if sender.status is not None and sender.status != "active":
            raise HTTPException(400, f"Кошелек отправителя недоступен (статус: {sender.status})")

        receiver = wallets_map.get(str(req.to_wallet_id))
        if not receiver:
            raise HTTPException(404, "Получатель не найден")
        if receiver.status is not None and receiver.status != "active":
            raise HTTPException(400, f"Кошелек получателя недоступен (статус: {receiver.status})")

        sender_balance = Decimal(str(sender.balance))
        if sender_balance < req.amount:
            raise HTTPException(400, "Недостаточно цифровых рублей")

        sender.balance = sender_balance - req.amount
        receiver.balance = Decimal(str(receiver.balance)) + req.amount

        # Криптографическая подпись транзакции ключом платформы ЦР
        sig_ts = int(datetime.now(UTC).timestamp())
        sig = get_digital_platform_signer().sign_transaction(
            sender_id=sender.id,
            receiver_id=receiver.id,
            amount=req.amount,
            contract_id="direct_p2p",
            timestamp=sig_ts,
        )

        tx_id = str(uuid.uuid4())
        rtx = RubleTransaction(
            id=tx_id,
            sender_wallet_id=sender.id,
            receiver_wallet_id=receiver.id,
            amount=req.amount,
            status="completed",
            signature=sig,
            idempotency_key=idem_key,
            timestamp=get_moscow_now(),
        )
        effective_client_id = clean_client_id or sender_client_id
        receipt = get_receipt_signer().create_and_sign_receipt(
            action="ruble_transfer",
            data={
                "idempotency_key": idem_key,
                "client_id": effective_client_id,
                "transaction_id": tx_id,
                "sender_wallet_id": str(sender.id),
                "receiver_wallet_id": str(receiver.id),
                "amount": canonical_amount(req.amount),
                "platform_signature": sig,
            },
            request_nonce=_ruble_request_nonce(request),
        )
        stored_body = RubleTransactionResponse.model_validate(rtx).model_dump(mode="json", exclude={"signed_receipt"})
        rtx.response_payload = json.dumps(
            {"body": stored_body, "signed_receipt": receipt},
            ensure_ascii=False,
        )
        db.add(rtx)
        await db.commit()
        await db.refresh(rtx)

        result_body = RubleTransactionResponse.model_validate(rtx).model_dump(exclude={"signed_receipt"})
        _apply_ruble_receipt(response, receipt)
        log_success(
            "RubleAPI",
            f"P2P Перевод ЦР: {req.amount} от {wallet_id} к {req.to_wallet_id} (sig={sig[:16]}...)",
        )
        return RubleTransactionResponse.model_validate({**result_body, "signed_receipt": receipt})


def _validate_and_normalize_contract_request(
    req: CreateContractRequest,
) -> tuple[str | None, str | None, str | None, datetime | None, datetime | None, bool]:
    """Проверяет спецификацию, хеш, DSL-код, часовой пояс и даты нового смарт-контракта."""
    tz_name: str | None = None
    if req.timezone is not None:
        tz_name = _validate_timezone_name(req.timezone)

    spec_tz = req.contract_spec.get("timezone") if isinstance(req.contract_spec, dict) else None
    if spec_tz is not None:
        if not isinstance(spec_tz, str):
            raise HTTPException(400, "Поле contract_spec.timezone должно быть строкой")
        clean_spec_tz = _validate_timezone_name(spec_tz)
        if tz_name is not None and tz_name != clean_spec_tz:
            raise HTTPException(400, "Поле timezone не совпадает с contract_spec.timezone")
        tz_name = tz_name or clean_spec_tz

    scheduled_at = _normalize_contract_dt(req.scheduled_at, tz_name)
    expires_at = _normalize_contract_dt(req.expires_at, tz_name)

    allow_cancel = bool(req.allow_cancel)
    spec_json: str | None = None
    resolved_hash: str | None = None

    if req.contract_hash is not None and req.contract_spec is None:
        raise HTTPException(400, "При передаче contract_hash необходимо передать contract_spec")

    try:
        SmartContractSandbox.validate_code(req.contract_code)
    except SandboxExecutionError as exc:
        raise HTTPException(400, f"Недопустимый код смарт-контракта: {exc}") from exc

    if req.contract_spec is not None:
        spec = req.contract_spec
        if "amount" in spec and not same_amount(spec.get("amount"), req.amount):
            raise HTTPException(400, "Сумма в contract_spec не совпадает с amount запроса")
        if "allow_cancel" in spec:
            if not isinstance(spec["allow_cancel"], bool):
                raise HTTPException(400, "Поле contract_spec.allow_cancel должно быть булевым")
            if "allow_cancel" in req.model_fields_set and bool(req.allow_cancel) != spec["allow_cancel"]:
                raise HTTPException(400, "Поле allow_cancel не совпадает с contract_spec.allow_cancel")
            allow_cancel = spec["allow_cancel"]
        if "scheduled_at" in spec and spec["scheduled_at"] is not None:
            spec_sched = _normalize_contract_dt(spec["scheduled_at"], tz_name)
            if scheduled_at is not None and spec_sched != scheduled_at:
                raise HTTPException(400, "Поле scheduled_at не совпадает с contract_spec.scheduled_at")
            scheduled_at = scheduled_at or spec_sched
        if "expires_at" in spec and spec["expires_at"] is not None:
            spec_exp = _normalize_contract_dt(spec["expires_at"], tz_name)
            if expires_at is not None and spec_exp != expires_at:
                raise HTTPException(400, "Поле expires_at не совпадает с contract_spec.expires_at")
            expires_at = expires_at or spec_exp
        try:
            contract_oracle_sources(spec)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc

        spec_json, computed_hash = _canonical_spec_json_and_hash(spec)
        if req.contract_hash is not None:
            if req.contract_hash.strip().lower() != computed_hash.lower():
                raise HTTPException(400, "contract_hash не соответствует каноническому хешу contract_spec")
        resolved_hash = computed_hash

    if scheduled_at is not None and expires_at is not None and expires_at <= scheduled_at:
        raise HTTPException(400, "Срок истечения контракта expires_at должен быть позже scheduled_at")

    return spec_json, resolved_hash, tz_name, scheduled_at, expires_at, allow_cancel


def _smart_contract_replay_matches(
    stored: dict[str, Any],
    wallet_id: str,
    req: CreateContractRequest,
) -> bool:
    """Проверяет, что повторное создание контракта по ключу повторяет все существенные параметры."""
    body = stored.get("body")
    receipt = stored.get("signed_receipt")
    if not isinstance(body, dict) or not isinstance(receipt, dict):
        return False
    if _receipt_action(receipt) != "ruble_smart_contract_create":
        return False
    receipt_data = _receipt_fields(receipt)
    if str(body.get("creator_wallet_id")) != str(wallet_id):
        return False
    if str(body.get("receiver_wallet_id")) != str(req.receiver_wallet_id):
        return False
    if not same_amount(body.get("amount"), req.amount):
        return False
    if str(body.get("condition_type") or "") != str(req.condition_type):
        return False
    if str(body.get("contract_code") or "") != str(req.contract_code or ""):
        return False
    if body.get("contract_spec") != req.contract_spec:
        return False
    if req.contract_hash is not None:
        if req.contract_hash.strip().lower() != str(body.get("contract_hash") or "").lower():
            return False
    elif req.contract_spec is None and body.get("contract_hash") is not None:
        return False
    if body.get("template_id") != req.template_id:
        return False
    if body.get("template_version") != req.template_version:
        return False

    if req.timezone is not None and not req.timezone.strip():
        return False
    spec_tz_raw = req.contract_spec.get("timezone") if isinstance(req.contract_spec, dict) else None
    if spec_tz_raw is not None and (not isinstance(spec_tz_raw, str) or not spec_tz_raw.strip()):
        return False
    spec_tz = spec_tz_raw.strip() if isinstance(spec_tz_raw, str) else None
    effective_tz = req.timezone.strip() if isinstance(req.timezone, str) else spec_tz
    if body.get("timezone") != effective_tz:
        return False

    raw_sched = req.scheduled_at
    if raw_sched is None and isinstance(req.contract_spec, dict):
        raw_sched = req.contract_spec.get("scheduled_at")
    raw_exp = req.expires_at
    if raw_exp is None and isinstance(req.contract_spec, dict):
        raw_exp = req.contract_spec.get("expires_at")
    try:
        tz_for_norm = _validate_timezone_name(effective_tz) if effective_tz is not None else None
        norm_sched = _normalize_contract_dt(raw_sched, tz_for_norm)
        norm_exp = _normalize_contract_dt(raw_exp, tz_for_norm)
        if not _dt_equal(body.get("scheduled_at"), norm_sched, tz_name=tz_for_norm):
            return False
        if not _dt_equal(body.get("expires_at"), norm_exp, tz_name=tz_for_norm):
            return False
    except HTTPException:
        return False

    effective_allow_cancel = req.allow_cancel
    if "allow_cancel" not in req.model_fields_set and isinstance(req.contract_spec, dict):
        if isinstance(req.contract_spec.get("allow_cancel"), bool):
            effective_allow_cancel = req.contract_spec["allow_cancel"]
    if bool(body.get("allow_cancel", True)) != bool(effective_allow_cancel):
        return False
    if req.client_id is not None:
        clean_client = req.client_id.strip()
        stored_client = receipt_data.get("client_id")
        if not clean_client or not stored_client or str(stored_client).strip() != clean_client:
            return False
    return True


@router.post("/wallets/{wallet_id}/smart-contracts", response_model=SmartContractResponse, dependencies=_DIGITAL_DEPS)
async def create_smart_contract(
    wallet_id: str,
    req: CreateContractRequest,
    request: Request = None,
    response: Response = None,
) -> SmartContractResponse:
    """Создаёт контракт под общим ключом идемпотентности активации и отмены."""
    if str(wallet_id) == str(req.receiver_wallet_id):
        raise HTTPException(400, "Создатель и получатель смарт-контракта не могут совпадать")
    key = _require_ruble_key(request, req.idempotency_key)
    async with _ruble_key_guard(f"contract:{key}"):
        return await _create_smart_contract(wallet_id, req, key, request, response)


async def _create_smart_contract(
    wallet_id: str,
    req: CreateContractRequest,
    idem_key: str,
    request: Request | None,
    response: Response | None,
) -> SmartContractResponse:
    """Создаёт смарт-контракт и замораживает средства инициатора до исполнения.

    Блокирует кошельки создателя и получателя в отсортированном порядке
    через ``with_for_update()``, проверяет спецификацию и выпускает подписанную квитанцию.
    """
    clean_client_id = _normalize_client_id(req.client_id)
    async with ruble_db() as db:
        other_cancel = await db.scalar(select(SmartContract).where(SmartContract.cancel_idempotency_key == idem_key))
        if getattr(other_cancel, "cancel_idempotency_key", None) == idem_key:
            raise HTTPException(409, _KEY_CONFLICT)

        existing = await db.scalar(select(SmartContract).where(SmartContract.idempotency_key == idem_key))
        if getattr(existing, "idempotency_key", None) == idem_key:
            stored = _signed_ruble_response(existing, idem_key)
            if stored is None or not _smart_contract_replay_matches(stored, wallet_id, req):
                raise HTTPException(409, _KEY_CONFLICT)
            receipt = stored["signed_receipt"]
            _apply_ruble_receipt(response, receipt)
            return SmartContractResponse.model_validate({**stored["body"], "signed_receipt": receipt})

        spec_json, resolved_hash, tz_name, scheduled_at, expires_at, allow_cancel = (
            _validate_and_normalize_contract_request(req)
        )

        locked_wallets: dict[str, Wallet] = {}
        for wid in sorted([str(wallet_id), str(req.receiver_wallet_id)]):
            wallet_row = await db.scalar(select(Wallet).where(Wallet.id == wid).with_for_update())
            if wallet_row is not None:
                locked_wallets[wid] = wallet_row

        creator = locked_wallets.get(str(wallet_id))
        if not creator:
            raise HTTPException(404, "Создатель контракта не найден")
        creator_client_id = _model_client_id(creator, "Кошелек создателя")
        if clean_client_id is not None and creator_client_id != clean_client_id:
            raise HTTPException(403, "Кошелек создателя не принадлежит указанному клиенту")
        if creator.status is not None and creator.status != "active":
            raise HTTPException(400, f"Кошелек создателя недоступен (статус: {creator.status})")

        receiver = locked_wallets.get(str(req.receiver_wallet_id))
        if not receiver:
            raise HTTPException(404, "Получатель контракта не найден")
        if receiver.status is not None and receiver.status != "active":
            raise HTTPException(400, f"Кошелек получателя недоступен (статус: {receiver.status})")

        creator_balance = Decimal(str(creator.balance))
        if creator_balance < req.amount:
            raise HTTPException(400, "Недостаточно средств для заморозки под контракт")

        # Замораживает средства создателя на эскроу
        creator.balance = creator_balance - req.amount
        creator.frozen_balance = Decimal(str(creator.frozen_balance)) + req.amount

        contract_id = str(uuid.uuid4())
        contract = SmartContract(
            id=contract_id,
            creator_wallet_id=creator.id,
            receiver_wallet_id=req.receiver_wallet_id,
            amount=req.amount,
            condition_type=req.condition_type,
            contract_code=req.contract_code,
            contract_spec=spec_json,
            contract_hash=resolved_hash,
            template_id=req.template_id,
            template_version=req.template_version,
            timezone=tz_name,
            scheduled_at=scheduled_at,
            expires_at=expires_at,
            allow_cancel=allow_cancel,
            condition_status="pending",
            status="active",
            idempotency_key=idem_key,
            created_at=get_moscow_now(),
        )
        db.add(contract)
        await db.flush()

        stored_contract = SmartContractResponse.model_validate(contract)
        effective_client_id = clean_client_id or creator_client_id
        receipt = get_receipt_signer().create_and_sign_receipt(
            action="ruble_smart_contract_create",
            data={
                "idempotency_key": idem_key,
                "client_id": effective_client_id,
                "contract_id": contract_id,
                "creator_wallet_id": str(creator.id),
                "receiver_wallet_id": str(req.receiver_wallet_id),
                "amount": canonical_amount(req.amount),
                "condition_type": req.condition_type,
                "contract_hash": resolved_hash,
                "template_id": req.template_id,
                "template_version": req.template_version,
                "timezone": tz_name,
                "scheduled_at": scheduled_at.isoformat() if scheduled_at else None,
                "expires_at": expires_at.isoformat() if expires_at else None,
                "allow_cancel": allow_cancel,
            },
            request_nonce=_ruble_request_nonce(request),
        )
        contract.response_payload = json.dumps(
            {
                "body": stored_contract.model_dump(mode="json", exclude={"signed_receipt"}),
                "signed_receipt": receipt,
            },
            ensure_ascii=False,
        )
        await db.commit()
        await db.refresh(contract)

        result_body = SmartContractResponse.model_validate(contract).model_dump(exclude={"signed_receipt"})
        _apply_ruble_receipt(response, receipt)
        log_info(
            "RubleAPI",
            f"Создан смарт-контракт от {wallet_id} для {req.receiver_wallet_id} на {req.amount}",
        )
        return SmartContractResponse.model_validate({**result_body, "signed_receipt": receipt})


@router.get(
    "/wallets/{wallet_id}/smart-contracts",
    response_model=list[SmartContractResponse],
    dependencies=_DIGITAL_DEPS,
)
async def get_smart_contracts(wallet_id: str) -> list[SmartContractResponse]:
    """Возвращает смарт-контракты, где кошелёк является инициатором или получателем."""
    async with ruble_db() as db:
        result = await db.execute(
            select(SmartContract)
            .options(selectinload(SmartContract.events))
            .where((SmartContract.creator_wallet_id == wallet_id) | (SmartContract.receiver_wallet_id == wallet_id))
        )
        return [SmartContractResponse.model_validate(c) for c in result.scalars().all()]


@router.get("/smart-contracts/{contract_id}", response_model=SmartContractResponse, dependencies=_DIGITAL_DEPS)
async def get_smart_contract(contract_id: str) -> SmartContractResponse:
    """Возвращает детальную карточку смарт-контракта с подтверждёнными событиями."""
    async with ruble_db() as db:
        contract = await db.scalar(
            select(SmartContract)
            .options(selectinload(SmartContract.events))
            .where(SmartContract.id == contract_id)
        )
        if not contract:
            raise HTTPException(404, "Смарт-контракт не найден")
        return SmartContractResponse.model_validate(contract)


@router.get("/clients/{client_id}/smart-contracts/{contract_id}/settlement", dependencies=_DIGITAL_DEPS)
async def get_contract_settlement(client_id: str, contract_id: str, request: Request, response: Response) -> dict:
    """Подписывает итог, зафиксированный вместе с расчётом эскроу, для участника контракта."""
    nonce = getattr(request.state, "enclave_nonce", None)
    if not nonce:
        raise HTTPException(403, "Для сверки расчёта требуется подписанный запрос")
    async with ruble_db() as db:
        contract = await db.scalar(select(SmartContract).where(SmartContract.id == contract_id))
        if contract is None:
            raise HTTPException(404, "Подтверждённый расчёт смарт-контракта не найден")
        party_wallets = (
            await db.execute(
                select(Wallet).where(Wallet.id.in_((contract.creator_wallet_id, contract.receiver_wallet_id)))
            )
        ).scalars().all()
        party_client_ids = {
            str(wallet.client_id)
            for wallet in party_wallets
            if getattr(wallet, "client_id", None)
        }
        if str(client_id) not in party_client_ids:
            raise HTTPException(403, "Клиент не является участником смарт-контракта")
        if (
            contract.status not in {"executed", "expired", "cancelled", "failed"}
            or not contract.contract_hash
            or contract.settled_paid_amount is None
            or contract.settled_refund_amount is None
        ):
            raise HTTPException(404, "Подтверждённый расчёт смарт-контракта не найден")
        receipt = get_receipt_signer().create_and_sign_receipt(
            action="ruble_smart_contract_settlement",
            data={
                "client_id": client_id,
                "contract_id": contract_id,
                "contract_hash": contract.contract_hash,
                "creator_wallet_id": str(contract.creator_wallet_id),
                "receiver_wallet_id": str(contract.receiver_wallet_id),
                "amount": canonical_amount(contract.amount),
                "contract_status": contract.status,
                "paid_amount": canonical_amount(contract.settled_paid_amount),
                "refunded_amount": canonical_amount(contract.settled_refund_amount),
            },
            request_nonce=str(nonce),
        )
    _apply_ruble_receipt(response, receipt)
    return {"signed_receipt": receipt}


@router.post(
    "/smart-contracts/{contract_id}/cancel",
    response_model=SmartContractResponse,
    dependencies=_DIGITAL_DEPS,
)
async def cancel_smart_contract(
    contract_id: str,
    req: CancelContractRequest | None = None,
    request: Request = None,
    response: Response = None,
) -> SmartContractResponse:
    """Идемпотентно отменяет активный смарт-контракт и возвращает зарезервированный эскроу."""
    req_data = req or CancelContractRequest()
    idem_key = _require_ruble_key(request, req_data.idempotency_key)
    async with _ruble_key_guard(f"contract:{idem_key}"):
        return await _cancel_smart_contract(contract_id, req_data, idem_key, request, response)


async def _cancel_smart_contract(
    contract_id: str,
    req_data: CancelContractRequest,
    idem_key: str,
    request: Request | None,
    response: Response | None,
) -> SmartContractResponse:
    """Возвращает полный резерв один раз и сохраняет подписанный результат отмены."""
    clean_client_id = _normalize_client_id(req_data.client_id)
    async with ruble_db() as db:
        other_cancel = await db.scalar(
            select(SmartContract).where(SmartContract.cancel_idempotency_key == idem_key)
        )
        if getattr(other_cancel, "cancel_idempotency_key", None) == idem_key and str(other_cancel.id) != str(
            contract_id
        ):
            raise HTTPException(409, _KEY_CONFLICT)

        same_create_key = await db.scalar(select(SmartContract).where(SmartContract.idempotency_key == idem_key))
        if getattr(same_create_key, "idempotency_key", None) == idem_key:
            raise HTTPException(409, _KEY_CONFLICT)

        contract = await db.scalar(
            select(SmartContract)
            .options(selectinload(SmartContract.events))
            .where(SmartContract.id == contract_id)
            .with_for_update()
        )
        if not contract:
            raise HTTPException(404, "Смарт-контракт не найден")

        if getattr(contract, "cancel_idempotency_key", None) == idem_key:
            stored = _signed_ruble_response(
                contract,
                idem_key,
                key_attr="cancel_idempotency_key",
                payload_attr="cancel_response_payload",
            )
            if stored is None:
                raise HTTPException(409, _KEY_CONFLICT)
            receipt = stored["signed_receipt"]
            receipt_data = _receipt_fields(receipt)
            if _receipt_action(receipt) != "ruble_smart_contract_cancel" or str(
                receipt_data.get("contract_id")
            ) != str(contract_id):
                raise HTTPException(409, _KEY_CONFLICT)
            if clean_client_id is not None and str(receipt_data.get("client_id") or "").strip() != clean_client_id:
                raise HTTPException(409, _KEY_CONFLICT)
            if req_data.reason is not None and receipt_data.get("reason") != req_data.reason:
                raise HTTPException(409, _KEY_CONFLICT)
            _apply_ruble_receipt(response, receipt)
            return SmartContractResponse.model_validate({**stored["body"], "signed_receipt": receipt})

        creator = await db.scalar(
            select(Wallet).where(Wallet.id == contract.creator_wallet_id).with_for_update()
        )
        if not creator:
            raise HTTPException(404, "Кошелек создателя контракта не найден")
        creator_client_id = _model_client_id(creator, "Кошелек создателя")
        if clean_client_id is not None and creator_client_id != clean_client_id:
            raise HTTPException(403, "Смарт-контракт не принадлежит указанному клиенту")
        if getattr(contract, "allow_cancel", True) is False:
            raise HTTPException(409, "Отмена данного смарт-контракта запрещена условиями контракта")
        if contract.status != "active":
            raise HTTPException(409, f"Невозможно отменить смарт-контракт в статусе '{contract.status}'")

        contract_amount = Decimal(str(contract.amount))
        frozen = Decimal(str(creator.frozen_balance))
        if frozen < contract_amount:
            raise HTTPException(409, "Зарезервированных средств недостаточно для подтверждения отмены")
        refund = contract_amount
        creator.frozen_balance = frozen - refund
        creator.balance = Decimal(str(creator.balance)) + refund

        contract.status = "cancelled"
        contract.settled_paid_amount = Decimal("0.00")
        contract.settled_refund_amount = refund
        contract.cancelled_at = get_moscow_now()
        contract.cancel_idempotency_key = idem_key

        stored_contract = SmartContractResponse.model_validate(contract)
        effective_client_id = clean_client_id or creator_client_id
        receipt = get_receipt_signer().create_and_sign_receipt(
            action="ruble_smart_contract_cancel",
            data={
                "idempotency_key": idem_key,
                "client_id": effective_client_id,
                "contract_id": str(contract.id),
                "contract_hash": getattr(contract, "contract_hash", None),
                "status": "cancelled",
                "creator_wallet_id": str(contract.creator_wallet_id),
                "receiver_wallet_id": str(contract.receiver_wallet_id),
                "refunded_amount": canonical_amount(refund),
                "reason": req_data.reason,
            },
            request_nonce=_ruble_request_nonce(request),
        )
        contract.cancel_response_payload = json.dumps(
            {
                "body": stored_contract.model_dump(mode="json", exclude={"signed_receipt"}),
                "signed_receipt": receipt,
            },
            ensure_ascii=False,
        )
        await db.commit()
        await db.refresh(contract)

        result_body = SmartContractResponse.model_validate(contract).model_dump(exclude={"signed_receipt"})
        _apply_ruble_receipt(response, receipt)
        log_info("RubleAPI", f"Смарт-контракт {contract_id} отменён, возвращено {refund}")
        return SmartContractResponse.model_validate({**result_body, "signed_receipt": receipt})


def _extract_contract_spec(contract: object) -> dict[str, Any]:
    """Безопасно извлекает словарь спецификации из ORM-объекта смарт-контракта."""
    raw_spec = getattr(contract, "contract_spec", None)
    if isinstance(raw_spec, dict):
        return raw_spec
    if isinstance(raw_spec, str) and raw_spec.strip():
        parsed = json.loads(raw_spec)
        if isinstance(parsed, dict):
            return parsed
    return {}


def _verify_authorized_oracle(spec: dict[str, Any], oracle_name: str, event_type: str | None) -> None:
    """Проверяет явное разрешение источника для события или агрегированного условия."""
    try:
        sources = contract_oracle_sources(spec)
        aggregate = frozenset(contract_event_name(name) for name in spec.get("trusted_oracles") or ())
    except ValueError as error:
        raise HTTPException(403, "Спецификация не содержит допустимой политики источников") from error
    if event_type is not None:
        if event_type not in sources:
            raise HTTPException(400, f"Событие '{event_type}' не объявлено в спецификации контракта")
        allowed = sources[event_type]
    else:
        if sources:
            raise HTTPException(400, "Контракт использует именованные события; необходимо указать event_type")
        if not spec:
            return
        allowed = aggregate
    if oracle_name not in allowed:
        raise HTTPException(403, "Источник оракула не авторизован для указанного условия")


@router.post("/smart-contracts/{contract_id}/condition", dependencies=[Depends(verify_oracle_token)])
async def update_contract_condition(
    contract_id: str,
    req: ConditionUpdateRequest,
    request: Request = None,
    response: Response = None,
):
    """Доверенно обновляет условие или конкретное событие смарт-контракта по подписи оракула."""
    if req.status not in ["fulfilled", "failed"]:
        raise HTTPException(400, "Неверный статус условия. Разрешены только 'fulfilled' или 'failed'")

    try:
        clean_event_type = contract_event_name(req.event_type) if req.event_type is not None else None
        oracle_name = contract_oracle_name(req.oracle_name)
    except ValueError as error:
        raise HTTPException(400, str(error)) from error
    nonce = req.nonce or (request.headers.get("X-Nonce") if request else None)
    timestamp = req.timestamp or (request.headers.get("X-Timestamp") if request else None)

    # Криптографическая валидация подписи оракула (SEC-08, SEC-14)
    if req.signature:
        strict_sec = os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes")
        default_req = "true" if strict_sec else "false"
        require_nonce_ts = os.getenv("REQUIRE_ORACLE_NONCE_TIMESTAMP", default_req).lower() in (
            "true",
            "1",
            "yes",
        )
        if require_nonce_ts and (not nonce or not timestamp):
            raise HTTPException(
                400,
                detail="Для проверки подписи оракула обязательны заголовок/поле X-Nonce и X-Timestamp",
            )
        try:
            is_valid, sig_err = get_oracle_verifier().verify_condition_signature(
                contract_id=contract_id,
                status=req.status,
                oracle_name=oracle_name,
                signature_b64=req.signature,
                nonce=nonce,
                timestamp=timestamp,
                event_type=clean_event_type,
            )
        except NonceStoreUnavailable as error:
            raise HTTPException(503, "Проверка уникальности события недоступна") from error
        if not is_valid:
            log_error(
                "RubleAPI",
                f"Недействительная цифровая подпись оракула для контракта {contract_id}: {sig_err}",
            )
            if "Replay-атака" in sig_err or "уже был использован" in sig_err:
                raise HTTPException(409, detail=sig_err)
            raise HTTPException(403, detail=f"Недействительная цифровая подпись оракула: {sig_err}")
    elif os.getenv("REQUIRE_ORACLE_SIGNATURE", "true").lower() in ("true", "1", "yes"):
        raise HTTPException(401, detail="Требуется цифровая подпись оракула")

    idempotent_replay = False
    async with ruble_db() as db:
        contract = await db.scalar(select(SmartContract).where(SmartContract.id == contract_id).with_for_update())
        if not contract:
            log_error("RubleAPI", f"Оракул запросил несуществующий контракт {contract_id}")
            raise HTTPException(404, "Смарт-контракт не найден")

        if contract.status != "active":
            raise HTTPException(400, f"Контракт не активен (текущий статус: {contract.status})")

        accepted_at = datetime.now(UTC)
        raw_expires_at = getattr(contract, "expires_at", None)
        if raw_expires_at is not None:
            expires_utc = _normalize_contract_dt(raw_expires_at, None)
            if expires_utc is not None and accepted_at >= expires_utc:
                raise HTTPException(409, "Срок действия смарт-контракта истёк; запоздалое событие отклонено")

        spec = _extract_contract_spec(contract)
        if getattr(contract, "contract_spec", None) and not spec:
            raise HTTPException(403, "Спецификация не содержит допустимой политики источников")
        _verify_authorized_oracle(spec, oracle_name, clean_event_type)

        raw_required = spec.get("required_events")
        required_events = (
            [str(ev).strip() for ev in raw_required if str(ev).strip()]
            if isinstance(raw_required, (list, tuple))
            else []
        )
        if clean_event_type is not None:
            existing_event = await db.scalar(
                select(SmartContractEvent).where(
                    SmartContractEvent.contract_id == contract_id,
                    SmartContractEvent.event_type == clean_event_type,
                )
            )
            if (
                getattr(existing_event, "contract_id", None) == contract_id
                and getattr(existing_event, "event_type", None) == clean_event_type
            ):
                if getattr(existing_event, "status", None) == req.status:
                    idempotent_replay = True
                else:
                    raise HTTPException(
                        409,
                        f"Событие '{clean_event_type}' уже зафиксировано со статусом '{existing_event.status}'",
                    )

            if not idempotent_replay:
                new_event = SmartContractEvent(
                    id=str(uuid.uuid4()),
                    contract_id=contract_id,
                    event_type=clean_event_type,
                    status=req.status,
                    oracle_name=oracle_name,
                    reason=req.reason,
                    nonce=str(nonce) if nonce is not None else None,
                    signature=req.signature,
                    occurred_at=accepted_at,
                )
                db.add(new_event)
                await db.flush()

                events_res = await db.execute(
                    select(SmartContractEvent).where(SmartContractEvent.contract_id == contract_id)
                )
                events_by_type: dict[str, str] = {}
                for ev in events_res.scalars().all():
                    if getattr(ev, "contract_id", None) == contract_id and getattr(ev, "event_type", None):
                        events_by_type[str(ev.event_type)] = str(ev.status)
                events_by_type[clean_event_type] = req.status

                if any(st == "failed" for st in events_by_type.values()):
                    contract.condition_status = "failed"
                elif required_events:
                    contract.condition_status = (
                        "fulfilled"
                        if all(events_by_type.get(ev_name) == "fulfilled" for ev_name in required_events)
                        else "pending"
                    )
                else:
                    contract.condition_status = "fulfilled" if req.status == "fulfilled" else "pending"

                await db.commit()
                await db.refresh(contract)
        else:
            if required_events:
                raise HTTPException(
                    400,
                    "Контракт использует именованные события; необходимо указать event_type",
                )
            if contract.condition_status in ["fulfilled", "failed"]:
                raise HTTPException(
                    409,
                    f"Условие контракта уже зафиксировано со статусом '{contract.condition_status}'",
                )
            contract.condition_status = req.status
            await db.commit()
            await db.refresh(contract)

    log_info(
        "RubleAPI",
        f"Оракул '{oracle_name}' обновил условие контракта {contract_id} "
        f"(event_type={clean_event_type}, status={req.status}, condition_status={contract.condition_status})",
    )

    request_nonce = _ruble_request_nonce(request)
    receipt_data: dict[str, Any] = {
        "contract_id": contract_id,
        "new_condition_status": contract.condition_status,
        "oracle_name": oracle_name,
    }
    if clean_event_type is not None:
        receipt_data["event_type"] = clean_event_type
        receipt_data["event_status"] = req.status
        receipt_data["idempotent_replay"] = idempotent_replay

    receipt = get_receipt_signer().create_and_sign_receipt(
        action="ruble_condition_update",
        data=receipt_data,
        request_nonce=request_nonce,
    )
    _apply_ruble_receipt(response, receipt)
    result: dict[str, Any] = {
        "status": "success",
        "contract_id": contract_id,
        "new_condition_status": contract.condition_status,
        "oracle_name": oracle_name,
        "signed_receipt": receipt,
    }
    if clean_event_type is not None:
        result["event_type"] = clean_event_type
        result["event_status"] = req.status
    return result


async def _find_ruble_operation_receipt(client_id: str, action: str, key: str) -> dict | None:
    """Находит сохранённую квитанцию операции цифрового рубля, принадлежащей клиенту."""
    if action not in _SUPPORTED_ACTIONS:
        return None
    async with ruble_db() as rdb:
        if action in ("ruble_wallet_fund", "ruble_wallet_withdraw", "ruble_transfer"):
            row = await rdb.scalar(select(RubleTransaction).where(RubleTransaction.idempotency_key == key))
            try:
                stored = _signed_ruble_response(row, key)
                if stored is None and action != "ruble_transfer":
                    stored = _signed_ruble_response(await rdb.get(RubleCrossLedgerIntent, key), key)
            except ValueError:
                return None
        elif action == "ruble_smart_contract_create":
            row = await rdb.scalar(select(SmartContract).where(SmartContract.idempotency_key == key))
            if getattr(row, "idempotency_key", None) != key:
                return None
            try:
                stored = _signed_ruble_response(row, key)
            except ValueError:
                return None
        else:
            row = await rdb.scalar(select(SmartContract).where(SmartContract.cancel_idempotency_key == key))
            if getattr(row, "cancel_idempotency_key", None) != key:
                return None
            try:
                stored = _signed_ruble_response(
                    row,
                    key,
                    key_attr="cancel_idempotency_key",
                    payload_attr="cancel_response_payload",
                )
            except ValueError:
                return None

        if stored is None:
            return None
        receipt = stored["signed_receipt"]
        data = _receipt_fields(receipt)
        if (
            _receipt_action(receipt) != action
            or str(data.get("client_id") or "") != str(client_id)
            or str(data.get("idempotency_key") or "") != str(key)
        ):
            return None
        return receipt


def _emit_ruble_operation_receipt(receipt: dict | None, response: Response | None) -> dict:
    """Возвращает найденную квитанцию или HTTP 404 при её отсутствии."""
    if receipt is None:
        raise HTTPException(404, "Подписанная квитанция операции не найдена")
    _apply_ruble_receipt(response, receipt)
    return {"signed_receipt": receipt}


@router.get("/clients/{client_id}/operations/{action}/{idempotency_key}", dependencies=_DIGITAL_DEPS)
async def get_ruble_operation_receipt(
    client_id: str,
    action: str,
    idempotency_key: str,
    response: Response = None,
) -> dict:
    """Возвращает сохранённую подписанную квитанцию операции цифрового рубля без повторной проводки."""
    receipt = await _find_ruble_operation_receipt(client_id, action, idempotency_key)
    return _emit_ruble_operation_receipt(receipt, response)


async def _recover_ruble_withdraw(client_id: str, key: str, recovery_nonce: str) -> dict | None:
    """Сверяет зависший вывод цифрового рубля с банком и фиксирует итог без дублей."""
    async with ruble_db() as rdb:
        rtx = await rdb.scalar(
            select(RubleTransaction).where(RubleTransaction.idempotency_key == key).with_for_update()
        )
        if getattr(rtx, "idempotency_key", None) != key:
            return None
        if getattr(rtx, "sender_wallet_id", None) is None:
            return None
        intent = _read_intent(getattr(rtx, "response_payload", None))
        if intent is None or intent.get("action") not in (None, "ruble_wallet_withdraw"):
            return None
        wallet = await rdb.scalar(select(Wallet).where(Wallet.id == rtx.sender_wallet_id).with_for_update())
        if wallet is None or not str(wallet.client_id or "").strip() or str(wallet.client_id).strip() != str(client_id):
            return None
        if intent.get("client_id") is not None and str(intent.get("client_id")) != str(client_id):
            return None

        wallet_id = str(wallet.id)
        bank_account_id = str(intent.get("bank_account_id") or "")
        amount = Decimal(str(intent.get("amount") or rtx.amount))
        orig_nonce = intent.get("request_nonce") or recovery_nonce

        state = await _bank_movement_state(
            key,
            "transfer_in_ruble",
            bank_account_id,
            amount,
            "income",
            allow_conflict=True,
        )
        if state == "posted":
            receipt = get_receipt_signer().create_and_sign_receipt(
                action="ruble_wallet_withdraw",
                data={
                    "idempotency_key": key,
                    "client_id": client_id,
                    "wallet_id": wallet_id,
                    "bank_account_id": bank_account_id,
                    "amount": canonical_amount(amount),
                },
                request_nonce=orig_nonce,
                status="completed",
            )
            rtx.response_payload = json.dumps({"status": "success", "signed_receipt": receipt}, ensure_ascii=False)
            await rdb.commit()
            return receipt

        if state in {"absent", "conflict"}:
            wallet.balance = Decimal(str(wallet.balance)) + amount
            rtx.status = "failed"
            reason = "bank_idempotency_conflict" if state == "conflict" else "bank_movement_absent"
            receipt = get_receipt_signer().create_and_sign_receipt(
                action="ruble_wallet_withdraw",
                data={
                    "idempotency_key": key,
                    "client_id": client_id,
                    "wallet_id": wallet_id,
                    "bank_account_id": bank_account_id,
                    "amount": canonical_amount(amount),
                    "reason": reason,
                },
                request_nonce=orig_nonce,
                status="rejected",
            )
            rtx.response_payload = json.dumps(
                {"status": "rejected", "signed_receipt": receipt},
                ensure_ascii=False,
            )
            await rdb.commit()
            return receipt

        raise HTTPException(503, "Состояние банковской проводки требует повторной сверки")


async def _recover_unposted_cross_intent(client_id: str, action: str, key: str) -> dict | None:
    """Подтверждает отказ, если не осталось ни рублёвой, ни соответствующей банковской проводки."""
    async with ruble_db() as db:
        row = await db.get(RubleCrossLedgerIntent, key)
        if row is None:
            return None
        binding = _read_intent(row.intent_payload)
        if binding is None or binding.get("action") != action or binding.get("client_id") != client_id:
            return None
        stored = _signed_ruble_response(row, key)
        if stored is not None:
            return stored["signed_receipt"]
        if await db.scalar(select(RubleTransaction).where(RubleTransaction.idempotency_key == key)) is not None:
            return None

        wallet_id = str(binding["wallet_id"])
        account_id = str(binding["bank_account_id"])
        amount = Decimal(str(binding["amount"]))
        is_fund = action == "ruble_wallet_fund"
        state = await _bank_movement_state(
            key,
            f"transfer_out_ruble:{wallet_id}" if is_fund else "transfer_in_ruble",
            account_id,
            amount,
            "expense" if is_fund else "income",
            allow_conflict=True,
        )
        if state not in {"absent", "conflict"}:
            raise HTTPException(503, "Состояние банковской проводки требует повторной сверки")

        receipt = get_receipt_signer().create_and_sign_receipt(
            action=action,
            data={
                "idempotency_key": key,
                "client_id": client_id,
                "wallet_id": wallet_id,
                "bank_account_id": account_id,
                "amount": canonical_amount(amount),
                "reason": "bank_movement_absent" if state == "absent" else "bank_idempotency_conflict",
            },
            request_nonce=binding["request_nonce"],
            status="rejected",
        )
        row.response_payload = json.dumps({"status": "rejected", "signed_receipt": receipt}, ensure_ascii=False)
        await db.commit()
        return receipt


async def _recover_ruble_fund(client_id: str, key: str, recovery_nonce: str) -> dict | None:
    """Сверяет зависшее пополнение кошелька с банком и завершает либо компенсирует его."""
    async with ruble_db() as rdb:
        rtx = await rdb.scalar(
            select(RubleTransaction).where(RubleTransaction.idempotency_key == key).with_for_update()
        )
        if getattr(rtx, "idempotency_key", None) == key:
            if getattr(rtx, "sender_wallet_id", None) is not None:
                return None
            intent = _read_intent(getattr(rtx, "response_payload", None))
            if intent is not None and intent.get("action") not in (None, "ruble_wallet_fund"):
                return None
            wallet = await rdb.scalar(select(Wallet).where(Wallet.id == rtx.receiver_wallet_id).with_for_update())
            if (
                wallet is None
                or not str(wallet.client_id or "").strip()
                or str(wallet.client_id).strip() != str(client_id)
            ):
                return None
            if (
                intent is not None
                and intent.get("client_id") is not None
                and str(intent["client_id"]) != str(client_id)
            ):
                return None

            wallet_id = str(wallet.id)
            amount = Decimal(str((intent or {}).get("amount") or rtx.amount))
            bank_account_id = str((intent or {}).get("bank_account_id") or "")
            orig_nonce = (intent or {}).get("request_nonce") or recovery_nonce

            if not bank_account_id:
                async with bank_db() as bdb:
                    claim = await bdb.scalar(select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == key))
                    if getattr(claim, "key", None) == key:
                        bank_account_id = str(claim.account_id)

            state = await _bank_movement_state(
                key,
                f"transfer_out_ruble:{wallet_id}",
                bank_account_id,
                amount,
                "expense",
                allow_conflict=True,
            )
            if state == "posted":
                receipt = get_receipt_signer().create_and_sign_receipt(
                    action="ruble_wallet_fund",
                    data={
                        "idempotency_key": key,
                        "client_id": client_id,
                        "wallet_id": wallet_id,
                        "bank_account_id": bank_account_id,
                        "amount": canonical_amount(amount),
                    },
                    request_nonce=orig_nonce,
                    status="completed",
                )
                rtx.response_payload = json.dumps({"status": "success", "signed_receipt": receipt}, ensure_ascii=False)
                await rdb.commit()
                return receipt

            if state in {"absent", "conflict"}:
                wallet_bal = Decimal(str(wallet.balance))
                if wallet_bal < amount:
                    raise HTTPException(409, "Недостаточно средств на кошельке для отката неподтверждённого пополнения")
                wallet.balance = wallet_bal - amount
                rtx.status = "failed"
                reason = "bank_idempotency_conflict" if state == "conflict" else "bank_movement_absent"
                receipt = get_receipt_signer().create_and_sign_receipt(
                    action="ruble_wallet_fund",
                    data={
                        "idempotency_key": key,
                        "client_id": client_id,
                        "wallet_id": wallet_id,
                        "bank_account_id": bank_account_id,
                        "amount": canonical_amount(amount),
                        "reason": reason,
                    },
                    request_nonce=orig_nonce,
                    status="rejected",
                )
                rtx.response_payload = json.dumps(
                    {"status": "rejected", "signed_receipt": receipt},
                    ensure_ascii=False,
                )
                await rdb.commit()
                return receipt

            raise HTTPException(503, "Состояние банковской проводки требует повторной сверки")

        async with bank_db() as bdb:
            claim = await bdb.scalar(select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == key))
            if getattr(claim, "key", None) != key:
                return None
            op_type = str(getattr(claim, "operation_type", ""))
            if not op_type.startswith("transfer_out_ruble:") or getattr(claim, "direction", None) != "expense":
                return None
            wallet_id = op_type.split("transfer_out_ruble:", 1)[1]
            bank_account_id = str(claim.account_id)
            amount = Decimal(str(claim.amount))

        bound = await rdb.get(RubleCrossLedgerIntent, key)
        binding = _read_intent(bound.intent_payload) if bound is not None else None
        if binding is not None and not _intent_matches(
            bound.intent_payload,
            wallet_id,
            bank_account_id,
            amount,
            action="ruble_wallet_fund",
            client_id=client_id,
        ):
            return None

        state = await _bank_movement_state(
            key,
            f"transfer_out_ruble:{wallet_id}",
            bank_account_id,
            amount,
            "expense",
            allow_conflict=True,
        )
        if state == "unknown":
            raise HTTPException(503, "Состояние банковской проводки требует повторной сверки")
        if state != "posted":
            return None

        wallet = await rdb.scalar(select(Wallet).where(Wallet.id == wallet_id).with_for_update())
        if (
            wallet is None
            or not str(wallet.client_id or "").strip()
            or str(wallet.client_id).strip() != str(client_id)
            or wallet.status not in (None, "active")
        ):
            if binding is not None:
                await _compensate_bank_debit(bank_account_id, amount, key)
            return None

        wallet.balance = Decimal(str(wallet.balance)) + amount
        receipt = get_receipt_signer().create_and_sign_receipt(
            action="ruble_wallet_fund",
            data={
                "idempotency_key": key,
                "client_id": client_id,
                "wallet_id": wallet_id,
                "bank_account_id": bank_account_id,
                "amount": canonical_amount(amount),
            },
            request_nonce=(binding or {}).get("request_nonce") or recovery_nonce,
            status="completed",
        )
        rdb.add(
            RubleTransaction(
                id=str(uuid.uuid4()),
                receiver_wallet_id=wallet.id,
                amount=amount,
                idempotency_key=key,
                status="completed",
                timestamp=get_moscow_now(),
                response_payload=json.dumps({"status": "success", "signed_receipt": receipt}, ensure_ascii=False),
            )
        )
        await rdb.commit()
        return receipt


@router.post("/clients/{client_id}/operations/{action}/{idempotency_key}/recover", dependencies=_DIGITAL_DEPS)
async def recover_ruble_operation(
    client_id: str,
    action: str,
    idempotency_key: str,
    request: Request,
    response: Response = None,
) -> dict:
    """Безопасно завершает или компенсирует зависшую операцию цифрового рубля по проверенному следу."""
    enclave_nonce = getattr(request.state, "enclave_nonce", None)
    if not enclave_nonce:
        raise HTTPException(403, "Для восстановления операции цифрового рубля требуется подписанный запрос")

    if action in {"ruble_wallet_fund", "ruble_wallet_withdraw"}:
        async with _ruble_key_guard(idempotency_key):
            receipt = await _find_ruble_operation_receipt(client_id, action, idempotency_key)
            if receipt is None and action == "ruble_wallet_withdraw":
                receipt = await _recover_ruble_withdraw(client_id, idempotency_key, str(enclave_nonce))
            elif receipt is None:
                receipt = await _recover_ruble_fund(client_id, idempotency_key, str(enclave_nonce))
            if receipt is None:
                receipt = await _recover_unposted_cross_intent(client_id, action, idempotency_key)
    else:
        receipt = await _find_ruble_operation_receipt(client_id, action, idempotency_key)
    return _emit_ruble_operation_receipt(receipt, response)
