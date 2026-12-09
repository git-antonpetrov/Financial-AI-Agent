"""Обслуживает счета, карты, переводы и автоплатежи банковской симуляции."""

from __future__ import annotations

import json
import random
from collections import Counter, defaultdict
from datetime import date
from decimal import Decimal, InvalidOperation
from typing import Literal

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response
from sqlalchemy.exc import IntegrityError
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.future import select

from src.simulations.core.bank_claims import remember_bank_movement, same_amount
from src.simulations.api.core.auth import verify_bank_token
from src.simulations.api.schemas.responses import (
    AccountResponse,
    AutoPaymentResponse,
    BankAnalyticsTransactionResponse,
    BankCertificatesInfoResponse,
    CardResponse,
    TariffResponse,
    TransactionResponse,
)
from src.simulations.core.crypto import get_bank_ca, get_receipt_signer
from src.simulations.core.utils.console_logger import log_error, log_info, log_success
from src.simulations.db.bank.db.client import get_async_session_maker
from src.simulations.db.bank.db.models import (
    Account,
    AutoPayment,
    BankIdempotencyClaim,
    Card,
    IdempotencyRecord,
    Tariff,
    Transaction,
)

router = APIRouter(dependencies=[Depends(verify_bank_token)])
pki_router = APIRouter(tags=["Bank PKI"])


@pki_router.get("/ca/certificate", response_model=BankCertificatesInfoResponse)
async def get_bank_certificate_info():
    """
    Публичный эндпоинт сертификатов Root CA и Банка для верификации Анклавом.
    """
    ca = get_bank_ca()
    return {
        "root_ca_pem": ca.get_ca_cert_pem(),
        "bank_cert_pem": ca.get_bank_cert_pem(),
        "bank_fingerprint": ca.get_bank_cert_fingerprint(),
        "signer_cn": "Financial AI Simulation Bank",
    }


@pki_router.get("/ca/root-cert.pem", response_class=PlainTextResponse)
async def get_root_ca_pem():
    """Возвращает сертификат Root CA в PEM-формате."""
    return get_bank_ca().get_ca_cert_pem()


@pki_router.get("/ca/bank-cert.pem", response_class=PlainTextResponse)
async def get_bank_cert_pem():
    """Возвращает сертификат Банка в PEM-формате."""
    return get_bank_ca().get_bank_cert_pem()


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


def _amounts_equal(left: object, right: object) -> bool:
    """Сравнивает две денежные величины с точностью до копейки.

    Аргументы:
        left: Сохранённая сумма.
        right: Сумма текущего запроса.

    Возвращает:
        True, если обе величины задают одну сумму.
    """
    try:
        return Decimal(str(left)).quantize(Decimal("0.01")) == Decimal(str(right)).quantize(Decimal("0.01"))
    except (InvalidOperation, ValueError):
        return False


def _cached_transfer_matches(record: object, data: TransferRequest) -> bool:
    """Проверяет, что кэш перевода описывает тот же счёт, назначение и сумму.

    Аргументы:
        record: Запись идемпотентности перевода.
        data: Текущий запрос перевода.

    Возвращает:
        True, если ключ занят этим же переводом.
    """
    op_type = getattr(record, "operation_type", None) or "bank_transfer"
    if op_type != "bank_transfer":
        return False
    if str(getattr(record, "from_account_id", "")) != str(data.from_account_id):
        return False
    if not _amounts_equal(getattr(record, "amount", None), data.amount):
        return False
    if data.to_account_id and str(getattr(record, "to_account_id", "")) != str(data.to_account_id):
        return False
    raw = getattr(record, "response_payload", None)
    if not isinstance(raw, str) or not raw.strip():
        return data.to_account_id is not None
    parsed = json.loads(raw)
    receipt = parsed.get("signed_receipt") if isinstance(parsed, dict) else None
    receipt_data = _receipt_fields(receipt)
    if not receipt_data:
        return data.to_account_id is not None
    if str(receipt_data.get("from_account_id", "")) != str(data.from_account_id):
        return False
    if not _amounts_equal(receipt_data.get("amount"), data.amount):
        return False
    if str(receipt_data.get("destination", "")) != str(data.destination):
        return False
    if str(receipt_data.get("transfer_type", "")) != str(data.transfer_type):
        return False
    if data.to_account_id and str(receipt_data.get("to_account_id", "")) != str(data.to_account_id):
        return False
    return True


def get_db():
    """Возвращает асинхронную сессию банковской базы."""
    session_maker = get_async_session_maker()
    return session_maker()


# --- Схемы данных (Pydantic) ---


def _extract_idempotency_header(request: Request | None, explicit_header: str | None = None) -> str | None:
    """Извлекает очищенный заголовок ``X-Idempotency-Key`` из HTTP-запроса или аргумента."""
    if request is not None:
        raw_header = request.headers.get("X-Idempotency-Key")
        if isinstance(raw_header, str) and raw_header.strip():
            return raw_header.strip()
    elif isinstance(explicit_header, str) and explicit_header.strip():
        return explicit_header.strip()
    return None


def _request_nonce_from(request: Request | None) -> str | None:
    """Возвращает ``request_nonce`` из состояния анклава или заголовка ``X-Nonce``."""
    if request is None:
        return None
    return getattr(request.state, "enclave_nonce", None) or request.headers.get("X-Nonce")


def _apply_bank_receipt_headers(response: Response | None, receipt: object) -> None:
    """Записывает криптографические заголовки квитанции в HTTP-ответ при их наличии."""
    if response is None or not isinstance(receipt, dict):
        return
    if isinstance(receipt.get("signature"), str) and receipt["signature"]:
        response.headers["X-Bank-Signature"] = receipt["signature"]
    if receipt.get("cert_fingerprint"):
        response.headers["X-Bank-Cert-Fingerprint"] = receipt["cert_fingerprint"]
    if receipt.get("bank_cert_serial"):
        response.headers["X-Bank-Cert-Serial"] = str(receipt["bank_cert_serial"])


class TransferRequest(BaseModel):
    """Схема запроса для перевода средств внутри банка с точностью до копеек."""

    from_account_id: str
    to_account_id: str | None = None
    amount: Decimal = Field(
        ...,
        gt=Decimal("0.00"),
        decimal_places=2,
        allow_inf_nan=False,
        description="Сумма перевода (строго больше нуля)",
    )
    transfer_type: Literal["account", "phone", "card"]  # Типы: 'account', 'phone', 'card'
    destination: str  # Номер счета, номер телефона или номер карты
    description: str | None = None
    idempotency_key: str | None = None

    @field_validator("transfer_type", mode="before")
    @classmethod
    def _strip_transfer_type(cls, value: object) -> object:
        """Удаляет пробелы по краям типа перевода до проверки допустимых значений."""
        return value.strip() if isinstance(value, str) else value


class AutoPaymentCreate(BaseModel):
    """Схема запроса для создания нового автоплатежа с точностью до копеек."""

    amount: Decimal = Field(
        ...,
        gt=Decimal("0.00"),
        decimal_places=2,
        allow_inf_nan=False,
        description="Сумма автоплатежа (строго больше нуля)",
    )
    recipient: str = Field(..., min_length=1, description="Получатель автоплатежа")
    schedule: Literal["monthly", "weekly"]  # Расписание: 'monthly', 'weekly'
    next_payment_date: date
    idempotency_key: str | None = None

    @field_validator("recipient", "schedule", mode="before")
    @classmethod
    def _strip_required_text(cls, value: object) -> object:
        """Удаляет пробелы по краям строковых полей перед проверкой минимальной длины."""
        return value.strip() if isinstance(value, str) else value


# --- Эндпоинты ---


@router.get("/accounts/by-client/{client_id}", response_model=list[AccountResponse])
async def get_accounts(client_id: str) -> list[AccountResponse]:
    """Возвращает счета указанного клиента."""
    async with get_db() as db:
        result = await db.execute(select(Account).where(Account.client_id == client_id))
        accounts = result.scalars().all()
        log_info("BankAPI", f"Запрошены счета клиента {client_id}. Найдено: {len(accounts)}")
        return [AccountResponse.model_validate(acc) for acc in accounts]


@router.get("/accounts/{account_id}/tariff", response_model=TariffResponse)
async def get_tariff(account_id: str) -> TariffResponse:
    """Возвращает тариф, привязанный к счёту."""
    async with get_db() as db:
        acc = await db.scalar(select(Account).where(Account.id == account_id))
        if not acc:
            log_error("BankAPI", f"Счет {account_id} не найден при запросе тарифа")
            raise HTTPException(404, "Счет не найден")

        tariff = await db.scalar(select(Tariff).where(Tariff.id == acc.tariff_id))
        return TariffResponse.model_validate(tariff)


@router.get("/accounts/{account_id}/cards", response_model=list[CardResponse])
async def get_cards(account_id: str) -> list[CardResponse]:
    """Возвращает карты, привязанные к счёту."""
    async with get_db() as db:
        result = await db.execute(select(Card).where(Card.account_id == account_id))
        return [CardResponse.model_validate(c) for c in result.scalars().all()]


def _safe_str(value: object) -> str | None:
    """Возвращает очищенную непустую строку либо None для пустых или нестроковых значений."""
    if not isinstance(value, str):
        return None
    cleaned = value.strip()
    return cleaned or None


_CounterpartyScope = Literal["own", "external", "unknown"]


def _counterparty_for_transfer(
    transaction: Transaction, record: IdempotencyRecord | None, matches: list[Transaction],
) -> str | None:
    """Определяет встречный счёт перевода по согласованным банковским записям."""
    direction = {"expense": "out", "income": "in"}.get(transaction.category)
    if transaction.status != "completed" or direction is None:
        return None
    prefix = f"transfer_{direction}_"
    if not transaction.operation_type.startswith(prefix):
        return None

    recorded_account = None
    if record is not None:
        if record.from_account_id == record.to_account_id or not same_amount(record.amount, transaction.amount):
            return None
        if (
            direction == "out"
            and transaction.id == record.transaction_id
            and transaction.account_id == record.from_account_id
        ):
            recorded_account = record.to_account_id
        elif direction == "in" and transaction.account_id == record.to_account_id:
            recorded_account = record.from_account_id
        else:
            return None

    if not matches:
        return recorded_account
    if len(matches) != 1:
        return None
    other = matches[0]
    other_direction, other_category = ("in", "income") if direction == "out" else ("out", "expense")
    if (
        other.status != "completed"
        or other.category != other_category
        or other.operation_type != f"transfer_{other_direction}_{transaction.operation_type.removeprefix(prefix)}"
        or not same_amount(other.amount, transaction.amount)
        or (recorded_account is not None and other.account_id != recorded_account)
        or (record is not None and direction == "in" and other.id != record.transaction_id)
    ):
        return None
    return other.account_id


async def _resolve_counterparties(
    db: AsyncSession,
    *,
    account_id: str,
    owner_client_id: str,
    transactions: list[Transaction],
) -> dict[str, tuple[_CounterpartyScope, str | None]]:
    """Сверяет принадлежность второго счёта и оставляет чужие реквизиты в банке."""
    counts = Counter(tx.idempotency_key for tx in transactions if tx.idempotency_key)
    eligible_keys = {key for key, count in counts.items() if count == 1}
    if not eligible_keys:
        return {}

    idemp_res = await db.execute(select(IdempotencyRecord).where(IdempotencyRecord.key.in_(eligible_keys)))
    records = {record.key: record for record in idemp_res.scalars()}
    pair_res = await db.execute(
        select(Transaction).where(
            Transaction.idempotency_key.in_(eligible_keys),
            Transaction.account_id != account_id,
        )
    )
    pairs: dict[str, list[Transaction]] = defaultdict(list)
    for other in pair_res.scalars():
        pairs[other.idempotency_key].append(other)

    counterparties: dict[str, str] = {}
    for tx in transactions:
        key = tx.idempotency_key
        if key not in eligible_keys:
            continue
        other_account = _counterparty_for_transfer(tx, records.get(key), pairs.get(key, []))
        if other_account is not None:
            counterparties[tx.id] = other_account
    if not counterparties:
        return {}

    owners = await db.execute(
        select(Account.id, Account.client_id).where(Account.id.in_(set(counterparties.values())))
    )
    scopes: dict[str, tuple[_CounterpartyScope, str | None]] = {}
    for other_account, other_client in owners:
        if other_client is None:
            continue
        scopes[other_account] = ("own", other_account) if other_client == owner_client_id else ("external", None)
    return {tx_id: scopes[other] for tx_id, other in counterparties.items() if other in scopes}


async def _serialize_account_transactions(
    db: AsyncSession,
    *,
    account_id: str,
    owner_client_id: str,
) -> list[BankAnalyticsTransactionResponse]:
    """Сериализует подтверждённую выписку без произвольных описаний операций."""
    result = await db.execute(
        select(Transaction).where(Transaction.account_id == account_id).order_by(Transaction.date.desc())
    )
    rows = list(result.scalars().all())
    counterparties = await _resolve_counterparties(
        db, account_id=account_id, owner_client_id=owner_client_id, transactions=rows,
    )

    serialized: list[BankAnalyticsTransactionResponse] = []
    for tx in rows:
        scope, counterparty = counterparties.get(tx.id, ("unknown", None))
        serialized.append(
            BankAnalyticsTransactionResponse(
                **TransactionResponse.model_validate(tx).model_dump(exclude={"description"}),
                client_id=owner_client_id,
                idempotency_key=_safe_str(tx.idempotency_key),
                counterparty_account_id=counterparty,
                counterparty_scope=scope,
            )
        )
    return serialized


@router.get("/accounts/{account_id}/transactions", response_model=list[TransactionResponse])
async def get_transactions(account_id: str) -> list[TransactionResponse]:
    """Возвращает транзакции счёта от новых к старым."""
    async with get_db() as db:
        result = await db.execute(
            select(Transaction).where(Transaction.account_id == account_id).order_by(Transaction.date.desc())
        )
        return [TransactionResponse.model_validate(tx) for tx in result.scalars().all()]


@router.get(
    "/clients/{client_id}/accounts/{account_id}/transactions",
    response_model=list[BankAnalyticsTransactionResponse],
)
async def get_client_transactions(client_id: str, account_id: str) -> list[BankAnalyticsTransactionResponse]:
    """Возвращает транзакции счёта только после проверки принадлежности счёта клиенту."""
    async with get_db() as db:
        acc = await db.scalar(select(Account).where(Account.id == account_id))
        if not acc:
            raise HTTPException(404, "Счет не найден")
        if str(getattr(acc, "client_id", "") or "") != client_id:
            raise HTTPException(403, "Счет не принадлежит указанному клиенту")
        return await _serialize_account_transactions(db, account_id=account_id, owner_client_id=client_id)


@router.get("/accounts/{account_id}/autopayments", response_model=list[AutoPaymentResponse])
async def get_autopayments(account_id: str) -> list[AutoPaymentResponse]:
    """Возвращает активные автоплатежи счёта."""
    async with get_db() as db:
        result = await db.execute(select(AutoPayment).where(AutoPayment.account_id == account_id))
        return [AutoPaymentResponse.model_validate(ap) for ap in result.scalars().all()]


def mask_card_number(card: str) -> str:
    """Маскирует номер банковской карты по стандарту PCI DSS."""
    card_str = str(card)
    if len(card_str) >= 8:
        return f"{card_str[:4]}********{card_str[-4:]}"
    return "****"


async def generate_unique_card_number(db: AsyncSession, max_attempts: int = 10) -> str:
    """Генерирует уникальный 16-значный номер карты с валидацией коллизий в базе данных."""
    for _ in range(max_attempts):
        candidate = f"4276{random.randint(100000000000, 999999999999)}"
        exists = await db.scalar(select(Card.id).where(Card.card_number == candidate))
        if not exists:
            return candidate
    raise HTTPException(status_code=500, detail="Не удалось сгенерировать уникальный номер карты")


@router.post("/accounts/{account_id}/cards/issue", response_model=CardResponse)
async def issue_card(
    account_id: str,
    request: Request = None,
    response: Response = None,
) -> CardResponse:
    """Выпускает новую карту для активного счёта и подписывает квитанцию банка."""
    async with get_db() as db:
        acc = await db.scalar(select(Account).where(Account.id == account_id).with_for_update())
        if not acc:
            log_error(
                "BankAPI",
                f"Попытка выпустить карту для несуществующего счета {account_id}",
            )
            raise HTTPException(404, "Счет не найден")
        if acc.status and acc.status != "active":
            raise HTTPException(400, f"Невозможно выпустить карту для счета в статусе {acc.status}")

        # Генерирует уникальный номер карты с проверкой коллизий
        card_number = await generate_unique_card_number(db)
        new_card = Card(account_id=account_id, card_number=card_number)
        db.add(new_card)
        await db.commit()
        await db.refresh(new_card)
        receipt = get_receipt_signer().create_and_sign_receipt(
            action="bank_card_issue",
            data={
                "card_id": str(new_card.id),
                "account_id": str(new_card.account_id),
                "status": str(new_card.status or "active"),
            },
            request_nonce=_request_nonce_from(request),
        )
        _apply_bank_receipt_headers(response, receipt)
        log_success(
            "BankAPI",
            f"Успешно выпущена карта {mask_card_number(new_card.card_number)} для счета {account_id}",
        )
        return CardResponse.model_validate(new_card).model_copy(update={"signed_receipt": receipt})


@router.post("/cards/{card_id}/block")
async def block_card(
    card_id: str,
    request: Request = None,
    response: Response = None,
):
    """Блокирует карту без возможности разблокировки и подписывает квитанцию."""
    async with get_db() as db:
        card = await db.scalar(select(Card).where(Card.id == card_id).with_for_update())
        if not card:
            raise HTTPException(404, "Карта не найдена")

        card.status = "blocked"
        await db.commit()
        receipt = get_receipt_signer().create_and_sign_receipt(
            action="bank_card_block",
            data={
                "card_id": str(card.id),
                "account_id": str(card.account_id),
                "status": "blocked",
            },
            request_nonce=_request_nonce_from(request),
        )
        _apply_bank_receipt_headers(response, receipt)
        log_info("BankAPI", f"Карта {card_id} заблокирована")
        return {"status": "success", "message": "Карта заблокирована", "signed_receipt": receipt}


@router.post("/cards/{card_id}/freeze")
async def freeze_card(
    card_id: str,
    request: Request = None,
    response: Response = None,
):
    """Временно замораживает карту, отклоняя заморозку уже заблокированной карты."""
    async with get_db() as db:
        card = await db.scalar(select(Card).where(Card.id == card_id).with_for_update())
        if not card:
            raise HTTPException(404, "Карта не найдена")
        if card.status == "blocked":
            raise HTTPException(400, "Невозможно заморозить заблокированную карту")

        card.status = "frozen"
        await db.commit()
        receipt = get_receipt_signer().create_and_sign_receipt(
            action="bank_card_freeze",
            data={
                "card_id": str(card.id),
                "account_id": str(card.account_id),
                "status": "frozen",
            },
            request_nonce=_request_nonce_from(request),
        )
        _apply_bank_receipt_headers(response, receipt)
        log_info("BankAPI", f"Карта {card_id} заморожена")
        return {"status": "success", "message": "Карта заморожена", "signed_receipt": receipt}


def _reissue_response_from_record(
    record: object,
    *,
    card_id: str,
    account_id: str | None,
    request: Request | None,
    response: Response | None,
) -> CardResponse | None:
    """Восстанавливает перевыпущенную карту из записи идемпотентности и переподписывает квитанцию."""
    if getattr(record, "operation_type", None) != "bank_card_reissue":
        return None
    if account_id is not None and str(getattr(record, "from_account_id", "")) != str(account_id):
        return None
    raw_payload = getattr(record, "response_payload", None)
    if not isinstance(raw_payload, str) or not raw_payload.strip():
        return None
    try:
        parsed = json.loads(raw_payload)
    except ValueError:
        return None
    if not isinstance(parsed, dict):
        return None
    stored_old_card_id = parsed.get("old_card_id")
    if stored_old_card_id is None:
        stored_old_card_id = _receipt_fields(parsed.get("signed_receipt")).get("old_card_id")
    if str(stored_old_card_id or "") != str(card_id):
        return None
    card_payload = parsed.get("card") if isinstance(parsed.get("card"), dict) else parsed
    new_card_id = card_payload.get("id")
    card_account_id = card_payload.get("account_id")
    if (
        not isinstance(new_card_id, str)
        or not new_card_id
        or not isinstance(card_account_id, str)
        or not card_account_id
    ):
        return None
    if account_id is not None and str(card_account_id) != str(account_id):
        return None
    receipt = get_receipt_signer().create_and_sign_receipt(
        action="bank_card_reissue",
        data={
            "old_card_id": str(card_id),
            "card_id": str(new_card_id),
            "account_id": str(card_account_id),
            "status": str(card_payload.get("status") or "active"),
        },
        request_nonce=_request_nonce_from(request),
    )
    _apply_bank_receipt_headers(response, receipt)
    return CardResponse.model_validate(card_payload).model_copy(update={"signed_receipt": receipt})


async def _check_reissue_idempotency(
    db: AsyncSession,
    *,
    idem_key: str,
    card_id: str,
    account_id: str | None,
    request: Request | None,
    response: Response | None,
) -> CardResponse | None:
    """Проверяет существующую запись или претензию идемпотентности для перевыпуска карты."""
    existing_rec = await db.scalar(select(IdempotencyRecord).where(IdempotencyRecord.key == idem_key))
    if getattr(existing_rec, "key", None) == idem_key:
        cached = _reissue_response_from_record(
            existing_rec,
            card_id=card_id,
            account_id=account_id,
            request=request,
            response=response,
        )
        if cached is not None:
            return cached
        raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")
    existing_claim = await db.scalar(select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == idem_key))
    if getattr(existing_claim, "key", None) == idem_key:
        raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")
    return None


@router.post("/cards/{card_id}/reissue", response_model=CardResponse)
async def reissue_card(
    card_id: str,
    request: Request = None,
    response: Response = None,
    x_idempotency_key: str | None = Header(None, alias="X-Idempotency-Key"),
) -> CardResponse:
    """Перевыпускает карту с блокировкой счёта и карты и опциональной идемпотентностью."""
    idem_key = _extract_idempotency_header(request, x_idempotency_key)
    async with get_db() as db:
        if idem_key is not None:
            cached = await _check_reissue_idempotency(
                db,
                idem_key=idem_key,
                card_id=card_id,
                account_id=None,
                request=request,
                response=response,
            )
            if cached is not None:
                return cached

        card_account_id = await db.scalar(select(Card.account_id).where(Card.id == card_id))
        if not card_account_id:
            raise HTTPException(404, "Карта не найдена")

        # Блокируем Account первым, затем Card, чтобы исключить AB-BA deadlock с issue_card и close_account.
        acc = await db.scalar(select(Account).where(Account.id == card_account_id).with_for_update())
        if idem_key is not None:
            cached = await _check_reissue_idempotency(
                db,
                idem_key=idem_key,
                card_id=card_id,
                account_id=str(acc.id) if acc is not None else str(card_account_id),
                request=request,
                response=response,
            )
            if cached is not None:
                return cached

        if not acc:
            raise HTTPException(404, "Счет не найден")
        if acc.status != "active":
            raise HTTPException(400, f"Невозможно перевыпустить карту для счета в статусе {acc.status}")

        card = await db.scalar(select(Card).where(Card.id == card_id).with_for_update())
        if not card:
            raise HTTPException(404, "Карта не найдена")
        if str(card.account_id) != str(acc.id):
            raise HTTPException(409, "Карта не принадлежит заблокированному счёту")

        card.status = "blocked"
        card_number = await generate_unique_card_number(db)
        new_card = Card(account_id=acc.id, card_number=card_number)
        db.add(new_card)
        await db.flush()
        await db.refresh(new_card)

        receipt = get_receipt_signer().create_and_sign_receipt(
            action="bank_card_reissue",
            data={
                "old_card_id": str(card_id),
                "card_id": str(new_card.id),
                "account_id": str(new_card.account_id),
                "status": str(new_card.status or "active"),
            },
            request_nonce=_request_nonce_from(request),
        )
        card_response = CardResponse.model_validate(new_card).model_copy(update={"signed_receipt": receipt})
        masked_number = mask_card_number(new_card.card_number)

        if idem_key is not None:
            remember_bank_movement(
                db,
                key=idem_key,
                operation_type="bank_card_reissue",
                account_id=str(acc.id),
                amount=Decimal("0.00"),
                direction="reissue",
            )
            stored_payload = card_response.model_dump(mode="json")
            stored_payload["old_card_id"] = str(card_id)
            db.add(
                IdempotencyRecord(
                    key=idem_key,
                    operation_type="bank_card_reissue",
                    from_account_id=str(acc.id),
                    to_account_id=str(acc.id),
                    amount=Decimal("0.00"),
                    transaction_id=None,
                    response_payload=json.dumps(stored_payload),
                )
            )

        try:
            await db.commit()
        except IntegrityError:
            await db.rollback()
            if idem_key is None:
                raise
            cached = await _check_reissue_idempotency(
                db,
                idem_key=idem_key,
                card_id=card_id,
                account_id=str(acc.id),
                request=request,
                response=response,
            )
            if cached is not None:
                return cached
            raise

        _apply_bank_receipt_headers(response, receipt)
        log_success(
            "BankAPI",
            f"Карта {card_id} перевыпущена. Новый номер: {masked_number}",
        )
        return card_response


@router.post("/accounts/{account_id}/close")
async def close_account(
    account_id: str,
    request: Request = None,
    response: Response = None,
    x_idempotency_key: str | None = Header(None, alias="X-Idempotency-Key"),
):
    """Закрывает банковский счёт с нулевым балансом и опциональной идемпотентностью по заголовку."""
    idem_key = _extract_idempotency_header(request, x_idempotency_key)
    async with get_db() as db:
        if idem_key is not None:
            existing_rec = await db.scalar(select(IdempotencyRecord).where(IdempotencyRecord.key == idem_key))
            if getattr(existing_rec, "key", None) == idem_key:
                if (
                    getattr(existing_rec, "operation_type", None) == "bank_account_close"
                    and str(getattr(existing_rec, "from_account_id", "")) == str(account_id)
                    and getattr(existing_rec, "response_payload", None)
                ):
                    cached_data = json.loads(existing_rec.response_payload)
                    _apply_bank_receipt_headers(response, cached_data.get("signed_receipt"))
                    return cached_data
                raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")
            existing_claim = await db.scalar(select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == idem_key))
            if getattr(existing_claim, "key", None) == idem_key:
                raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")

        acc = await db.scalar(select(Account).where(Account.id == account_id).with_for_update())
        if idem_key is not None:
            # Перепроверяем идемпотентность под блокировкой до проверки статуса/баланса счёта,
            # чтобы конкурентный повтор не получил ложный 400 "Счет уже закрыт".
            locked_rec = await db.scalar(select(IdempotencyRecord).where(IdempotencyRecord.key == idem_key))
            if getattr(locked_rec, "key", None) == idem_key:
                if (
                    getattr(locked_rec, "operation_type", None) == "bank_account_close"
                    and str(getattr(locked_rec, "from_account_id", "")) == str(account_id)
                    and getattr(locked_rec, "response_payload", None)
                ):
                    cached_data = json.loads(locked_rec.response_payload)
                    _apply_bank_receipt_headers(response, cached_data.get("signed_receipt"))
                    return cached_data
                raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")
            locked_claim = await db.scalar(select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == idem_key))
            if getattr(locked_claim, "key", None) == idem_key:
                raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")

        if not acc:
            raise HTTPException(404, "Счет не найден")

        if acc.status == "closed":
            raise HTTPException(400, "Счет уже закрыт")

        if Decimal(str(acc.balance)) != Decimal("0.00"):
            log_error(
                "BankAPI",
                f"Попытка закрыть счет {account_id} с ненулевым балансом ({acc.balance})",
            )
            raise HTTPException(400, "Невозможно закрыть счет с ненулевым балансом")

        acc.status = "closed"
        receipt_data: dict[str, object] = {"account_id": account_id, "status": "closed"}
        if idem_key is not None:
            receipt_data["idempotency_key"] = idem_key
        receipt = get_receipt_signer().create_and_sign_receipt(
            action="bank_account_close",
            data=receipt_data,
            request_nonce=_request_nonce_from(request),
        )
        result_payload = {"status": "success", "signed_receipt": receipt}

        if idem_key is not None:
            remember_bank_movement(
                db,
                key=idem_key,
                operation_type="bank_account_close",
                account_id=str(account_id),
                amount=Decimal("0.00"),
                direction="close",
            )
            db.add(
                IdempotencyRecord(
                    key=idem_key,
                    operation_type="bank_account_close",
                    from_account_id=account_id,
                    to_account_id=account_id,
                    amount=Decimal("0.00"),
                    transaction_id=None,
                    response_payload=json.dumps(result_payload),
                )
            )
        try:
            await db.commit()
        except IntegrityError:
            await db.rollback()
            if idem_key is None:
                raise
            raced_rec = await db.scalar(select(IdempotencyRecord).where(IdempotencyRecord.key == idem_key))
            if (
                getattr(raced_rec, "key", None) == idem_key
                and getattr(raced_rec, "operation_type", None) == "bank_account_close"
                and str(getattr(raced_rec, "from_account_id", "")) == str(account_id)
                and getattr(raced_rec, "response_payload", None)
            ):
                cached_data = json.loads(raced_rec.response_payload)
                _apply_bank_receipt_headers(response, cached_data.get("signed_receipt"))
                return cached_data
            raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией") from None

        log_info("BankAPI", f"Счет {account_id} закрыт")
        _apply_bank_receipt_headers(response, receipt)
        return result_payload


def _require_autopayment_key(request: Request | None, explicit: str | None) -> str:
    """Возвращает согласованный ключ идемпотентности создания автоплатежа."""
    header = _extract_idempotency_header(request)
    body = explicit.strip() if isinstance(explicit, str) and explicit.strip() else None
    if header and body and header != body:
        raise HTTPException(409, "Конфликт ключей идемпотентности в заголовке и теле запроса")
    key = header or body
    if not key:
        raise HTTPException(400, "Требуется заголовок X-Idempotency-Key")
    return key


def _same_autopayment(existing: AutoPayment, account_id: str, data: AutoPaymentCreate) -> bool:
    """Сравнивает сохранённый автоплатёж с повторным запросом.

    Аргументы:
        existing: Уже записанный автоплатёж.
        account_id: Счёт текущего запроса.
        data: Тело повторного запроса.

    Возвращает:
        True, если счёт, сумма, получатель, периодичность и исходная дата совпадают.
    """
    return (
        str(existing.account_id) == str(account_id)
        and Decimal(str(existing.amount)) == data.amount
        and str(existing.recipient) == data.recipient
        and str(existing.schedule) == data.schedule
        and existing.first_payment_date == data.next_payment_date
    )


async def _load_autopayment(db, key: str) -> AutoPayment | None:
    """Загружает автоплатёж с этим ключом идемпотентности.

    Аргументы:
        db: Банковская сессия.
        key: Ключ идемпотентности.

    Возвращает:
        Строку автоплатежа либо None, если ключ принадлежит другой сущности.
    """
    existing = await db.scalar(select(AutoPayment).where(AutoPayment.idempotency_key == key))
    if getattr(existing, "idempotency_key", None) != key:
        return None
    return existing


def _sign_autopayment_receipt(
    ap: AutoPayment,
    *,
    key: str,
    request: Request | None,
    response: Response | None,
) -> dict[str, object]:
    """Формирует подписанную квитанцию создания или повтора автоплатежа и заголовки ответа."""
    receipt = get_receipt_signer().create_and_sign_receipt(
        action="bank_autopayment_create",
        data={
            "autopayment_id": str(ap.id),
            "account_id": str(ap.account_id),
            "amount": str(ap.amount),
            "recipient": str(ap.recipient),
            "schedule": str(ap.schedule),
            "first_payment_date": ap.first_payment_date.isoformat(),
            "next_payment_date": ap.next_payment_date.isoformat(),
            "idempotency_key": key,
        },
        request_nonce=_request_nonce_from(request),
    )
    _apply_bank_receipt_headers(response, receipt)
    return receipt


@router.post("/accounts/{account_id}/autopayments", response_model=AutoPaymentResponse)
async def create_autopayment(
    account_id: str,
    data: AutoPaymentCreate,
    request: Request = None,
    response: Response = None,
) -> AutoPaymentResponse:
    """Создаёт автоплатёж один раз для ключа идемпотентности и подписывает квитанцию."""
    if data.schedule not in ("monthly", "weekly"):
        raise HTTPException(400, "Допустимое расписание автоплатежа: monthly или weekly")
    key = _require_autopayment_key(request, data.idempotency_key)
    async with get_db() as db:
        existing = await _load_autopayment(db, key)
        if existing is not None:
            if not _same_autopayment(existing, account_id, data):
                raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")
            receipt = _sign_autopayment_receipt(existing, key=key, request=request, response=response)
            return AutoPaymentResponse.model_validate(existing).model_copy(update={"signed_receipt": receipt})

        existing_rec = await db.scalar(select(IdempotencyRecord).where(IdempotencyRecord.key == key))
        if getattr(existing_rec, "key", None) == key:
            raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")
        existing_claim = await db.scalar(select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == key))
        if getattr(existing_claim, "key", None) == key:
            raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")

        acc = await db.scalar(select(Account).where(Account.id == account_id).with_for_update())

        # Перепроверяем автоплатёж и реестр ключей после взятия блокировки счёта.
        raced_ap = await _load_autopayment(db, key)
        if raced_ap is not None:
            if not _same_autopayment(raced_ap, account_id, data):
                raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")
            receipt = _sign_autopayment_receipt(raced_ap, key=key, request=request, response=response)
            return AutoPaymentResponse.model_validate(raced_ap).model_copy(update={"signed_receipt": receipt})
        raced_rec = await db.scalar(select(IdempotencyRecord).where(IdempotencyRecord.key == key))
        if getattr(raced_rec, "key", None) == key:
            raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")
        raced_claim = await db.scalar(select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == key))
        if getattr(raced_claim, "key", None) == key:
            raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")

        if not acc:
            raise HTTPException(404, "Счет не найден")
        if acc.status and acc.status != "active":
            raise HTTPException(400, f"Невозможно создать автоплатеж для счета в статусе {acc.status}")

        ap = AutoPayment(
            account_id=account_id,
            amount=data.amount,
            recipient=data.recipient,
            schedule=data.schedule,
            first_payment_date=data.next_payment_date,
            next_payment_date=data.next_payment_date,
            idempotency_key=key,
        )
        db.add(ap)
        remember_bank_movement(
            db,
            key=key,
            operation_type="bank_autopayment_create",
            account_id=str(account_id),
            amount=data.amount,
            direction="expense",
        )
        try:
            await db.commit()
        except IntegrityError:
            await db.rollback()
            raced = await _load_autopayment(db, key)
            if raced is not None and _same_autopayment(raced, account_id, data):
                receipt = _sign_autopayment_receipt(raced, key=key, request=request, response=response)
                return AutoPaymentResponse.model_validate(raced).model_copy(update={"signed_receipt": receipt})
            raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией") from None
        await db.refresh(ap)
        receipt = _sign_autopayment_receipt(ap, key=key, request=request, response=response)
        log_success(
            "BankAPI",
            f"Создан автоплатеж для счета {account_id} на сумму {data.amount}",
        )
        return AutoPaymentResponse.model_validate(ap).model_copy(update={"signed_receipt": receipt})


@router.post("/transfers")
async def transfer_money(
    data: TransferRequest,
    request: Request = None,
    response: Response = None,
    x_idempotency_key: str | None = Header(None, alias="X-Idempotency-Key"),
) -> dict[str, object]:
    """Переводит средства по номеру счёта, карты или телефона с ключом идемпотентности.

    Блокирует оба счёта в порядке их идентификаторов и проверяет получателя под
    блокировкой. Получает идентификатор расходной проводки до подписания квитанции.
    Сохраняет балансы, проводки и идемпотентный ответ в одной транзакции.
    """
    header_key = _extract_idempotency_header(request, x_idempotency_key)
    body_key = str(data.idempotency_key).strip() if data.idempotency_key else ""
    if header_key and body_key and header_key != body_key:
        raise HTTPException(409, "Конфликт ключей идемпотентности в заголовке и теле запроса")
    effective_idempotency_key = header_key or body_key or None
    if not effective_idempotency_key:
        raise HTTPException(400, "Требуется заголовок X-Idempotency-Key")

    async with get_db() as db:
        # 1. Проверка идемпотентности: возврат кэшированного ответа без повторного списания
        if effective_idempotency_key:
            existing_rec = await db.scalar(
                select(IdempotencyRecord).where(IdempotencyRecord.key == effective_idempotency_key)
            )
            if (
                getattr(existing_rec, "key", None) == effective_idempotency_key
                and _cached_transfer_matches(existing_rec, data)
                and getattr(existing_rec, "response_payload", None)
            ):
                log_info(
                    "BankAPI",
                    f"Идемпотентный повтор запроса: кэш для ключа {effective_idempotency_key}",
                )
                cached_data = json.loads(existing_rec.response_payload)
                _apply_bank_receipt_headers(response, cached_data.get("signed_receipt"))
                return cached_data

            if (
                getattr(existing_rec, "key", None) == effective_idempotency_key
                and not _cached_transfer_matches(existing_rec, data)
            ):
                raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")

            existing_tx = await db.scalar(
                select(Transaction).where(
                    Transaction.idempotency_key == effective_idempotency_key,
                    Transaction.category == "expense",
                )
            )
            if getattr(existing_tx, "idempotency_key", None) == effective_idempotency_key:
                raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")

        receiver_acc = None

        # Определение целевого счета для взаимной блокировки
        if data.to_account_id:
            receiver_acc = await db.scalar(select(Account).where(Account.id == data.to_account_id))
        elif data.transfer_type == "account":
            receiver_acc = await db.scalar(select(Account).where(Account.account_number == data.destination))
        elif data.transfer_type == "card":
            card = await db.scalar(select(Card).where(Card.card_number == data.destination))
            if card:
                receiver_acc = await db.scalar(select(Account).where(Account.id == card.account_id))
        elif data.transfer_type == "phone":
            receiver_acc = await db.scalar(
                select(Account)
                .where(
                    Account.client_id == data.destination,
                    Account.status == "active",
                    Account.currency == "RUB",
                )
                .order_by(Account.created_at.asc())
            )
            if not receiver_acc:
                client_exists = await db.scalar(select(Account.id).where(Account.client_id == data.destination))
                if client_exists:
                    log_error(
                        "BankAPI",
                        "У получателя нет активных рублёвых счетов для зачисления перевода",
                    )
                    raise HTTPException(
                        400,
                        "У получателя отсутствуют активные рублевые счета для зачисления перевода",
                    )

        if not receiver_acc:
            log_error("BankAPI", "Получатель перевода не найден")
            raise HTTPException(404, "Получатель не найден")

        if str(data.from_account_id) == str(receiver_acc.id):
            log_error("BankAPI", f"Попытка самоперевода на счет {data.from_account_id}")
            raise HTTPException(400, "Перевод на тот же самый счет невозможен")

        # Детерминированный порядок блокировки для предотвращения взаимных блокировок (deadlocks)
        lock_ids = sorted([str(data.from_account_id), str(receiver_acc.id)])
        accounts_res = await db.execute(
            select(Account).where(Account.id.in_(lock_ids)).order_by(Account.id).with_for_update()
        )
        accounts_map = {str(acc.id): acc for acc in accounts_res.scalars().all()}

        if effective_idempotency_key:
            # Перепроверяем ключ под блокировкой до проверок статуса, остатка и чужих претензий.
            locked_rec = await db.scalar(
                select(IdempotencyRecord).where(IdempotencyRecord.key == effective_idempotency_key)
            )
            if (
                getattr(locked_rec, "key", None) == effective_idempotency_key
                and _cached_transfer_matches(locked_rec, data)
                and getattr(locked_rec, "response_payload", None)
            ):
                cached_data = json.loads(locked_rec.response_payload)
                _apply_bank_receipt_headers(response, cached_data.get("signed_receipt"))
                return cached_data
            if getattr(locked_rec, "key", None) == effective_idempotency_key and not _cached_transfer_matches(
                locked_rec, data
            ):
                raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")

            locked_tx = await db.scalar(
                select(Transaction).where(
                    Transaction.idempotency_key == effective_idempotency_key,
                    Transaction.category == "expense",
                )
            )
            if getattr(locked_tx, "idempotency_key", None) == effective_idempotency_key:
                raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")

            locked_claim = await db.scalar(
                select(BankIdempotencyClaim).where(BankIdempotencyClaim.key == effective_idempotency_key)
            )
            if getattr(locked_claim, "key", None) == effective_idempotency_key:
                raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией")

        sender = accounts_map.get(str(data.from_account_id))
        if not sender:
            raise HTTPException(404, "Счет отправителя не найден")

        receiver = accounts_map.get(str(receiver_acc.id))
        if not receiver:
            raise HTTPException(404, "Счет получателя не найден")

        # Повторная валидация состояния обоих счетов строго внутри атомарной блокировки (with_for_update)
        if str(sender.id) == str(receiver.id):
            raise HTTPException(400, "Перевод на тот же самый счет невозможен")

        if sender.status and sender.status != "active":
            raise HTTPException(
                400,
                f"Счет отправителя недоступен для перевода (статус: {sender.status})",
            )

        if receiver.status and receiver.status != "active":
            raise HTTPException(
                400,
                f"Счет получателя недоступен для перевода (статус: {receiver.status})",
            )

        # Валидация неизменности реквизитов получателя под блокировкой
        if data.transfer_type == "phone":
            if receiver.currency != "RUB" or receiver.status != "active":
                raise HTTPException(
                    400,
                    "У получателя отсутствуют активные рублевые счета для зачисления перевода",
                )

        if sender.currency != receiver.currency:
            raise HTTPException(
                400,
                f"Межвалютные переводы без конвертации не поддерживаются "
                f"(отправитель: {sender.currency}, получатель: {receiver.currency})",
            )

        sender_balance = Decimal(str(sender.balance))
        if sender_balance < data.amount:
            log_error(
                "BankAPI",
                f"Недостаточно средств на счете {sender.id} для перевода {data.amount}",
            )
            raise HTTPException(400, "Недостаточно средств")

        # Выполнение перевода
        sender.balance = sender_balance - data.amount
        receiver.balance = Decimal(str(receiver.balance)) + data.amount

        # Запись транзакций для истории с фиксацией ключа идемпотентности
        tx_out = Transaction(
            account_id=sender.id,
            category="expense",
            operation_type=f"transfer_out_{data.transfer_type}",
            amount=data.amount,
            description=data.description or f"Перевод получателю: {data.destination}",
            idempotency_key=effective_idempotency_key,
        )
        tx_in = Transaction(
            account_id=receiver.id,
            category="income",
            operation_type=f"transfer_in_{data.transfer_type}",
            amount=data.amount,
            description=data.description or f"Перевод от: {sender.account_number}",
            idempotency_key=effective_idempotency_key,
        )

        db.add(tx_out)
        db.add(tx_in)
        remember_bank_movement(
            db,
            key=effective_idempotency_key,
            operation_type="bank_transfer",
            account_id=str(sender.id),
            amount=data.amount,
            direction="expense",
        )
        await db.flush()

        # Криптографическое подписание чека приватным ключом Банка (Блок 5 схемы arch.txt)
        receipt = get_receipt_signer().create_and_sign_receipt(
            action="bank_transfer",
            data={
                "transaction_id": str(tx_out.id),
                "from_account_id": str(sender.id),
                "to_account_id": str(receiver.id),
                "amount": str(data.amount),
                "transfer_type": data.transfer_type,
                "destination": data.destination,
                "idempotency_key": effective_idempotency_key,
            },
            request_nonce=_request_nonce_from(request),
        )

        result_payload = {
            "status": "success",
            "transaction_id": tx_out.id,
            "signed_receipt": receipt,
        }

        # Сохранение записи идемпотентности в выделенную таблицу
        if effective_idempotency_key:
            idemp_rec = IdempotencyRecord(
                key=effective_idempotency_key,
                operation_type="bank_transfer",
                from_account_id=sender.id,
                to_account_id=receiver.id,
                amount=data.amount,
                transaction_id=tx_out.id,
                response_payload=json.dumps(result_payload),
            )
            db.add(idemp_rec)

        try:
            await db.commit()
        except IntegrityError:
            await db.rollback()
            raced_rec = await db.scalar(
                select(IdempotencyRecord).where(IdempotencyRecord.key == effective_idempotency_key)
            )
            if (
                getattr(raced_rec, "key", None) == effective_idempotency_key
                and _cached_transfer_matches(raced_rec, data)
                and getattr(raced_rec, "response_payload", None)
            ):
                cached_data = json.loads(raced_rec.response_payload)
                _apply_bank_receipt_headers(response, cached_data.get("signed_receipt"))
                return cached_data
            raise HTTPException(409, "Ключ идемпотентности уже использован другой операцией") from None

        log_success("BankAPI", f"Успешный перевод {data.amount} от {sender.id} к {receiver.id}")
        _apply_bank_receipt_headers(response, receipt)
        return result_payload

