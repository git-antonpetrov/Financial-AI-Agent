"""Загружает и нормализует данные подключённых источников для аналитических снимков."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
from typing import Any
from zoneinfo import ZoneInfo

from ..bank.models import BankServiceReadError
from ..digital.models import DigitalReadError, DigitalRejectedError
from ..invest.models import InvestReadError
from ..shared.models import format_money, validate_identifier, validate_money
from .models import (
    AnalyticsBankReader,
    AnalyticsDigitalReader,
    AnalyticsInvestReader,
    wrap_bank_reader,
    wrap_digital_reader,
    wrap_invest_reader,
)

_MOSCOW = ZoneInfo("Europe/Moscow")
_INVEST_SECTIONS = ("deposits", "savings_accounts", "broker_accounts")
_FINAL_CONTRACT_STATUSES = frozenset({"executed", "expired", "cancelled", "failed"})
_LINK_FIELDS = (
    "idempotency_key",
    "close_idempotency_key",
    "payout_key",
)


@dataclass(frozen=True, slots=True)
class SourceSnapshot:
    """Содержит нормализованные данные, фактические границы истории и метаданные источника."""

    payload: dict[str, Any]
    history_from: datetime | None = None
    history_to: datetime | None = None
    gaps: tuple[str, ...] = ()
    source_connection_id: str | None = None
    provider_id: str | None = None
    environment: str | None = None


def _key_digest(value: str | None) -> str | None:
    """Сохраняет возможность сопоставления операций без хранения исходного ключа."""
    return sha256(value.encode("utf-8")).hexdigest() if value is not None else None


def _source_datetime(value: str | None) -> datetime | None:
    """Преобразует отметку времени источника с учётом московского пояса в UTC."""
    if value is None:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    return parsed.replace(tzinfo=parsed.tzinfo or _MOSCOW).astimezone(UTC)


def _history_end(now_utc: datetime | None) -> datetime:
    """Возвращает отметку запроса в UTC."""
    return (now_utc or datetime.now(UTC)).astimezone(UTC)


def fetch_bank_snapshot(
    reader: AnalyticsBankReader,
    client_id: str,
    *,
    include_history: bool,
    now_utc: datetime | None = None,
) -> SourceSnapshot:
    """Читает подтверждённые счета и, при необходимости, выписки их владельца."""
    adapter = wrap_bank_reader(reader)
    assert adapter is not None
    client_id = validate_identifier(client_id, field_name="client_id")
    accounts = adapter.get_accounts(client_id)
    if len({account.id for account in accounts}) != len(accounts):
        raise BankServiceReadError("Банковский источник вернул повторяющиеся счета.")
    payload: dict[str, Any] = {
        "accounts": [
            {
                "id": account.id,
                "client_id": client_id,
                "account_number": account.account_number,
                "balance": format_money(account.balance),
                "currency": account.currency,
                "status": account.status,
            }
            for account in accounts
        ],
    }
    if not include_history:
        return SourceSnapshot(
            payload,
            source_connection_id=adapter.connection_id,
            provider_id=adapter.provider_id,
            environment=adapter.environment,
        )

    history: list[dict[str, Any]] = []
    gaps = []
    coverage_from: list[datetime] = []
    for account in accounts:
        opened_at = _source_datetime(account.created_at)
        try:
            transactions = adapter.get_client_transactions(client_id, account.id)
        except (BankServiceReadError, OSError, ValueError):
            gaps.append("Выписка одного или нескольких банковских счетов недоступна.")
            continue
        for transaction in transactions:
            history.append(
                {
                    "id": transaction.id,
                    "account_id": account.id,
                    "client_id": client_id,
                    "category": transaction.category,
                    "operation_type": transaction.operation_type,
                    "amount": format_money(transaction.amount),
                    "commission": format_money(transaction.commission),
                    "status": transaction.status,
                    "date": transaction.date.isoformat() if transaction.date is not None else None,
                    "time": transaction.time,
                    "idempotency_key": _key_digest(transaction.idempotency_key),
                    "counterparty_account_id": transaction.counterparty_account_id,
                    "counterparty_scope": transaction.counterparty_scope,
                }
            )
            first_date = _source_datetime(transaction.date.isoformat()) if transaction.date is not None else None
            if first_date is not None and (opened_at is None or first_date < opened_at):
                opened_at = first_date
        if opened_at is not None:
            coverage_from.append(opened_at)
        else:
            gaps.append("Банковский источник не сообщил начало истории одного или нескольких счетов.")
    payload["transactions"] = history
    return SourceSnapshot(
        payload,
        min(coverage_from, default=None),
        _history_end(now_utc) if not gaps else None,
        tuple(dict.fromkeys(gaps)),
        source_connection_id=adapter.connection_id,
        provider_id=adapter.provider_id,
        environment=adapter.environment,
    )


def fetch_invest_snapshot(
    reader: AnalyticsInvestReader,
    client_id: str,
    *,
    include_history: bool,
    now_utc: datetime | None = None,
) -> SourceSnapshot:
    """Читает портфель и учебные заявки. Портфель содержит связи отдельных операций."""
    adapter = wrap_invest_reader(reader)
    assert adapter is not None
    client_id = validate_identifier(client_id, field_name="client_id")
    portfolio = adapter.get_portfolio(client_id)
    payload: dict[str, Any] = dict(portfolio)
    for section in _INVEST_SECTIONS:
        rows = portfolio[section]
        if len({row["id"] for row in rows}) != len(rows):
            raise InvestReadError("Инвестиционный источник вернул повторяющиеся продукты.")
        for row in rows:
            for field in _LINK_FIELDS:
                if field in row:
                    row[field] = _key_digest(row[field])
    gaps = []
    try:
        payload["local_state"] = adapter.get_local_state(client_id)
    except (InvestReadError, OSError, ValueError):
        gaps.append("Учебные стратегии и заявки недоступны.")
    if include_history:
        gaps.append("Инвестиционный портфель не предоставляет полную историю движений за период.")
    return SourceSnapshot(
        payload,
        gaps=tuple(gaps),
        source_connection_id=adapter.connection_id,
        provider_id=adapter.provider_id,
        environment=adapter.environment,
    )


def _append_verified_settlements(
    adapter: AnalyticsDigitalReader,
    client_id: str,
    contracts: list[dict[str, Any]],
) -> bool:
    """Добавляет поля расчёта только после проверки подписанной квитанции."""
    complete = True
    for contract in contracts:
        if contract["status"] not in _FINAL_CONTRACT_STATUSES:
            continue
        evidence = {
            "client_id": client_id,
            "contract_id": contract["id"],
            "creator_wallet_id": contract["creator_wallet_id"],
            "receiver_wallet_id": contract["receiver_wallet_id"],
            "amount": contract["amount"],
            "contract_hash": contract["contract_hash"],
            "expected_status": contract["status"],
        }
        try:
            settlement = adapter.get_contract_settlement(evidence, require_local_hash=False)
            if settlement is None or settlement.get("contract_status") != contract["status"]:
                complete = False
                continue
            paid = validate_money(settlement.get("paid_amount"), require_positive=False)
            refunded = validate_money(settlement.get("refunded_amount"), require_positive=False)
            amount = validate_money(contract["amount"])
            if paid + refunded != amount or (contract["status"] != "executed" and paid != 0):
                complete = False
                continue
        except (DigitalReadError, OSError, TypeError, ValueError):
            complete = False
            continue
        contract["verified_settlement"] = {
            "contract_status": contract["status"],
            "paid_amount": format_money(paid),
            "refunded_amount": format_money(refunded),
        }
    return complete


def _pseudonymize_digital_counterparties(
    payload: dict[str, Any], *, own_wallet_id: str, client_id: str, connection_id: str,
) -> None:
    """Заменяет чужие идентификаторы кошельков после сверки принадлежности и квитанций."""
    scope = f"analytics-wallet\0{client_id}\0{connection_id}\0"
    for collection, fields in (
        ("transactions", ("sender_wallet_id", "receiver_wallet_id")),
        ("smart_contracts", ("creator_wallet_id", "receiver_wallet_id")),
    ):
        for row in payload.get(collection, ()):
            for field in fields:
                wallet_id = row.get(field)
                if wallet_id is not None and wallet_id != own_wallet_id:
                    digest = sha256(f"{scope}{wallet_id}".encode("utf-8")).hexdigest()
                    row[field] = f"peer-{digest}"


def fetch_digital_snapshot(
    reader: AnalyticsDigitalReader,
    client_id: str,
    *,
    include_history: bool,
    now_utc: datetime | None = None,
) -> SourceSnapshot:
    """Читает кошелёк владельца, движения и подтверждённые результаты контрактов."""
    adapter = wrap_digital_reader(reader)
    assert adapter is not None
    client_id = validate_identifier(client_id, field_name="client_id")
    try:
        wallet = adapter.get_wallet(client_id)
    except DigitalRejectedError:
        return SourceSnapshot(
            {"wallet": None},
            history_to=_history_end(now_utc) if include_history else None,
            source_connection_id=adapter.connection_id,
            provider_id=adapter.provider_id,
            environment=adapter.environment,
        )

    payload: dict[str, Any] = {"wallet": wallet}
    gaps = []
    try:
        contracts = adapter.get_smart_contracts(wallet["id"])
        payload["smart_contracts"] = contracts
    except (DigitalReadError, OSError, TypeError, ValueError):
        contracts = []
        gaps.append("Список смарт-контрактов кошелька недоступен.")
    opened_at = None
    if include_history:
        opened_at = _source_datetime(wallet["opened_at"])
        try:
            transactions = adapter.get_client_transactions(client_id, wallet["id"])
            for transaction in transactions:
                if "idempotency_key" in transaction:
                    transaction["idempotency_key"] = _key_digest(transaction["idempotency_key"])
            payload["transactions"] = transactions
        except (DigitalReadError, OSError, TypeError, ValueError):
            gaps.append("История движений цифрового кошелька недоступна.")
        if opened_at is None:
            gaps.append("Источник цифрового рубля не сообщил начало истории кошелька.")
        if contracts and not _append_verified_settlements(adapter, client_id, contracts):
            gaps.append("Для части завершённых смарт-контрактов нет подтверждённого расчёта.")
    _pseudonymize_digital_counterparties(
        payload, own_wallet_id=wallet["id"], client_id=client_id, connection_id=adapter.connection_id,
    )
    history_to = _history_end(now_utc) if include_history and not gaps else None
    return SourceSnapshot(
        payload,
        opened_at,
        history_to,
        tuple(gaps),
        source_connection_id=adapter.connection_id,
        provider_id=adapter.provider_id,
        environment=adapter.environment,
    )
