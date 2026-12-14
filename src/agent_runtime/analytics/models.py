"""Определяет контракты, read-only адаптеры, модели намерений и плоские JSON-схемы аналитики."""

from __future__ import annotations

from dataclasses import replace
from decimal import Decimal
import json
import re
from typing import Any, Literal, Protocol, Required, TypedDict, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ..bank.models import BankAccount, BankTransaction, sanitize_card_text
from ..digital.models import mask_wallet_number, sanitize_wallet_text
from ..invest.store import InvestStore
from ..shared.models import format_money, mask_account_number, validate_identifier, validate_money

AnalyticsDomain = Literal["bank", "invest", "digital"]
AnalyticsStatus = Literal["analytics_read", "analytics_clarify", "analytics_rejected", "analytics_error"]
AnalyticsScenario = Literal["summary", "period_report", "clarify"]
AnalyticsDataMode = Literal["auto", "live", "snapshots_only"]
AnalyticsPeriodPreset = Literal[
    "custom",
    "today",
    "yesterday",
    "last_7_days",
    "last_30_days",
    "current_month",
    "previous_month",
    "current_quarter",
    "current_year",
]
CoverageStatus = Literal[
    "fresh",
    "confirmed_zero",
    "empty",
    "stale_snapshot",
    "partial",
    "insufficient_history",
    "unavailable",
]

ALL_ANALYTICS_DOMAINS: tuple[AnalyticsDomain, ...] = ("bank", "invest", "digital")

_NUMBER_SEPARATORS = r" \t\u00a0\u2000-\u200a\u202f\u205f\u3000\-\u00ad\u2010-\u2015\u2212\ufe63\uff0d"
_ACCOUNT_20_DIGITS_PATTERN = re.compile(rf"(?<!\d)\d(?:[{_NUMBER_SEPARATORS}]*\d){{19}}(?!\d)")
_CURRENCIES = re.compile(r"[A-Z]{3}")
_MARKET_INSTRUMENT = re.compile(r"[A-Z][A-Z0-9._-]{0,24}")
_STATUS_VALUES = frozenset({
    "active", "closed", "unfunded", "blocked", "frozen", "completed", "pending",
    "failed", "rejected", "cancelled", "reversed", "executed", "expired", "processing", "matured",
})
_BANK_OPERATION_TYPES = frozenset({
    "bank_transfer", "salary", "cash_deposit", "cash_withdrawal", "top_up", "purchase", "service_fee",
    "auto_payment", "transfer_sbp", "transfer_non_sbp", "transfer_out_invest", "transfer_in_invest",
    "transfer_out_savings", "transfer_in_savings", "transfer_out_broker", "transfer_in_broker",
    "eod_deposit_return", "transfer_out_ruble", "transfer_in_ruble", "transfer_out_account",
    "transfer_in_account", "transfer_out_phone", "transfer_in_phone", "transfer_out_card", "transfer_in_card",
    "transfer_out_sbp", "transfer_in_sbp", "transfer_out_non_sbp", "transfer_in_non_sbp",
    "compensation_deposit_close", "compensation_savings_close", "compensation_ruble_fund",
    "compensation_ruble_withdraw",
})
_DIGITAL_OPERATION_TYPES = frozenset({"fund", "withdraw", "transfer", "smart_contract"})


class AnalyticsResult(TypedDict, total=False):
    """Определяет сериализуемый итог работы аналитического подграфа."""

    status: Required[AnalyticsStatus]
    message: Required[str]
    analytics_data: dict[str, Any] | None


@runtime_checkable
class AnalyticsModel(Protocol):
    """Определяет модель с принудительным структурированным JSON-выводом для аналитики."""

    def generate_structured(
        self,
        instruction: str,
        message: str,
        *,
        response_schema: dict[str, Any],
    ) -> str:
        """Возвращает JSON-строку, соответствующую схеме, либо вызывает ``ModelCallError``."""


@runtime_checkable
class AnalyticsBankReader(Protocol):
    """Предоставляет аналитике интерфейс только для чтения банковских счетов и операций."""

    @property
    def connection_id(self) -> str:
        """Возвращает устойчивый идентификатор банковского подключения."""

    def get_accounts(self, client_id: str) -> tuple[BankAccount, ...]:
        """Возвращает подтверждённые счета указанного клиента."""

    def get_transactions(self, account_id: str) -> tuple[BankTransaction, ...]:
        """Возвращает операции указанного счёта."""


@runtime_checkable
class AnalyticsInvestReader(Protocol):
    """Предоставляет аналитике интерфейс только для чтения инвестиционного портфеля."""

    @property
    def connection_id(self) -> str:
        """Возвращает устойчивый идентификатор инвестиционного подключения."""

    def get_portfolio(self, client_id: str) -> dict[str, list[dict[str, Any]]]:
        """Возвращает подтверждённый портфель указанного клиента."""


@runtime_checkable
class AnalyticsDigitalReader(Protocol):
    """Предоставляет аналитике интерфейс только для чтения кошелька, истории и контрактов."""

    @property
    def connection_id(self) -> str:
        """Возвращает устойчивый идентификатор подключения цифрового рубля."""

    def get_wallet(self, client_id: str) -> dict[str, Any]:
        """Возвращает кошелёк указанного клиента."""

    def get_transactions(self, wallet_id: str) -> list[dict[str, Any]]:
        """Возвращает историю операций указанного кошелька."""

    def get_smart_contracts(self, wallet_id: str) -> list[dict[str, Any]]:
        """Возвращает смарт-контракты указанного кошелька."""

    def get_contract_settlement(
        self,
        contract: dict[str, Any],
        *,
        require_local_hash: bool = False,
    ) -> dict[str, Any] | None:
        """Возвращает подтверждённый расчёт завершённого смарт-контракта или ``None``."""


def sanitize_analytics_text(text: str | None) -> str | None:
    """Маскирует номера карт, кошельков и 20-значные номера счетов в текстовых полях."""
    if text is None:
        return None
    masked_accounts = _ACCOUNT_20_DIGITS_PATTERN.sub(
        lambda match: mask_account_number("".join(filter(str.isdecimal, match.group()))),
        text,
    )
    return sanitize_wallet_text(sanitize_card_text(masked_accounts))


def _known_status(value: object) -> str:
    """Возвращает известный статус, не сохраняя произвольный текст источника."""
    return value if isinstance(value, str) and value in _STATUS_VALUES else "unknown"


def _currency(value: object) -> str:
    """Проверяет, что источник указал трёхбуквенный код валюты."""
    normalized = value.strip().upper() if isinstance(value, str) else ""
    if _CURRENCIES.fullmatch(normalized) is None:
        raise ValueError("Источник не сообщил корректную валюту.")
    return normalized


def _safe_account_number(value: object) -> str:
    """Сохраняет только четыре последние цифры учебного номера счёта."""
    digits = mask_account_number(value)[-4:]
    return f"****{digits}" if digits.isascii() and digits.isdigit() else "****"


def canonical_json(payload: Any) -> str:
    """Кодирует JSON-примитивы в каноническую детерминированную строку UTF-8."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def _strip_bank_transaction(tx: BankTransaction) -> BankTransaction:
    """Отбрасывает текстовое описание операции и сохраняет только безопасные поля."""
    category = tx.category if tx.category in {"income", "expense"} else "unknown"
    operation_type = tx.operation_type if tx.operation_type in _BANK_OPERATION_TYPES else "unknown"
    return replace(
        tx, description=None, category=category, operation_type=operation_type, status=_known_status(tx.status)
    )


_MUTATING_METHOD_NAMES = frozenset(
    {
        "execute",
        "reconcile",
        "transfer",
        "open_deposit",
        "close_deposit",
        "open_savings",
        "close_savings",
        "open_broker_account",
        "close_broker_account",
        "subscribe_catalog_strategy",
        "unsubscribe_catalog_strategy",
        "create_order",
        "cancel_order",
        "issue_card",
        "block_card",
        "freeze_card",
        "reissue_card",
        "close_account",
        "create_autopayment",
        "fund",
        "withdraw",
        "create_smart_contract",
        "cancel_smart_contract",
        "save_draft",
        "begin_send",
        "finish",
        "save_snapshot",
    }
)


def _extract_reader_environment(client: Any) -> str | None:
    """Безопасно извлекает среду источника без обращения к секретам."""
    env = getattr(client, "environment", None)
    if isinstance(env, str) and env.strip():
        return env.strip().lower()
    enum_val = getattr(env, "value", None)
    if isinstance(enum_val, str) and enum_val.strip():
        return enum_val.strip().lower()
    caps = getattr(client, "capabilities", None)
    cap_env = getattr(caps, "environment", None) if caps is not None else None
    if isinstance(cap_env, str) and cap_env.strip():
        return cap_env.strip().lower()
    return None


def _reject_mutation_attribute(name: str) -> Any:
    """Запрещает любые попытки обращения к мутирующим методам через read-only адаптер."""
    if name in _MUTATING_METHOD_NAMES or name.startswith(("create_", "update_", "delete_", "write_", "cancel_")):
        raise PermissionError(
            f"Аналитический источник работает строго в режиме только чтения; метод '{name}' запрещён."
        )
    raise AttributeError(f"'{name}' недоступен у read-only аналитического источника.")


class ReadOnlyAnalyticsBankAdapter:
    """Независимая от транспорта read-only обёртка банковского источника аналитики."""

    __slots__ = ("__client",)

    def __init__(self, client: AnalyticsBankReader) -> None:
        """Сохраняет банковский источник без доступа к его методам записи."""
        self.__client = client

    @property
    def read_only(self) -> bool:
        """Гарантирует режим строгого чтения для банковского источника."""
        return True

    @property
    def provider_id(self) -> str | None:
        """Возвращает идентификатор провайдера при наличии."""
        raw = getattr(self.__client, "provider_id", None)
        return validate_identifier(raw, field_name="provider_id") if isinstance(raw, str) and raw.strip() else None

    @property
    def environment(self) -> str | None:
        """Возвращает среду подключённого банковского источника при наличии."""
        return _extract_reader_environment(self.__client)

    @property
    def connection_id(self) -> str:
        """Возвращает проверенный идентификатор банковского подключения."""
        connection_id = getattr(self.__client, "analytics_connection_id", self.__client.connection_id)
        return validate_identifier(connection_id, field_name="connection_id")

    def __getattr__(self, name: str) -> Any:
        """Отклоняет обращение к мутирующим методам базового клиента."""
        return _reject_mutation_attribute(name)

    def get_accounts(self, client_id: str) -> tuple[BankAccount, ...]:
        """Читает счета клиента, сверяет владельца и маскирует номера счетов."""
        clean_client = validate_identifier(client_id, field_name="client_id")
        analytics_reader = getattr(self.__client, "get_analytics_accounts", None)
        accounts = analytics_reader(clean_client) if callable(analytics_reader) else self.__client.get_accounts(
            clean_client
        )
        safe_accounts: list[BankAccount] = []
        for acc in accounts:
            if acc.client_id != clean_client:
                raise ValueError("Получен банковский счёт другого клиента.")
            safe_accounts.append(
                replace(
                    acc,
                    account_number=_safe_account_number(acc.account_number),
                    currency=_currency(acc.currency),
                    status=_known_status(acc.status),
                )
            )
        return tuple(safe_accounts)

    def get_transactions(self, account_id: str) -> tuple[BankTransaction, ...]:
        """Читает транзакции счёта и немедленно отбрасывает текстовые описания."""
        clean_account = validate_identifier(account_id, field_name="account_id")
        txs = self.__client.get_transactions(clean_account)
        return tuple(_strip_bank_transaction(tx) for tx in txs if tx.account_id == clean_account)

    def get_client_transactions(self, client_id: str, account_id: str) -> tuple[BankTransaction, ...]:
        """Читает транзакции подтверждённого счёта с проверкой владельца."""
        clean_client = validate_identifier(client_id, field_name="client_id")
        clean_account = validate_identifier(account_id, field_name="account_id")
        client_reader = getattr(self.__client, "get_client_transactions", None)
        raw_txs: tuple[BankTransaction, ...]
        if callable(client_reader):
            raw_txs = client_reader(clean_client, clean_account)
        else:
            if not any(account.id == clean_account for account in self.get_accounts(clean_client)):
                raise ValueError("Не подтверждена принадлежность банковского счёта.")
            raw_txs = self.__client.get_transactions(clean_account)

        result: list[BankTransaction] = []
        for tx in raw_txs:
            if tx.account_id != clean_account:
                raise ValueError("Получена транзакция другого счёта.")
            if tx.client_id != clean_client and (callable(client_reader) or tx.client_id is not None):
                raise ValueError("Получена транзакция другого клиента.")
            result.append(_strip_bank_transaction(tx))
        return tuple(result)


def _safe_portfolio_row(row: dict[str, Any], client_id: str) -> dict[str, Any]:
    """Очищает строку инвестиционного продукта от квитанций и полных номеров счетов."""
    if not isinstance(row, dict) or row.get("client_id") != client_id:
        raise ValueError("Получен инвестиционный продукт другого клиента.")
    row_id = validate_identifier(row.get("id"), field_name="product.id")
    status = _known_status(row.get("status"))
    balance = format_money(validate_money(row.get("balance"), require_positive=False, allow_more_decimals=True))
    cleaned: dict[str, Any] = {
        "id": row_id,
        "client_id": client_id,
        "status": status,
        "account_number": _safe_account_number(row.get("account_number")),
        "balance": balance,
    }
    if row.get("currency") is not None:
        cleaned["currency"] = _currency(row["currency"])
    if row.get("term_months") is not None:
        cleaned["term_months"] = int(row["term_months"])
    for date_field in ("opened_at", "closed_at"):
        if row.get(date_field) is not None:
            cleaned[date_field] = str(row[date_field])
    for id_field in (
        "idempotency_key",
        "source_bank_account_id",
        "close_idempotency_key",
        "payout_key",
        "payout_account_id",
    ):
        if row.get(id_field) is not None:
            cleaned[id_field] = validate_identifier(row[id_field], field_name=id_field)
    for money_field in ("interest_rate", "initial_amount", "returned_amount"):
        if row.get(money_field) is not None:
            cleaned[money_field] = format_money(
                validate_money(row[money_field], require_positive=False, allow_more_decimals=True)
            )
    if row.get("monthly_income") is not None:
        cleaned["monthly_income"] = format_money(Decimal(str(row["monthly_income"])).quantize(Decimal("0.01")))
    return cleaned


def _safe_positions_list(raw_positions: Any) -> list[dict[str, Any]]:
    """Нормализует список рыночных позиций в безопасные JSON-примитивы."""
    if not isinstance(raw_positions, list):
        return []
    items: list[dict[str, Any]] = []
    for pos in raw_positions:
        if not isinstance(pos, dict):
            continue
        instrument = str(pos.get("instrument") or pos.get("symbol") or "").strip().upper()
        if _MARKET_INSTRUMENT.fullmatch(instrument) is None:
            continue
        currency = _currency(pos.get("currency"))
        raw_val = pos.get("valuation")
        if raw_val is None:
            raw_val = pos.get("market_value")
        if raw_val is None:
            raw_val = pos.get("value")
        if raw_val is None:
            continue
        valuation = format_money(validate_money(raw_val, require_positive=False, allow_more_decimals=True))
        entry: dict[str, Any] = {
            "instrument": instrument,
            "currency": currency,
            "valuation": valuation,
        }
        if pos.get("quantity") is not None and not isinstance(pos.get("quantity"), bool):
            entry["quantity"] = str(pos["quantity"])
        if pos.get("as_of") is not None:
            entry["as_of"] = str(pos["as_of"])
        items.append(entry)
    return items


def _format_strategy_instruments(item: dict[str, Any]) -> str:
    """Нормализует инструменты стратегии из ``instruments`` с обратной совместимостью по ``instrument``."""
    raw = item.get("instruments")
    if isinstance(raw, (list, tuple)):
        return ", ".join(str(code) for code in raw if str(code))
    if raw:
        return str(raw)
    return str(item.get("instrument") or "")


class ReadOnlyAnalyticsInvestAdapter:
    """Независимая от транспорта read-only обёртка инвестиционного клиента и локального хранилища."""

    __slots__ = ("__client", "__invest_store")

    def __init__(
        self,
        client: AnalyticsInvestReader,
        *,
        invest_store: InvestStore | None = None,
    ) -> None:
        """Сохраняет источник чтения портфеля и опциональное хранилище стратегий/заявок."""
        self.__client = client
        self.__invest_store = invest_store

    @property
    def read_only(self) -> bool:
        """Гарантирует режим строгого чтения для инвестиционного источника."""
        return True

    @property
    def provider_id(self) -> str | None:
        """Возвращает идентификатор провайдера при наличии."""
        raw = getattr(self.__client, "provider_id", None)
        return validate_identifier(raw, field_name="provider_id") if isinstance(raw, str) and raw.strip() else None

    @property
    def environment(self) -> str | None:
        """Возвращает среду подключённого инвестиционного источника при наличии."""
        return _extract_reader_environment(self.__client)

    @property
    def connection_id(self) -> str:
        """Возвращает проверенный идентификатор инвестиционного подключения."""
        return validate_identifier(self.__client.connection_id, field_name="connection_id")

    def __getattr__(self, name: str) -> Any:
        """Отклоняет обращение к мутирующим методам базового клиента или хранилища."""
        return _reject_mutation_attribute(name)

    def get_portfolio(self, client_id: str) -> dict[str, list[dict[str, Any]]]:
        """Читает портфель клиента, проверяет владельца и отбрасывает лишние поля."""
        clean_client = validate_identifier(client_id, field_name="client_id")
        analytics_portfolio = getattr(self.__client, "get_analytics_portfolio", None)
        raw = analytics_portfolio(clean_client) if callable(analytics_portfolio) else self.__client.get_portfolio(
            clean_client
        )
        if not isinstance(raw, dict):
            raise ValueError("Некорректный формат инвестиционного портфеля.")
        sections = ("deposits", "savings_accounts", "broker_accounts")
        if any(not isinstance(raw.get(section), list) for section in sections):
            raise ValueError("Отсутствует раздел инвестиционного портфеля.")
        portfolio: dict[str, list[dict[str, Any]]] = {
            section: [_safe_portfolio_row(row, clean_client) for row in raw[section]]
            for section in sections
        }
        if isinstance(raw.get("positions"), list):
            portfolio["positions"] = _safe_positions_list(raw["positions"])
        return portfolio

    def get_local_state(self, client_id: str) -> dict[str, Any]:
        """Читает только разрешённые локальные стратегии, заявки и опциональные позиции без мутаций."""
        clean_client = validate_identifier(client_id, field_name="client_id")
        if self.__invest_store is not None:
            strategies = [
                {
                    "strategy_id": str(item.get("strategy_id") or ""),
                    "version": int(item.get("version") or 0),
                    "status": str(item.get("status") or ""),
                    "instrument": _format_strategy_instruments(item),
                    "budget": str(item.get("budget") or "0.00"),
                }
                for item in self.__invest_store.list_strategies(clean_client)
                if isinstance(item, dict)
            ]
            orders = [
                {
                    "order_id": str(order.get("order_id") or ""),
                    "strategy_id": str(order.get("strategy_id") or ""),
                    "status": str(order.get("status") or ""),
                    "reserved_amount": str(order.get("reserved_amount") or "0.00"),
                    "executed_amount": str(order.get("executed_amount") or "0.00"),
                    "filled_quantity": int(order.get("filled_quantity") or 0),
                }
                for order in self.__invest_store.list_orders(clean_client)
                if isinstance(order, dict)
            ]
            return {"strategies": strategies, "orders": orders}

        local_getter = getattr(self.__client, "get_local_state", None)
        if callable(local_getter):
            raw_state = local_getter(clean_client)
            if isinstance(raw_state, dict):
                return {
                    "strategies": list(raw_state.get("strategies") or []),
                    "orders": list(raw_state.get("orders") or []),
                    "positions": _safe_positions_list(raw_state.get("positions")),
                }
        return {"strategies": [], "orders": []}


def _safe_digital_contract(contract: dict[str, Any]) -> dict[str, Any]:
    """Оставляет поля для подсчёта резервов и проверки итогового расчёта."""
    if not isinstance(contract, dict):
        raise ValueError("Некорректная запись смарт-контракта.")
    return {
        "id": validate_identifier(contract.get("id"), field_name="contract.id"),
        "creator_wallet_id": validate_identifier(contract.get("creator_wallet_id"), field_name="creator_wallet_id"),
        "receiver_wallet_id": validate_identifier(contract.get("receiver_wallet_id"), field_name="receiver_wallet_id"),
        "amount": format_money(
            validate_money(contract.get("amount"), allow_more_decimals=True)
        ),
        "contract_hash": str(contract["contract_hash"]) if contract.get("contract_hash") is not None else None,
        "status": _known_status(contract.get("status")),
        "executed_at": str(contract["executed_at"]) if contract.get("executed_at") is not None else None,
    }


class ReadOnlyAnalyticsDigitalAdapter:
    """Независимая от транспорта read-only обёртка источника цифрового рубля."""

    __slots__ = ("__client",)

    def __init__(self, client: AnalyticsDigitalReader) -> None:
        """Сохраняет источник цифрового рубля без доступа к мутирующим операциям."""
        self.__client = client

    @property
    def read_only(self) -> bool:
        """Гарантирует режим строгого чтения для источника цифрового рубля."""
        return True

    @property
    def provider_id(self) -> str | None:
        """Возвращает идентификатор провайдера при наличии."""
        raw = getattr(self.__client, "provider_id", None)
        return validate_identifier(raw, field_name="provider_id") if isinstance(raw, str) and raw.strip() else None

    @property
    def environment(self) -> str | None:
        """Возвращает среду подключённого источника цифрового рубля при наличии."""
        return _extract_reader_environment(self.__client)

    @property
    def connection_id(self) -> str:
        """Возвращает проверенный идентификатор подключения цифрового рубля."""
        return validate_identifier(self.__client.connection_id, field_name="connection_id")

    def __getattr__(self, name: str) -> Any:
        """Отклоняет обращение к мутирующим методам базового источника."""
        return _reject_mutation_attribute(name)

    def get_wallet(self, client_id: str) -> dict[str, Any]:
        """Читает кошелёк клиента, сверяет владельца и маскирует номер кошелька."""
        clean_client = validate_identifier(client_id, field_name="client_id")
        analytics_wallet = getattr(self.__client, "get_analytics_wallet", None)
        wallet = analytics_wallet(clean_client) if callable(analytics_wallet) else self.__client.get_wallet(
            clean_client
        )
        if not isinstance(wallet, dict) or wallet.get("client_id") != clean_client:
            raise ValueError("Получен кошелёк другого клиента.")
        return {
            "id": validate_identifier(wallet.get("id"), field_name="wallet.id"),
            "client_id": clean_client,
            "wallet_number": mask_wallet_number(wallet.get("wallet_number")),
            "balance": format_money(
                validate_money(wallet.get("balance"), require_positive=False, allow_more_decimals=True)
            ),
            "frozen_balance": format_money(
                validate_money(wallet.get("frozen_balance"), require_positive=False, allow_more_decimals=True)
            ),
            "status": _known_status(wallet.get("status")),
            "opened_at": str(wallet["opened_at"]) if wallet.get("opened_at") is not None else None,
        }

    def get_transactions(self, wallet_id: str) -> list[dict[str, Any]]:
        """Читает транзакции кошелька без подписей и сырых квитанций."""
        clean_wallet = validate_identifier(wallet_id, field_name="wallet_id")
        return self._normalize_transactions(self.__client.get_transactions(clean_wallet), clean_wallet)

    def get_client_transactions(self, client_id: str, wallet_id: str) -> list[dict[str, Any]]:
        """Читает движения кошелька только после проверки клиента-владельца."""
        clean_client = validate_identifier(client_id, field_name="client_id")
        clean_wallet = validate_identifier(wallet_id, field_name="wallet_id")
        client_reader = getattr(self.__client, "get_client_transactions", None)
        if callable(client_reader):
            rows = client_reader(clean_client, clean_wallet)
        else:
            if self.get_wallet(clean_client)["id"] != clean_wallet:
                raise ValueError("Не подтверждена принадлежность цифрового кошелька.")
            rows = self.__client.get_transactions(clean_wallet)
        transactions = self._normalize_transactions(rows, clean_wallet)
        for transaction in transactions:
            owner = transaction.get("client_id")
            if owner != clean_client and (callable(client_reader) or owner is not None):
                raise ValueError("Получена транзакция другого клиента.")
            transaction["client_id"] = clean_client
        return transactions

    @staticmethod
    def _normalize_transactions(rows: Any, clean_wallet: str) -> list[dict[str, Any]]:
        """Проверяет и очищает историю движений конкретного кошелька."""
        if not isinstance(rows, list):
            raise ValueError("Некорректный формат транзакций цифрового рубля.")
        cleaned: list[dict[str, Any]] = []
        for item in rows:
            if not isinstance(item, dict):
                raise ValueError("Некорректный элемент истории цифрового рубля.")
            tx_id = validate_identifier(item.get("id"), field_name="transaction.id")
            sender = validate_identifier(item["sender_wallet_id"]) if item.get("sender_wallet_id") is not None else None
            receiver = validate_identifier(item.get("receiver_wallet_id"), field_name="receiver_wallet_id")
            if sender != clean_wallet and receiver != clean_wallet:
                raise ValueError("Получена транзакция чужого кошелька.")
            entry: dict[str, Any] = {
                "id": tx_id,
                "sender_wallet_id": sender,
                "receiver_wallet_id": receiver,
                "amount": format_money(
                    validate_money(item.get("amount"), require_positive=False, allow_more_decimals=True)
                ),
                "status": _known_status(item.get("status")),
                "smart_contract_id": (
                    validate_identifier(item["smart_contract_id"], field_name="smart_contract_id")
                    if item.get("smart_contract_id") is not None
                    else None
                ),
                "timestamp": str(item["timestamp"]) if item.get("timestamp") is not None else None,
            }
            for opt_field in ("idempotency_key", "bank_account_id", "client_id"):
                if item.get(opt_field) is not None:
                    entry[opt_field] = validate_identifier(item[opt_field], field_name=opt_field)
            op_type = item.get("operation_type")
            if op_type is not None:
                entry["operation_type"] = op_type if op_type in _DIGITAL_OPERATION_TYPES else "unknown"
            cleaned.append(entry)
        return cleaned

    def get_smart_contracts(self, wallet_id: str) -> list[dict[str, Any]]:
        """Читает смарт-контракты кошелька без кода DSL и сообщений об ошибках."""
        clean_wallet = validate_identifier(wallet_id, field_name="wallet_id")
        analytics_reader = getattr(self.__client, "get_analytics_smart_contracts", self.__client.get_smart_contracts)
        rows = analytics_reader(clean_wallet)
        if not isinstance(rows, list):
            raise ValueError("Некорректный формат списка смарт-контрактов.")
        contracts = [_safe_digital_contract(item) for item in rows]
        for contract in contracts:
            if contract["creator_wallet_id"] != clean_wallet and contract["receiver_wallet_id"] != clean_wallet:
                raise ValueError("Получен смарт-контракт чужого кошелька.")
        return contracts

    def get_contract_settlement(
        self,
        contract: dict[str, Any],
        *,
        require_local_hash: bool = False,
    ) -> dict[str, Any] | None:
        """Сверяет расчёт завершённого контракта только через read-метод протокола."""
        analytics_reader = getattr(self.__client, "get_analytics_contract_settlement", None)
        if callable(analytics_reader):
            return analytics_reader(contract)
        return self.__client.get_contract_settlement(contract, require_local_hash=require_local_hash)


HttpAnalyticsBankAdapter = ReadOnlyAnalyticsBankAdapter
HttpAnalyticsInvestAdapter = ReadOnlyAnalyticsInvestAdapter
HttpAnalyticsDigitalAdapter = ReadOnlyAnalyticsDigitalAdapter


def wrap_bank_reader(reader: AnalyticsBankReader | None) -> ReadOnlyAnalyticsBankAdapter | None:
    """Оборачивает переданный банковский источник в строгий read-only адаптер."""
    if reader is None:
        return None
    if isinstance(reader, ReadOnlyAnalyticsBankAdapter):
        return reader
    return ReadOnlyAnalyticsBankAdapter(reader)


def wrap_invest_reader(
    reader: AnalyticsInvestReader | None,
    *,
    invest_store: InvestStore | None = None,
) -> ReadOnlyAnalyticsInvestAdapter | None:
    """Оборачивает инвестиционный источник в строгий read-only адаптер."""
    if reader is None:
        return None
    if isinstance(reader, ReadOnlyAnalyticsInvestAdapter):
        return reader
    return ReadOnlyAnalyticsInvestAdapter(reader, invest_store=invest_store)


def wrap_digital_reader(reader: AnalyticsDigitalReader | None) -> ReadOnlyAnalyticsDigitalAdapter | None:
    """Оборачивает источник цифрового рубля в строгий read-only адаптер."""
    if reader is None:
        return None
    if isinstance(reader, ReadOnlyAnalyticsDigitalAdapter):
        return reader
    return ReadOnlyAnalyticsDigitalAdapter(reader)


class AnalyticsIntent(BaseModel):
    """Проверяет структурированное намерение пользователя для аналитического подграфа."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    scenario: AnalyticsScenario
    data_mode: AnalyticsDataMode = "auto"
    period_preset: AnalyticsPeriodPreset | None = None
    start_date: str | None = Field(default=None, max_length=64)
    end_date: str | None = Field(default=None, max_length=64)
    timezone: str | None = Field(default=None, max_length=64)
    domains: list[AnalyticsDomain] | None = Field(default=None, max_length=3)
    clarification_question: str | None = Field(default=None, max_length=500)

    @model_validator(mode="before")
    @classmethod
    def _normalize_blank_strings(cls, data: Any) -> Any:
        """Преобразует пустые строки в опциональных полях в ``None``."""
        if not isinstance(data, dict):
            return data
        normalized = dict(data)
        for key in ("period_preset", "start_date", "end_date", "timezone", "clarification_question"):
            val = normalized.get(key)
            if isinstance(val, str) and not val.strip():
                normalized[key] = None
        if normalized.get("domains") == []:
            normalized["domains"] = None
        if normalized.get("data_mode") is None:
            normalized["data_mode"] = "auto"
        return normalized


ANALYTICS_INTENT_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["scenario"],
    "properties": {
        "scenario": {"type": "string", "enum": ["summary", "period_report", "clarify"]},
        "data_mode": {"type": "string", "enum": ["auto", "live", "snapshots_only"]},
        "period_preset": {
            "type": "string",
            "enum": [
                "custom",
                "today",
                "yesterday",
                "last_7_days",
                "last_30_days",
                "current_month",
                "previous_month",
                "current_quarter",
                "current_year",
            ],
        },
        "start_date": {"type": "string"},
        "end_date": {"type": "string"},
        "timezone": {"type": "string"},
        "domains": {
            "type": "array",
            "items": {"type": "string", "enum": ["bank", "invest", "digital"]},
        },
        "clarification_question": {"type": "string"},
    },
    "additionalProperties": False,
}
