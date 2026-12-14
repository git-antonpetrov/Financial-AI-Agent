"""Реализует детерминированные банковские проверки, сводки и подготовку поручений."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import copy
from dataclasses import dataclass, fields
import datetime as dt
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import hashlib
import json
import re
import secrets
from typing import Any, NoReturn
import uuid

from ..privacy.engine import PrivacyEngine
from ..privacy.models import PrivacyDraftBinding, PrivacyPrincipal, PrivacyScope
from ..privacy.validator import sanitize_exception_message
from ..tools.connections import ConnectionRegistry
from ..tools.contracts import OperationLifecycleState, ToolDomain
from ..tools.errors import ToolErrorCode
from ..tools.executor import AdapterRegistry, ToolExecutor
from ..tools.policies import ConfirmationEvidence, ToolPolicyContext
from ..tools.registry import build_default_tool_registry
from ..tools.results import ToolExecutionResult
from .models import (
    BANK_TOOL_REGISTRY,
    BankAccount,
    BankAdapterCapabilities,
    BankAutoPayment,
    BankCard,
    BankCategoryFilter,
    BankEnvironment,
    BankIntent,
    BankOperationRecord,
    BankService,
    BankServiceAmbiguousError,
    BankServiceReadError,
    BankServiceRejectionError,
    BankStatus,
    BankTariff,
    BankTransaction,
    format_money,
    mask_account_number,
    mask_card_number,
    sanitize_card_text,
    validate_identifier,
    validate_money,
)

_SHARED_BANK_TOOL_REGISTRY = build_default_tool_registry()
_REJECTION_TOOL_CODES = frozenset(
    {
        ToolErrorCode.OPERATION_REJECTED,
        ToolErrorCode.IDEMPOTENCY_CONFLICT,
        ToolErrorCode.DOMAIN_CONSTRAINT,
        ToolErrorCode.INSUFFICIENT_PERMISSIONS,
        ToolErrorCode.AUTHORIZATION_REQUIRED,
        ToolErrorCode.INVALID_TOOL_PARAMETERS,
        ToolErrorCode.OPERATION_UNSUPPORTED,
        ToolErrorCode.CONFIRMATION_REQUIRED,
        ToolErrorCode.CONFIRMATION_EXPIRED,
        ToolErrorCode.PRIVACY_CONSENT_REQUIRED,
        ToolErrorCode.CONNECTION_DISABLED,
    }
)
_AMBIGUOUS_MUTATION_CODES = frozenset(
    {
        ToolErrorCode.PROVIDER_UNAVAILABLE,
        ToolErrorCode.TOOL_UNAVAILABLE,
        ToolErrorCode.PROVIDER_NOT_CONNECTED,
        ToolErrorCode.INVALID_PROVIDER_RESPONSE,
        ToolErrorCode.INTERNAL_EXECUTION,
    }
)
_CAPABILITY_FIELD_NAMES = frozenset(item.name for item in fields(BankAdapterCapabilities))

_ISO_DATE_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}")
_SUPPORTED_CAPABILITIES_SUMMARY = (
    "Доступны: просмотр счетов, тарифов, карт, выписки и автоплатежей, "
    "а также перевод, создание автоплатежа, выпуск, заморозка, блокировка, перевыпуск карты и закрытие счёта."
)


def _raise_bank_error_from_tool_result(result: ToolExecutionResult, *, is_read: bool) -> NoReturn:
    """Преобразует неуспешный ``ToolExecutionResult`` обратно в типизированную ошибку банка."""
    error = result.error
    if error is None:
        if is_read:
            raise BankServiceReadError("Банковский инструмент завершился с неизвестной ошибкой чтения.")
        raise BankServiceAmbiguousError("Банковский инструмент завершился без подтверждённого результата.")

    message = error.message
    code = error.code
    raw_status = error.details.get("status_code") if isinstance(error.details, Mapping) else None
    status_code = raw_status if isinstance(raw_status, int) else None

    if code == ToolErrorCode.UNCERTAIN_OUTCOME:
        raise BankServiceAmbiguousError(message)
    if code == ToolErrorCode.TOOL_TIMEOUT:
        if is_read:
            raise BankServiceReadError(message)
        raise BankServiceAmbiguousError(message)
    if code in _REJECTION_TOOL_CODES:
        raise BankServiceRejectionError(message, status_code=status_code)
    if not is_read and code in _AMBIGUOUS_MUTATION_CODES:
        raise BankServiceAmbiguousError(message)
    if not is_read and result.lifecycle_state == OperationLifecycleState.REJECTED:
        raise BankServiceRejectionError(message, status_code=status_code)
    raise BankServiceReadError(message)


class BankToolSession:
    """Маршрутизирует банковские операции через ``ToolExecutor`` и ``BankProviderAdapter``."""

    def __init__(
        self,
        *,
        client_id: str,
        bank_service: BankService | None = None,
        tool_executor: ToolExecutor | None = None,
        connection_registry: ConnectionRegistry | None = None,
        adapter_registry: AdapterRegistry | None = None,
        connection_id: str | None = None,
        provider_id: str | None = None,
        privacy_engine: PrivacyEngine | None = None,
    ) -> None:
        """Создаёт или использует готовый конвейер ``ToolExecutor`` для банковского клиента."""
        self._client_id = validate_identifier(client_id, field_name="client_id")
        self._requested_connection_id = connection_id
        self._account_hashes: dict[str, str | None] = {}
        self._capabilities_cache: BankAdapterCapabilities | None = None
        self._connection_id_cache: str | None = None
        self._environment_cache: BankEnvironment | None = None

        if tool_executor is not None:
            self._executor = tool_executor
            self._connection_registry = connection_registry or getattr(tool_executor, "_connection_registry", None)
            self._adapter_registry = adapter_registry or getattr(tool_executor, "_adapter_registry", None)
            self._bank_service = bank_service
            return

        if bank_service is None:
            raise ValueError("Для банковской операции требуется tool_executor или bank_service.")

        from ..adapters.bank import BankProviderAdapter

        resolved_provider = provider_id or "bank-service"
        adapter = BankProviderAdapter(
            bank_service,
            provider_id=resolved_provider,
            connection_id=connection_id,
            supported_currencies=(),
        )
        conn_reg = ConnectionRegistry()
        conn_reg.register(adapter.build_trusted_connection(owner_client_id=self._client_id))
        adapter_reg = AdapterRegistry()
        adapter_reg.register(adapter)
        self._executor = ToolExecutor(
            _SHARED_BANK_TOOL_REGISTRY,
            conn_reg,
            adapter_reg,
            privacy_engine=privacy_engine,
        )
        self._connection_registry = conn_reg
        self._adapter_registry = adapter_reg
        self._requested_connection_id = adapter.connection_id
        self._bank_service = bank_service

    @property
    def provider_id(self) -> str:
        """Определяет провайдера из доверенного подключения владельца."""
        provider = self._executor.provider_for(ToolDomain.BANK, self._client_id, self.connection_id)
        if provider is None:
            raise BankServiceReadError("Исходное подключение банка недоступно.")
        return provider

    @property
    def account_hashes(self) -> dict[str, str | None]:
        """Возвращает карту хэшей номеров счетов, загруженных в текущей сессии."""
        return dict(self._account_hashes)

    def _call(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        is_read: bool,
        is_retry: bool = False,
        thread_id: str | None = None,
        origin_connection_id: str | None = None,
        confirmation: ConfirmationEvidence | None = None,
        privacy_principal: PrivacyPrincipal | None = None,
        now: datetime | None = None,
    ) -> ToolExecutionResult:
        """Вызывает инструмент домена ``bank`` через ``ToolExecutor`` с проверкой политик."""
        args = dict(arguments)
        if self._requested_connection_id is not None and "connection_id" not in args:
            args["connection_id"] = self._requested_connection_id
        permissions = frozenset({"bank:read"}) if is_read else frozenset({"bank:read", "bank:write"})
        policy_context = ToolPolicyContext(
            caller_client_id=self._client_id,
            caller_permissions=permissions,
            thread_id=thread_id,
            is_retry=is_retry,
            origin_connection_id=origin_connection_id,
            confirmation=confirmation,
            privacy_consent_granted=True,
            now=now,
        )
        result = self._executor.execute(
            domain=ToolDomain.BANK,
            name=name,
            arguments=args,
            policy_context=policy_context,
            privacy_principal=privacy_principal,
            preserve_masked_output=True,
        )
        if not result.ok or result.data is None:
            _raise_bank_error_from_tool_result(result, is_read=is_read)
        return result

    def _ensure_capabilities_loaded(self) -> None:
        """Загружает карту возможностей и метаданные подключения через ``get_capabilities``."""
        if self._capabilities_cache is not None:
            return
        res = self._call(
            "get_capabilities",
            {"client_id": self._client_id},
            is_read=True,
        )
        data = res.data
        assert data is not None
        kwargs: dict[str, Any] = {
            key: bool(value)
            for key, value in data.capabilities.items()
            if key in _CAPABILITY_FIELD_NAMES
        }
        kwargs["supported_autopayment_schedules"] = tuple(data.supported_autopayment_schedules)
        self._capabilities_cache = BankAdapterCapabilities(**kwargs)
        self._connection_id_cache = res.connection_id
        raw_env = str(data.environment or "custom").strip()
        if raw_env not in ("simulation", "real", "local", "custom"):
            raw_env = "custom"
        self._environment_cache = raw_env  # type: ignore[assignment]

    @property
    def capabilities(self) -> BankAdapterCapabilities:
        """Возвращает карту возможностей подключённого банковского провайдера."""
        self._ensure_capabilities_loaded()
        assert self._capabilities_cache is not None
        return self._capabilities_cache

    @property
    def connection_id(self) -> str:
        """Возвращает устойчивый идентификатор банковского подключения."""
        self._ensure_capabilities_loaded()
        if self._connection_id_cache is None:
            raise BankServiceReadError("Не удалось определить идентификатор банковского подключения.")
        return self._connection_id_cache

    @property
    def environment(self) -> BankEnvironment:
        """Возвращает тип среды банковского подключения."""
        self._ensure_capabilities_loaded()
        assert self._environment_cache is not None
        return self._environment_cache

    def bind_nonce_store(self, store: Any) -> None:
        """Передаёт постоянный реестр nonce целевому адаптеру или сервису."""
        target_conn = self._connection_id_cache or self._requested_connection_id
        if self._adapter_registry is not None and target_conn is not None:
            adapter = self._adapter_registry.get(target_conn, domain=ToolDomain.BANK)
            binder = getattr(adapter, "bind_nonce_store", None) if adapter is not None else None
            if callable(binder):
                binder(store)
                return
        if self._bank_service is not None:
            binder = getattr(self._bank_service, "bind_nonce_store", None)
            if callable(binder):
                binder(store)

    def get_accounts(self, client_id: str) -> tuple[BankAccount, ...]:
        """Запрашивает счета клиента через ``get_accounts`` и сохраняет хэши номеров."""
        res = self._call("get_accounts", {"client_id": client_id}, is_read=True)
        assert res.data is not None
        accounts: list[BankAccount] = []
        for item in res.data.accounts:
            self._account_hashes[item.id] = item.account_number_hash
            accounts.append(
                BankAccount(
                    id=item.id,
                    client_id=item.client_id,
                    account_number=item.account_number,
                    balance=item.balance,
                    currency=item.currency,
                    tariff_id=item.tariff_id,
                    status=item.status,
                    created_at=item.created_at,
                )
            )
        return tuple(accounts)

    def get_tariff(self, account_id: str) -> BankTariff:
        """Запрашивает тариф указанного счёта через ``get_tariff``."""
        res = self._call("get_tariff", {"client_id": self._client_id, "account_id": account_id}, is_read=True)
        assert res.data is not None
        t = res.data.tariff
        return BankTariff(
            id=t.id,
            name=t.name,
            service_cost=t.service_cost,
            non_sbp_limit=t.non_sbp_limit,
            sbp_limit=t.sbp_limit,
            cash_withdrawal_limit=t.cash_withdrawal_limit,
            cash_withdrawal_fee=t.cash_withdrawal_fee,
            transfer_over_limit_fee_percent=t.transfer_over_limit_fee_percent,
            deposit_fee=t.deposit_fee,
        )

    def get_cards(self, account_id: str) -> tuple[BankCard, ...]:
        """Запрашивает карты указанного счёта через ``get_cards``."""
        res = self._call("get_cards", {"client_id": self._client_id, "account_id": account_id}, is_read=True)
        assert res.data is not None
        return tuple(
            BankCard(
                id=c.id,
                account_id=c.account_id,
                card_number=c.card_number,
                status=c.status,
                created_at=c.created_at,
            )
            for c in res.data.cards
        )

    def get_statement_summary(
        self,
        account_id: str,
        *,
        date_from: str | None = None,
        date_to: str | None = None,
        category: BankCategoryFilter | None = None,
    ) -> dict[str, Any]:
        """Запрашивает выписку через ``get_statement`` и сохраняет формат агрегатов."""
        parsed_from = _parse_optional_date(date_from, field_name="date_from")
        parsed_to = _parse_optional_date(date_to, field_name="date_to")
        if parsed_from is not None and parsed_to is not None and parsed_from > parsed_to:
            raise ValueError("Дата начала периода не может быть позже даты окончания.")
        if category is not None and category not in ("income", "expense"):
            raise ValueError("Недопустимый фильтр категории транзакций.")

        res = self._call(
            "get_statement",
            {
                "client_id": self._client_id,
                "account_id": account_id,
                "date_from": parsed_from,
                "date_to": parsed_to,
                "category": category,
            },
            is_read=True,
        )
        assert res.data is not None
        data = res.data
        return {
            "total_income": format_money(data.total_income),
            "total_expense": format_money(data.total_expense),
            "total_commission": format_money(data.total_commission),
            "net_flow": format_money(data.net_flow),
            "completed_count": data.completed_count,
            "pending_count": data.pending_count,
            "failed_count": data.failed_count,
            "count": data.count,
            "date_from": parsed_from.isoformat() if parsed_from is not None else None,
            "date_to": parsed_to.isoformat() if parsed_to is not None else None,
            "category": category,
            "transactions": [
                {
                    "id": tx.id,
                    "account_id": tx.account_id,
                    "category": tx.category,
                    "operation_type": tx.operation_type,
                    "amount": format_money(tx.amount),
                    "commission": format_money(tx.commission),
                    "description": tx.description,
                    "status": tx.status,
                    "date": tx.date.isoformat() if tx.date is not None else None,
                    "time": tx.time,
                }
                for tx in data.transactions
            ],
        }

    def get_autopayments(self, account_id: str) -> tuple[BankAutoPayment, ...]:
        """Запрашивает регулярные автоплатежи указанного счёта через ``get_autopayments``."""
        res = self._call(
            "get_autopayments",
            {"client_id": self._client_id, "account_id": account_id},
            is_read=True,
        )
        assert res.data is not None
        return tuple(
            BankAutoPayment(
                id=ap.id,
                account_id=ap.account_id,
                amount=ap.amount,
                recipient=ap.recipient,
                schedule=ap.schedule,
                next_payment_date=ap.next_payment_date,
                is_active=ap.is_active,
                first_payment_date=ap.first_payment_date,
            )
            for ap in res.data.autopayments
        )

    def execute_mutation(
        self,
        record: BankOperationRecord,
        *,
        is_retry: bool,
        receipt_not_before: datetime | None = None,
        privacy_binding: PrivacyDraftBinding | None = None,
        operation_store: Any | None = None,
    ) -> tuple[str | None, dict[str, Any]]:
        """Выполняет подтверждённую банковскую мутацию через ``ToolExecutor``."""
        if operation_store is not None:
            self.bind_nonce_store(operation_store)

        params = record.execution_params
        currency = str(record.display.get("currency") or record.confirmation.get("currency") or "RUB")
        if record.action == "transfer":
            args: dict[str, Any] = {
                "client_id": record.client_id,
                "from_account_id": params["from_account_id"],
                "amount": Decimal(str(params["amount"])),
                "currency": currency,
                "transfer_type": params["transfer_type"],
                "destination": params["destination"],
                "idempotency_key": record.idempotency_key,
                "to_account_id": params.get("to_account_id"),
                "description": params.get("description") or None,
                "is_retry": is_retry,
                "receipt_not_before": receipt_not_before,
            }
        elif record.action == "create_autopayment":
            args = {
                "client_id": record.client_id,
                "account_id": params["account_id"],
                "amount": Decimal(str(params["amount"])),
                "currency": currency,
                "recipient": params["recipient"],
                "schedule": params["schedule"],
                "next_payment_date": dt.date.fromisoformat(params["next_payment_date"]),
                "idempotency_key": record.idempotency_key,
                "is_retry": is_retry,
                "receipt_not_before": receipt_not_before,
            }
        elif record.action == "issue_card":
            args = {
                "client_id": record.client_id,
                "account_id": params["account_id"],
            }
        elif record.action in ("freeze_card", "block_card", "reissue_card"):
            args = {
                "client_id": record.client_id,
                "card_id": params["card_id"],
                "account_id": params.get("account_id"),
            }
        elif record.action == "close_account":
            args = {
                "client_id": record.client_id,
                "account_id": params["account_id"],
                "idempotency_key": record.idempotency_key,
                "is_retry": is_retry,
                "receipt_not_before": receipt_not_before,
            }
        else:
            raise BankServiceRejectionError("Неизвестный тип банковской операции.")

        expires_at = datetime.fromisoformat(record.expires_at)
        confirmation = ConfirmationEvidence(
            confirmed=True,
            confirmed_connection_id=record.connection_id,
            confirmed_provider_id=record.confirmation.get("provider_id"),
            operation_id=record.operation_id,
            expires_at=expires_at,
            privacy_binding=privacy_binding,
            privacy_consent_granted=True,
        )
        principal = PrivacyPrincipal(record.client_id, PrivacyScope.DIALOG, record.thread_id)
        res = self._call(
            record.action,
            args,
            is_read=False,
            is_retry=is_retry,
            thread_id=record.thread_id,
            origin_connection_id=record.connection_id if is_retry else None,
            confirmation=confirmation,
            privacy_principal=principal,
        )
        data = res.data
        assert data is not None
        if record.action == "transfer":
            return data.transaction_id, {
                "action": "transfer",
                "status": "completed",
                "transaction_id": data.transaction_id,
                "receipt_id": data.receipt_id,
                "receipt_verified": data.receipt_verified,
                "signed_receipt": copy.deepcopy(data.signed_receipt),
                "display": copy.deepcopy(record.display),
            }
        if record.action == "create_autopayment":
            ap = data.autopayment
            return ap.id, {
                "action": "create_autopayment",
                "status": "completed",
                "autopayment_id": ap.id,
                "account_id": ap.account_id,
                "amount": format_money(ap.amount),
                "schedule": ap.schedule,
                "next_payment_date": ap.next_payment_date.isoformat(),
                "is_active": ap.is_active,
                "display": copy.deepcopy(record.display),
            }
        if record.action == "issue_card":
            card = data.card
            return card.id, {
                "action": "issue_card",
                "status": "completed",
                "card": {
                    "id": card.id,
                    "account_id": card.account_id,
                    "card_number": card.card_number,
                    "status": card.status,
                },
                "display": copy.deepcopy(record.display),
            }
        if record.action in ("freeze_card", "block_card"):
            target_status = "frozen" if record.action == "freeze_card" else "blocked"
            return params["card_id"], {
                "action": record.action,
                "status": "completed",
                "card_id": params["card_id"],
                "card_status": target_status,
                "bank_message": data.message,
                "display": copy.deepcopy(record.display),
            }
        if record.action == "reissue_card":
            card = data.card
            return card.id, {
                "action": "reissue_card",
                "status": "completed",
                "card": {
                    "id": card.id,
                    "account_id": card.account_id,
                    "card_number": card.card_number,
                    "status": card.status,
                },
                "display": copy.deepcopy(record.display),
            }
        return data.account_id, {
            "action": "close_account",
            "status": data.status,
            "account_id": data.account_id,
            "receipt_id": data.receipt_id,
            "receipt_verified": data.receipt_verified,
            "signed_receipt": copy.deepcopy(data.signed_receipt),
            "display": copy.deepcopy(record.display),
        }


def resolve_bank_tool_session(
    *,
    client_id: str,
    bank_service: BankService | None = None,
    tool_executor: ToolExecutor | None = None,
    connection_registry: ConnectionRegistry | None = None,
    adapter_registry: AdapterRegistry | None = None,
    connection_id: str | None = None,
    provider_id: str | None = None,
    privacy_engine: PrivacyEngine | None = None,
) -> BankToolSession:
    """Создаёт ``BankToolSession`` поверх внешнего ``ToolExecutor`` или оборачивает ``bank_service``."""
    if isinstance(bank_service, BankToolSession):
        return bank_service
    return BankToolSession(
        client_id=client_id,
        bank_service=bank_service,
        tool_executor=tool_executor,
        connection_registry=connection_registry,
        adapter_registry=adapter_registry,
        connection_id=connection_id,
        provider_id=provider_id,
        privacy_engine=privacy_engine,
    )


def _account_number_matches(
    account: BankAccount,
    candidate: str,
    account_hashes: Mapping[str, str | None],
) -> bool:
    """Сверяет номер счёта напрямую, по маске либо по SHA-256 хэшу от адаптера."""
    expected_hash = account_hashes.get(account.id)
    candidate_hash = hashlib.sha256(f"{account.id}:{candidate}".encode("utf-8")).hexdigest()
    if expected_hash is not None and secrets.compare_digest(expected_hash, candidate_hash):
        return True
    return candidate == account.account_number or candidate == mask_account_number(account.account_number)


@dataclass(frozen=True, slots=True)
class PreparedBankAction:
    """Хранит итог подготовки банковского действия до паузы подтверждения или ответа."""

    outcome: str
    status: BankStatus
    message: str
    bank_data: dict[str, Any] | None = None
    record: BankOperationRecord | None = None
    confirmation: dict[str, Any] | None = None


@dataclass(frozen=True, slots=True)
class AdmissionResult:
    """Хранит результат повторной проверки прав и состояния перед отправкой в банк."""

    allowed: bool
    status: BankStatus
    message: str
    bank_data: dict[str, Any] | None = None


def verify_account_ownership(accounts: Sequence[BankAccount], account_id: str) -> BankAccount:
    """Проверяет, что счёт принадлежит списку счетов доверенного клиента.

    Аргументы:
        accounts: Список счетов доверенного клиента.
        account_id: Идентификатор искомого счёта.

    Возвращает:
        Найденный объект ``BankAccount``.

    Вызывает:
        ValueError: Идентификатор некорректен или счёт не принадлежит клиенту.
    """
    clean_account_id = validate_identifier(account_id, field_name="account_id")
    for account in accounts:
        if account.id == clean_account_id:
            return account
    raise ValueError("Указанный счёт не найден среди счетов текущего клиента.")


def verify_card_ownership(
    bank_service: BankService | BankToolSession,
    accounts: Sequence[BankAccount],
    card_id: str,
) -> tuple[BankAccount, BankCard]:
    """Проверяет принадлежность карты одному из счетов доверенного клиента.

    Аргументы:
        bank_service: Банковский адаптер для чтения карт по счетам.
        accounts: Список счетов доверенного клиента.
        card_id: Идентификатор искомой карты.

    Возвращает:
        Кортеж ``(счёт, карта)`` владельца.

    Вызывает:
        ValueError: Карта не найдена среди счетов текущего клиента.
        BankServiceReadError: Сбой чтения карт в банковском адаптере.
    """
    clean_card_id = validate_identifier(card_id, field_name="card_id")
    for account in accounts:
        cards = bank_service.get_cards(account.id)
        for card in cards:
            if card.id == clean_card_id and card.account_id == account.id:
                return account, card
    raise ValueError("Указанная карта не найдена среди карт текущего клиента.")


def compute_statement_summary(
    transactions: Sequence[BankTransaction],
    *,
    date_from: dt.date | str | None = None,
    date_to: dt.date | str | None = None,
    category: BankCategoryFilter | None = None,
) -> dict[str, Any]:
    """Фильтрует транзакции и детерминированно вычисляет итоги выписки в Decimal.

    Аргументы:
        transactions: Исходная последовательность транзакций счёта.
        date_from: Необязательная начальная дата выборки (включительно).
        date_to: Необязательная конечная дата выборки (включительно).
        category: Необязательный фильтр ``income`` или ``expense``.

    Возвращает:
        JSON-словарь с агрегатами ``total_income``, ``total_expense``, ``total_commission``,
        ``net_flow``, счётчиками и санитизированным списком транзакций.

    Вызывает:
        ValueError: Некорректный диапазон дат или категория фильтра.
    """
    parsed_from = _parse_optional_date(date_from, field_name="date_from")
    parsed_to = _parse_optional_date(date_to, field_name="date_to")
    if parsed_from is not None and parsed_to is not None and parsed_from > parsed_to:
        raise ValueError("Дата начала периода не может быть позже даты окончания.")
    if category is not None and category not in ("income", "expense"):
        raise ValueError("Недопустимый фильтр категории транзакций.")

    total_income = Decimal("0.00")
    total_expense = Decimal("0.00")
    total_commission = Decimal("0.00")
    completed_count = 0
    pending_count = 0
    failed_count = 0
    items: list[dict[str, Any]] = []

    for tx in transactions:
        if parsed_from is not None and (tx.date is None or tx.date < parsed_from):
            continue
        if parsed_to is not None and (tx.date is None or tx.date > parsed_to):
            continue
        if category is not None and tx.category != category:
            continue

        if tx.status == "completed":
            completed_count += 1
            if tx.category == "income":
                total_income += tx.amount
            elif tx.category == "expense":
                total_expense += tx.amount
            total_commission += tx.commission
        elif tx.status == "pending":
            pending_count += 1
        elif tx.status == "failed":
            failed_count += 1

        items.append(
            {
                "id": tx.id,
                "account_id": tx.account_id,
                "category": tx.category,
                "operation_type": tx.operation_type,
                "amount": format_money(tx.amount),
                "commission": format_money(tx.commission),
                "description": sanitize_card_text(tx.description),
                "status": tx.status,
                "date": tx.date.isoformat() if tx.date is not None else None,
                "time": tx.time,
            }
        )

    net_flow = total_income - total_expense - total_commission
    return {
        "total_income": format_money(total_income),
        "total_expense": format_money(total_expense),
        "total_commission": format_money(total_commission),
        "net_flow": format_money(net_flow),
        "completed_count": completed_count,
        "pending_count": pending_count,
        "failed_count": failed_count,
        "count": len(items),
        "date_from": parsed_from.isoformat() if parsed_from is not None else None,
        "date_to": parsed_to.isoformat() if parsed_to is not None else None,
        "category": category,
        "transactions": items,
    }


def validate_autopayment_capabilities(
    capabilities: BankAdapterCapabilities,
    *,
    schedule: str | None = None,
    timezone: str | None = None,
    limit_amount: Decimal | str | None = None,
    stop_rule: str | None = None,
    end_date: dt.date | str | None = None,
) -> list[str]:
    """Проверяет расписание и дополнительные параметры автоплатежа по карте возможностей адаптера.

    Аргументы:
        capabilities: Карта возможностей подключённого адаптера банка.
        schedule: Необязательная периодичность списания.
        timezone: Необязательный часовой пояс исполнения.
        limit_amount: Необязательный лимит списаний.
        stop_rule: Необязательное правило остановки.
        end_date: Необязательная дата завершения автоплатежа.

    Возвращает:
        Список имён неподдерживаемых параметров.
    """
    unsupported: list[str] = []
    if schedule is not None and schedule not in capabilities.supported_autopayment_schedules:
        unsupported.append("schedule")
    if timezone is not None and not capabilities.supports_autopayment_timezone:
        unsupported.append("timezone")
    if limit_amount is not None and not capabilities.supports_autopayment_limit_amount:
        unsupported.append("limit_amount")
    if stop_rule is not None and not capabilities.supports_autopayment_stop_rule:
        unsupported.append("stop_rule")
    if end_date is not None and not capabilities.supports_autopayment_end_date:
        unsupported.append("end_date")
    return unsupported


def compute_draft_hash(
    *,
    client_id: str,
    action: str,
    connection_id: str,
    environment: BankEnvironment,
    execution_params: dict[str, Any],
    provider_id: str | None = None,
    operation_id: str | None = None,
) -> str:
    """Вычисляет детерминированный SHA-256 отпечаток существенных параметров поручения.

    Аргументы:
        client_id: Идентификатор владельца операции.
        action: Имя банковского действия из ``BANK_TOOL_REGISTRY``.
        connection_id: Идентификатор подключения к банку.
        environment: Среда подключения, включая исторические записи учебного сервиса.
        execution_params: Нормализованные параметры выполнения мутации.
        provider_id: Доверенный провайдер исходного подключения.
        operation_id: Идентификатор черновика. Пропускается для проверки старых записей.

    Возвращает:
        Шестнадцатеричный дайджест SHA-256 длиной 64 символа.
    """
    payload = {
        "client_id": client_id,
        "action": action,
        "connection_id": connection_id,
        "environment": environment,
        "execution_params": execution_params,
    }
    if provider_id is not None:
        payload["provider_id"] = provider_id
    if operation_id is not None:
        payload["operation_id"] = operation_id
    canonical = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def draft_hash_matches(record: BankOperationRecord, *, require_operation_id: bool = False) -> bool:
    """Проверяет отпечаток черновика, при необходимости требуя привязку к его идентификатору."""
    candidates = (record.operation_id,) if require_operation_id else (record.operation_id, None)
    return any(
        secrets.compare_digest(
            record.draft_hash,
            compute_draft_hash(
                client_id=record.client_id,
                action=record.action,
                connection_id=record.connection_id,
                environment=record.environment,
                execution_params=record.execution_params,
                provider_id=record.confirmation.get("provider_id"),
                operation_id=operation_id,
            ),
        )
        for operation_id in candidates
    )


def prepare_bank_action(
    *,
    client_id: str,
    thread_id: str,
    intent: BankIntent,
    bank_service: BankService | BankToolSession | None = None,
    draft_ttl_seconds: int = 300,
    now: datetime | None = None,
    tool_executor: ToolExecutor | None = None,
    connection_registry: ConnectionRegistry | None = None,
    adapter_registry: AdapterRegistry | None = None,
    connection_id: str | None = None,
    provider_id: str | None = None,
    privacy_engine: PrivacyEngine | None = None,
) -> PreparedBankAction:
    """Проверяет намерение и права, выполняет чтение или формирует проект мутации.

    Аргументы:
        client_id: Доверенный идентификатор клиента.
        thread_id: Идентификатор потока диалога или операции.
        intent: Структурированное намерение, полученное от модели.
        bank_service: Адаптер чтения и мутаций банка (или ``None`` при внешнем ``tool_executor``).
        draft_ttl_seconds: Время жизни проекта операции в секундах.
        now: Необязательное текущее время UTC для детерминированных проверок.
        tool_executor: Необязательный единый исполнитель финансовых инструментов.
        connection_registry: Необязательный реестр доверенных подключений.
        adapter_registry: Необязательный реестр зарегистрированных адаптеров.
        connection_id: Необязательный идентификатор выбранного подключения.
        provider_id: Необязательный идентификатор провайдера.
        privacy_engine: Необязательный движок ПДн для локальной обёртки ``ToolExecutor``.

    Возвращает:
        Результат подготовки ``PreparedBankAction`` со статусом чтения, уточнения, отказа или подтверждения.
    """
    try:
        clean_client_id = validate_identifier(client_id, field_name="client_id")
        clean_thread_id = validate_identifier(thread_id, field_name="thread_id")
    except ValueError as error:
        return PreparedBankAction(outcome="rejected", status="bank_rejected", message=sanitize_exception_message(error))

    if intent.action == "clarify":
        raw_question = intent.clarification_question or "Уточни параметры банковского запроса."
        question = sanitize_card_text(raw_question) or "Уточни параметры банковского запроса."
        return PreparedBankAction(outcome="clarify", status="bank_clarify", message=question)

    if intent.action == "unsupported":
        return PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message=f"Запрошенная операция не поддерживается. {_SUPPORTED_CAPABILITIES_SUMMARY}",
        )

    session = resolve_bank_tool_session(
        client_id=clean_client_id,
        bank_service=bank_service,
        tool_executor=tool_executor,
        connection_registry=connection_registry,
        adapter_registry=adapter_registry,
        connection_id=connection_id,
        provider_id=provider_id,
        privacy_engine=privacy_engine,
    )

    spec = BANK_TOOL_REGISTRY.get(intent.action)
    try:
        caps = session.capabilities
    except BankServiceRejectionError as error:
        return PreparedBankAction(outcome="rejected", status="bank_rejected", message=str(error))
    except BankServiceReadError:
        return PreparedBankAction(
            outcome="error",
            status="bank_error",
            message="Не удалось получить данные счетов из банковского сервиса.",
        )

    if spec is None or not caps.supports_tool(spec):
        return PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message="Выбранное подключение к банку не поддерживает запрошенную операцию.",
        )

    syntax_rejection = _validate_intent_syntax(intent)
    if syntax_rejection is not None:
        return PreparedBankAction(outcome="rejected", status="bank_rejected", message=syntax_rejection)

    try:
        accounts = session.get_accounts(clean_client_id)
        if any(account.client_id != clean_client_id for account in accounts):
            raise BankServiceReadError("Несоответствие владельца счетов.")
    except BankServiceRejectionError as error:
        return PreparedBankAction(outcome="rejected", status="bank_rejected", message=str(error))
    except BankServiceReadError:
        return PreparedBankAction(
            outcome="error",
            status="bank_error",
            message="Не удалось получить данные счетов из банковского сервиса.",
        )

    if intent.action == "get_accounts":
        return _prepare_get_accounts(accounts, bank_service=session)

    if intent.action in ("get_tariff", "get_cards", "get_statement", "get_autopayments"):
        return _prepare_account_read(intent, accounts, bank_service=session)

    return _prepare_mutation(
        client_id=clean_client_id,
        thread_id=clean_thread_id,
        intent=intent,
        accounts=accounts,
        bank_service=session,
        draft_ttl_seconds=draft_ttl_seconds,
        now=now or datetime.now(UTC),
    )


def admit_bank_operation(
    record: BankOperationRecord,
    *,
    client_id: str,
    bank_service: BankService | BankToolSession | None = None,
    now: datetime | None = None,
    tool_executor: ToolExecutor | None = None,
    connection_registry: ConnectionRegistry | None = None,
    adapter_registry: AdapterRegistry | None = None,
    connection_id: str | None = None,
    provider_id: str | None = None,
    privacy_engine: PrivacyEngine | None = None,
) -> AdmissionResult:
    """Повторно проверяет владельца, срок, неизменность подключения, хэш и свежее состояние в банке.

    Аргументы:
        record: Сохранённая запись черновика операции.
        client_id: Доверенный идентификатор текущего клиента.
        bank_service: Активный банковский адаптер (или ``None`` при внешнем ``tool_executor``).
        now: Необязательное текущее время UTC.
        tool_executor: Необязательный единый исполнитель инструментов.
        connection_registry: Необязательный реестр доверенных подключений.
        adapter_registry: Необязательный реестр адаптеров.
        connection_id: Необязательный идентификатор подключения.
        provider_id: Необязательный идентификатор провайдера.
        privacy_engine: Необязательный движок ПДн.

    Возвращает:
        Решение допуска ``AdmissionResult`` перед захватом отправки.
    """
    raw_now = now or datetime.now(UTC)
    current_time = raw_now.astimezone(UTC) if raw_now.tzinfo is not None else raw_now.replace(tzinfo=UTC)
    if record.client_id != client_id:
        return AdmissionResult(allowed=False, status="bank_rejected", message="Доступ к чужой операции запрещён.")

    try:
        expires_at = datetime.fromisoformat(record.expires_at)
    except ValueError:
        return AdmissionResult(allowed=False, status="bank_rejected", message="Срок действия проекта некорректен.")
    if expires_at.tzinfo is None:
        return AdmissionResult(allowed=False, status="bank_rejected", message="Срок действия проекта некорректен.")
    if current_time > expires_at.astimezone(UTC):
        return AdmissionResult(
            allowed=False,
            status="bank_rejected",
            message="Срок действия проекта операции истёк. Создай новый запрос.",
        )

    session = resolve_bank_tool_session(
        client_id=client_id,
        bank_service=bank_service,
        tool_executor=tool_executor,
        connection_registry=connection_registry,
        adapter_registry=adapter_registry,
        connection_id=connection_id,
        provider_id=provider_id,
        privacy_engine=privacy_engine,
    )
    try:
        resolved_connection_id = session.connection_id
        resolved_environment = session.environment
        resolved_capabilities = session.capabilities
    except BankServiceRejectionError as error:
        return AdmissionResult(allowed=False, status="bank_rejected", message=str(error))
    except BankServiceReadError:
        return AdmissionResult(
            allowed=False,
            status="bank_error",
            message="Не удалось перепроверить состояние счёта в банковском сервисе.",
        )

    if (
        record.connection_id != resolved_connection_id or record.environment != resolved_environment
        or record.confirmation.get("provider_id") != session.provider_id
    ):
        return AdmissionResult(
            allowed=False,
            status="bank_rejected",
            message="Подключение к банку изменилось после согласования. Требуется новое подтверждение.",
        )

    if not draft_hash_matches(record):
        return AdmissionResult(
            allowed=False,
            status="bank_rejected",
            message="Параметры операции не совпадают с согласованным проектом.",
        )

    spec = BANK_TOOL_REGISTRY.get(record.action)
    if spec is None or not resolved_capabilities.supports_tool(spec):
        return AdmissionResult(
            allowed=False,
            status="bank_rejected",
            message="Выбранная операция больше не поддерживается банковским подключением.",
        )

    try:
        accounts = session.get_accounts(client_id)
        if any(account.client_id != client_id for account in accounts):
            raise BankServiceReadError("Несоответствие владельца счетов.")
    except BankServiceRejectionError as error:
        return AdmissionResult(allowed=False, status="bank_rejected", message=str(error))
    except BankServiceReadError:
        return AdmissionResult(
            allowed=False,
            status="bank_error",
            message="Не удалось перепроверить состояние счёта в банковском сервисе.",
        )

    params = record.execution_params
    try:
        if record.action == "transfer":
            account = verify_account_ownership(accounts, params["from_account_id"])
            if account.status != "active":
                return AdmissionResult(
                    allowed=False,
                    status="bank_rejected",
                    message=f"Счёт списания недоступен (статус: {account.status}).",
                )
            amount = validate_money(params["amount"], require_positive=True, allow_more_decimals=False)
            if account.balance < amount:
                return AdmissionResult(
                    allowed=False,
                    status="bank_rejected",
                    message="Недостаточно средств на счёте списания.",
                )
            to_account_id = params.get("to_account_id")
            if to_account_id is not None:
                if to_account_id == account.id:
                    return AdmissionResult(
                        allowed=False,
                        status="bank_rejected",
                        message="Перевод на тот же самый счёт невозможен.",
                    )
                target = verify_account_ownership(accounts, to_account_id)
                if target.status != "active":
                    return AdmissionResult(
                        allowed=False,
                        status="bank_rejected",
                        message=f"Целевой счёт недоступен для зачисления (статус: {target.status}).",
                    )
                if target.currency != account.currency:
                    return AdmissionResult(
                        allowed=False,
                        status="bank_rejected",
                        message="Межвалютные переводы без конвертации не поддерживаются.",
                    )
                if params.get("transfer_type") != "account":
                    return AdmissionResult(
                        allowed=False,
                        status="bank_rejected",
                        message="При указании целевого счёта способ перевода должен быть account.",
                    )
                if not _account_number_matches(target, str(params.get("destination", "")), session.account_hashes):
                    return AdmissionResult(
                        allowed=False,
                        status="bank_rejected",
                        message="Реквизит получателя не совпадает с номером целевого счёта.",
                    )
            return AdmissionResult(allowed=True, status="operation_completed", message="Допуск подтверждён.")

        if record.action == "create_autopayment":
            account = verify_account_ownership(accounts, params["account_id"])
            if account.status != "active":
                return AdmissionResult(
                    allowed=False,
                    status="bank_rejected",
                    message=f"Счёт недоступен для автоплатежа (статус: {account.status}).",
                )
            validate_money(params["amount"], require_positive=True, allow_more_decimals=False)
            unsupported = validate_autopayment_capabilities(
                resolved_capabilities,
                schedule=str(params["schedule"]),
            )
            if unsupported:
                return AdmissionResult(
                    allowed=False,
                    status="bank_rejected",
                    message="Подключение больше не поддерживает выбранное расписание автоплатежа.",
                    bank_data={"unsupported_capabilities": unsupported},
                )
            return AdmissionResult(allowed=True, status="operation_completed", message="Допуск подтверждён.")

        if record.action == "issue_card":
            account = verify_account_ownership(accounts, params["account_id"])
            if account.status != "active":
                return AdmissionResult(
                    allowed=False,
                    status="bank_rejected",
                    message=f"Нельзя выпустить карту для счёта со статусом {account.status}.",
                )
            return AdmissionResult(allowed=True, status="operation_completed", message="Допуск подтверждён.")

        if record.action in ("freeze_card", "block_card", "reissue_card"):
            account, card = verify_card_ownership(session, accounts, params["card_id"])
            if account.status != "active":
                return AdmissionResult(
                    allowed=False,
                    status="bank_rejected",
                    message=f"Счёт карты недоступен (статус: {account.status}).",
                )
            if record.action == "freeze_card" and card.status in ("blocked", "frozen"):
                return AdmissionResult(
                    allowed=False,
                    status="bank_rejected",
                    message=f"Карту со статусом {card.status} нельзя заморозить.",
                )
            if record.action == "block_card" and card.status == "blocked":
                return AdmissionResult(
                    allowed=False,
                    status="bank_rejected",
                    message="Карта уже заблокирована.",
                )
            return AdmissionResult(allowed=True, status="operation_completed", message="Допуск подтверждён.")

        if record.action == "close_account":
            account = verify_account_ownership(accounts, params["account_id"])
            if account.status == "closed":
                return AdmissionResult(allowed=False, status="bank_rejected", message="Счёт уже закрыт.")
            if account.balance != Decimal("0.00"):
                return AdmissionResult(
                    allowed=False,
                    status="bank_rejected",
                    message="Невозможно закрыть счёт с ненулевым балансом.",
                )
            return AdmissionResult(allowed=True, status="operation_completed", message="Допуск подтверждён.")
    except BankServiceRejectionError as error:
        return AdmissionResult(allowed=False, status="bank_rejected", message=str(error))
    except BankServiceReadError:
        return AdmissionResult(
            allowed=False,
            status="bank_error",
            message="Не удалось перепроверить состояние карты в банковском сервисе.",
        )
    except (KeyError, ValueError) as error:
        return AdmissionResult(allowed=False, status="bank_rejected", message=sanitize_exception_message(error))

    return AdmissionResult(allowed=False, status="bank_rejected", message="Неизвестный тип операции.")


def _validate_intent_syntax(intent: BankIntent) -> str | None:
    """Проверяет идентификаторы, суммы и даты из намерения до обращения к счетам."""
    try:
        if intent.account_id is not None:
            validate_identifier(intent.account_id, field_name="account_id")
        if intent.card_id is not None:
            validate_identifier(intent.card_id, field_name="card_id")
        if intent.to_account_id is not None:
            validate_identifier(intent.to_account_id, field_name="to_account_id")
        if intent.action != "create_autopayment" and intent.amount is not None:
            validate_money(intent.amount, require_positive=True, allow_more_decimals=False)
        if intent.action != "create_autopayment" and intent.limit_amount is not None:
            validate_money(intent.limit_amount, require_positive=True, allow_more_decimals=False)
        parsed_from = _parse_optional_date(intent.date_from, field_name="date_from")
        parsed_to = _parse_optional_date(intent.date_to, field_name="date_to")
        if parsed_from is not None and parsed_to is not None and parsed_from > parsed_to:
            return "Дата начала периода не может быть позже даты окончания."
        if intent.action != "create_autopayment":
            _parse_optional_date(intent.next_payment_date, field_name="next_payment_date")
            _parse_optional_date(intent.end_date, field_name="end_date")
    except ValueError as error:
        return sanitize_exception_message(error)
    return None


def _parse_optional_date(value: dt.date | str | None, *, field_name: str) -> dt.date | None:
    """Проверяет строгий формат YYYY-MM-DD или возвращает готовый объект даты."""
    if value is None:
        return None
    if isinstance(value, dt.datetime):
        raise ValueError(f"Поле {field_name} должно быть датой, а не датой со временем.")
    if isinstance(value, dt.date):
        return value
    if not isinstance(value, str):
        raise ValueError(f"Поле {field_name} должно быть датой в формате ГГГГ-ММ-ДД.")
    cleaned = value.strip()
    if _ISO_DATE_PATTERN.fullmatch(cleaned) is None:
        raise ValueError(f"Поле {field_name} должно быть указано в формате ГГГГ-ММ-ДД.")
    try:
        return dt.date.fromisoformat(cleaned)
    except ValueError:
        raise ValueError(f"Поле {field_name} содержит несуществующую дату.") from None


def _prepare_get_accounts(
    accounts: Sequence[BankAccount],
    *,
    bank_service: BankService | BankToolSession,
) -> PreparedBankAction:
    """Формирует безопасную сводку по счетам клиента с маскированием номеров."""
    serialized = [serialize_account(account) for account in accounts]
    return PreparedBankAction(
        outcome="result",
        status="bank_result",
        message=f"Получены сведения по счетам клиента ({len(serialized)}).",
        bank_data={
            "action": "get_accounts",
            "environment": bank_service.environment,
            "connection_id": bank_service.connection_id,
            "accounts": serialized,
        },
    )


def _prepare_account_read(
    intent: BankIntent,
    accounts: Sequence[BankAccount],
    *,
    bank_service: BankService | BankToolSession,
) -> PreparedBankAction:
    """Выполняет чтение тарифа, карт, выписки или автоплатежей для однозначного счёта."""
    selected, fallback = _select_account(accounts, intent.account_id)
    if fallback is not None or selected is None:
        return fallback or PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message="Не удалось выбрать банковский счёт.",
        )

    try:
        if intent.action == "get_tariff":
            tariff = bank_service.get_tariff(selected.id)
            return PreparedBankAction(
                outcome="result",
                status="bank_result",
                message=f"Получен тариф «{tariff.name}» для счёта {mask_account_number(selected.account_number)}.",
                bank_data={
                    "action": "get_tariff",
                    "environment": bank_service.environment,
                    "connection_id": bank_service.connection_id,
                    "account": serialize_account(selected),
                    "tariff": {
                        "id": tariff.id,
                        "name": tariff.name,
                        "service_cost": format_money(tariff.service_cost),
                        "non_sbp_limit": format_money(tariff.non_sbp_limit),
                        "sbp_limit": format_money(tariff.sbp_limit),
                        "cash_withdrawal_limit": format_money(tariff.cash_withdrawal_limit),
                        "cash_withdrawal_fee": format_money(tariff.cash_withdrawal_fee),
                        "transfer_over_limit_fee_percent": format_money(tariff.transfer_over_limit_fee_percent),
                        "deposit_fee": format_money(tariff.deposit_fee),
                    },
                },
            )

        if intent.action == "get_cards":
            cards = bank_service.get_cards(selected.id)
            return PreparedBankAction(
                outcome="result",
                status="bank_result",
                message=f"Найдено карт по счёту {mask_account_number(selected.account_number)}: {len(cards)}.",
                bank_data={
                    "action": "get_cards",
                    "environment": bank_service.environment,
                    "connection_id": bank_service.connection_id,
                    "account": serialize_account(selected),
                    "cards": [serialize_card(card) for card in cards],
                },
            )

        if intent.action == "get_statement":
            summary = (
                bank_service.get_statement_summary(
                    selected.id,
                    date_from=intent.date_from,
                    date_to=intent.date_to,
                    category=intent.category,
                )
                if isinstance(bank_service, BankToolSession)
                else compute_statement_summary(
                    bank_service.get_transactions(selected.id),
                    date_from=intent.date_from,
                    date_to=intent.date_to,
                    category=intent.category,
                )
            )
            return PreparedBankAction(
                outcome="result",
                status="bank_result",
                message=(
                    f"Сформирована выписка по счёту {mask_account_number(selected.account_number)}: "
                    f"операций {summary['count']}, чистый поток {summary['net_flow']} {selected.currency}."
                ),
                bank_data={
                    "action": "get_statement",
                    "environment": bank_service.environment,
                    "connection_id": bank_service.connection_id,
                    "account": serialize_account(selected),
                    "summary": summary,
                },
            )

        autopayments = bank_service.get_autopayments(selected.id)
        masked_number = mask_account_number(selected.account_number)
        return PreparedBankAction(
            outcome="result",
            status="bank_result",
            message=f"Найдено автоплатежей по счёту {masked_number}: {len(autopayments)}.",
            bank_data={
                "action": "get_autopayments",
                "environment": bank_service.environment,
                "connection_id": bank_service.connection_id,
                "account": serialize_account(selected),
                "autopayments": [_serialize_autopayment(ap) for ap in autopayments],
            },
        )
    except BankServiceRejectionError as error:
        return PreparedBankAction(outcome="rejected", status="bank_rejected", message=str(error))
    except BankServiceReadError:
        return PreparedBankAction(
            outcome="error",
            status="bank_error",
            message="Не удалось получить банковские сведения по выбранному счёту.",
        )


def _prepare_mutation(
    *,
    client_id: str,
    thread_id: str,
    intent: BankIntent,
    accounts: Sequence[BankAccount],
    bank_service: BankService | BankToolSession,
    draft_ttl_seconds: int,
    now: datetime,
) -> PreparedBankAction:
    """Проверяет бизнес-правила и готовит проект изменяющей операции к подтверждению."""
    if intent.action == "transfer":
        return _prepare_transfer(
            client_id=client_id,
            thread_id=thread_id,
            intent=intent,
            accounts=accounts,
            bank_service=bank_service,
            draft_ttl_seconds=draft_ttl_seconds,
            now=now,
        )
    if intent.action == "create_autopayment":
        return _prepare_autopayment(
            client_id=client_id,
            thread_id=thread_id,
            intent=intent,
            accounts=accounts,
            bank_service=bank_service,
            draft_ttl_seconds=draft_ttl_seconds,
            now=now,
        )
    if intent.action == "issue_card":
        return _prepare_issue_card(
            client_id=client_id,
            thread_id=thread_id,
            intent=intent,
            accounts=accounts,
            bank_service=bank_service,
            draft_ttl_seconds=draft_ttl_seconds,
            now=now,
        )
    if intent.action in ("freeze_card", "block_card", "reissue_card"):
        return _prepare_card_mutation(
            client_id=client_id,
            thread_id=thread_id,
            intent=intent,
            accounts=accounts,
            bank_service=bank_service,
            draft_ttl_seconds=draft_ttl_seconds,
            now=now,
        )
    if intent.action == "close_account":
        return _prepare_close_account(
            client_id=client_id,
            thread_id=thread_id,
            intent=intent,
            accounts=accounts,
            bank_service=bank_service,
            draft_ttl_seconds=draft_ttl_seconds,
            now=now,
        )
    return PreparedBankAction(outcome="rejected", status="bank_rejected", message="Неподдерживаемое действие.")


def _prepare_transfer(
    *,
    client_id: str,
    thread_id: str,
    intent: BankIntent,
    accounts: Sequence[BankAccount],
    bank_service: BankService | BankToolSession,
    draft_ttl_seconds: int,
    now: datetime,
) -> PreparedBankAction:
    """Готовит проект банковского перевода с проверкой баланса, валюты и самоперевода."""
    from_account, fallback = _select_account(accounts, intent.account_id)
    if fallback is not None or from_account is None:
        return fallback or PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message="Не удалось выбрать счёт списания.",
        )

    if from_account.status != "active":
        return PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message=f"Счёт списания недоступен для перевода (статус: {from_account.status}).",
        )
    if intent.amount is None or not intent.amount.strip():
        return PreparedBankAction(outcome="clarify", status="bank_clarify", message="Укажи сумму перевода.")

    amount = validate_money(intent.amount, require_positive=True, allow_more_decimals=False)
    if intent.currency is not None and intent.currency.strip().upper() != from_account.currency.upper():
        return PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message="Межвалютные переводы без конвертации не поддерживаются.",
        )

    transfer_type = intent.transfer_type
    destination = intent.destination.strip() if isinstance(intent.destination, str) else None
    if destination == "":
        destination = None
    to_account_id = intent.to_account_id

    if to_account_id is not None:
        if to_account_id == from_account.id:
            return PreparedBankAction(
                outcome="rejected",
                status="bank_rejected",
                message="Перевод на тот же самый счёт невозможен.",
            )
        own_target = next((acc for acc in accounts if acc.id == to_account_id), None)
        if own_target is None:
            return PreparedBankAction(
                outcome="rejected",
                status="bank_rejected",
                message="Целевой счёт не найден среди счетов текущего клиента.",
            )
        if own_target.status != "active":
            return PreparedBankAction(
                outcome="rejected",
                status="bank_rejected",
                message=f"Целевой счёт недоступен для зачисления (статус: {own_target.status}).",
            )
        if own_target.currency != from_account.currency:
            return PreparedBankAction(
                outcome="rejected",
                status="bank_rejected",
                message="Межвалютные переводы без конвертации не поддерживаются.",
            )
        if intent.transfer_type is not None and intent.transfer_type != "account":
            return PreparedBankAction(
                outcome="rejected",
                status="bank_rejected",
                message="При указании целевого счёта способ перевода должен быть account.",
            )
        account_hashes = bank_service.account_hashes if isinstance(bank_service, BankToolSession) else {}
        if destination is not None and not _account_number_matches(own_target, destination, account_hashes):
            return PreparedBankAction(
                outcome="rejected",
                status="bank_rejected",
                message="Реквизит получателя не совпадает с номером выбранного целевого счёта.",
            )
        transfer_type = "account"
        destination = own_target.account_number

    if transfer_type is None or destination is None:
        return PreparedBankAction(
            outcome="clarify",
            status="bank_clarify",
            message="Уточни способ перевода (номер счёта, телефона или карты) и реквизит получателя.",
        )

    account_hashes = bank_service.account_hashes if isinstance(bank_service, BankToolSession) else {}
    if transfer_type == "account" and _account_number_matches(from_account, destination, account_hashes):
        return PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message="Перевод на тот же самый счёт невозможен.",
        )
    if transfer_type == "phone" and destination == client_id and len(accounts) == 1:
        return PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message="Перевод самому себе на единственный счёт невозможен.",
        )

    if from_account.balance < amount:
        return PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message="Недостаточно средств на счёте списания.",
        )

    warnings: list[str] = []
    fee_text: str | None = None
    if bank_service.capabilities.supports_tariff:
        try:
            tariff = bank_service.get_tariff(from_account.id)
            limit = tariff.sbp_limit if transfer_type == "phone" else tariff.non_sbp_limit
            if limit > Decimal("0.00") and amount > limit:
                warnings.append(
                    f"Сумма превышает лимит тарифа ({format_money(limit)} {from_account.currency}); "
                    f"возможна комиссия до {format_money(tariff.transfer_over_limit_fee_percent)}%."
                )
            else:
                fee_text = "0.00"
        except BankServiceReadError:
            warnings.append("Тариф счёта временно недоступен; точная комиссия не подтверждена.")

    masked_recipient = _mask_transfer_recipient(transfer_type, destination)
    clean_purpose = sanitize_card_text(intent.description, raw_card=destination if transfer_type == "card" else None)
    purpose = clean_purpose or f"Перевод получателю {masked_recipient}"
    execution_params: dict[str, Any] = {
        "from_account_id": from_account.id,
        "to_account_id": to_account_id,
        "amount": format_money(amount),
        "transfer_type": transfer_type,
        "destination": destination,
        "description": clean_purpose,
    }
    return _build_draft_action(
        client_id=client_id,
        thread_id=thread_id,
        action="transfer",
        bank_service=bank_service,
        execution_params=execution_params,
        from_account=from_account,
        to_account_id=to_account_id,
        amount=format_money(amount),
        currency=from_account.currency,
        recipient=masked_recipient,
        fee=fee_text,
        purpose=purpose,
        execution_time="Немедленно после подтверждения",
        warnings=warnings,
        draft_ttl_seconds=draft_ttl_seconds,
        now=now,
        message=(
            f"Подготовлен перевод {format_money(amount)} {from_account.currency} со счёта "
            f"{mask_account_number(from_account.account_number)} получателю {masked_recipient}. "
            "Требуется подтверждение."
        ),
    )


def _prepare_autopayment(
    *,
    client_id: str,
    thread_id: str,
    intent: BankIntent,
    accounts: Sequence[BankAccount],
    bank_service: BankService | BankToolSession,
    draft_ttl_seconds: int,
    now: datetime,
) -> PreparedBankAction:
    """Готовит проект автоплатежа с приоритетом: счёт/владелец -> валюта -> capabilities -> синтаксис -> уточнения."""
    account: BankAccount | None = None
    clarify_fallback: PreparedBankAction | None = None
    if intent.account_id is not None:
        try:
            account = verify_account_ownership(accounts, intent.account_id)
        except ValueError as error:
            return PreparedBankAction(
                outcome="rejected",
                status="bank_rejected",
                message=sanitize_exception_message(error),
            )
        if account.status != "active":
            return PreparedBankAction(
                outcome="rejected",
                status="bank_rejected",
                message=f"Счёт недоступен для создания автоплатежа (статус: {account.status}).",
            )
        active_candidates: list[BankAccount] = [account]
    else:
        if not accounts:
            return PreparedBankAction(
                outcome="rejected",
                status="bank_rejected",
                message="У клиента нет доступных банковских счетов.",
            )
        active_candidates = [item for item in accounts if item.status == "active"]
        if len(accounts) == 1:
            single = accounts[0]
            if single.status != "active":
                return PreparedBankAction(
                    outcome="rejected",
                    status="bank_rejected",
                    message=f"Счёт недоступен для создания автоплатежа (статус: {single.status}).",
                )
            account = single
        elif len(active_candidates) == 1:
            account = active_candidates[0]
        elif not active_candidates:
            return PreparedBankAction(
                outcome="rejected",
                status="bank_rejected",
                message="У клиента нет активных банковских счетов для создания автоплатежа.",
            )
        else:
            _, clarify_fallback = _select_account(active_candidates, None)

    if intent.currency is not None:
        desired_currency = intent.currency.strip().upper()
        if account is not None:
            if desired_currency != account.currency.upper():
                return PreparedBankAction(
                    outcome="rejected",
                    status="bank_rejected",
                    message="Валюта автоплатежа не совпадает с валютой счёта.",
                )
        elif not any(item.currency.upper() == desired_currency for item in active_candidates):
            return PreparedBankAction(
                outcome="rejected",
                status="bank_rejected",
                message="У клиента нет активного счёта в указанной валюте автоплатежа.",
            )

    schedule = intent.schedule.strip() if isinstance(intent.schedule, str) and intent.schedule.strip() else None
    unsupported = validate_autopayment_capabilities(
        bank_service.capabilities,
        schedule=schedule,
        timezone=intent.timezone,
        limit_amount=intent.limit_amount,
        stop_rule=intent.stop_rule,
        end_date=intent.end_date,
    )
    if unsupported:
        return PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message=f"Подключение не поддерживает запрошенные параметры автоплатежа: {', '.join(unsupported)}.",
            bank_data={
                "action": "create_autopayment",
                "unsupported_capabilities": unsupported,
                "supported_schedules": list(bank_service.capabilities.supported_autopayment_schedules),
            },
        )

    try:
        amount = (
            validate_money(intent.amount, require_positive=True, allow_more_decimals=False)
            if intent.amount is not None
            else None
        )
        next_date = _parse_optional_date(intent.next_payment_date, field_name="next_payment_date")
        if intent.limit_amount is not None:
            validate_money(intent.limit_amount, require_positive=True, allow_more_decimals=False)
        _parse_optional_date(intent.end_date, field_name="end_date")
    except ValueError as error:
        return PreparedBankAction(outcome="rejected", status="bank_rejected", message=sanitize_exception_message(error))

    if account is None:
        return clarify_fallback or PreparedBankAction(
            outcome="clarify",
            status="bank_clarify",
            message="Уточни счёт для создания автоплатежа.",
        )

    if amount is None:
        return PreparedBankAction(outcome="clarify", status="bank_clarify", message="Укажи сумму автоплатежа.")

    recipient = intent.recipient.strip() if isinstance(intent.recipient, str) and intent.recipient.strip() else None
    if recipient is None:
        return PreparedBankAction(outcome="clarify", status="bank_clarify", message="Укажи получателя автоплатежа.")

    if schedule is None:
        return PreparedBankAction(
            outcome="clarify",
            status="bank_clarify",
            message="Укажи расписание автоплатежа (например, monthly или weekly).",
        )

    if next_date is None:
        return PreparedBankAction(
            outcome="clarify",
            status="bank_clarify",
            message="Укажи дату следующего платежа в формате ГГГГ-ММ-ДД.",
        )

    warnings: list[str] = []
    if account.balance < amount:
        warnings.append("Текущий остаток счёта меньше суммы автоплатежа; пополни счёт к дате списания.")

    masked_recipient = sanitize_card_text(recipient) or recipient
    execution_params: dict[str, Any] = {
        "account_id": account.id,
        "amount": format_money(amount),
        "recipient": recipient,
        "schedule": schedule,
        "next_payment_date": next_date.isoformat(),
    }
    return _build_draft_action(
        client_id=client_id,
        thread_id=thread_id,
        action="create_autopayment",
        bank_service=bank_service,
        execution_params=execution_params,
        from_account=account,
        amount=format_money(amount),
        currency=account.currency,
        recipient=masked_recipient,
        fee=None,
        purpose=f"Регулярный автоплатёж ({schedule}) для {masked_recipient}",
        execution_time=f"По расписанию {schedule}, первый платёж {next_date.isoformat()}",
        warnings=warnings,
        draft_ttl_seconds=draft_ttl_seconds,
        now=now,
        message=(
            f"Подготовлен автоплатёж {format_money(amount)} {account.currency} ({schedule}, "
            f"следующее списание {next_date.isoformat()}) получателю {masked_recipient}. Требуется подтверждение."
        ),
    )


def _prepare_issue_card(
    *,
    client_id: str,
    thread_id: str,
    intent: BankIntent,
    accounts: Sequence[BankAccount],
    bank_service: BankService | BankToolSession,
    draft_ttl_seconds: int,
    now: datetime,
) -> PreparedBankAction:
    """Готовит проект выпуска новой карты к счёту."""
    account, fallback = _select_account(accounts, intent.account_id)
    if fallback is not None or account is None:
        return fallback or PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message="Не удалось выбрать счёт для выпуска карты.",
        )

    if account.status != "active":
        return PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message=f"Нельзя выпустить карту для счёта со статусом {account.status}.",
        )

    masked_acc = mask_account_number(account.account_number)
    return _build_draft_action(
        client_id=client_id,
        thread_id=thread_id,
        action="issue_card",
        bank_service=bank_service,
        execution_params={"account_id": account.id},
        from_account=account,
        amount=None,
        currency=account.currency,
        recipient=masked_acc,
        fee="0.00",
        purpose=f"Выпуск новой карты к счёту {masked_acc}",
        execution_time="Немедленно после подтверждения",
        warnings=["Выпуск карты не поддерживает идемпотентный ключ; при сбое сети повтор без проверки запрещён."],
        draft_ttl_seconds=draft_ttl_seconds,
        now=now,
        message=f"Подготовлен выпуск новой карты к счёту {masked_acc}. Требуется подтверждение.",
    )


def _prepare_card_mutation(
    *,
    client_id: str,
    thread_id: str,
    intent: BankIntent,
    accounts: Sequence[BankAccount],
    bank_service: BankService | BankToolSession,
    draft_ttl_seconds: int,
    now: datetime,
) -> PreparedBankAction:
    """Готовит проект заморозки, блокировки или перевыпуска карты."""
    if not accounts:
        return PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message="У клиента нет доступных счетов и карт.",
        )

    try:
        if intent.card_id is not None:
            account, card = verify_card_ownership(bank_service, accounts, intent.card_id)
            if intent.account_id is not None and card.account_id != intent.account_id:
                return PreparedBankAction(
                    outcome="rejected",
                    status="bank_rejected",
                    message="Указанная карта не принадлежит выбранному счёту.",
                )
        else:
            scoped_accounts: Sequence[BankAccount] = accounts
            if intent.account_id is not None:
                selected_acc = verify_account_ownership(accounts, intent.account_id)
                scoped_accounts = (selected_acc,)
            found: list[tuple[BankAccount, BankCard]] = []
            for acc in scoped_accounts:
                for item in bank_service.get_cards(acc.id):
                    found.append((acc, item))
            if not found:
                return PreparedBankAction(
                    outcome="rejected",
                    status="bank_rejected",
                    message="Подходящие карты для операции не найдены.",
                )
            if len(found) >= 2:
                return PreparedBankAction(
                    outcome="clarify",
                    status="bank_clarify",
                    message="Уточни карту, для которой нужно выполнить операцию.",
                    bank_data={"cards": [serialize_card(item) for _, item in found]},
                )
            account, card = found[0]
    except BankServiceReadError:
        return PreparedBankAction(
            outcome="error",
            status="bank_error",
            message="Не удалось получить список карт из банковского сервиса.",
        )
    except ValueError as error:
        return PreparedBankAction(outcome="rejected", status="bank_rejected", message=sanitize_exception_message(error))

    if account.status != "active":
        return PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message=f"Счёт карты недоступен для операции (статус: {account.status}).",
        )

    warnings: list[str] = []
    if intent.action == "freeze_card":
        if card.status == "blocked":
            return PreparedBankAction(
                outcome="rejected",
                status="bank_rejected",
                message="Заблокированную карту нельзя заморозить.",
            )
        if card.status == "frozen":
            return PreparedBankAction(
                outcome="rejected",
                status="bank_rejected",
                message="Карта уже заморожена.",
            )
        purpose = f"Временная заморозка карты {card.card_number}"
        message = f"Подготовлена заморозка карты {card.card_number}. Требуется подтверждение."
    elif intent.action == "block_card":
        if card.status == "blocked":
            return PreparedBankAction(
                outcome="rejected",
                status="bank_rejected",
                message="Карта уже заблокирована.",
            )
        purpose = f"Постоянная блокировка карты {card.card_number}"
        warnings.append("Блокировка карты необратима.")
        message = f"Подготовлена постоянная блокировка карты {card.card_number}. Требуется подтверждение."
    else:
        purpose = f"Перевыпуск карты {card.card_number}"
        warnings.append("Старая карта будет заблокирована. Перевыпуск не поддерживает ключ идемпотентности.")
        message = f"Подготовлен перевыпуск карты {card.card_number}. Требуется подтверждение."

    return _build_draft_action(
        client_id=client_id,
        thread_id=thread_id,
        action=intent.action,
        bank_service=bank_service,
        execution_params={"account_id": account.id, "card_id": card.id},
        from_account=account,
        amount=None,
        currency=account.currency,
        recipient=card.card_number,
        fee="0.00",
        purpose=purpose,
        execution_time="Немедленно после подтверждения",
        warnings=warnings,
        draft_ttl_seconds=draft_ttl_seconds,
        now=now,
        message=message,
    )


def _prepare_close_account(
    *,
    client_id: str,
    thread_id: str,
    intent: BankIntent,
    accounts: Sequence[BankAccount],
    bank_service: BankService | BankToolSession,
    draft_ttl_seconds: int,
    now: datetime,
) -> PreparedBankAction:
    """Готовит проект закрытия банковского счёта с проверкой нулевого баланса."""
    account, fallback = _select_account(accounts, intent.account_id)
    if fallback is not None or account is None:
        return fallback or PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message="Не удалось выбрать счёт для закрытия.",
        )

    if account.status == "closed":
        return PreparedBankAction(outcome="rejected", status="bank_rejected", message="Счёт уже закрыт.")
    if account.balance != Decimal("0.00"):
        return PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message="Невозможно закрыть счёт с ненулевым балансом.",
        )

    masked_acc = mask_account_number(account.account_number)
    return _build_draft_action(
        client_id=client_id,
        thread_id=thread_id,
        action="close_account",
        bank_service=bank_service,
        execution_params={"account_id": account.id},
        from_account=account,
        amount=None,
        currency=account.currency,
        recipient=masked_acc,
        fee="0.00",
        purpose=f"Закрытие банковского счёта {masked_acc}",
        execution_time="Немедленно после подтверждения",
        warnings=["Закрытие счёта необратимо."],
        draft_ttl_seconds=draft_ttl_seconds,
        now=now,
        message=f"Подготовлено закрытие счёта {masked_acc}. Требуется подтверждение.",
    )


def _build_draft_action(
    *,
    client_id: str,
    thread_id: str,
    action: str,
    bank_service: BankService | BankToolSession,
    execution_params: dict[str, Any],
    from_account: BankAccount,
    amount: str | None,
    currency: str | None,
    recipient: str,
    fee: str | None,
    purpose: str,
    execution_time: str,
    warnings: list[str],
    draft_ttl_seconds: int,
    now: datetime,
    message: str,
    to_account_id: str | None = None,
) -> PreparedBankAction:
    """Собирает согласованную запись черновика и полезную нагрузку подтверждения."""
    spec = BANK_TOOL_REGISTRY[action]
    operation_id = str(uuid.uuid4())
    idempotency_key = str(uuid.uuid4())
    created_at = now.isoformat()
    expires_at = (now + timedelta(seconds=draft_ttl_seconds)).isoformat()
    draft_hash = compute_draft_hash(
        provider_id=bank_service.provider_id,
        client_id=client_id,
        action=action,
        connection_id=bank_service.connection_id,
        environment=bank_service.environment,
        execution_params=execution_params,
        operation_id=operation_id,
    )

    confirmation: dict[str, Any] = {
        "operation_id": operation_id,
        "draft_hash": draft_hash,
        "action": action,
        "environment": bank_service.environment,
        "connection_id": bank_service.connection_id,
        "provider_id": bank_service.provider_id,
        "expires_at": expires_at,
        "from_account_id": from_account.id,
        "masked_from_account": mask_account_number(from_account.account_number),
        "amount": amount,
        "currency": currency,
        "recipient": recipient,
        "fee": fee,
        "purpose": purpose,
        "execution_time": execution_time,
        "warnings": list(warnings),
    }
    display: dict[str, Any] = {
        "action": action,
        "from_account_id": from_account.id,
        "masked_from_account": mask_account_number(from_account.account_number),
        "amount": amount,
        "currency": currency,
        "recipient": recipient,
        "fee": fee,
        "purpose": purpose,
        "execution_time": execution_time,
        "warnings": list(warnings),
    }
    if to_account_id is not None:
        confirmation["to_account_id"] = to_account_id
        display["to_account_id"] = to_account_id
    record = BankOperationRecord(
        operation_id=operation_id,
        thread_id=thread_id,
        client_id=client_id,
        action=action,
        connection_id=bank_service.connection_id,
        environment=bank_service.environment,
        idempotency_key=idempotency_key,
        draft_hash=draft_hash,
        execution_params=execution_params,
        display=display,
        confirmation=confirmation,
        supports_idempotency=spec.supports_idempotency,
        supports_reconcile=spec.supports_reconcile,
        status="draft",
        attempt_count=0,
        created_at=created_at,
        expires_at=expires_at,
        updated_at=created_at,
    )
    return PreparedBankAction(
        outcome="confirm",
        status="awaiting_confirmation",
        message=message,
        bank_data={"operation_id": operation_id, "draft_hash": draft_hash, "display": display},
        record=record,
        confirmation=confirmation,
    )


def _select_account(
    accounts: Sequence[BankAccount],
    account_id: str | None,
) -> tuple[BankAccount | None, PreparedBankAction | None]:
    """Выбирает единственный счёт клиента либо возвращает уточнение или отказ."""
    if account_id is not None:
        try:
            return verify_account_ownership(accounts, account_id), None
        except ValueError as error:
            return None, PreparedBankAction(
                outcome="rejected",
                status="bank_rejected",
                message=sanitize_exception_message(error),
            )

    if not accounts:
        return None, PreparedBankAction(
            outcome="rejected",
            status="bank_rejected",
            message="У клиента нет доступных банковских счетов.",
        )
    if len(accounts) >= 2:
        return None, PreparedBankAction(
            outcome="clarify",
            status="bank_clarify",
            message="У тебя несколько счетов. Уточни, по какому счёту выполнить операцию.",
            bank_data={"accounts": [serialize_account(account) for account in accounts]},
        )
    return accounts[0], None


def _mask_transfer_recipient(transfer_type: str, destination: str) -> str:
    """Маскирует номер карты, счёта или встроенный PAN в отображении получателя перевода."""
    if transfer_type == "card":
        return mask_card_number(destination)
    if transfer_type == "account":
        return mask_account_number(destination)
    return sanitize_card_text(destination) or destination


def serialize_account(account: BankAccount) -> dict[str, Any]:
    """Сериализует счёт в JSON-словарь с маскированным номером счёта.

    Аргументы:
        account: Доменный объект банковского счёта.

    Возвращает:
        Словарь с маскированным ``account_number`` и отформатированным балансом.
    """
    return {
        "id": account.id,
        "account_number": mask_account_number(account.account_number),
        "balance": format_money(account.balance),
        "currency": account.currency,
        "tariff_id": account.tariff_id,
        "status": account.status,
    }


def serialize_card(card: BankCard) -> dict[str, Any]:
    """Сериализует карту в JSON-словарь с маскированным номером.

    Аргументы:
        card: Доменный объект банковской карты.

    Возвращает:
        Словарь с идентификаторами, статусом и маскированным номером карты.
    """
    return {
        "id": card.id,
        "account_id": card.account_id,
        "card_number": card.card_number,
        "status": card.status,
    }


def _serialize_autopayment(autopayment: Any) -> dict[str, Any]:
    """Сериализует автоплатёж в JSON-словарь."""
    return {
        "id": autopayment.id,
        "account_id": autopayment.account_id,
        "amount": format_money(autopayment.amount),
        "recipient": sanitize_card_text(autopayment.recipient) or autopayment.recipient,
        "schedule": autopayment.schedule,
        "next_payment_date": autopayment.next_payment_date.isoformat(),
        "is_active": autopayment.is_active,
    }
