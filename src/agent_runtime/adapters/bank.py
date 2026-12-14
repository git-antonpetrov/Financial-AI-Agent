"""Адаптирует банковские сервисы к единому контракту инструментов и TrustedConnection."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
from decimal import Decimal
import hashlib
from typing import Any

from pydantic import BaseModel

from ..bank.http import HttpBankClient
from ..bank.models import (
    BANK_TOOL_REGISTRY,
    BankAdapterCapabilities,
    BankService,
    BankServiceAmbiguousError,
    BankServiceError,
    BankServiceReadError,
    BankServiceRejectionError,
    mask_card_number,
    sanitize_card_text,
    sanitize_signed_receipt,
)
from ..shared.models import AnalyticsAccessDenied, mask_account_number, validate_identifier
from ..tools.capabilities import extract_bank_capability_names, extract_capability_flags
from ..tools.connections import (
    ConnectionEnvironment,
    ConnectionStatus,
    TransportKind,
    TrustedConnection,
)
from ..tools.contracts import (
    BankTransferInput,
    CardActionInput,
    CloseAccountInput,
    CreateAutopaymentInput,
    GetBankAccountsInput,
    GetBankAutopaymentsInput,
    GetBankCapabilitiesInput,
    GetBankCardsInput,
    GetBankStatementInput,
    GetBankTariffInput,
    IssueCardInput,
    OperationLifecycleState,
    ReissueCardInput,
    ToolDomain,
    normalize_lifecycle_state,
)
from ..tools.errors import (
    AuthorizationRequiredError,
    DomainConstraintError,
    IdempotencyConflictError,
    InsufficientPermissionsError,
    InvalidProviderResponseError,
    InvalidToolParametersError,
    OperationRejectedError,
    OperationUnsupportedError,
    ProviderUnavailableError,
    ToolExecutionError,
    ToolNotFoundError,
    UncertainOutcomeError,
    sanitize_tool_error_message,
)
from .base import AdapterCallContext, AdapterResponse

_BANK_READ_PERMS = frozenset({"bank:read"})
_BANK_ALL_PERMS = frozenset({"bank:read", "bank:write"})


def translate_bank_error_to_tool_error(
    exc: Exception,
    *,
    safe_reconcile_supported: bool = False,
) -> ToolExecutionError:
    """Преобразует доменное банковское исключение в безопасный ``ToolExecutionError``.

    Аргументы:
        exc: Исключение из ``BankService`` или клиентского уровня.
        safe_reconcile_supported: Поддерживает ли операция безопасную сверку после неопределённого итога.

    Возвращает:
        Типизированный подкласс ``ToolExecutionError``.
    """
    if isinstance(exc, ToolExecutionError):
        return exc
    if isinstance(exc, AnalyticsAccessDenied):
        return InsufficientPermissionsError("Банковский провайдер отклонил доступ к данным.")
    if isinstance(exc, BankServiceReadError):
        return ProviderUnavailableError(sanitize_tool_error_message(exc))
    if isinstance(exc, BankServiceAmbiguousError):
        return UncertainOutcomeError(
            sanitize_tool_error_message(exc),
            safe_reconcile_supported=safe_reconcile_supported,
        )
    if isinstance(exc, BankServiceRejectionError):
        msg = sanitize_tool_error_message(exc)
        lowered = msg.casefold()
        details = {"status_code": exc.status_code} if exc.status_code is not None else {}
        if exc.status_code in (401, 403) or "сертификат" in lowered or "аутентификац" in lowered:
            return AuthorizationRequiredError(msg, details=details)
        if exc.status_code == 409 or "идемпотентност" in lowered:
            return IdempotencyConflictError(msg, details=details)
        return OperationRejectedError(msg, details=details)
    if isinstance(exc, ValueError):
        return DomainConstraintError(sanitize_tool_error_message(exc))
    return ProviderUnavailableError(sanitize_tool_error_message(exc))


def translate_tool_error_to_bank_error(
    error: ToolExecutionError,
    *,
    is_read: bool = True,
) -> BankServiceError:
    """Преобразует ошибку общего слоя ``ToolExecutionError`` обратно в ``BankServiceError``.

    Аргументы:
        error: Исключение общего слоя инструментов.
        is_read: Признак операции чтения (иначе ошибки транспорта при мутации считаются неоднозначными).

    Возвращает:
        Экземпляр ``BankServiceReadError``, ``BankServiceRejectionError`` или ``BankServiceAmbiguousError``.
    """
    message = error.safe_message
    if isinstance(error, UncertainOutcomeError):
        return BankServiceAmbiguousError(message)
    if error.code.value == "tool_timeout":
        return BankServiceReadError(message) if is_read else BankServiceAmbiguousError(message)
    if isinstance(
        error,
        (
            OperationRejectedError,
            IdempotencyConflictError,
            DomainConstraintError,
            InsufficientPermissionsError,
            AuthorizationRequiredError,
            InvalidToolParametersError,
            OperationUnsupportedError,
        ),
    ) or error.code.value in (
        "confirmation_required",
        "confirmation_expired",
        "privacy_consent_required",
        "connection_disabled",
    ):
        raw_status = error.details.get("status_code") if isinstance(error.details, dict) else None
        status_code = raw_status if isinstance(raw_status, int) else None
        return BankServiceRejectionError(message, status_code=status_code)
    if not is_read and error.code.value in ("provider_unavailable", "tool_unavailable"):
        return BankServiceAmbiguousError(message)
    return BankServiceReadError(message)


class BankProviderAdapter:
    """Оборачивает произвольный ``BankService`` в унифицированный ``ProviderAdapter``."""

    def __init__(
        self,
        service: BankService,
        *,
        provider_id: str = "bank-service",
        connection_id: str | None = None,
        transport: TransportKind | None = None,
        supported_currencies: Iterable[str] = ("RUB",),
    ) -> None:
        """Инициализирует адаптер поверх контракта ``BankService``."""
        self._service = service
        self._provider_id = validate_identifier(provider_id, field_name="provider_id")
        resolved_conn = connection_id if connection_id is not None else service.connection_id
        self._connection_id = validate_identifier(resolved_conn, field_name="connection_id")
        self._environment = ConnectionEnvironment(getattr(service, "environment", "simulation"))
        self._transport = (
            transport
            if transport is not None
            else (TransportKind.HTTP_MTLS if isinstance(service, HttpBankClient) else TransportKind.LOCAL_SQLITE)
        )
        self._supported_currencies = frozenset(supported_currencies)

    @property
    def provider_id(self) -> str:
        """Возвращает устойчивый идентификатор банковского провайдера."""
        return self._provider_id

    @property
    def connection_id(self) -> str:
        """Возвращает устойчивый идентификатор банковского подключения."""
        return self._connection_id

    @property
    def domain(self) -> ToolDomain:
        """Возвращает домен банковских операций."""
        return ToolDomain.BANK

    @property
    def environment(self) -> ConnectionEnvironment:
        """Возвращает среду банковского подключения."""
        return self._environment

    @property
    def transport(self) -> TransportKind:
        """Возвращает вид транспорта банковского сервиса."""
        return self._transport

    @property
    def capabilities(self) -> BankAdapterCapabilities:
        """Возвращает карту возможностей оборачиваемого ``BankService``."""
        return self._service.capabilities

    @property
    def service(self) -> BankService:
        """Возвращает оборачиваемый сервис банка."""
        return self._service

    def bind_nonce_store(self, store: Any) -> None:
        """Передаёт постоянный реестр одноразовых меток в базовый сервис банка."""
        binder = getattr(self._service, "bind_nonce_store", None)
        if callable(binder):
            binder(store)

    def build_trusted_connection(
        self,
        *,
        owner_client_id: str,
        read_only: bool = False,
        status: ConnectionStatus = ConnectionStatus.ACTIVE,
        safe_label: str = "",
        permissions: Iterable[str] | None = None,
        limits: dict[str, Decimal] | None = None,
    ) -> TrustedConnection:
        """Строит доверенное описание банковского подключения без секретов."""
        effective_perms = (
            frozenset(permissions)
            if permissions is not None
            else (_BANK_READ_PERMS if read_only else _BANK_ALL_PERMS)
        )
        return TrustedConnection(
            owner_client_id=owner_client_id,
            connection_id=self._connection_id,
            provider_id=self._provider_id,
            domain=ToolDomain.BANK,
            environment=self._environment,
            transport=self._transport,
            capabilities=frozenset(extract_bank_capability_names(self._service.capabilities)),
            domain_capabilities=self._service.capabilities,
            permissions=effective_perms,
            read_only=read_only,
            status=status,
            supported_currencies=self._supported_currencies,
            limits=dict(limits or {}),
            safe_label=safe_label,
        )

    def execute(self, context: AdapterCallContext, payload: BaseModel) -> AdapterResponse:
        """Исполняет одну типизированную банковскую операцию с трансляцией ошибок."""
        if context.connection_id != self._connection_id:
            raise OperationRejectedError("Контекст вызова относится к другому банковскому подключению.")
        caps = self._service.capabilities
        tool_name = context.tool_name
        spec = BANK_TOOL_REGISTRY.get(tool_name)
        safe_reconcile = bool(spec.supports_reconcile) if spec is not None else False

        try:
            if tool_name == "get_capabilities":
                return self._exec_capabilities(payload, caps)
            if tool_name == "get_accounts":
                return self._exec_get_accounts(context, payload, caps)
            if tool_name == "get_tariff":
                return self._exec_get_tariff(payload, caps)
            if tool_name == "get_cards":
                return self._exec_get_cards(payload, caps)
            if tool_name == "get_statement":
                return self._exec_get_statement(payload, caps)
            if tool_name == "get_autopayments":
                return self._exec_get_autopayments(payload, caps)
            if tool_name == "transfer":
                return self._exec_transfer(context, payload, caps)
            if tool_name == "create_autopayment":
                return self._exec_create_autopayment(context, payload, caps)
            if tool_name == "issue_card":
                return self._exec_issue_card(payload, caps)
            if tool_name == "freeze_card":
                return self._exec_freeze_card(payload, caps)
            if tool_name == "block_card":
                return self._exec_block_card(payload, caps)
            if tool_name == "reissue_card":
                return self._exec_reissue_card(payload, caps)
            if tool_name == "close_account":
                return self._exec_close_account(context, payload, caps)
        except ToolExecutionError:
            raise
        except (BankServiceError, AnalyticsAccessDenied, ValueError) as exc:
            raise translate_bank_error_to_tool_error(exc, safe_reconcile_supported=safe_reconcile) from None

        raise ToolNotFoundError(f"Банковский адаптер не поддерживает инструмент '{tool_name}'.")

    def _require_capability(self, caps: BankAdapterCapabilities, attr: str, message: str) -> None:
        """Проверяет включение банковской возможности перед обращением к провайдеру."""
        if not bool(getattr(caps, attr, False)):
            raise OperationUnsupportedError(message)

    def _exec_capabilities(self, payload: BaseModel, caps: BankAdapterCapabilities) -> AdapterResponse:
        """Возвращает карту возможностей банковского адаптера без сетевого вызова."""
        assert isinstance(payload, GetBankCapabilitiesInput)
        flags = extract_capability_flags(caps, domain="bank")
        actions = tuple(
            sorted(name for name, tool_spec in BANK_TOOL_REGISTRY.items() if caps.supports_tool(tool_spec))
        )
        return AdapterResponse(
            data={
                "capabilities": flags,
                "supported_autopayment_schedules": tuple(caps.supported_autopayment_schedules),
                "read_only": bool(flags.get("read_only", False)),
                "actions": actions,
                "environment": self._environment.value,
                "connection_id": self._connection_id,
                "provider_id": self._provider_id,
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            untrusted_external_data=False,
        )

    def _exec_get_accounts(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: BankAdapterCapabilities,
    ) -> AdapterResponse:
        """Читает банковские счета владельца и проверяет соответствие ``client_id``."""
        assert isinstance(payload, GetBankAccountsInput)
        self._require_capability(caps, "supports_accounts", "Банковский адаптер не поддерживает чтение счетов.")
        accounts = self._service.get_accounts(context.caller_client_id)
        serialized: list[dict[str, Any]] = []
        for account in accounts:
            if account.client_id != context.caller_client_id:
                raise InvalidProviderResponseError("Провайдер вернул счёт другого клиента.")
            serialized.append(
                {
                    "id": account.id,
                    "client_id": account.client_id,
                    "account_number": mask_account_number(account.account_number),
                    "account_number_hash": (
                        hashlib.sha256(f"{account.id}:{account.account_number}".encode("utf-8")).hexdigest()
                        if account.account_number
                        else None
                    ),
                    "balance": account.balance,
                    "currency": account.currency,
                    "tariff_id": account.tariff_id,
                    "status": account.status,
                    "created_at": account.created_at,
                }
            )
        return AdapterResponse(data={"accounts": serialized}, freshness="live")

    def _exec_get_tariff(self, payload: BaseModel, caps: BankAdapterCapabilities) -> AdapterResponse:
        """Читает тариф указанного банковского счёта."""
        assert isinstance(payload, GetBankTariffInput)
        self._require_capability(caps, "supports_tariff", "Банковский адаптер не поддерживает чтение тарифа.")
        tariff = self._service.get_tariff(payload.account_id)
        return AdapterResponse(
            data={
                "tariff": {
                    "id": tariff.id,
                    "name": tariff.name,
                    "service_cost": tariff.service_cost,
                    "non_sbp_limit": tariff.non_sbp_limit,
                    "sbp_limit": tariff.sbp_limit,
                    "cash_withdrawal_limit": tariff.cash_withdrawal_limit,
                    "cash_withdrawal_fee": tariff.cash_withdrawal_fee,
                    "transfer_over_limit_fee_percent": tariff.transfer_over_limit_fee_percent,
                    "deposit_fee": tariff.deposit_fee,
                }
            },
            freshness="live",
        )

    def _exec_get_cards(self, payload: BaseModel, caps: BankAdapterCapabilities) -> AdapterResponse:
        """Читает карты счёта с гарантированным маскированием номеров."""
        assert isinstance(payload, GetBankCardsInput)
        self._require_capability(caps, "supports_cards", "Банковский адаптер не поддерживает чтение карт.")
        cards = self._service.get_cards(payload.account_id)
        serialized: list[dict[str, Any]] = []
        for card in cards:
            if card.account_id != payload.account_id:
                raise InvalidProviderResponseError("Провайдер вернул карту другого счёта.")
            serialized.append(
                {
                    "id": card.id,
                    "account_id": card.account_id,
                    "card_number": mask_card_number(card.card_number),
                    "status": card.status,
                    "created_at": card.created_at,
                }
            )
        return AdapterResponse(data={"cards": serialized}, freshness="live")

    def _exec_get_statement(self, payload: BaseModel, caps: BankAdapterCapabilities) -> AdapterResponse:
        """Читает выписку счёта, фильтрует записи и вычисляет точные агрегаты в ``Decimal``."""
        assert isinstance(payload, GetBankStatementInput)
        self._require_capability(
            caps,
            "supports_transactions",
            "Банковский адаптер не поддерживает чтение выписки транзакций.",
        )
        transactions = self._service.get_transactions(payload.account_id)
        total_income = Decimal("0.00")
        total_expense = Decimal("0.00")
        total_commission = Decimal("0.00")
        completed_count = 0
        pending_count = 0
        failed_count = 0
        items: list[dict[str, Any]] = []

        for tx in transactions:
            if tx.account_id != payload.account_id:
                raise InvalidProviderResponseError("Провайдер вернул транзакцию другого счёта.")
            if payload.date_from is not None and (tx.date is None or tx.date < payload.date_from):
                continue
            if payload.date_to is not None and (tx.date is None or tx.date > payload.date_to):
                continue
            if payload.category is not None and tx.category != payload.category:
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
                    "amount": tx.amount,
                    "commission": tx.commission,
                    "description": sanitize_card_text(tx.description),
                    "status": tx.status,
                    "date": tx.date,
                    "time": tx.time,
                }
            )

        net_flow = (total_income - total_expense - total_commission).quantize(Decimal("0.01"))
        return AdapterResponse(
            data={
                "account_id": payload.account_id,
                "transactions": items,
                "total_income": total_income.quantize(Decimal("0.01")),
                "total_expense": total_expense.quantize(Decimal("0.01")),
                "total_commission": total_commission.quantize(Decimal("0.01")),
                "net_flow": net_flow,
                "completed_count": completed_count,
                "pending_count": pending_count,
                "failed_count": failed_count,
                "count": len(items),
            },
            freshness="live",
        )

    def _exec_get_autopayments(self, payload: BaseModel, caps: BankAdapterCapabilities) -> AdapterResponse:
        """Читает автоплатежи указанного счёта с маскированием карточных номеров в получателе."""
        assert isinstance(payload, GetBankAutopaymentsInput)
        self._require_capability(
            caps,
            "supports_autopayments",
            "Банковский адаптер не поддерживает чтение автоплатежей.",
        )
        autopayments = self._service.get_autopayments(payload.account_id)
        serialized: list[dict[str, Any]] = []
        for item in autopayments:
            if item.account_id != payload.account_id:
                raise InvalidProviderResponseError("Провайдер вернул автоплатёж другого счёта.")
            serialized.append(
                {
                    "id": item.id,
                    "account_id": item.account_id,
                    "amount": item.amount,
                    "recipient": sanitize_card_text(item.recipient) or item.recipient,
                    "schedule": item.schedule,
                    "next_payment_date": item.next_payment_date,
                    "is_active": item.is_active,
                    "first_payment_date": item.first_payment_date,
                }
            )
        return AdapterResponse(data={"autopayments": serialized}, freshness="live")

    def _exec_transfer(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: BankAdapterCapabilities,
    ) -> AdapterResponse:
        """Выполняет или сверяет банковский перевод через ``BankService.transfer``."""
        assert isinstance(payload, BankTransferInput)
        self._require_capability(caps, "supports_transfers", "Банковский адаптер не поддерживает переводы.")
        is_retry = context.is_retry or payload.is_retry
        if is_retry and not (caps.supports_reconcile_transfers or caps.supports_idempotent_transfers):
            raise OperationUnsupportedError("Адаптер не поддерживает безопасную сверку или повтор перевода.")
        result = self._service.transfer(
            from_account_id=payload.from_account_id,
            amount=payload.amount,
            transfer_type=payload.transfer_type,
            destination=payload.destination,
            idempotency_key=payload.idempotency_key,
            to_account_id=payload.to_account_id,
            description=payload.description,
            is_retry=is_retry,
            receipt_not_before=payload.receipt_not_before,
        )
        if caps.supports_signed_transfer_receipt and not result.receipt_verified:
            raise InvalidProviderResponseError("Банковский провайдер не подтвердил подпись квитанции перевода.")
        signed_receipt = (
            sanitize_signed_receipt(result.signed_receipt, transfer_type=payload.transfer_type)
            if isinstance(result.signed_receipt, dict)
            else result.signed_receipt
        )
        return AdapterResponse(
            data={
                "status": result.status,
                "transaction_id": result.transaction_id,
                "receipt_verified": result.receipt_verified,
                "receipt_id": result.receipt_id,
                "amount": payload.amount,
                "currency": payload.currency,
                "signed_receipt": signed_receipt,
            },
            lifecycle_state=normalize_lifecycle_state(result.status),
            financial_effect_occurred=True,
            operation_id=payload.idempotency_key,
            external_id=result.transaction_id,
            safe_reconcile_supported=bool(caps.supports_reconcile_transfers),
        )

    def _exec_create_autopayment(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: BankAdapterCapabilities,
    ) -> AdapterResponse:
        """Создаёт регулярный автоплатёж после проверки возможностей расписания и доп. параметров."""
        assert isinstance(payload, CreateAutopaymentInput)
        self._require_capability(
            caps,
            "supports_autopayments",
            "Банковский адаптер не поддерживает создание автоплатежей.",
        )
        if caps.supported_autopayment_schedules and payload.schedule not in caps.supported_autopayment_schedules:
            raise OperationUnsupportedError("Выбранная периодичность автоплатежа не поддерживается адаптером.")
        if payload.timezone is not None and not caps.supports_autopayment_timezone:
            raise OperationUnsupportedError("Адаптер не поддерживает часовой пояс автоплатежа.")
        if payload.limit_amount is not None and not caps.supports_autopayment_limit_amount:
            raise OperationUnsupportedError("Адаптер не поддерживает лимит списания автоплатежа.")
        if payload.stop_rule is not None and not caps.supports_autopayment_stop_rule:
            raise OperationUnsupportedError("Адаптер не поддерживает правило остановки автоплатежа.")
        if payload.end_date is not None and not caps.supports_autopayment_end_date:
            raise OperationUnsupportedError("Адаптер не поддерживает дату завершения автоплатежа.")

        is_retry = context.is_retry or payload.is_retry
        if is_retry and not (caps.supports_reconcile_autopayments or caps.supports_idempotent_autopayments):
            raise OperationUnsupportedError("Адаптер не поддерживает безопасную сверку автоплатежа.")

        ap = self._service.create_autopayment(
            account_id=payload.account_id,
            amount=payload.amount,
            recipient=payload.recipient,
            schedule=payload.schedule,
            next_payment_date=payload.next_payment_date,
            idempotency_key=payload.idempotency_key,
            is_retry=is_retry,
            receipt_not_before=payload.receipt_not_before,
        )
        safe_ap = replace(ap, recipient=sanitize_card_text(ap.recipient) or ap.recipient)
        return AdapterResponse(
            data={
                "autopayment": {
                    "id": safe_ap.id,
                    "account_id": safe_ap.account_id,
                    "amount": safe_ap.amount,
                    "recipient": safe_ap.recipient,
                    "schedule": safe_ap.schedule,
                    "next_payment_date": safe_ap.next_payment_date,
                    "is_active": safe_ap.is_active,
                    "first_payment_date": safe_ap.first_payment_date,
                }
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            financial_effect_occurred=True,
            operation_id=payload.idempotency_key,
            external_id=safe_ap.id,
            safe_reconcile_supported=bool(caps.supports_reconcile_autopayments),
        )

    def _exec_issue_card(self, payload: BaseModel, caps: BankAdapterCapabilities) -> AdapterResponse:
        """Выпускает новую карту для указанного счёта."""
        assert isinstance(payload, IssueCardInput)
        self._require_capability(caps, "supports_card_issue", "Банковский адаптер не поддерживает выпуск карт.")
        card = self._service.issue_card(payload.account_id)
        return AdapterResponse(
            data={
                "card": {
                    "id": card.id,
                    "account_id": card.account_id,
                    "card_number": mask_card_number(card.card_number),
                    "status": card.status,
                    "created_at": card.created_at,
                }
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            financial_effect_occurred=True,
            external_id=card.id,
            safe_reconcile_supported=False,
        )

    def _exec_freeze_card(self, payload: BaseModel, caps: BankAdapterCapabilities) -> AdapterResponse:
        """Замораживает карту через ``BankService.freeze_card``."""
        assert isinstance(payload, CardActionInput)
        self._require_capability(caps, "supports_card_freeze", "Банковский адаптер не поддерживает заморозку карт.")
        res = self._service.freeze_card(payload.card_id)
        return AdapterResponse(
            data={"status": res.status, "message": res.message, "card_id": res.card_id or payload.card_id},
            lifecycle_state=normalize_lifecycle_state(res.status),
            financial_effect_occurred=True,
            external_id=res.card_id or payload.card_id,
            safe_reconcile_supported=True,
        )

    def _exec_block_card(self, payload: BaseModel, caps: BankAdapterCapabilities) -> AdapterResponse:
        """Постоянно блокирует карту через ``BankService.block_card``."""
        assert isinstance(payload, CardActionInput)
        self._require_capability(caps, "supports_card_block", "Банковский адаптер не поддерживает блокировку карт.")
        res = self._service.block_card(payload.card_id)
        return AdapterResponse(
            data={"status": res.status, "message": res.message, "card_id": res.card_id or payload.card_id},
            lifecycle_state=normalize_lifecycle_state(res.status),
            financial_effect_occurred=True,
            external_id=res.card_id or payload.card_id,
            safe_reconcile_supported=True,
        )

    def _exec_reissue_card(self, payload: BaseModel, caps: BankAdapterCapabilities) -> AdapterResponse:
        """Перевыпускает указанную банковскую карту."""
        assert isinstance(payload, ReissueCardInput)
        self._require_capability(caps, "supports_card_reissue", "Банковский адаптер не поддерживает перевыпуск карт.")
        card = self._service.reissue_card(payload.card_id, account_id=payload.account_id)
        return AdapterResponse(
            data={
                "card": {
                    "id": card.id,
                    "account_id": card.account_id,
                    "card_number": mask_card_number(card.card_number),
                    "status": card.status,
                    "created_at": card.created_at,
                }
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            financial_effect_occurred=True,
            external_id=card.id,
            safe_reconcile_supported=False,
        )

    def _exec_close_account(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: BankAdapterCapabilities,
    ) -> AdapterResponse:
        """Закрывает банковский счёт с нулевым балансом и проверкой квитанции."""
        assert isinstance(payload, CloseAccountInput)
        self._require_capability(caps, "supports_account_close", "Банковский адаптер не поддерживает закрытие счёта.")
        is_retry = context.is_retry or payload.is_retry
        if is_retry and not caps.supports_reconcile_account_close:
            raise OperationUnsupportedError("Адаптер не поддерживает безопасную сверку закрытия счёта.")
        res = self._service.close_account(
            payload.account_id,
            is_retry=is_retry,
            receipt_not_before=payload.receipt_not_before,
            idempotency_key=payload.idempotency_key,
        )
        if caps.supports_signed_close_receipt and not res.receipt_verified:
            raise InvalidProviderResponseError("Банковский провайдер не подтвердил подпись квитанции закрытия счёта.")
        signed_receipt = (
            sanitize_signed_receipt(res.signed_receipt, transfer_type="account")
            if isinstance(res.signed_receipt, dict)
            else res.signed_receipt
        )
        return AdapterResponse(
            data={
                "status": res.status,
                "account_id": res.account_id,
                "receipt_verified": res.receipt_verified,
                "receipt_id": res.receipt_id,
                "signed_receipt": signed_receipt,
            },
            lifecycle_state=normalize_lifecycle_state(res.status),
            financial_effect_occurred=True,
            operation_id=payload.idempotency_key,
            external_id=res.account_id,
            safe_reconcile_supported=bool(caps.supports_reconcile_account_close),
        )


class SimulationBankAdapter(BankProviderAdapter):
    """Специализированный адаптер учебной банковской симуляции поверх ``HttpBankClient``."""

    def __init__(
        self,
        service: BankService,
        *,
        provider_id: str = "simulation-bank",
        connection_id: str | None = None,
    ) -> None:
        """Проверяет учебную среду и регистрирует банковский сервис симуляции."""
        if service.environment != "simulation":
            raise ValueError("SimulationBankAdapter допускает только сервис со средой simulation.")
        super().__init__(
            service,
            provider_id=provider_id,
            connection_id=connection_id,
            transport=TransportKind.HTTP_MTLS,
            supported_currencies=("RUB",),
        )

    @classmethod
    def from_env(
        cls,
        *,
        provider_id: str = "simulation-bank",
        connection_id: str | None = None,
    ) -> "SimulationBankAdapter | None":
        """Создаёт ``SimulationBankAdapter`` из переменных окружения или возвращает ``None``."""
        client = HttpBankClient.from_env()
        if client is None:
            return None
        return cls(client, provider_id=provider_id, connection_id=connection_id)


__all__ = [
    "BankProviderAdapter",
    "SimulationBankAdapter",
    "translate_bank_error_to_tool_error",
    "translate_tool_error_to_bank_error",
]
