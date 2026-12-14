"""Адаптирует сервисы цифрового рубля к единому контракту инструментов и TrustedConnection."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import inspect
import secrets
from typing import Any

from pydantic import BaseModel

from ..digital.http import HttpDigitalClient
from ..digital.models import (
    MUTATING_ACTIONS,
    DigitalAdapterCapabilities,
    DigitalAuthorError,
    DigitalCatalogError,
    DigitalClarification,
    DigitalConfirmationError,
    DigitalOperation,
    DigitalProvenRejectionError,
    DigitalReadError,
    DigitalRejectedError,
    DigitalService,
    DigitalUncertainError,
    DigitalValidationError,
    draft_digest,
    mask_wallet_number,
    sanitize_wallet_text,
)
from ..shared.models import AnalyticsAccessDenied, format_money, mask_account_number, validate_identifier
from ..tools.capabilities import (
    extract_capability_flags,
    extract_digital_capability_names,
    is_read_only_capabilities,
)
from ..tools.connections import (
    ConnectionEnvironment,
    ConnectionStatus,
    TransportKind,
    TrustedConnection,
)
from ..tools.contracts import (
    CancelSmartContractInput,
    ContractStatusInput,
    CreateSmartContractInput,
    DigitalFundWithdrawInput,
    DigitalTransferInput,
    GetDigitalCapabilitiesInput,
    GetDigitalFundingAccountsInput,
    GetDigitalTransactionsInput,
    GetDigitalWalletInput,
    GetFundingAccountsOutput,
    GetSmartContractsInput,
    LookupWalletInput,
    OperationLifecycleState,
    ReconcileContractInput,
    ToolDomain,
    normalize_lifecycle_state,
)
from ..tools.errors import (
    ConfirmationRequiredError,
    DomainConstraintError,
    InsufficientPermissionsError,
    InvalidProviderResponseError,
    InvalidToolParametersError,
    OperationRejectedError,
    OperationUnsupportedError,
    ProviderUnavailableError,
    ToolExecutionError,
    ToolNotFoundError,
    ToolUnavailableError,
    UncertainOutcomeError,
    sanitize_tool_error_message,
)
from .base import AdapterCallContext, AdapterResponse

_DIGITAL_READ_PERMS = frozenset({"digital:read"})
_DIGITAL_ALL_PERMS = frozenset({"digital:read", "digital:write"})
_FINAL_CONTRACT_STATES = frozenset({"executed", "expired", "cancelled", "failed"})


def translate_digital_error_to_tool_error(exc: Exception) -> ToolExecutionError:
    """Преобразует доменное исключение цифрового рубля в безопасный ``ToolExecutionError``.

    Аргументы:
        exc: Исключение ``DigitalService`` или подсистемы смарт-контрактов.

    Возвращает:
        Типизированный подкласс ``ToolExecutionError``.
    """
    if isinstance(exc, ToolExecutionError):
        return exc
    if isinstance(exc, AnalyticsAccessDenied):
        return InsufficientPermissionsError("Сервис цифрового рубля отклонил доступ к данным.")
    if isinstance(exc, DigitalReadError):
        return ProviderUnavailableError(sanitize_tool_error_message(exc))
    if isinstance(exc, DigitalUncertainError):
        return UncertainOutcomeError(sanitize_tool_error_message(exc), safe_reconcile_supported=True)
    if isinstance(exc, DigitalConfirmationError):
        return ConfirmationRequiredError(sanitize_tool_error_message(exc))
    if isinstance(exc, DigitalClarification):
        return InvalidToolParametersError(sanitize_tool_error_message(exc))
    if isinstance(exc, DigitalValidationError):
        return DomainConstraintError(sanitize_tool_error_message(exc))
    if isinstance(exc, (DigitalCatalogError, DigitalAuthorError)):
        return ToolUnavailableError(sanitize_tool_error_message(exc))
    if isinstance(exc, DigitalProvenRejectionError):
        details: dict[str, Any] = {"proven_rejection": True}
        if isinstance(exc.evidence, dict):
            for key, value in exc.evidence.items():
                if value is not None and isinstance(value, (str, int, float, bool)):
                    details[str(key)] = value
        return OperationRejectedError(sanitize_tool_error_message(exc), details=details)
    if isinstance(exc, DigitalRejectedError):
        return OperationRejectedError(sanitize_tool_error_message(exc))
    if isinstance(exc, ValueError):
        return DomainConstraintError(sanitize_tool_error_message(exc))
    return ProviderUnavailableError(sanitize_tool_error_message(exc))


def translate_tool_error_to_digital_error(
    error: ToolExecutionError,
    *,
    is_read: bool = True,
) -> Exception:
    """Преобразует ``ToolExecutionError`` обратно в доменное исключение цифрового рубля."""
    msg = error.safe_message
    if isinstance(error, UncertainOutcomeError) or error.code.value == "tool_timeout":
        return DigitalReadError(msg) if is_read else DigitalUncertainError(msg)
    if isinstance(error, ConfirmationRequiredError) or error.code.value == "confirmation_required":
        return DigitalConfirmationError(msg)
    if isinstance(error, InvalidToolParametersError):
        return DigitalClarification(msg)
    if isinstance(error, DomainConstraintError):
        return DigitalValidationError(msg)
    if isinstance(error, ToolUnavailableError):
        return DigitalCatalogError(msg)
    if isinstance(
        error,
        (OperationRejectedError, InsufficientPermissionsError, OperationUnsupportedError),
    ) or error.code.value in ("confirmation_expired", "privacy_consent_required", "connection_disabled"):
        if isinstance(error.details, dict) and error.details.get("proven_rejection"):
            evidence = {k: v for k, v in error.details.items() if k != "proven_rejection"}
            return DigitalProvenRejectionError(evidence)
        return DigitalRejectedError(msg)
    if not is_read and error.code.value in ("provider_unavailable",):
        return DigitalUncertainError(msg)
    return DigitalReadError(msg)


def _sanitize_contract_dict(raw: Any) -> dict[str, Any]:
    """Копирует карточку смарт-контракта и маскирует возможные номера кошельков в ошибках."""
    contract = dict(raw)
    if contract.get("error_message") is not None:
        contract["error_message"] = sanitize_wallet_text(str(contract["error_message"]))
    return contract


def _call_get_contract_settlement(
    service: DigitalService,
    query: dict[str, Any],
    *,
    require_local_hash: bool,
) -> dict[str, Any] | None:
    """Вызывает ``get_contract_settlement`` с учётом необязательного параметра ``require_local_hash``."""
    method = service.get_contract_settlement
    try:
        sig = inspect.signature(method)
        accepts_kw = "require_local_hash" in sig.parameters or any(
            param.kind == inspect.Parameter.VAR_KEYWORD for param in sig.parameters.values()
        )
    except (TypeError, ValueError):
        accepts_kw = True
    if accepts_kw:
        return method(query, require_local_hash=require_local_hash)
    return method(query)


def _resolve_digital_environment(
    explicit: ConnectionEnvironment | str | None,
    service: Any,
    capabilities: DigitalAdapterCapabilities,
) -> ConnectionEnvironment:
    """Определяет среду подключения провайдера цифрового рубля."""
    candidate = explicit
    if candidate is None:
        candidate = getattr(service, "environment", None) or getattr(capabilities, "environment", None)
    if candidate is None:
        return ConnectionEnvironment.SIMULATION
    if isinstance(candidate, ConnectionEnvironment):
        return candidate
    return ConnectionEnvironment(str(candidate).strip().lower())


def _build_digital_operation(
    *,
    client_id: str,
    operation_id: str,
    action: str,
    connection_id: str,
    details: dict[str, Any],
    contract_hash: str | None = None,
    nonce: str | None = None,
    thread_id: str | None = None,
    expires_at: datetime | None = None,
    sent_at: datetime | None = None,
    status: str = "sending",
) -> DigitalOperation:
    """Собирает ``DigitalOperation`` с вычисленным SHA-256 ``draft_hash`` для ``DigitalService``."""
    now = datetime.now(UTC)
    effective_sent = sent_at or now
    effective_expires = expires_at or (now + timedelta(minutes=5))
    op = DigitalOperation(
        operation_id=operation_id,
        thread_id=thread_id or operation_id,
        client_id=client_id,
        action=action,
        connection_id=connection_id,
        draft_hash="",
        prepared_at=now,
        expires_at=effective_expires,
        details=details,
        contract_hash=contract_hash,
        status=status,  # type: ignore[arg-type]
        nonce=nonce or secrets.token_urlsafe(24),
        sent_at=effective_sent,
    )
    return DigitalOperation(
        operation_id=op.operation_id,
        thread_id=op.thread_id,
        client_id=op.client_id,
        action=op.action,
        connection_id=op.connection_id,
        draft_hash=draft_digest(op),
        prepared_at=op.prepared_at,
        expires_at=op.expires_at,
        details=op.details,
        contract_hash=op.contract_hash,
        status=op.status,
        nonce=op.nonce,
        sent_at=op.sent_at,
    )


class DigitalProviderAdapter:
    """Оборачивает произвольный ``DigitalService`` в унифицированный ``ProviderAdapter``."""

    def __init__(
        self,
        service: DigitalService,
        *,
        provider_id: str = "digital-service",
        connection_id: str | None = None,
        environment: ConnectionEnvironment | str | None = None,
        transport: TransportKind | None = None,
        capabilities: DigitalAdapterCapabilities | None = None,
    ) -> None:
        """Инициализирует адаптер цифрового рубля поверх ``DigitalService``."""
        self._service = service
        self._provider_id = validate_identifier(provider_id, field_name="provider_id")
        resolved_conn = connection_id if connection_id is not None else service.connection_id
        self._connection_id = validate_identifier(resolved_conn, field_name="connection_id")
        raw_caps = capabilities if capabilities is not None else getattr(service, "capabilities", None)
        self._capabilities = raw_caps if raw_caps is not None else DigitalAdapterCapabilities()
        self._environment = _resolve_digital_environment(environment, service, self._capabilities)
        self._transport = (
            transport
            if transport is not None
            else (TransportKind.HTTP_MTLS if isinstance(service, HttpDigitalClient) else TransportKind.LOCAL_SQLITE)
        )

    @property
    def provider_id(self) -> str:
        """Возвращает устойчивый идентификатор провайдера цифрового рубля."""
        return self._provider_id

    @property
    def connection_id(self) -> str:
        """Возвращает устойчивый идентификатор подключения."""
        return self._connection_id

    @property
    def domain(self) -> ToolDomain:
        """Возвращает домен цифрового рубля."""
        return ToolDomain.DIGITAL

    @property
    def environment(self) -> ConnectionEnvironment:
        """Возвращает среду подключения провайдера."""
        return self._environment

    @property
    def transport(self) -> TransportKind:
        """Возвращает вид транспорта подключения."""
        return self._transport

    @property
    def capabilities(self) -> DigitalAdapterCapabilities:
        """Возвращает карту возможностей адаптера цифрового рубля."""
        return self._capabilities

    @property
    def service(self) -> DigitalService:
        """Возвращает оборачиваемый ``DigitalService``."""
        return self._service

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
        """Строит доверенное описание подключения цифрового рубля без секретов."""
        effective_ro = bool(read_only or is_read_only_capabilities(self._capabilities))
        effective_perms = (
            frozenset(permissions)
            if permissions is not None
            else (_DIGITAL_READ_PERMS if effective_ro else _DIGITAL_ALL_PERMS)
        )
        return TrustedConnection(
            owner_client_id=owner_client_id,
            connection_id=self._connection_id,
            provider_id=self._provider_id,
            domain=ToolDomain.DIGITAL,
            environment=self._environment,
            transport=self._transport,
            capabilities=frozenset(extract_digital_capability_names(self._capabilities)),
            domain_capabilities=self._capabilities,
            permissions=effective_perms,
            read_only=effective_ro,
            status=status,
            supported_currencies=frozenset({"RUB"}),
            supported_asset_types=frozenset({"digital_ruble", "smart_contract"}),
            limits=dict(limits or {}),
            safe_label=safe_label,
        )

    def execute(self, context: AdapterCallContext, payload: BaseModel) -> AdapterResponse:
        """Исполняет одну типизированную операцию цифрового рубля."""
        if context.connection_id != self._connection_id:
            raise OperationRejectedError("Контекст вызова относится к другому подключению цифрового рубля.")
        caps = self._capabilities
        flags = extract_capability_flags(caps, domain="digital")
        tool_name = context.tool_name

        try:
            if tool_name == "capabilities":
                return self._exec_capabilities(context, payload, caps, flags)
            if tool_name == "get_wallet":
                return self._exec_get_wallet(context, payload, flags)
            if tool_name == "get_transactions":
                return self._exec_get_transactions(payload, flags)
            if tool_name == "get_funding_accounts":
                return self._exec_get_funding_accounts(context, payload, flags)
            if tool_name == "lookup_wallet":
                return self._exec_lookup_wallet(payload, flags)
            if tool_name == "get_smart_contracts":
                return self._exec_get_smart_contracts(payload, flags)
            if tool_name == "contract_status":
                return self._exec_contract_status(payload, flags)
            if tool_name == "reconcile_contract":
                return self._exec_reconcile_contract(context, payload, flags)
            if tool_name == "fund":
                return self._exec_fund_or_withdraw(context, payload, flags, action="fund")
            if tool_name == "withdraw":
                return self._exec_fund_or_withdraw(context, payload, flags, action="withdraw")
            if tool_name == "transfer":
                return self._exec_transfer(context, payload, flags)
            if tool_name == "create_smart_contract":
                return self._exec_create_smart_contract(context, payload, caps, flags)
            if tool_name == "cancel_smart_contract":
                return self._exec_cancel_smart_contract(context, payload, flags)
        except ToolExecutionError:
            raise
        except (
            DigitalReadError,
            DigitalRejectedError,
            DigitalConfirmationError,
            DigitalUncertainError,
            DigitalClarification,
            DigitalCatalogError,
            DigitalAuthorError,
            AnalyticsAccessDenied,
            ValueError,
        ) as exc:
            raise translate_digital_error_to_tool_error(exc) from None

        raise ToolNotFoundError(f"Адаптер цифрового рубля не поддерживает инструмент '{tool_name}'.")

    def _require_flag(self, flags: dict[str, bool], name: str, message: str) -> None:
        """Проверяет включение целевой возможности адаптера цифрового рубля."""
        if not flags.get(name, False):
            raise OperationUnsupportedError(message)

    def _require_writable(self, flags: dict[str, bool], action: str) -> None:
        """Отклоняет изменяющую операцию, если подключение работает только для чтения."""
        if flags.get("read_only", False):
            raise OperationUnsupportedError(
                f"Подключение цифрового рубля работает в режиме только для чтения; действие '{action}' недоступно."
            )

    def _exec_capabilities(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: DigitalAdapterCapabilities,
        flags: dict[str, bool],
    ) -> AdapterResponse:
        """Возвращает карту возможностей подключения цифрового рубля без хардкода среды."""
        assert isinstance(payload, GetDigitalCapabilitiesInput)
        is_ro = bool(flags.get("read_only", False))
        supported_actions = (
            ()
            if is_ro
            else tuple(
                sorted(
                    action
                    for action in MUTATING_ACTIONS
                    if flags.get(
                        "supports_cancel_contract"
                        if action == "cancel_smart_contract"
                        else (
                            "supports_smart_contracts" if action == "create_smart_contract" else f"supports_{action}"
                        ),
                        False,
                    )
                )
            )
        )
        return AdapterResponse(
            data={
                "capabilities": flags,
                "max_contract_events": int(getattr(caps, "max_contract_events", 8)),
                "allowed_on_execute": tuple(getattr(caps, "allowed_on_execute", ())),
                "allowed_on_expire": tuple(getattr(caps, "allowed_on_expire", ())),
                "allowed_trusted_oracles": tuple(getattr(caps, "allowed_trusted_oracles", ())),
                "read_only": is_ro,
                "actions": supported_actions,
                "environment": self._environment.value,
                "connection_id": context.connection_id,
                "provider_id": self._provider_id,
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            untrusted_external_data=False,
        )

    def _exec_get_wallet(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        flags: dict[str, bool],
    ) -> AdapterResponse:
        """Читает цифровой кошелёк владельца и проверяет принадлежность."""
        assert isinstance(payload, GetDigitalWalletInput)
        self._require_flag(flags, "supports_wallet", "Адаптер не поддерживает чтение цифрового кошелька.")
        wallet = dict(self._service.get_wallet(context.caller_client_id))
        if wallet.get("client_id") != context.caller_client_id:
            raise InvalidProviderResponseError("Провайдер вернул цифровой кошелёк другого клиента.")
        wallet["wallet_number"] = mask_wallet_number(wallet.get("wallet_number"))
        if wallet.get("frozen_balance") is None:
            wallet["frozen_balance"] = "0.00"
        if wallet.get("currency") is None:
            wallet["currency"] = "RUB"
        return AdapterResponse(data={"wallet": wallet}, freshness="live")

    def _exec_get_transactions(self, payload: BaseModel, flags: dict[str, bool]) -> AdapterResponse:
        """Читает историю операций указанного цифрового кошелька."""
        assert isinstance(payload, GetDigitalTransactionsInput)
        self._require_flag(flags, "supports_wallet", "Адаптер не поддерживает чтение истории цифрового кошелька.")
        rows = self._service.get_transactions(payload.wallet_id)
        return AdapterResponse(
            data={"wallet_id": payload.wallet_id, "transactions": [dict(row) for row in rows]},
            freshness="live",
        )

    def _exec_get_funding_accounts(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        flags: dict[str, bool],
    ) -> AdapterResponse:
        """Читает банковские счета владельца для операций пополнения и вывода ЦР."""
        assert isinstance(payload, GetDigitalFundingAccountsInput)
        self._require_flag(flags, "supports_wallet", "Адаптер не поддерживает чтение счетов финансирования ЦР.")
        rows = self._service.get_funding_accounts(context.caller_client_id)
        cleaned: list[dict[str, Any]] = []
        for row in rows:
            if not isinstance(row, dict) or row.get("client_id") != context.caller_client_id:
                raise InvalidProviderResponseError("Провайдер вернул счёт финансирования другого клиента.")
            item = dict(row)
            item["account_number"] = mask_account_number(item.get("account_number"))
            if item.get("currency") is None:
                item["currency"] = "RUB"
            cleaned.append(item)
        GetFundingAccountsOutput.model_validate({"accounts": cleaned})
        return AdapterResponse(data={"accounts": cleaned}, freshness="live")

    def _exec_lookup_wallet(self, payload: BaseModel, flags: dict[str, bool]) -> AdapterResponse:
        """Ищет публичные реквизиты кошелька получателя без раскрытия баланса."""
        assert isinstance(payload, LookupWalletInput)
        self._require_flag(flags, "supports_wallet", "Адаптер не поддерживает поиск кошелька получателя.")
        target = dict(self._service.lookup_wallet(payload.receiver_identifier))
        target["wallet_number"] = mask_wallet_number(target.get("wallet_number"))
        return AdapterResponse(data=target, freshness="live")

    def _exec_get_smart_contracts(self, payload: BaseModel, flags: dict[str, bool]) -> AdapterResponse:
        """Читает список смарт-контрактов указанного кошелька."""
        assert isinstance(payload, GetSmartContractsInput)
        self._require_flag(flags, "supports_smart_contracts", "Адаптер не поддерживает смарт-контракты.")
        contracts = self._service.get_smart_contracts(payload.wallet_id)
        return AdapterResponse(
            data={"wallet_id": payload.wallet_id, "contracts": [_sanitize_contract_dict(item) for item in contracts]},
            freshness="live",
        )

    def _exec_contract_status(self, payload: BaseModel, flags: dict[str, bool]) -> AdapterResponse:
        """Читает карточку смарт-контракта и подтверждённые события."""
        assert isinstance(payload, ContractStatusInput)
        self._require_flag(flags, "supports_smart_contracts", "Адаптер не поддерживает смарт-контракты.")
        contract = _sanitize_contract_dict(self._service.get_smart_contract(payload.contract_id))
        return AdapterResponse(data={"contract": contract}, freshness="live")

    def _exec_reconcile_contract(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        flags: dict[str, bool],
    ) -> AdapterResponse:
        """Сверяет состояние смарт-контракта и подписанный итог его расчёта."""
        assert isinstance(payload, ReconcileContractInput)
        self._require_flag(flags, "supports_smart_contracts", "Адаптер не поддерживает смарт-контракты.")
        contract = _sanitize_contract_dict(self._service.get_smart_contract(payload.contract_id))

        if payload.creator_wallet_id and contract.get("creator_wallet_id") != payload.creator_wallet_id:
            raise InvalidProviderResponseError("Кошелёк создателя контракта не совпадает с ответом провайдера.")
        if payload.receiver_wallet_id and contract.get("receiver_wallet_id") != payload.receiver_wallet_id:
            raise InvalidProviderResponseError("Кошелёк получателя контракта не совпадает с ответом провайдера.")
        if payload.contract_hash and contract.get("contract_hash") != payload.contract_hash:
            raise InvalidProviderResponseError("Хэш смарт-контракта не совпадает с ответом провайдера.")

        status_text = str(contract.get("status") or "active")
        settlement_verified = False
        settlement_status: str | None = None
        settlement_hash: str | None = None
        paid_amount = None
        refunded_amount = None
        settlement_receipt_id = None

        if status_text in _FINAL_CONTRACT_STATES:
            require_local_hash = bool(payload.require_local_hash and flags.get("supports_local_contract_hash", True))
            query = {
                "client_id": context.caller_client_id,
                "contract_id": contract["id"],
                "creator_wallet_id": contract["creator_wallet_id"],
                "receiver_wallet_id": contract["receiver_wallet_id"],
                "amount": str(payload.amount if payload.amount is not None else contract["amount"]),
                "contract_hash": payload.contract_hash or contract.get("contract_hash"),
                "expected_status": payload.expected_status or status_text,
            }
            settlement = _call_get_contract_settlement(
                self._service,
                query,
                require_local_hash=require_local_hash,
            )
            if settlement is not None:
                settlement_verified = True
                paid_amount = settlement.get("paid_amount")
                refunded_amount = settlement.get("refunded_amount")
                settlement_receipt_id = settlement.get("settlement_receipt_id")
                settlement_hash = settlement.get("contract_hash") or contract.get("contract_hash")
                settlement_status = str(settlement.get("contract_status") or status_text)
                status_text = settlement_status

        lifecycle = normalize_lifecycle_state(status_text)
        return AdapterResponse(
            data={
                "contract": contract,
                "settlement_verified": settlement_verified,
                "contract_status": settlement_status,
                "contract_hash": settlement_hash,
                "paid_amount": paid_amount,
                "refunded_amount": refunded_amount,
                "settlement_receipt_id": settlement_receipt_id,
            },
            lifecycle_state=lifecycle,
            operation_id=payload.contract_id,
            external_id=str(contract["id"]),
            safe_reconcile_supported=True,
            freshness="live",
        )

    def _execute_or_reconcile(self, op: DigitalOperation, *, is_retry: bool, read_only: bool) -> dict[str, Any]:
        """Выполняет первичную отправку или сверку операции по исходному подключению."""
        if is_retry:
            if read_only:
                read_receipt = getattr(self._service, "read_receipt", None)
                if not callable(read_receipt):
                    raise UncertainOutcomeError("Подключение не поддерживает чтение квитанции.")
                reconciled = read_receipt(op)
            else:
                reconciled = self._service.reconcile(op)
            if reconciled is None:
                raise UncertainOutcomeError(
                    "Результат операции цифрового рубля пока не подтверждён квитанцией.",
                    safe_reconcile_supported=True,
                )
            return reconciled
        return self._service.execute(op)

    def _exec_fund_or_withdraw(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        flags: dict[str, bool],
        *,
        action: str,
    ) -> AdapterResponse:
        """Выполняет или сверяет пополнение/вывод цифрового кошелька."""
        assert isinstance(payload, DigitalFundWithdrawInput)
        self._require_writable(flags, action)
        flag = "supports_fund" if action == "fund" else "supports_withdraw"
        self._require_flag(flags, flag, f"Адаптер не поддерживает операцию '{action}' для цифрового кошелька.")

        is_retry = context.is_retry or payload.is_retry
        op = _build_digital_operation(
            client_id=context.caller_client_id,
            operation_id=payload.operation_id,
            action=action,
            connection_id=str(getattr(self._service, "connection_id", self._connection_id)),
            nonce=payload.nonce,
            thread_id=payload.thread_id,
            expires_at=payload.expires_at,
            sent_at=payload.sent_at,
            status="uncertain" if is_retry else "sending",
            details={
                "wallet_id": payload.wallet_id,
                "request": {
                    "bank_account_id": payload.bank_account_id,
                    "amount": format_money(payload.amount),
                },
            },
        )
        outcome = self._execute_or_reconcile(op, is_retry=is_retry, read_only=context.read_only_reconcile)
        return AdapterResponse(
            data={
                "wallet_id": outcome.get("wallet_id", payload.wallet_id),
                "bank_account_id": outcome.get("bank_account_id", payload.bank_account_id),
                "amount": outcome.get("amount", payload.amount),
                "currency": payload.currency,
                "receipt_id": outcome.get("receipt_id"),
                "status": OperationLifecycleState.COMPLETED,
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            financial_effect_occurred=True,
            operation_id=payload.operation_id,
            external_id=outcome.get("receipt_id"),
            safe_reconcile_supported=True,
        )

    def _exec_transfer(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        flags: dict[str, bool],
    ) -> AdapterResponse:
        """Выполняет или сверяет перевод цифровых рублей между кошельками."""
        assert isinstance(payload, DigitalTransferInput)
        self._require_writable(flags, "transfer")
        self._require_flag(flags, "supports_transfer", "Адаптер не поддерживает переводы цифрового рубля.")

        is_retry = context.is_retry or payload.is_retry
        op = _build_digital_operation(
            client_id=context.caller_client_id,
            operation_id=payload.operation_id,
            action="transfer",
            connection_id=str(getattr(self._service, "connection_id", self._connection_id)),
            nonce=payload.nonce,
            thread_id=payload.thread_id,
            expires_at=payload.expires_at,
            sent_at=payload.sent_at,
            status="uncertain" if is_retry else "sending",
            details={
                "wallet_id": payload.wallet_id,
                "request": {
                    "to_wallet_id": payload.to_wallet_id,
                    "amount": format_money(payload.amount),
                },
            },
        )
        outcome = self._execute_or_reconcile(op, is_retry=is_retry, read_only=context.read_only_reconcile)
        tx_id = outcome.get("transaction_id") or outcome.get("receipt_id") or payload.operation_id
        return AdapterResponse(
            data={
                "transaction_id": tx_id,
                "sender_wallet_id": outcome.get("sender_wallet_id", payload.wallet_id),
                "receiver_wallet_id": outcome.get("receiver_wallet_id", payload.to_wallet_id),
                "amount": outcome.get("amount", payload.amount),
                "currency": payload.currency,
                "receipt_id": outcome.get("receipt_id"),
                "status": OperationLifecycleState.COMPLETED,
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            financial_effect_occurred=True,
            operation_id=payload.operation_id,
            external_id=str(tx_id),
            safe_reconcile_supported=True,
        )

    def _exec_create_smart_contract(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        caps: DigitalAdapterCapabilities,
        flags: dict[str, bool],
    ) -> AdapterResponse:
        """Проверяет ограничения возможностей смарт-контракта и активирует его у провайдера."""
        assert isinstance(payload, CreateSmartContractInput)
        self._require_writable(flags, "create_smart_contract")
        self._require_flag(flags, "supports_smart_contracts", "Адаптер не поддерживает активацию смарт-контрактов.")
        if payload.scheduled_at is not None and not flags.get("supports_schedule", False):
            raise OperationUnsupportedError("Подключение не поддерживает отложенное расписание смарт-контракта.")
        if payload.required_events and not flags.get("supports_events", False):
            raise OperationUnsupportedError("Подключение не поддерживает событийные условия оракулов.")
        max_events = int(getattr(caps, "max_contract_events", 8))
        if len(payload.required_events) > max_events:
            raise DomainConstraintError("Количество событий контракта превышает допустимый лимит провайдера.")

        allowed_execute = tuple(getattr(caps, "allowed_on_execute", ()))
        if allowed_execute and payload.on_execute not in allowed_execute:
            raise DomainConstraintError("Правило исполнения контракта не поддерживается провайдером.")
        allowed_expire = tuple(getattr(caps, "allowed_on_expire", ()))
        if allowed_expire and payload.on_expire not in allowed_expire:
            raise DomainConstraintError("Правило истечения контракта не поддерживается провайдером.")
        allowed_oracles = set(getattr(caps, "allowed_trusted_oracles", ()))
        if allowed_oracles and not set(payload.trusted_oracles).issubset(allowed_oracles):
            raise DomainConstraintError("Указанный оракул не входит в доверенный список провайдера.")

        contract_spec = (
            dict(payload.contract_spec)
            if isinstance(payload.contract_spec, dict) and payload.contract_spec
            else {
                "template_id": payload.template_id,
                "template_version": payload.template_version,
                "condition_type": payload.condition_type,
                "amount": format_money(payload.amount),
                "timezone": payload.timezone,
                "scheduled_at": payload.scheduled_at.isoformat() if payload.scheduled_at is not None else None,
                "expires_at": payload.expires_at.isoformat() if payload.expires_at is not None else None,
                "required_events": list(payload.required_events),
                "allowed_events": list(payload.allowed_events or payload.required_events),
                "trusted_oracles": list(payload.trusted_oracles),
                "event_oracles": {k: list(v) for k, v in sorted(payload.event_oracles.items())},
                "on_execute": payload.on_execute,
                "on_expire": payload.on_expire,
                "allow_cancel": payload.allow_cancel,
            }
        )
        request_details: dict[str, Any] = {
            "receiver_wallet_id": payload.receiver_wallet_id,
            "amount": format_money(payload.amount),
            "condition_type": payload.condition_type,
            "contract_spec": contract_spec,
            "contract_hash": payload.contract_hash,
            "template_id": payload.template_id,
            "template_version": payload.template_version,
            "timezone": payload.timezone,
            "scheduled_at": contract_spec.get("scheduled_at"),
            "expires_at": contract_spec.get("expires_at"),
            "allow_cancel": payload.allow_cancel,
        }
        if payload.contract_code is not None:
            request_details["contract_code"] = payload.contract_code
        is_retry = context.is_retry or payload.is_retry
        op = _build_digital_operation(
            client_id=context.caller_client_id,
            operation_id=payload.operation_id,
            action="create_smart_contract",
            connection_id=str(getattr(self._service, "connection_id", self._connection_id)),
            contract_hash=payload.contract_hash,
            nonce=payload.nonce,
            thread_id=payload.thread_id,
            expires_at=payload.confirmation_expires_at or payload.expires_at,
            sent_at=payload.sent_at,
            status="uncertain" if is_retry else "sending",
            details={
                "wallet_id": payload.wallet_id,
                "request": request_details,
            },
        )
        outcome = self._execute_or_reconcile(op, is_retry=is_retry, read_only=context.read_only_reconcile)
        contract_status = OperationLifecycleState.PENDING
        return AdapterResponse(
            data={
                "contract_id": outcome["contract_id"],
                "creator_wallet_id": outcome.get("creator_wallet_id", payload.wallet_id),
                "receiver_wallet_id": outcome.get("receiver_wallet_id", payload.receiver_wallet_id),
                "amount": outcome.get("amount", payload.amount),
                "contract_hash": outcome.get("contract_hash", payload.contract_hash),
                "contract_status": contract_status,
                "receipt_id": outcome.get("receipt_id"),
            },
            lifecycle_state=OperationLifecycleState.COMPLETED,
            financial_effect_occurred=True,
            operation_id=payload.operation_id,
            external_id=str(outcome["contract_id"]),
            safe_reconcile_supported=True,
        )

    def _exec_cancel_smart_contract(
        self,
        context: AdapterCallContext,
        payload: BaseModel,
        flags: dict[str, bool],
    ) -> AdapterResponse:
        """Отменяет или сверяет отмену активного смарт-контракта."""
        assert isinstance(payload, CancelSmartContractInput)
        self._require_writable(flags, "cancel_smart_contract")
        self._require_flag(flags, "supports_cancel_contract", "Адаптер не поддерживает отмену смарт-контрактов.")

        is_retry = context.is_retry or payload.is_retry
        op = _build_digital_operation(
            client_id=context.caller_client_id,
            operation_id=payload.operation_id,
            action="cancel_smart_contract",
            connection_id=str(getattr(self._service, "connection_id", self._connection_id)),
            contract_hash=payload.contract_hash,
            nonce=payload.nonce,
            thread_id=payload.thread_id,
            expires_at=payload.expires_at,
            sent_at=payload.sent_at,
            status="uncertain" if is_retry else "sending",
            details={
                "contract_id": payload.contract_id,
                "wallet_id": payload.wallet_id,
                "receiver_wallet_id": payload.receiver_wallet_id,
                "amount": format_money(payload.amount),
                "contract_hash": payload.contract_hash,
                "request": {"reason": payload.reason},
            },
        )
        outcome = self._execute_or_reconcile(op, is_retry=is_retry, read_only=context.read_only_reconcile)
        contract_id = outcome.get("contract_id", payload.contract_id)
        return AdapterResponse(
            data={
                "contract_id": contract_id,
                "status": OperationLifecycleState.CANCELLED,
                "refunded_amount": outcome.get("refunded_amount", payload.amount),
                "receipt_id": outcome.get("receipt_id"),
            },
            lifecycle_state=OperationLifecycleState.CANCELLED,
            financial_effect_occurred=True,
            operation_id=payload.operation_id,
            external_id=str(contract_id),
            safe_reconcile_supported=True,
        )


class SimulationDigitalAdapter(DigitalProviderAdapter):
    """Специализированный адаптер учебной ветки цифрового рубля поверх ``HttpDigitalClient``."""

    def __init__(
        self,
        service: DigitalService,
        *,
        provider_id: str = "simulation-digital",
        connection_id: str | None = None,
    ) -> None:
        """Инициализирует адаптер учебной симуляции цифрового рубля."""
        super().__init__(
            service,
            provider_id=provider_id,
            connection_id=connection_id,
            environment=ConnectionEnvironment.SIMULATION,
            transport=TransportKind.HTTP_MTLS,
            capabilities=getattr(service, "capabilities", None) or DigitalAdapterCapabilities(),
        )

    @classmethod
    def from_env(
        cls,
        *,
        provider_id: str = "simulation-digital",
        connection_id: str | None = None,
    ) -> "SimulationDigitalAdapter | None":
        """Создаёт ``SimulationDigitalAdapter`` из переменных окружения или возвращает ``None``."""
        client = HttpDigitalClient.from_env()
        if client is None:
            return None
        return cls(client, provider_id=provider_id, connection_id=connection_id)


__all__ = [
    "DigitalProviderAdapter",
    "SimulationDigitalAdapter",
    "translate_digital_error_to_tool_error",
    "translate_tool_error_to_digital_error",
]
