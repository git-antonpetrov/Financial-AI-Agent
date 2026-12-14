"""Реализует детерминированный реестр финансовых инструментов без динамического импорта."""

from __future__ import annotations

from collections.abc import Set as AbstractSet
import threading
from typing import Any

from .capabilities import check_required_capabilities
from .connections import ConnectionStatus, TrustedConnection
from .contracts import (
    AnalyticsBankSnapshotOutput,
    AnalyticsDigitalSnapshotOutput,
    AnalyticsInvestSnapshotOutput,
    AnalyticsSnapshotInput,
    BankCardResultOutput,
    BankTransferInput,
    BankTransferOutput,
    CancelOrderInput,
    CancelSmartContractInput,
    CancelSmartContractOutput,
    CardActionInput,
    CardActionOutput,
    CloseAccountInput,
    CloseAccountOutput,
    CloseBrokerAccountInput,
    CloseBrokerAccountOutput,
    CloseDepositInput,
    CloseDepositOutput,
    CloseSavingsInput,
    CloseSavingsOutput,
    ContractStatusInput,
    ContractStatusOutput,
    CreateAutopaymentInput,
    CreateAutopaymentOutput,
    CreateOrderInput,
    CreateSmartContractInput,
    CreateSmartContractOutput,
    DataDisclosurePolicy,
    DesignStrategyInput,
    DesignStrategyOutput,
    DigitalFundWithdrawInput,
    DigitalFundWithdrawOutput,
    DigitalTransferInput,
    DigitalTransferOutput,
    GetBankAccountsInput,
    GetBankAccountsOutput,
    GetBankAutopaymentsInput,
    GetBankAutopaymentsOutput,
    GetBankCapabilitiesInput,
    GetBankCapabilitiesOutput,
    GetBankCardsInput,
    GetBankCardsOutput,
    GetBankStatementInput,
    GetBankStatementOutput,
    GetBankTariffInput,
    GetBankTariffOutput,
    GetDigitalCapabilitiesInput,
    GetDigitalCapabilitiesOutput,
    GetDigitalFundingAccountsInput,
    GetDigitalTransactionsInput,
    GetDigitalTransactionsOutput,
    GetDigitalWalletInput,
    GetDigitalWalletOutput,
    GetFundingAccountsOutput,
    GetInvestCapabilitiesInput,
    GetInvestCapabilitiesOutput,
    GetInvestFundingAccountsInput,
    GetInvestPortfolioInput,
    GetInvestPortfolioOutput,
    GetInvestStrategiesInput,
    GetInvestStrategiesOutput,
    GetProductTermsInput,
    GetProductTermsOutput,
    GetQuoteInput,
    GetQuoteOutput,
    GetSmartContractsInput,
    GetSmartContractsOutput,
    IssueCardInput,
    LookupWalletInput,
    LookupWalletOutput,
    OpenBrokerAccountInput,
    OpenBrokerAccountOutput,
    OpenDepositInput,
    OpenDepositOutput,
    OpenSavingsInput,
    OpenSavingsOutput,
    OperationKind,
    OrderOutcomeOutput,
    PauseStrategyInput,
    PauseStrategyOutput,
    ReconcileContractInput,
    ReconcileContractOutput,
    ReconcileInvestOperationInput,
    ReconcileInvestOperationOutput,
    ReconcileOrderInput,
    ReconcileOrderOutput,
    ReissueCardInput,
    RetryPolicy,
    StoredSnapshotsInput,
    StoredSnapshotsOutput,
    SubscribeCatalogStrategyInput,
    SubscribeCatalogStrategyOutput,
    ToolDomain,
    ToolExecutionConstraints,
    ToolSpec,
    UnsubscribeCatalogStrategyInput,
    UnsubscribeCatalogStrategyOutput,
)
from .errors import ToolNotFoundError

_MUTATING_KINDS = frozenset({OperationKind.WRITE, OperationKind.CANCEL})


class ToolRegistry:
    """Хранит явные спецификации инструментов и запрещает динамическую регистрацию от LLM/MCP."""

    def __init__(self) -> None:
        """Инициализирует изменяемый до заморозки потокобезопасный реестр."""
        self._lock = threading.RLock()
        self._by_id: dict[str, ToolSpec] = {}
        self._by_domain_name: dict[tuple[ToolDomain, str], ToolSpec] = {}
        self._frozen = False

    @property
    def is_frozen(self) -> bool:
        """Сообщает, переведён ли реестр в неизменяемое состояние."""
        with self._lock:
            return self._frozen

    def register(self, spec: ToolSpec) -> ToolSpec:
        """Регистрирует один явный инструмент до заморозки реестра.

        Аргументы:
            spec: Полностью типизированная спецификация ``ToolSpec``.

        Возвращает:
            Зарегистрированный объект ``ToolSpec``.

        Вызывает:
            RuntimeError: Реестр уже заморожен.
            TypeError: Передан не объект ``ToolSpec``.
            ValueError: Конфликт ``tool_id`` или дублирующаяся пара ``(domain, name)``.
        """
        if not isinstance(spec, ToolSpec):
            raise TypeError("В ToolRegistry допускается регистрация только объектов ToolSpec.")
        with self._lock:
            if self._frozen:
                raise RuntimeError("Реестр инструментов заморожен и не допускает новых регистраций.")
            if spec.tool_id in self._by_id:
                raise ValueError(f"Конфликт идентификатора инструмента: '{spec.tool_id}' уже зарегистрирован.")
            domain_key = (spec.domain, spec.name)
            if domain_key in self._by_domain_name:
                raise ValueError(
                    f"Дублирующийся инструмент '{spec.name}' в домене '{spec.domain.value}' запрещён."
                )
            self._by_id[spec.tool_id] = spec
            self._by_domain_name[domain_key] = spec
            return spec

    def freeze(self) -> None:
        """Замораживает реестр, предотвращая добавление или подмену инструментов во время работы."""
        with self._lock:
            self._frozen = True

    def get(self, tool_id: str) -> ToolSpec:
        """Возвращает спецификацию инструмента по стабильному идентификатору ``tool_id``.

        Аргументы:
            tool_id: Стабильный идентификатор вида ``<domain>.<name>.v1``.

        Возвращает:
            Найденную спецификацию ``ToolSpec``.

        Вызывает:
            ToolNotFoundError: Инструмент с указанным ``tool_id`` не зарегистрирован.
        """
        if not isinstance(tool_id, str) or not tool_id.strip():
            raise ToolNotFoundError("Идентификатор инструмента не задан.")
        with self._lock:
            spec = self._by_id.get(tool_id.strip())
        if spec is None:
            raise ToolNotFoundError("Инструмент не найден в реестре.")
        return spec

    def resolve(self, domain: ToolDomain | str, name: str) -> ToolSpec:
        """Находит инструмент по паре ``(domain, name)``.

        Аргументы:
            domain: Целевой домен инструмента.
            name: Имя операции внутри домена.

        Возвращает:
            Найденную спецификацию ``ToolSpec``.

        Вызывает:
            ToolNotFoundError: Инструмент с таким доменом и именем не зарегистрирован.
        """
        try:
            target_domain = domain if isinstance(domain, ToolDomain) else ToolDomain(str(domain).strip())
        except ValueError:
            raise ToolNotFoundError("Неизвестный финансовый домен инструмента.") from None
        if not isinstance(name, str) or not name.strip():
            raise ToolNotFoundError("Имя инструмента не задано.")
        with self._lock:
            spec = self._by_domain_name.get((target_domain, name.strip()))
        if spec is None:
            raise ToolNotFoundError(
                f"Инструмент не зарегистрирован в домене '{target_domain.value}'."
            )
        return spec

    def list_tools(self, *, domain: ToolDomain | str | None = None) -> tuple[ToolSpec, ...]:
        """Возвращает упорядоченный список всех зарегистрированных инструментов."""
        target_domain = (
            domain if isinstance(domain, ToolDomain) else (ToolDomain(domain) if domain is not None else None)
        )
        with self._lock:
            items = [
                spec
                for spec in self._by_id.values()
                if target_domain is None or spec.domain == target_domain
            ]
        items.sort(key=lambda item: item.tool_id)
        return tuple(items)

    def list_available(
        self,
        connection: TrustedConnection,
        *,
        permissions: AbstractSet[str] | None = None,
        include_mutating: bool = True,
    ) -> tuple[ToolSpec, ...]:
        """Возвращает только доступные для подключения и прав инструменты без сырых методов провайдера.

        Аргументы:
            connection: Доверенное подключение провайдера.
            permissions: Необязательный набор прав вызывающего субъекта (пересекается с подключением).
            include_mutating: Включать ли изменяющие операции (если подключение не ``read_only``).

        Возвращает:
            Кортеж доступных спецификаций ``ToolSpec``.
        """
        if connection.status != ConnectionStatus.ACTIVE:
            return ()

        effective_permissions = (
            frozenset(connection.permissions) & frozenset(permissions)
            if permissions is not None
            else connection.permissions
        )
        cap_source = (
            connection.domain_capabilities if connection.domain_capabilities is not None else connection.capabilities
        )
        available: list[ToolSpec] = []
        for spec in self.list_tools(domain=connection.domain):
            is_mutating = spec.operation_kind in _MUTATING_KINDS or spec.constraints.disallow_read_only_connection
            if is_mutating and (not include_mutating or connection.read_only):
                continue
            if not set(spec.required_permissions).issubset(effective_permissions):
                continue
            if (
                spec.constraints.allowed_environments is not None
                and connection.environment.value not in spec.constraints.allowed_environments
            ):
                continue
            cap_check = check_required_capabilities(
                cap_source,
                spec.required_capabilities,
                domain=connection.domain.value,
                read_only=connection.read_only,
                is_mutating=is_mutating,
            )
            if not cap_check.supported:
                continue
            available.append(spec)
        return tuple(available)

    def to_safe_catalog(
        self,
        connection: TrustedConnection,
        *,
        permissions: AbstractSet[str] | None = None,
        include_mutating: bool = True,
    ) -> tuple[dict[str, Any], ...]:
        """Формирует безопасное представление доступных инструментов без сырых методов провайдера."""
        return tuple(
            {
                "tool_id": spec.tool_id,
                "domain": spec.domain.value,
                "name": spec.name,
                "version": spec.version,
                "description": spec.description,
                "operation_kind": spec.operation_kind.value,
                "has_financial_effect": spec.has_financial_effect,
                "requires_confirmation": spec.requires_confirmation,
            }
            for spec in self.list_available(
                connection,
                permissions=permissions,
                include_mutating=include_mutating,
            )
        )


def _register_bank_tools(registry: ToolRegistry) -> None:
    """Регистрирует все штатные банковские инструменты."""
    read_retry = RetryPolicy(idempotent=True, safe_automatic_retry=True, max_attempts=2)
    read_disclosure = DataDisclosurePolicy(
        sensitive_input_fields=("account_id",),
        depersonalize_output=True,
        mask_fields=("account_number", "card_number", "recipient"),
        untrusted_external_data=True,
    )

    specs = (
        ToolSpec(
            tool_id="bank.get_capabilities.v1",
            domain=ToolDomain.BANK,
            name="get_capabilities",
            version="1.0",
            description="Чтение поддерживаемых возможностей банковского подключения.",
            input_model=GetBankCapabilitiesInput,
            output_model=GetBankCapabilitiesOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("bank:read",),
            required_capabilities=(),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(depersonalize_output=False, untrusted_external_data=False),
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="bank.get_accounts.v1",
            domain=ToolDomain.BANK,
            name="get_accounts",
            version="1.0",
            description="Чтение списка счетов и балансов текущего клиента.",
            input_model=GetBankAccountsInput,
            output_model=GetBankAccountsOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("bank:read",),
            required_capabilities=("supports_accounts",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(
                depersonalize_output=True,
                mask_fields=("account_number",),
                untrusted_external_data=True,
            ),
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="bank.get_tariff.v1",
            domain=ToolDomain.BANK,
            name="get_tariff",
            version="1.0",
            description="Чтение тарифа и лимитов выбранного банковского счёта.",
            input_model=GetBankTariffInput,
            output_model=GetBankTariffOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("bank:read",),
            required_capabilities=("supports_tariff",),
            requires_confirmation=False,
            disclosure_policy=read_disclosure,
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="bank.get_cards.v1",
            domain=ToolDomain.BANK,
            name="get_cards",
            version="1.0",
            description="Чтение маскированного списка карт выбранного счёта.",
            input_model=GetBankCardsInput,
            output_model=GetBankCardsOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("bank:read",),
            required_capabilities=("supports_cards",),
            requires_confirmation=False,
            disclosure_policy=read_disclosure,
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="bank.get_statement.v1",
            domain=ToolDomain.BANK,
            name="get_statement",
            version="1.0",
            description="Чтение выписки транзакций и детерминированных агрегатов по счёту.",
            input_model=GetBankStatementInput,
            output_model=GetBankStatementOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("bank:read",),
            required_capabilities=("supports_transactions",),
            requires_confirmation=False,
            disclosure_policy=read_disclosure,
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="bank.get_autopayments.v1",
            domain=ToolDomain.BANK,
            name="get_autopayments",
            version="1.0",
            description="Чтение активных автоплатежей выбранного счёта.",
            input_model=GetBankAutopaymentsInput,
            output_model=GetBankAutopaymentsOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("bank:read",),
            required_capabilities=("supports_autopayments",),
            requires_confirmation=False,
            disclosure_policy=read_disclosure,
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="bank.transfer.v1",
            domain=ToolDomain.BANK,
            name="transfer",
            version="1.0",
            description="Перевод средств со счёта с идемпотентностью и проверкой подписанной квитанции.",
            input_model=BankTransferInput,
            output_model=BankTransferOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("bank:write",),
            required_capabilities=("supports_transfers",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("from_account_id", "to_account_id", "destination"),
                depersonalize_output=True,
                mask_fields=("destination",),
                redact_in_audit=("destination", "signed_receipt"),
                untrusted_external_data=True,
                requires_explicit_privacy_consent=True,
            ),
            retry_policy=RetryPolicy(
                idempotent=True,
                requires_idempotency_key=True,
                safe_automatic_retry=False,
                supports_reconcile=True,
                max_attempts=3,
            ),
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "from_account_id",
                "to_account_id",
                "transfer_type",
                "destination",
                "amount",
                "currency",
                "idempotency_key",
            ),
        ),
        ToolSpec(
            tool_id="bank.create_autopayment.v1",
            domain=ToolDomain.BANK,
            name="create_autopayment",
            version="1.0",
            description="Создание регулярного автоплатежа с ключом идемпотентности.",
            input_model=CreateAutopaymentInput,
            output_model=CreateAutopaymentOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("bank:write",),
            required_capabilities=("supports_autopayments",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("account_id", "recipient"),
                depersonalize_output=True,
                mask_fields=("recipient",),
                redact_in_audit=("recipient",),
                untrusted_external_data=True,
                requires_explicit_privacy_consent=True,
            ),
            retry_policy=RetryPolicy(
                idempotent=True,
                requires_idempotency_key=True,
                safe_automatic_retry=False,
                supports_reconcile=True,
                max_attempts=3,
            ),
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "account_id",
                "amount",
                "currency",
                "recipient",
                "schedule",
                "next_payment_date",
                "idempotency_key",
                "timezone",
                "limit_amount",
                "stop_rule",
                "end_date",
            ),
        ),
        ToolSpec(
            tool_id="bank.issue_card.v1",
            domain=ToolDomain.BANK,
            name="issue_card",
            version="1.0",
            description="Выпуск новой карты к существующему счёту без идемпотентного повтора.",
            input_model=IssueCardInput,
            output_model=BankCardResultOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("bank:write",),
            required_capabilities=("supports_card_issue",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("account_id",),
                depersonalize_output=True,
                mask_fields=("card_number",),
                untrusted_external_data=True,
            ),
            retry_policy=RetryPolicy(idempotent=False, supports_reconcile=False, safe_automatic_retry=False),
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=("client_id", "account_id"),
        ),
        ToolSpec(
            tool_id="bank.freeze_card.v1",
            domain=ToolDomain.BANK,
            name="freeze_card",
            version="1.0",
            description="Временная заморозка банковской карты со сверкой статуса.",
            input_model=CardActionInput,
            output_model=CardActionOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("bank:write",),
            required_capabilities=("supports_card_freeze",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("card_id", "account_id"),
                depersonalize_output=True,
                untrusted_external_data=True,
            ),
            retry_policy=RetryPolicy(idempotent=False, supports_reconcile=True, safe_automatic_retry=False),
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=("client_id", "card_id"),
        ),
        ToolSpec(
            tool_id="bank.block_card.v1",
            domain=ToolDomain.BANK,
            name="block_card",
            version="1.0",
            description="Постоянная блокировка банковской карты со сверкой статуса.",
            input_model=CardActionInput,
            output_model=CardActionOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("bank:write",),
            required_capabilities=("supports_card_block",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("card_id", "account_id"),
                depersonalize_output=True,
                untrusted_external_data=True,
            ),
            retry_policy=RetryPolicy(idempotent=False, supports_reconcile=True, safe_automatic_retry=False),
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=("client_id", "card_id"),
        ),
        ToolSpec(
            tool_id="bank.reissue_card.v1",
            domain=ToolDomain.BANK,
            name="reissue_card",
            version="1.0",
            description="Перевыпуск карты с блокировкой прежней без автоматического повтора.",
            input_model=ReissueCardInput,
            output_model=BankCardResultOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("bank:write",),
            required_capabilities=("supports_card_reissue",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("card_id", "account_id"),
                depersonalize_output=True,
                mask_fields=("card_number",),
                untrusted_external_data=True,
            ),
            retry_policy=RetryPolicy(idempotent=False, supports_reconcile=False, safe_automatic_retry=False),
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=("client_id", "card_id", "account_id"),
        ),
        ToolSpec(
            tool_id="bank.close_account.v1",
            domain=ToolDomain.BANK,
            name="close_account",
            version="1.0",
            description="Закрытие банковского счёта с нулевым балансом и подписанной квитанцией.",
            input_model=CloseAccountInput,
            output_model=CloseAccountOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("bank:write",),
            required_capabilities=("supports_account_close",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("account_id",),
                depersonalize_output=True,
                redact_in_audit=("signed_receipt",),
                untrusted_external_data=True,
            ),
            retry_policy=RetryPolicy(
                idempotent=False,
                supports_reconcile=True,
                safe_automatic_retry=False,
                max_attempts=2,
            ),
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=("client_id", "account_id", "idempotency_key"),
        ),
    )
    for spec in specs:
        registry.register(spec)


def _register_invest_tools(registry: ToolRegistry) -> None:
    """Регистрирует все штатные инвестиционные и торговые инструменты."""
    read_retry = RetryPolicy(idempotent=True, safe_automatic_retry=True, max_attempts=2)
    remote_write_retry = RetryPolicy(
        idempotent=True,
        requires_idempotency_key=True,
        safe_automatic_retry=False,
        supports_reconcile=True,
        read_only_reconcile_only=True,
        max_attempts=2,
    )
    specs = (
        ToolSpec(
            tool_id="invest.capabilities.v1",
            domain=ToolDomain.INVEST,
            name="capabilities",
            version="1.0",
            description="Чтение доступных возможностей инвестиционного и торгового подключений.",
            input_model=GetInvestCapabilitiesInput,
            output_model=GetInvestCapabilitiesOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("invest:read",),
            required_capabilities=(),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(depersonalize_output=False, untrusted_external_data=False),
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="invest.portfolio.v1",
            domain=ToolDomain.INVEST,
            name="portfolio",
            version="1.0",
            description="Чтение вкладов, накопительных счетов, брокерских счетов и позиций клиента.",
            input_model=GetInvestPortfolioInput,
            output_model=GetInvestPortfolioOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("invest:read",),
            required_capabilities=("supports_portfolio",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(mask_fields=("account_number",), untrusted_external_data=True),
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="invest.product_terms.v1",
            domain=ToolDomain.INVEST,
            name="product_terms",
            version="1.0",
            description="Чтение актуальных ставок и сроков вкладов и накопительных счетов.",
            input_model=GetProductTermsInput,
            output_model=GetProductTermsOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("invest:read",),
            required_capabilities=("supports_product_terms",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(depersonalize_output=False, untrusted_external_data=True),
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="invest.funding_accounts.v1",
            domain=ToolDomain.INVEST,
            name="funding_accounts",
            version="1.0",
            description="Чтение доступных банковских счетов для инвестиционных операций.",
            input_model=GetInvestFundingAccountsInput,
            output_model=GetFundingAccountsOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("invest:read",),
            required_capabilities=("supports_funding_accounts",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(mask_fields=("account_number",), untrusted_external_data=True),
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="invest.strategies.v1",
            domain=ToolDomain.INVEST,
            name="strategies",
            version="1.0",
            description="Чтение каталога готовых инвестиционных стратегий провайдера.",
            input_model=GetInvestStrategiesInput,
            output_model=GetInvestStrategiesOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("invest:read",),
            required_capabilities=("supports_strategies",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(depersonalize_output=True, untrusted_external_data=True),
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="invest.open_deposit.v1",
            domain=ToolDomain.INVEST,
            name="open_deposit",
            version="1.0",
            description="Открытие срочного вклада со списанием с подтверждённого банковского счёта.",
            input_model=OpenDepositInput,
            output_model=OpenDepositOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("invest:write",),
            required_capabilities=("supports_open_deposit",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("from_bank_account_id",),
                mask_fields=("account_number",),
                untrusted_external_data=True,
            ),
            retry_policy=remote_write_retry,
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "operation_id",
                "from_bank_account_id",
                "initial_amount",
                "currency",
                "term_months",
                "expected_rate",
            ),
        ),
        ToolSpec(
            tool_id="invest.close_deposit.v1",
            domain=ToolDomain.INVEST,
            name="close_deposit",
            version="1.0",
            description="Закрытие вклада с зачислением средств на подтверждённый банковский счёт.",
            input_model=CloseDepositInput,
            output_model=CloseDepositOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("invest:write",),
            required_capabilities=("supports_close_deposit",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("product_id", "to_bank_account_id"),
                untrusted_external_data=True,
            ),
            retry_policy=remote_write_retry,
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "operation_id",
                "product_id",
                "to_bank_account_id",
                "expected_returned_amount",
                "currency",
            ),
        ),
        ToolSpec(
            tool_id="invest.open_savings.v1",
            domain=ToolDomain.INVEST,
            name="open_savings",
            version="1.0",
            description="Открытие накопительного счёта с фиксируемой базовой ставкой.",
            input_model=OpenSavingsInput,
            output_model=OpenSavingsOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("invest:write",),
            required_capabilities=("supports_open_savings",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("from_bank_account_id",),
                mask_fields=("account_number",),
                untrusted_external_data=True,
            ),
            retry_policy=remote_write_retry,
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "operation_id",
                "from_bank_account_id",
                "initial_amount",
                "currency",
                "expected_rate",
            ),
        ),
        ToolSpec(
            tool_id="invest.close_savings.v1",
            domain=ToolDomain.INVEST,
            name="close_savings",
            version="1.0",
            description="Закрытие накопительного счёта с возвратом средств на банковский счёт.",
            input_model=CloseSavingsInput,
            output_model=CloseSavingsOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("invest:write",),
            required_capabilities=("supports_close_savings",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("product_id", "to_bank_account_id"),
                untrusted_external_data=True,
            ),
            retry_policy=remote_write_retry,
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "operation_id",
                "product_id",
                "to_bank_account_id",
                "expected_returned_amount",
                "currency",
            ),
        ),
        ToolSpec(
            tool_id="invest.open_broker_account.v1",
            domain=ToolDomain.INVEST,
            name="open_broker_account",
            version="1.0",
            description="Открытие брокерского счёта и первичное пополнение.",
            input_model=OpenBrokerAccountInput,
            output_model=OpenBrokerAccountOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("invest:write",),
            required_capabilities=("supports_open_broker_account",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("from_bank_account_id",),
                mask_fields=("account_number",),
                untrusted_external_data=True,
            ),
            retry_policy=remote_write_retry,
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "operation_id",
                "from_bank_account_id",
                "initial_amount",
                "currency",
            ),
        ),
        ToolSpec(
            tool_id="invest.close_broker_account.v1",
            domain=ToolDomain.INVEST,
            name="close_broker_account",
            version="1.0",
            description="Закрытие брокерского счёта при поддержке данной возможности провайдером.",
            input_model=CloseBrokerAccountInput,
            output_model=CloseBrokerAccountOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("invest:write",),
            required_capabilities=("supports_close_broker_account",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("broker_account_id", "to_bank_account_id"),
                untrusted_external_data=True,
            ),
            retry_policy=remote_write_retry,
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "operation_id",
                "broker_account_id",
                "to_bank_account_id",
                "expected_returned_amount",
                "currency",
            ),
        ),
        ToolSpec(
            tool_id="invest.subscribe_catalog_strategy.v1",
            domain=ToolDomain.INVEST,
            name="subscribe_catalog_strategy",
            version="1.0",
            description="Подписка брокерского счёта на стратегию из каталога провайдера.",
            input_model=SubscribeCatalogStrategyInput,
            output_model=SubscribeCatalogStrategyOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=False,
            required_permissions=("invest:write",),
            required_capabilities=("supports_catalog_subscription",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("broker_account_id",),
                untrusted_external_data=True,
            ),
            retry_policy=remote_write_retry,
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "operation_id",
                "broker_account_id",
                "strategy_id",
                "previous_strategy_id",
                "expected_strategy_terms",
            ),
        ),
        ToolSpec(
            tool_id="invest.unsubscribe_catalog_strategy.v1",
            domain=ToolDomain.INVEST,
            name="unsubscribe_catalog_strategy",
            version="1.0",
            description="Отписка брокерского счёта от текущей каталожной стратегии.",
            input_model=UnsubscribeCatalogStrategyInput,
            output_model=UnsubscribeCatalogStrategyOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=False,
            required_permissions=("invest:write",),
            required_capabilities=("supports_catalog_subscription",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("broker_account_id",),
                untrusted_external_data=True,
            ),
            retry_policy=remote_write_retry,
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "operation_id",
                "broker_account_id",
                "previous_strategy_id",
            ),
        ),
        ToolSpec(
            tool_id="invest.design_strategy.v1",
            domain=ToolDomain.INVEST,
            name="design_strategy",
            version="1.0",
            description="Создание и активация подтверждённой версии инвестиционной стратегии.",
            input_model=DesignStrategyInput,
            output_model=DesignStrategyOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=False,
            required_permissions=("invest:write",),
            required_capabilities=("supports_design_strategy",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("broker_account_id",),
                untrusted_external_data=False,
            ),
            retry_policy=RetryPolicy(idempotent=False, safe_automatic_retry=False),
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "broker_account_id",
                "goal",
                "horizon_months",
                "liquidity",
                "instruments",
                "budget",
                "currency",
                "risk",
            ),
        ),
        ToolSpec(
            tool_id="invest.pause_strategy.v1",
            domain=ToolDomain.INVEST,
            name="pause_strategy",
            version="1.0",
            description="Немедленная приостановка пользовательской инвестиционной стратегии.",
            input_model=PauseStrategyInput,
            output_model=PauseStrategyOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=False,
            required_permissions=("invest:write",),
            required_capabilities=("supports_pause_strategy",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(depersonalize_output=True, untrusted_external_data=False),
            retry_policy=RetryPolicy(idempotent=True, safe_automatic_retry=False),
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
        ),
        ToolSpec(
            tool_id="invest.quote.v1",
            domain=ToolDomain.INVEST,
            name="quote",
            version="1.0",
            description="Чтение текущей цены, лота и окна актуальности котировки инструмента.",
            input_model=GetQuoteInput,
            output_model=GetQuoteOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("invest:read",),
            required_capabilities=("supports_quote",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(depersonalize_output=False, untrusted_external_data=True),
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="invest.create_order.v1",
            domain=ToolDomain.INVEST,
            name="create_order",
            version="1.0",
            description="Выставление подтверждённой торговой заявки по активной стратегии и котировке.",
            input_model=CreateOrderInput,
            output_model=OrderOutcomeOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("invest:write",),
            required_capabilities=("supports_create_order",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("broker_account_id",),
                untrusted_external_data=True,
            ),
            retry_policy=RetryPolicy(
                idempotent=True,
                requires_idempotency_key=True,
                safe_automatic_retry=False,
                supports_reconcile=True,
            ),
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True, requires_fresh_quote=True),
            confirmation_binding_fields=(
                "client_id",
                "operation_id",
                "strategy_id",
                "version",
                "broker_account_id",
                "instrument",
                "quantity",
                "side",
                "order_type",
                "limit_price",
                "cost",
                "currency",
                "quoted_at",
                "quote_expires_at",
            ),
        ),
        ToolSpec(
            tool_id="invest.cancel_order.v1",
            domain=ToolDomain.INVEST,
            name="cancel_order",
            version="1.0",
            description="Отмена активного остатка подтверждённого торгового поручения.",
            input_model=CancelOrderInput,
            output_model=OrderOutcomeOutput,
            operation_kind=OperationKind.CANCEL,
            has_financial_effect=True,
            required_permissions=("invest:write",),
            required_capabilities=("supports_cancel_order",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("order_id",),
                untrusted_external_data=True,
            ),
            retry_policy=RetryPolicy(
                idempotent=True,
                requires_idempotency_key=True,
                safe_automatic_retry=False,
                supports_reconcile=True,
            ),
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "operation_id",
                "order_id",
                "expected_status",
                "filled_quantity",
            ),
        ),
        ToolSpec(
            tool_id="invest.reconcile_order.v1",
            domain=ToolDomain.INVEST,
            name="reconcile_order",
            version="1.0",
            description="Сверка подтверждённого состояния торгового поручения по исходному подключению.",
            input_model=ReconcileOrderInput,
            output_model=ReconcileOrderOutput,
            operation_kind=OperationKind.RECONCILE,
            has_financial_effect=False,
            required_permissions=("invest:read",),
            required_capabilities=("supports_reconcile_order",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("order_id",),
                untrusted_external_data=True,
            ),
            retry_policy=RetryPolicy(
                idempotent=True,
                safe_automatic_retry=True,
                supports_reconcile=True,
                read_only_reconcile_only=True,
                max_attempts=2,
            ),
        ),
        ToolSpec(
            tool_id="invest.reconcile_operation.v1",
            domain=ToolDomain.INVEST,
            name="reconcile_operation",
            version="1.0",
            description="Сверка квитанции инвестиционной операции с поддержкой режима только чтения.",
            input_model=ReconcileInvestOperationInput,
            output_model=ReconcileInvestOperationOutput,
            operation_kind=OperationKind.RECONCILE,
            has_financial_effect=False,
            required_permissions=("invest:read",),
            required_capabilities=("supports_reconcile_operation",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=(
                    "product_id",
                    "broker_account_id",
                    "from_bank_account_id",
                    "to_bank_account_id",
                ),
                untrusted_external_data=True,
            ),
            retry_policy=RetryPolicy(
                idempotent=True,
                safe_automatic_retry=False,
                supports_reconcile=True,
                read_only_reconcile_only=True,
                max_attempts=2,
            ),
        ),
    )
    for spec in specs:
        registry.register(spec)


def _register_digital_tools(registry: ToolRegistry) -> None:
    """Регистрирует все штатные инструменты цифрового рубля и смарт-контрактов."""
    read_retry = RetryPolicy(idempotent=True, safe_automatic_retry=True, max_attempts=2)
    write_retry = RetryPolicy(
        idempotent=True,
        requires_idempotency_key=True,
        safe_automatic_retry=False,
        supports_reconcile=True,
        read_only_reconcile_only=True,
        max_attempts=2,
    )
    specs = (
        ToolSpec(
            tool_id="digital.capabilities.v1",
            domain=ToolDomain.DIGITAL,
            name="capabilities",
            version="1.0",
            description="Чтение возможностей подключённого провайдера цифрового рубля.",
            input_model=GetDigitalCapabilitiesInput,
            output_model=GetDigitalCapabilitiesOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("digital:read",),
            required_capabilities=(),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(depersonalize_output=False, untrusted_external_data=False),
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="digital.get_wallet.v1",
            domain=ToolDomain.DIGITAL,
            name="get_wallet",
            version="1.0",
            description="Чтение баланса и статуса кошелька цифрового рубля клиента.",
            input_model=GetDigitalWalletInput,
            output_model=GetDigitalWalletOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("digital:read",),
            required_capabilities=("supports_wallet",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(mask_fields=("wallet_number",), untrusted_external_data=True),
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="digital.get_transactions.v1",
            domain=ToolDomain.DIGITAL,
            name="get_transactions",
            version="1.0",
            description="Чтение истории транзакций цифрового кошелька.",
            input_model=GetDigitalTransactionsInput,
            output_model=GetDigitalTransactionsOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("digital:read",),
            required_capabilities=("supports_wallet",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("wallet_id",),
                untrusted_external_data=True,
            ),
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="digital.get_funding_accounts.v1",
            domain=ToolDomain.DIGITAL,
            name="get_funding_accounts",
            version="1.0",
            description="Чтение рублёвых банковских счетов для пополнения и вывода цифровых рублей.",
            input_model=GetDigitalFundingAccountsInput,
            output_model=GetFundingAccountsOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("digital:read",),
            required_capabilities=("supports_wallet",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(mask_fields=("account_number",), untrusted_external_data=True),
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="digital.lookup_wallet.v1",
            domain=ToolDomain.DIGITAL,
            name="lookup_wallet",
            version="1.0",
            description="Поиск публичных реквизитов цифрового кошелька получателя.",
            input_model=LookupWalletInput,
            output_model=LookupWalletOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("digital:read",),
            required_capabilities=("supports_wallet",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("receiver_identifier",),
                mask_fields=("wallet_number",),
                redact_in_audit=("receiver_identifier",),
                untrusted_external_data=True,
                requires_explicit_privacy_consent=True,
            ),
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="digital.get_smart_contracts.v1",
            domain=ToolDomain.DIGITAL,
            name="get_smart_contracts",
            version="1.0",
            description="Чтение списка смарт-контрактов цифрового кошелька.",
            input_model=GetSmartContractsInput,
            output_model=GetSmartContractsOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("digital:read",),
            required_capabilities=("supports_smart_contracts",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("wallet_id",),
                untrusted_external_data=True,
            ),
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="digital.contract_status.v1",
            domain=ToolDomain.DIGITAL,
            name="contract_status",
            version="1.0",
            description="Чтение карточки смарт-контракта и подтверждённых событий оракулов.",
            input_model=ContractStatusInput,
            output_model=ContractStatusOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("digital:read",),
            required_capabilities=("supports_smart_contracts",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("contract_id",),
                untrusted_external_data=True,
            ),
            retry_policy=read_retry,
        ),
        ToolSpec(
            tool_id="digital.reconcile_contract.v1",
            domain=ToolDomain.DIGITAL,
            name="reconcile_contract",
            version="1.0",
            description="Сверка состояния смарт-контракта и подписанной квитанции итогового расчёта.",
            input_model=ReconcileContractInput,
            output_model=ReconcileContractOutput,
            operation_kind=OperationKind.RECONCILE,
            has_financial_effect=False,
            required_permissions=("digital:read",),
            required_capabilities=("supports_smart_contracts",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("contract_id", "creator_wallet_id", "receiver_wallet_id"),
                untrusted_external_data=True,
            ),
            retry_policy=RetryPolicy(
                idempotent=True,
                safe_automatic_retry=True,
                supports_reconcile=True,
                read_only_reconcile_only=True,
                max_attempts=2,
            ),
        ),
        ToolSpec(
            tool_id="digital.fund.v1",
            domain=ToolDomain.DIGITAL,
            name="fund",
            version="1.0",
            description="Пополнение кошелька цифрового рубля с подтверждённого банковского счёта.",
            input_model=DigitalFundWithdrawInput,
            output_model=DigitalFundWithdrawOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("digital:write",),
            required_capabilities=("supports_fund",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("wallet_id", "bank_account_id"),
                untrusted_external_data=True,
            ),
            retry_policy=write_retry,
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "operation_id",
                "wallet_id",
                "bank_account_id",
                "amount",
                "currency",
            ),
        ),
        ToolSpec(
            tool_id="digital.withdraw.v1",
            domain=ToolDomain.DIGITAL,
            name="withdraw",
            version="1.0",
            description="Вывод цифровых рублей с кошелька на подтверждённый банковский счёт.",
            input_model=DigitalFundWithdrawInput,
            output_model=DigitalFundWithdrawOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("digital:write",),
            required_capabilities=("supports_withdraw",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("wallet_id", "bank_account_id"),
                untrusted_external_data=True,
            ),
            retry_policy=write_retry,
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "operation_id",
                "wallet_id",
                "bank_account_id",
                "amount",
                "currency",
            ),
        ),
        ToolSpec(
            tool_id="digital.transfer.v1",
            domain=ToolDomain.DIGITAL,
            name="transfer",
            version="1.0",
            description="Перевод цифровых рублей на другой цифровой кошелёк с подписанной квитанцией.",
            input_model=DigitalTransferInput,
            output_model=DigitalTransferOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("digital:write",),
            required_capabilities=("supports_transfer",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("wallet_id", "to_wallet_id"),
                untrusted_external_data=True,
                requires_explicit_privacy_consent=True,
            ),
            retry_policy=write_retry,
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "operation_id",
                "wallet_id",
                "to_wallet_id",
                "amount",
                "currency",
            ),
        ),
        ToolSpec(
            tool_id="digital.create_smart_contract.v1",
            domain=ToolDomain.DIGITAL,
            name="create_smart_contract",
            version="1.0",
            description="Активация подтверждённого декларативного смарт-контракта с резервированием средств.",
            input_model=CreateSmartContractInput,
            output_model=CreateSmartContractOutput,
            operation_kind=OperationKind.WRITE,
            has_financial_effect=True,
            required_permissions=("digital:write",),
            required_capabilities=("supports_smart_contracts",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("wallet_id", "receiver_wallet_id"),
                untrusted_external_data=True,
            ),
            retry_policy=write_retry,
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True, requires_contract_hash=True),
            confirmation_binding_fields=(
                "client_id",
                "operation_id",
                "wallet_id",
                "receiver_wallet_id",
                "amount",
                "currency",
                "condition_type",
                "contract_hash",
                "template_id",
                "template_version",
                "timezone",
                "scheduled_at",
                "expires_at",
                "allow_cancel",
                "required_events",
                "allowed_events",
                "trusted_oracles",
                "event_oracles",
                "on_execute",
                "on_expire",
            ),
        ),
        ToolSpec(
            tool_id="digital.cancel_smart_contract.v1",
            domain=ToolDomain.DIGITAL,
            name="cancel_smart_contract",
            version="1.0",
            description="Отмена активного смарт-контракта с подтверждённым возвратом резерва.",
            input_model=CancelSmartContractInput,
            output_model=CancelSmartContractOutput,
            operation_kind=OperationKind.CANCEL,
            has_financial_effect=True,
            required_permissions=("digital:write",),
            required_capabilities=("supports_cancel_contract",),
            requires_confirmation=True,
            disclosure_policy=DataDisclosurePolicy(
                sensitive_input_fields=("contract_id", "wallet_id", "receiver_wallet_id"),
                untrusted_external_data=True,
            ),
            retry_policy=write_retry,
            constraints=ToolExecutionConstraints(disallow_read_only_connection=True),
            confirmation_binding_fields=(
                "client_id",
                "operation_id",
                "contract_id",
                "wallet_id",
                "receiver_wallet_id",
                "amount",
                "contract_hash",
            ),
        ),
    )
    for spec in specs:
        registry.register(spec)


def _register_analytics_tools(registry: ToolRegistry) -> None:
    """Регистрирует все штатные read-only инструменты аналитики."""
    read_retry = RetryPolicy(idempotent=True, safe_automatic_retry=True, max_attempts=2)
    analytics_constraints = ToolExecutionConstraints(disambiguate_by_capabilities=True)
    specs = (
        ToolSpec(
            tool_id="analytics.bank_snapshot.v1",
            domain=ToolDomain.ANALYTICS,
            name="bank_snapshot",
            version="1.0",
            description="Read-only получение банковских счетов и истории операций для аналитики.",
            input_model=AnalyticsSnapshotInput,
            output_model=AnalyticsBankSnapshotOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("analytics:read", "bank:read"),
            required_capabilities=("supports_bank_snapshot",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(mask_fields=("account_number",), untrusted_external_data=True),
            retry_policy=read_retry,
            constraints=analytics_constraints,
        ),
        ToolSpec(
            tool_id="analytics.invest_snapshot.v1",
            domain=ToolDomain.ANALYTICS,
            name="invest_snapshot",
            version="1.0",
            description="Read-only получение инвестиционного портфеля, позиций и локальных стратегий.",
            input_model=AnalyticsSnapshotInput,
            output_model=AnalyticsInvestSnapshotOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("analytics:read", "invest:read"),
            required_capabilities=("supports_invest_snapshot",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(mask_fields=("account_number",), untrusted_external_data=True),
            retry_policy=read_retry,
            constraints=analytics_constraints,
        ),
        ToolSpec(
            tool_id="analytics.digital_snapshot.v1",
            domain=ToolDomain.ANALYTICS,
            name="digital_snapshot",
            version="1.0",
            description="Read-only получение кошелька цифрового рубля, движений и расчётов контрактов.",
            input_model=AnalyticsSnapshotInput,
            output_model=AnalyticsDigitalSnapshotOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("analytics:read", "digital:read"),
            required_capabilities=("supports_digital_snapshot",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(mask_fields=("wallet_number",), untrusted_external_data=True),
            retry_policy=read_retry,
            constraints=analytics_constraints,
        ),
        ToolSpec(
            tool_id="analytics.stored_snapshots.v1",
            domain=ToolDomain.ANALYTICS,
            name="stored_snapshots",
            version="1.0",
            description="Read-only чтение ранее сохранённых зашифрованных снимков аналитики владельца.",
            input_model=StoredSnapshotsInput,
            output_model=StoredSnapshotsOutput,
            operation_kind=OperationKind.READ,
            has_financial_effect=False,
            required_permissions=("analytics:read",),
            required_capabilities=("supports_stored_snapshots",),
            requires_confirmation=False,
            disclosure_policy=DataDisclosurePolicy(depersonalize_output=False, untrusted_external_data=False),
            retry_policy=read_retry,
            constraints=analytics_constraints,
        ),
    )
    for spec in specs:
        registry.register(spec)


def build_default_tool_registry(*, freeze: bool = True) -> ToolRegistry:
    """Создаёт стандартный реестр всех финансовых инструментов платформы.

    Аргументы:
        freeze: Заморозить ли реестр сразу после регистрации всех инструментов.

    Возвращает:
        Заполненный экземпляр ``ToolRegistry``.
    """
    registry = ToolRegistry()
    _register_bank_tools(registry)
    _register_invest_tools(registry)
    _register_digital_tools(registry)
    _register_analytics_tools(registry)
    if freeze:
        registry.freeze()
    return registry


__all__ = [
    "ToolRegistry",
    "build_default_tool_registry",
]
