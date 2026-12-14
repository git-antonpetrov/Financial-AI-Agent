"""Определяет переносимые структуры возможностей провайдеров и их проверку."""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, fields, is_dataclass
from typing import Protocol, runtime_checkable

_DIGITAL_COMPAT_DEFAULT_TRUE_FLAGS: tuple[str, ...] = (
    "supports_contract_authoring",
    "supports_dsl_sandbox",
    "supports_template_catalog",
    "supports_local_contract_hash",
)

_BANK_CAPABILITY_FLAGS: tuple[str, ...] = (
    "supports_accounts",
    "supports_tariff",
    "supports_cards",
    "supports_transactions",
    "supports_autopayments",
    "supports_transfers",
    "supports_card_issue",
    "supports_card_freeze",
    "supports_card_block",
    "supports_card_reissue",
    "supports_account_close",
    "supports_idempotent_transfers",
    "supports_idempotent_autopayments",
    "supports_signed_transfer_receipt",
    "supports_signed_close_receipt",
    "supports_reconcile_transfers",
    "supports_reconcile_autopayments",
    "supports_reconcile_account_close",
    "supports_autopayment_timezone",
    "supports_autopayment_limit_amount",
    "supports_autopayment_stop_rule",
    "supports_autopayment_end_date",
)

_DIGITAL_BASE_CAPABILITY_FLAGS: tuple[str, ...] = (
    "supports_wallet",
    "supports_fund",
    "supports_withdraw",
    "supports_transfer",
    "supports_smart_contracts",
    "supports_cancel_contract",
    "supports_schedule",
    "supports_events",
)

_DIGITAL_ALL_CAPABILITY_FLAGS: tuple[str, ...] = (
    *_DIGITAL_BASE_CAPABILITY_FLAGS,
    *_DIGITAL_COMPAT_DEFAULT_TRUE_FLAGS,
)

_INVEST_CAPABILITY_FLAGS: tuple[str, ...] = (
    "supports_portfolio",
    "supports_product_terms",
    "supports_funding_accounts",
    "supports_strategies",
    "supports_catalog_subscription",
    "supports_design_strategy",
    "supports_pause_strategy",
    "supports_open_deposit",
    "supports_close_deposit",
    "supports_open_savings",
    "supports_close_savings",
    "supports_open_broker_account",
    "supports_close_broker_account",
    "supports_quote",
    "supports_create_order",
    "supports_cancel_order",
    "supports_reconcile_order",
    "supports_reconcile_operation",
    "supports_read_receipt",
    "supports_idempotent_operations",
    "supports_signed_receipts",
    "supports_market_orders",
    "supports_sell_orders",
)

_ANALYTICS_CAPABILITY_FLAGS: tuple[str, ...] = (
    "supports_bank_snapshot",
    "supports_invest_snapshot",
    "supports_digital_snapshot",
    "supports_stored_snapshots",
    "supports_history",
    "supports_settlement_verification",
)


@runtime_checkable
class ProviderCapabilities(Protocol):
    """Определяет переносимый протокол карты поддерживаемых возможностей провайдера."""

    read_only: bool


@dataclass(frozen=True, slots=True)
class InvestAdapterCapabilities:
    """Описывает поддерживаемые возможности инвестиционного и торгового провайдеров."""

    supports_portfolio: bool = True
    supports_product_terms: bool = True
    supports_funding_accounts: bool = True
    supports_strategies: bool = True
    supports_catalog_subscription: bool = True
    supports_design_strategy: bool = True
    supports_pause_strategy: bool = True
    supports_open_deposit: bool = True
    supports_close_deposit: bool = True
    supports_open_savings: bool = True
    supports_close_savings: bool = True
    supports_open_broker_account: bool = True
    supports_close_broker_account: bool = False
    supports_quote: bool = True
    supports_create_order: bool = True
    supports_cancel_order: bool = True
    supports_reconcile_order: bool = True
    supports_reconcile_operation: bool = True
    supports_read_receipt: bool = True
    supports_idempotent_operations: bool = True
    supports_signed_receipts: bool = True
    supports_market_orders: bool = False
    supports_sell_orders: bool = False
    supported_instruments: tuple[str, ...] = ()
    read_only: bool = False


@dataclass(frozen=True, slots=True)
class AnalyticsSourceCapabilities:
    """Описывает поддерживаемые возможности read-only источников аналитики."""

    supports_bank_snapshot: bool = False
    supports_invest_snapshot: bool = False
    supports_digital_snapshot: bool = False
    supports_stored_snapshots: bool = False
    supports_history: bool = True
    supports_settlement_verification: bool = True
    read_only: bool = True

    def __post_init__(self) -> None:
        """Гарантирует режим строгого чтения для всех аналитических источников."""
        if not self.read_only:
            raise ValueError("Источники аналитики должны работать строго в режиме только для чтения.")


@dataclass(frozen=True, slots=True)
class CapabilityCheckResult:
    """Фиксирует итог проверки обязательных возможностей подключения и провайдера."""

    supported: bool
    missing_capabilities: tuple[str, ...] = ()
    read_only_blocked: bool = False
    reason: str | None = None


def _read_bool_attribute(source: object, name: str, *, default: bool) -> bool:
    """Безопасно читает булево свойство или ключ словаря без прямой привязки к домену."""
    if source is None:
        return False
    if isinstance(source, Mapping):
        if name not in source:
            return default
        return bool(source[name])
    if isinstance(source, (set, frozenset, list, tuple)):
        return name in source
    if hasattr(source, name):
        return bool(getattr(source, name))
    return default


def _is_digital_capabilities(capabilities: object) -> bool:
    """Определяет по набору полей, относится ли объект возможностей к цифровому рублю."""
    if capabilities is None:
        return False
    if isinstance(capabilities, Mapping):
        return "supports_wallet" in capabilities or "supports_smart_contracts" in capabilities
    if isinstance(capabilities, (set, frozenset, list, tuple)):
        return "supports_wallet" in capabilities or "supports_smart_contracts" in capabilities
    return hasattr(capabilities, "supports_wallet") or hasattr(capabilities, "supports_smart_contracts")


def is_read_only_capabilities(capabilities: object) -> bool:
    """Возвращает признак режима только для чтения с безопасной совместимостью по умолчанию.

    Аргументы:
        capabilities: Объект возможностей, словарь или коллекция имён возможностей.

    Возвращает:
        ``True``, если карта возможностей явно включает режим ``read_only``.
    """
    return _read_bool_attribute(capabilities, "read_only", default=False)


def extract_bank_capability_names(capabilities: object) -> tuple[str, ...]:
    """Извлекает отсортированные имена активных банковских возможностей из адаптера.

    Аргументы:
        capabilities: Экземпляр ``BankAdapterCapabilities``, словарь или коллекция флагов.

    Возвращает:
        Кортеж включённых имён возможностей домена ``bank``.
    """
    if capabilities is None:
        return ()
    if isinstance(capabilities, (set, frozenset, list, tuple)):
        return tuple(sorted({str(item) for item in capabilities if str(item).startswith("supports_")}))
    enabled: list[str] = []
    for flag in _BANK_CAPABILITY_FLAGS:
        if _read_bool_attribute(capabilities, flag, default=False):
            enabled.append(flag)
    return tuple(sorted(enabled))


def extract_digital_capability_names(capabilities: object) -> tuple[str, ...]:
    """Извлекает имена возможностей цифрового рубля с совместимыми расширенными флагами.

    Аргументы:
        capabilities: Экземпляр ``DigitalAdapterCapabilities``, словарь или коллекция флагов.

    Возвращает:
        Кортеж включённых имён возможностей домена ``digital``.
    """
    if capabilities is None:
        return ()
    if isinstance(capabilities, (set, frozenset, list, tuple)):
        names = {str(item) for item in capabilities if str(item).startswith("supports_")}
        return tuple(sorted(names))
    enabled: list[str] = []
    for flag in _DIGITAL_BASE_CAPABILITY_FLAGS:
        if _read_bool_attribute(capabilities, flag, default=False):
            enabled.append(flag)
    # Расширенные флаги домена по умолчанию True только для совместимости со старой моделью без этих полей.
    for flag in _DIGITAL_COMPAT_DEFAULT_TRUE_FLAGS:
        if _read_bool_attribute(capabilities, flag, default=True):
            enabled.append(flag)
    return tuple(sorted(enabled))


def extract_invest_capability_names(capabilities: object) -> tuple[str, ...]:
    """Извлекает отсортированные имена активных инвестиционных возможностей.

    Аргументы:
        capabilities: Экземпляр ``InvestAdapterCapabilities``, словарь или коллекция флагов.

    Возвращает:
        Кортеж включённых имён возможностей домена ``invest``.
    """
    if capabilities is None:
        return ()
    if isinstance(capabilities, (set, frozenset, list, tuple)):
        return tuple(sorted({str(item) for item in capabilities if str(item).startswith("supports_")}))
    enabled: list[str] = []
    for flag in _INVEST_CAPABILITY_FLAGS:
        if _read_bool_attribute(capabilities, flag, default=False):
            enabled.append(flag)
    return tuple(sorted(enabled))


def extract_analytics_capability_names(capabilities: object) -> tuple[str, ...]:
    """Извлекает отсортированные имена активных возможностей аналитического источника.

    Аргументы:
        capabilities: Экземпляр ``AnalyticsSourceCapabilities``, словарь или коллекция флагов.

    Возвращает:
        Кортеж включённых имён возможностей домена ``analytics``.
    """
    if capabilities is None:
        return ()
    if isinstance(capabilities, (set, frozenset, list, tuple)):
        return tuple(sorted({str(item) for item in capabilities if str(item).startswith("supports_")}))
    enabled: list[str] = []
    for flag in _ANALYTICS_CAPABILITY_FLAGS:
        if _read_bool_attribute(capabilities, flag, default=False):
            enabled.append(flag)
    return tuple(sorted(enabled))


def extract_capability_flags(capabilities: object, *, domain: str | None = None) -> dict[str, bool]:
    """Возвращает нормализованный словарь булевых флагов возможностей для любого домена.

    Аргументы:
        capabilities: Исходный объект возможностей, словарь или коллекция имён.
        domain: Необязательное имя домена (``bank``, ``invest``, ``digital``, ``analytics``).

    Возвращает:
        Словарь ``{имя_флага: bool}`` без секретов и внутренних ссылок.
    """
    if capabilities is None:
        return {}
    normalized_domain = domain.strip().lower() if isinstance(domain, str) and domain.strip() else None
    if normalized_domain == "digital" or (normalized_domain is None and _is_digital_capabilities(capabilities)):
        result = {
            flag: _read_bool_attribute(
                capabilities,
                flag,
                default=flag in _DIGITAL_COMPAT_DEFAULT_TRUE_FLAGS,
            )
            for flag in _DIGITAL_ALL_CAPABILITY_FLAGS
        }
        result["read_only"] = is_read_only_capabilities(capabilities)
        return result
    if normalized_domain == "bank":
        result = {flag: _read_bool_attribute(capabilities, flag, default=False) for flag in _BANK_CAPABILITY_FLAGS}
        result["read_only"] = is_read_only_capabilities(capabilities)
        return result
    if normalized_domain == "invest":
        result = {flag: _read_bool_attribute(capabilities, flag, default=False) for flag in _INVEST_CAPABILITY_FLAGS}
        result["read_only"] = is_read_only_capabilities(capabilities)
        return result
    if normalized_domain == "analytics":
        result = {flag: _read_bool_attribute(capabilities, flag, default=False) for flag in _ANALYTICS_CAPABILITY_FLAGS}
        result["read_only"] = _read_bool_attribute(capabilities, "read_only", default=True)
        return result

    flags: dict[str, bool] = {}
    if isinstance(capabilities, Mapping):
        for key, value in capabilities.items():
            if isinstance(value, bool):
                flags[str(key)] = value
        return flags
    if is_dataclass(capabilities):
        for item in fields(capabilities):
            val = getattr(capabilities, item.name)
            if isinstance(val, bool):
                flags[item.name] = val
        return flags
    if isinstance(capabilities, (set, frozenset, list, tuple)):
        for item in capabilities:
            flags[str(item)] = True
        return flags
    return {
        name: bool(getattr(capabilities, name))
        for name in dir(capabilities)
        if name.startswith("supports_") and isinstance(getattr(capabilities, name), bool)
    }


def extract_capability_names(capabilities: object, *, domain: str | None = None) -> tuple[str, ...]:
    """Универсально извлекает отсортированный кортеж активных возможностей провайдера.

    Аргументы:
        capabilities: Объект возможностей, словарь или коллекция имён.
        domain: Необязательное имя домена для выбора точного набора флагов.

    Возвращает:
        Отсортированный кортеж имён активных возможностей ``supports_*``.
    """
    if capabilities is None:
        return ()
    normalized_domain = domain.strip().lower() if isinstance(domain, str) and domain.strip() else None
    if normalized_domain == "bank":
        return extract_bank_capability_names(capabilities)
    if normalized_domain == "digital":
        return extract_digital_capability_names(capabilities)
    if normalized_domain == "invest":
        return extract_invest_capability_names(capabilities)
    if normalized_domain == "analytics":
        return extract_analytics_capability_names(capabilities)
    if _is_digital_capabilities(capabilities):
        return extract_digital_capability_names(capabilities)

    flags = extract_capability_flags(capabilities)
    if flags:
        return tuple(sorted(name for name, enabled in flags.items() if enabled and name.startswith("supports_")))
    if isinstance(capabilities, Iterable) and not isinstance(capabilities, (str, bytes, Mapping)):
        return tuple(sorted({str(item) for item in capabilities if str(item).startswith("supports_")}))
    return ()


def check_required_capabilities(
    capabilities: object,
    required: Sequence[str],
    *,
    domain: str | None = None,
    read_only: bool = False,
    is_mutating: bool = False,
) -> CapabilityCheckResult:
    """Проверяет, удовлетворяет ли карта возможностей всем требованиям инструмента и режима записи.

    Аргументы:
        capabilities: Возможности подключения или адаптера.
        required: Последовательность требуемых имён возможностей.
        domain: Необязательный домен инструмента (включает совместимое чтение флагов ``digital``).
        read_only: Внешний признак подключения в режиме только чтения.
        is_mutating: Является ли операция изменяющей состояние (``write`` или ``cancel``).

    Возвращает:
        Объект ``CapabilityCheckResult`` с флагом успеха и перечнем недостающих возможностей.
    """
    effective_read_only = bool(read_only) or is_read_only_capabilities(capabilities)
    if is_mutating and effective_read_only:
        return CapabilityCheckResult(
            supported=False,
            missing_capabilities=(),
            read_only_blocked=True,
            reason="Подключение работает в режиме только для чтения и не допускает изменяющие операции.",
        )

    if not required:
        return CapabilityCheckResult(supported=True)

    if capabilities is None:
        return CapabilityCheckResult(
            supported=False,
            missing_capabilities=tuple(required),
            reason="Для подключения не задана карта поддерживаемых возможностей.",
        )

    enabled = set(extract_capability_names(capabilities, domain=domain))
    is_digital = (domain == "digital") or (domain is None and _is_digital_capabilities(capabilities))
    missing: list[str] = []
    for item in required:
        if item in enabled:
            continue
        # Для коллекции уже нормализованных имён digital учитываем совместимость только когда передан объект.
        if (
            is_digital
            and not isinstance(capabilities, (set, frozenset, list, tuple))
            and item in _DIGITAL_COMPAT_DEFAULT_TRUE_FLAGS
            and _read_bool_attribute(capabilities, item, default=True)
        ):
            continue
        missing.append(item)

    if missing:
        return CapabilityCheckResult(
            supported=False,
            missing_capabilities=tuple(missing),
            reason=f"Провайдер не поддерживает требуемые возможности: {', '.join(missing)}.",
        )
    return CapabilityCheckResult(supported=True)


__all__ = [
    "AnalyticsSourceCapabilities",
    "CapabilityCheckResult",
    "InvestAdapterCapabilities",
    "ProviderCapabilities",
    "check_required_capabilities",
    "extract_analytics_capability_names",
    "extract_bank_capability_names",
    "extract_capability_flags",
    "extract_capability_names",
    "extract_digital_capability_names",
    "extract_invest_capability_names",
    "is_read_only_capabilities",
]
