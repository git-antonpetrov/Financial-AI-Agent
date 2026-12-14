"""Управляет доверенными подключениями провайдеров и детерминированным выбором подключения."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from decimal import Decimal
from enum import Enum
import re
import threading
from types import MappingProxyType

from ..privacy.classifier import PrivacyClassifier
from ..privacy.context import DetectionContext
from ..privacy.detector import PrivacyDetector
from ..privacy.models import TOKEN_REGEX, EntityCategory, TrustZone
from ..privacy.policies import REDACTED_TAG_REGEX
from ..shared.models import validate_identifier, validate_money
from .capabilities import check_required_capabilities, extract_capability_names, is_read_only_capabilities
from .contracts import ToolDomain
from .errors import (
    AmbiguousConnectionError,
    AuthorizationRequiredError,
    ConnectionDisabledError,
    DomainConstraintError,
    InsufficientPermissionsError,
    OperationRejectedError,
    OperationUnsupportedError,
    ProviderNotConnectedError,
    ProviderUnavailableError,
)

_CURRENCY_RE = re.compile(r"^[A-Z]{3}$")
_FORBIDDEN_CREDENTIAL_KEY_FRAGMENTS = (
    "token",
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "private_key",
    "cookie",
    "authorization",
    "bearer",
    "credential",
    "session",
    "pan",
    "card_number",
    "account_number",
    "wallet_number",
    "pin",
    "cvv",
    "otp",
    "totp",
)
_SECRET_VALUE_RE = re.compile(
    r"(?i)(?:bearer\s+[A-Za-z0-9\-._~+/]+=*|basic\s+[A-Za-z0-9+/]+=*|-----begin\s+[a-z ]*private\s+key-----|"
    r"cookie\s*=|set-cookie\s*:|x-proxy-secret\s*:)"
)

_PRIVACY_DETECTOR = PrivacyDetector()
_PRIVACY_CLASSIFIER = PrivacyClassifier()


class TransportKind(str, Enum):
    """Перечисляет поддерживаемые виды транспорта подключения финансового провайдера."""

    HTTP_MTLS = "http_mtls"
    LOCAL_SQLITE = "local_sqlite"
    PAPER_ENGINE = "paper_engine"
    OFFICIAL_API = "official_api"
    MCP = "mcp"
    BROWSER = "browser"


class ConnectionStatus(str, Enum):
    """Описывает текущее операционное состояние подключения провайдера."""

    ACTIVE = "active"
    DISABLED = "disabled"
    UNAVAILABLE = "unavailable"
    AUTH_REQUIRED = "auth_required"


class ConnectionEnvironment(str, Enum):
    """Разделяет учебную, локальную, пользовательскую и боевую среды подключения."""

    SIMULATION = "simulation"
    REAL = "real"
    LOCAL = "local"
    CUSTOM = "custom"


def _assert_no_secrets_or_pii(text: str, *, field_name: str) -> str:
    """Гарантирует отсутствие токенов, секретов, паролей и сырых ПДн в описаниях и метаданных."""
    if not isinstance(text, str):
        raise ValueError(f"Поле {field_name} должно быть строкой.")
    cleaned = text.strip()
    if not cleaned:
        return ""
    if _SECRET_VALUE_RE.search(cleaned) is not None:
        raise ValueError(f"Поле {field_name} не должно содержать токены, cookie, ключи или заголовки авторизации.")
    if TOKEN_REGEX.search(cleaned) is not None or REDACTED_TAG_REGEX.search(cleaned) is not None:
        raise ValueError(f"Поле {field_name} не должно содержать токены ПДн или маркеры редактирования.")

    ctx = DetectionContext(trust_zone=TrustZone.USER_INPUT, field_path=field_name)
    raw_spans = _PRIVACY_DETECTOR.detect(cleaned, context=ctx)
    spans = _PRIVACY_CLASSIFIER.classify_and_resolve(raw_spans, text=cleaned, context=ctx)
    for span in spans:
        if span.category in (
            EntityCategory.AUTH_SECRET,
            EntityCategory.CARD,
            EntityCategory.ACCOUNT,
            EntityCategory.WALLET,
            EntityCategory.PASSPORT,
            EntityCategory.SNILS,
            EntityCategory.PHONE,
            EntityCategory.EMAIL,
        ):
            raise ValueError(f"Поле {field_name} содержит чувствительные данные или секрет, запрещённые в подключении.")
    return cleaned


@dataclass(frozen=True, slots=True)
class TrustedConnection:
    """Хранит доверенное описание подключения провайдера без секретов, паролей и токенов."""

    owner_client_id: str
    connection_id: str
    provider_id: str
    domain: ToolDomain
    environment: ConnectionEnvironment
    transport: TransportKind
    capabilities: frozenset[str] = field(default_factory=frozenset)
    domain_capabilities: object | None = None
    permissions: frozenset[str] = field(default_factory=frozenset)
    read_only: bool = False
    status: ConnectionStatus = ConnectionStatus.ACTIVE
    supported_currencies: frozenset[str] = field(default_factory=lambda: frozenset({"RUB"}))
    supported_asset_types: frozenset[str] = field(default_factory=frozenset)
    limits: Mapping[str, Decimal] = field(default_factory=dict)
    confirmation_methods: tuple[str, ...] = ("explicit_user_confirmation",)
    safe_label: str = ""
    metadata: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        """Проверяет идентификаторы, перечисления, лимиты и запрещает секреты в метаданных."""
        object.__setattr__(
            self,
            "owner_client_id",
            validate_identifier(self.owner_client_id, field_name="owner_client_id"),
        )
        object.__setattr__(
            self,
            "connection_id",
            validate_identifier(self.connection_id, field_name="connection_id"),
        )
        object.__setattr__(
            self,
            "provider_id",
            validate_identifier(self.provider_id, field_name="provider_id"),
        )
        domain_val = self.domain if isinstance(self.domain, ToolDomain) else ToolDomain(self.domain)
        object.__setattr__(self, "domain", domain_val)
        env_val = (
            self.environment
            if isinstance(self.environment, ConnectionEnvironment)
            else ConnectionEnvironment(self.environment)
        )
        object.__setattr__(self, "environment", env_val)
        transport_val = (
            self.transport if isinstance(self.transport, TransportKind) else TransportKind(self.transport)
        )
        object.__setattr__(self, "transport", transport_val)
        status_val = self.status if isinstance(self.status, ConnectionStatus) else ConnectionStatus(self.status)
        object.__setattr__(self, "status", status_val)

        if self.domain_capabilities is not None:
            extracted = frozenset(extract_capability_names(self.domain_capabilities, domain=domain_val.value))
            merged_caps = frozenset(self.capabilities) | extracted
            effective_ro = bool(self.read_only) or is_read_only_capabilities(self.domain_capabilities)
        else:
            merged_caps = frozenset(str(item).strip() for item in self.capabilities if str(item).strip())
            effective_ro = bool(self.read_only)
        object.__setattr__(self, "capabilities", merged_caps)
        object.__setattr__(self, "read_only", effective_ro)

        perms = frozenset(str(item).strip() for item in self.permissions if str(item).strip())
        object.__setattr__(self, "permissions", perms)

        currencies: set[str] = set()
        for code in self.supported_currencies:
            cleaned_code = str(code).strip()
            if _CURRENCY_RE.fullmatch(cleaned_code) is None:
                raise ValueError("Список поддерживаемых валют подключения должен содержать трёхбуквенные коды ISO.")
            currencies.add(cleaned_code)
        object.__setattr__(self, "supported_currencies", frozenset(currencies))

        assets = frozenset(str(item).strip().lower() for item in self.supported_asset_types if str(item).strip())
        object.__setattr__(self, "supported_asset_types", assets)

        cleaned_limits: dict[str, Decimal] = {}
        for raw_key, raw_val in self.limits.items():
            key = validate_identifier(raw_key, field_name="limits.key")
            if isinstance(raw_val, (bool, float)):
                raise ValueError(f"Лимит {key} не допускает тип float или bool и должен быть Decimal.")
            cleaned_limits[key] = validate_money(raw_val, require_positive=False, allow_more_decimals=False)
        object.__setattr__(self, "limits", MappingProxyType(cleaned_limits))

        methods = tuple(str(item).strip() for item in self.confirmation_methods if str(item).strip())
        object.__setattr__(self, "confirmation_methods", methods)

        object.__setattr__(self, "safe_label", _assert_no_secrets_or_pii(self.safe_label, field_name="safe_label"))

        cleaned_metadata: dict[str, str] = {}
        for raw_key, raw_val in self.metadata.items():
            key = validate_identifier(raw_key, field_name="metadata.key")
            lowered_key = key.casefold()
            if any(fragment in lowered_key for fragment in _FORBIDDEN_CREDENTIAL_KEY_FRAGMENTS):
                raise ValueError(f"Ключ метаданных подключения '{key}' запрещён политикой безопасности.")
            cleaned_metadata[key] = _assert_no_secrets_or_pii(raw_val, field_name=f"metadata.{key}")
        object.__setattr__(self, "metadata", MappingProxyType(cleaned_metadata))


class ConnectionRegistry:
    """Хранит доверенные подключения в оперативной памяти с жёсткой изоляцией по владельцу."""

    def __init__(self) -> None:
        """Инициализирует потокобезопасное хранилище подключений."""
        self._lock = threading.RLock()
        self._connections: dict[tuple[ToolDomain, str], TrustedConnection] = {}

    def register(self, connection: TrustedConnection, *, replace_existing: bool = False) -> TrustedConnection:
        """Регистрирует доверенное подключение с проверкой принадлежности владельцу и провайдеру.

        Аргументы:
            connection: Объект ``TrustedConnection``.
            replace_existing: Разрешать ли обновление подключения того же владельца, домена и провайдера.

        Возвращает:
            Зарегистрированный объект ``TrustedConnection``.

        Вызывает:
            ValueError: Повторная регистрация с конфликтующим владельцем, доменом или провайдеру.
        """
        if not isinstance(connection, TrustedConnection):
            raise TypeError("Ожидается экземпляр TrustedConnection.")
        key = (connection.domain, connection.connection_id)
        with self._lock:
            for (_, existing_id), existing_conn in self._connections.items():
                if (
                    existing_id == connection.connection_id
                    and existing_conn.owner_client_id != connection.owner_client_id
                ):
                    raise ValueError(
                        "Запрещено перепривязывать существующее подключение к другому владельцу."
                    )
            existing = self._connections.get(key)
            if existing is not None:
                if not replace_existing:
                    raise ValueError(f"Подключение {connection.connection_id} уже зарегистрировано.")
                if (
                    existing.owner_client_id != connection.owner_client_id
                    or existing.domain != connection.domain
                    or existing.provider_id != connection.provider_id
                ):
                    raise ValueError(
                        "Запрещено перепривязывать существующее подключение к другому владельцу, домену или провайдеру."
                    )
            self._connections[key] = connection
            return connection

    def get(
        self,
        connection_id: str,
        *,
        owner_client_id: str,
        domain: ToolDomain | str | None = None,
    ) -> TrustedConnection | None:
        """Возвращает подключение только при точном совпадении владельца и домена (если задан).

        Аргументы:
            connection_id: Идентификатор подключения.
            owner_client_id: Доверенный идентификатор клиента-владельца.
            domain: Необязательный финансовый домен.

        Возвращает:
            ``TrustedConnection`` или ``None``, если подключение не найдено либо принадлежит другому клиенту.
        """
        clean_conn = validate_identifier(connection_id, field_name="connection_id")
        clean_owner = validate_identifier(owner_client_id, field_name="owner_client_id")
        target_domain = (
            domain if isinstance(domain, ToolDomain) else (ToolDomain(domain) if domain is not None else None)
        )
        with self._lock:
            if target_domain is not None:
                conn = self._connections.get((target_domain, clean_conn))
                if conn is None or conn.owner_client_id != clean_owner:
                    return None
                return conn
            for (_, item_id), conn in self._connections.items():
                if item_id == clean_conn and conn.owner_client_id == clean_owner:
                    return conn
            return None

    def get_raw(self, connection_id: str, *, domain: ToolDomain | str | None = None) -> TrustedConnection | None:
        """Возвращает подключение по идентификатору и домену для внутренней проверки владельца."""
        clean_conn = validate_identifier(connection_id, field_name="connection_id")
        target_domain = (
            domain if isinstance(domain, ToolDomain) else (ToolDomain(domain) if domain is not None else None)
        )
        with self._lock:
            if target_domain is not None:
                direct = self._connections.get((target_domain, clean_conn))
                if direct is not None:
                    return direct
            for (_, item_id), conn in self._connections.items():
                if item_id == clean_conn:
                    return conn
            return None

    def list_for_domain(self, domain: ToolDomain) -> tuple[TrustedConnection, ...]:
        """Возвращает снимок подключений домена для внутренней инициализации графа."""
        with self._lock:
            return tuple(conn for conn in self._connections.values() if conn.domain == domain)

    def list_for_owner(
        self,
        owner_client_id: str,
        *,
        domain: ToolDomain | str | None = None,
        include_inactive: bool = True,
    ) -> tuple[TrustedConnection, ...]:
        """Возвращает упорядоченный список подключений указанного клиента.

        Аргументы:
            owner_client_id: Доверенный идентификатор клиента.
            domain: Необязательный фильтр по финансовому домену.
            include_inactive: Включать ли отключённые и временно недоступные подключения.

        Возвращает:
            Кортеж подключений клиента ``TrustedConnection``.
        """
        clean_owner = validate_identifier(owner_client_id, field_name="owner_client_id")
        target_domain = (
            domain if isinstance(domain, ToolDomain) else (ToolDomain(domain) if domain is not None else None)
        )
        with self._lock:
            items = [
                conn
                for conn in self._connections.values()
                if conn.owner_client_id == clean_owner
                and (target_domain is None or conn.domain == target_domain)
                and (include_inactive or conn.status == ConnectionStatus.ACTIVE)
            ]
        items.sort(key=lambda item: (item.domain.value, item.connection_id))
        return tuple(items)

    def update_status(
        self,
        connection_id: str,
        *,
        owner_client_id: str,
        status: ConnectionStatus,
        domain: ToolDomain | str | None = None,
    ) -> TrustedConnection:
        """Обновляет статус существующего подключения после проверки его владельца."""
        clean_conn = validate_identifier(connection_id, field_name="connection_id")
        clean_owner = validate_identifier(owner_client_id, field_name="owner_client_id")
        new_status = status if isinstance(status, ConnectionStatus) else ConnectionStatus(status)
        target_domain = (
            domain if isinstance(domain, ToolDomain) else (ToolDomain(domain) if domain is not None else None)
        )
        with self._lock:
            if target_domain is not None:
                keys = [(target_domain, clean_conn)] if (target_domain, clean_conn) in self._connections else []
            else:
                keys = [key for key in self._connections if key[1] == clean_conn]
            if not keys:
                raise ProviderNotConnectedError("Указанное подключение не зарегистрировано.")
            last_updated: TrustedConnection | None = None
            for key in keys:
                existing = self._connections[key]
                if existing.owner_client_id != clean_owner:
                    raise InsufficientPermissionsError("Доступ к изменению чужого подключения запрещён.")
                updated = replace(existing, status=new_status)
                self._connections[key] = updated
                last_updated = updated
            assert last_updated is not None
            return last_updated


def _validate_selected_connection_state(conn: TrustedConnection) -> None:
    """Проверяет операционную доступность выбранного подключения."""
    if conn.status == ConnectionStatus.DISABLED:
        raise ConnectionDisabledError(
            "Подключение к провайдеру отключено.",
            details={"connection_id": conn.connection_id, "provider_id": conn.provider_id},
        )
    if conn.status == ConnectionStatus.UNAVAILABLE:
        raise ProviderUnavailableError(
            "Подключённый провайдер временно недоступен.",
            details={"connection_id": conn.connection_id, "provider_id": conn.provider_id},
        )
    if conn.status == ConnectionStatus.AUTH_REQUIRED:
        raise AuthorizationRequiredError(
            "Подключение требует авторизации или обновления доступа у провайдера.",
            details={"connection_id": conn.connection_id, "provider_id": conn.provider_id},
        )


def _validate_connection_constraints(
    conn: TrustedConnection,
    *,
    required_permissions: Sequence[str],
    required_capabilities: Sequence[str],
    disallow_read_only: bool,
    allowed_environments: Sequence[str] | None,
    currency: str | None,
    asset_type: str | None,
    amount: Decimal | None,
) -> None:
    """Проверяет права, режим только чтения, возможности, валюту, тип актива и лимиты."""
    if disallow_read_only and conn.read_only:
        raise OperationUnsupportedError(
            "Подключение работает в режиме только для чтения и не допускает изменяющие операции.",
            details={"connection_id": conn.connection_id, "provider_id": conn.provider_id},
        )

    missing_perms = tuple(perm for perm in required_permissions if perm not in conn.permissions)
    if missing_perms:
        raise InsufficientPermissionsError(
            f"Подключению не хватает требуемых прав: {', '.join(missing_perms)}.",
            details={
                "connection_id": conn.connection_id,
                "provider_id": conn.provider_id,
                "missing_permissions": list(missing_perms),
            },
        )

    cap_source = conn.domain_capabilities if conn.domain_capabilities is not None else conn.capabilities
    cap_result = check_required_capabilities(
        cap_source,
        required_capabilities,
        domain=conn.domain.value,
        read_only=conn.read_only,
        is_mutating=disallow_read_only,
    )
    if not cap_result.supported:
        raise OperationUnsupportedError(
            cap_result.reason or "Подключение не поддерживает требуемую операцию.",
            details={
                "connection_id": conn.connection_id,
                "provider_id": conn.provider_id,
                "missing_capabilities": list(cap_result.missing_capabilities),
            },
        )

    if allowed_environments is not None and conn.environment.value not in allowed_environments:
        raise OperationUnsupportedError(
            "Среда подключения не разрешена ограничениями инструмента.",
            details={"connection_id": conn.connection_id, "provider_id": conn.provider_id},
        )

    if currency is not None:
        clean_currency = currency.strip()
        if _CURRENCY_RE.fullmatch(clean_currency) is None:
            raise DomainConstraintError("Код валюты должен состоять из трёх заглавных латинских букв.")
        if conn.supported_currencies and clean_currency not in conn.supported_currencies:
            raise DomainConstraintError(
                f"Валюта {clean_currency} не поддерживается выбранным подключением.",
                details={"connection_id": conn.connection_id, "provider_id": conn.provider_id},
            )

    if asset_type is not None and conn.supported_asset_types:
        clean_asset = asset_type.strip().lower()
        if clean_asset not in conn.supported_asset_types:
            raise DomainConstraintError(
                "Тип финансового актива не поддерживается выбранным подключением.",
                details={"connection_id": conn.connection_id, "provider_id": conn.provider_id},
            )

    if amount is not None:
        if isinstance(amount, (bool, float)):
            raise DomainConstraintError("Сумма для проверки лимитов должна быть точным Decimal.")
        checked_amount = validate_money(amount, require_positive=False, allow_more_decimals=False)
        max_limit = min(
            (conn.limits[key] for key in ("max_amount", "max_operation_amount") if key in conn.limits),
            default=None,
        )
        if max_limit is not None and checked_amount > max_limit:
            raise DomainConstraintError(
                "Сумма операции превышает установленный лимит подключения.",
                details={"connection_id": conn.connection_id, "provider_id": conn.provider_id},
            )
        min_limit = max(
            (conn.limits[key] for key in ("min_amount", "min_operation_amount") if key in conn.limits),
            default=None,
        )
        if min_limit is not None and checked_amount < min_limit:
            raise DomainConstraintError(
                "Сумма операции меньше минимального порога подключения.",
                details={"connection_id": conn.connection_id, "provider_id": conn.provider_id},
            )


def resolve_connection(
    registry: ConnectionRegistry,
    *,
    owner_client_id: str,
    domain: ToolDomain | str,
    requested_connection_id: str | None = None,
    required_permissions: Sequence[str] = (),
    required_capabilities: Sequence[str] = (),
    disallow_read_only: bool = False,
    allowed_environments: Sequence[str] | None = None,
    currency: str | None = None,
    asset_type: str | None = None,
    amount: Decimal | None = None,
    is_retry: bool = False,
    bind_retry_to_origin: bool = True,
    origin_connection_id: str | None = None,
    origin_provider_id: str | None = None,
    confirmed_connection_id: str | None = None,
    confirmed_provider_id: str | None = None,
    disambiguate_by_capabilities: bool = False,
) -> TrustedConnection:
    """Детерминированно выбирает и проверяет доверенное подключение провайдера по §10 ТЗ.

    Аргументы:
        registry: Реестр доверенных подключений.
        owner_client_id: Доверенный идентификатор клиента-владельца.
        domain: Целевой домен инструмента.
        requested_connection_id: Необязательный явно запрошенный идентификатор подключения.
        required_permissions: Обязательные права операции.
        required_capabilities: Обязательные возможности провайдера.
        disallow_read_only: Запрещать ли подключения в режиме только для чтения.
        allowed_environments: Разрешённые среды выполнения или ``None``.
        currency: Необязательный трёхбуквенный код валюты операции.
        asset_type: Необязательный тип финансового актива.
        amount: Необязательная сумма операции в ``Decimal`` для проверки лимитов подключения.
        is_retry: Признак повторной отправки или сверки ранее начатой операции.
        bind_retry_to_origin: Требовать ли жёсткую привязку повтора к исходному подключению.
        origin_connection_id: Исходный ``connection_id`` при повторе или сверке.
        origin_provider_id: Исходный ``provider_id`` при повторе или сверке.
        confirmed_connection_id: Зафиксированный при подтверждении ``connection_id``.
        confirmed_provider_id: Зафиксированный при подтверждении ``provider_id``.

    Возвращает:
        Проверенное и пригодное для исполнения подключение ``TrustedConnection``.

    Вызывает:
        ToolExecutionError: При отсутствии, неоднозначности, отключении, нехватке прав или смене подключения.
    """
    clean_owner = validate_identifier(owner_client_id, field_name="owner_client_id")
    target_domain = domain if isinstance(domain, ToolDomain) else ToolDomain(domain)

    clean_req = (
        validate_identifier(requested_connection_id, field_name="requested_connection_id")
        if requested_connection_id is not None
        else None
    )
    clean_origin = (
        validate_identifier(origin_connection_id, field_name="origin_connection_id")
        if origin_connection_id is not None
        else None
    )
    clean_origin_provider = (
        validate_identifier(origin_provider_id, field_name="origin_provider_id")
        if origin_provider_id is not None
        else None
    )
    clean_confirmed = (
        validate_identifier(confirmed_connection_id, field_name="confirmed_connection_id")
        if confirmed_connection_id is not None
        else None
    )
    clean_confirmed_provider = (
        validate_identifier(confirmed_provider_id, field_name="confirmed_provider_id")
        if confirmed_provider_id is not None
        else None
    )

    if is_retry and bind_retry_to_origin and clean_origin is None:
        raise OperationRejectedError(
            "Повтор или сверка операции запрещены без привязки к исходному подключению."
        )

    if clean_origin is not None and clean_req is not None and clean_req != clean_origin:
        raise OperationRejectedError(
            "Повторная попытка допускается только через исходное подключение операции."
        )
    if clean_confirmed is not None and clean_req is not None and clean_req != clean_confirmed:
        raise OperationRejectedError(
            "Выбранное подключение изменилось после подтверждения операции."
        )
    if clean_origin is not None and clean_confirmed is not None and clean_origin != clean_confirmed:
        raise OperationRejectedError(
            "Исходное подключение операции не совпадает с подтверждённым подключением."
        )

    pinned_connection_id = clean_origin or clean_confirmed or clean_req
    owner_connections = registry.list_for_owner(clean_owner, domain=target_domain, include_inactive=True)

    selected: TrustedConnection | None = None
    if pinned_connection_id is not None:
        raw_conn = registry.get_raw(pinned_connection_id, domain=target_domain)
        if raw_conn is None:
            if clean_confirmed is not None and owner_connections:
                raise OperationRejectedError(
                    "Подключение, на котором операция была подтверждена, больше не зарегистрировано."
                )
            raise ProviderNotConnectedError("Указанное подключение финансового провайдера не найдено.")
        if raw_conn.owner_client_id != clean_owner:
            raise InsufficientPermissionsError("Доступ к подключению другого владельца запрещён.")
        if raw_conn.domain != target_domain:
            raise OperationRejectedError("Указанное подключение относится к другому финансовому домену.")
        selected = raw_conn
    else:
        if not owner_connections:
            raise ProviderNotConnectedError(
                f"В домене '{target_domain.value}' нет подключённых провайдеров."
            )
        if len(owner_connections) == 1:
            selected = owner_connections[0]
        else:
            candidates = owner_connections
            if disambiguate_by_capabilities and required_capabilities:
                capable = [
                    conn
                    for conn in owner_connections
                    if check_required_capabilities(
                        conn.domain_capabilities if conn.domain_capabilities is not None else conn.capabilities,
                        required_capabilities,
                        domain=conn.domain.value,
                        read_only=conn.read_only,
                        is_mutating=disallow_read_only,
                    ).supported
                ]
                if len(capable) == 1:
                    candidates = capable
                elif len(capable) >= 2:
                    candidates = capable

            if len(candidates) == 1:
                selected = candidates[0]
            else:
                active_conns = [conn for conn in candidates if conn.status == ConnectionStatus.ACTIVE]
                if len(active_conns) >= 2:
                    raise AmbiguousConnectionError(
                        "Найдено несколько активных подключений в домене. Укажи нужное подключение явно.",
                        candidate_connection_ids=[conn.connection_id for conn in active_conns],
                    )
                if len(active_conns) == 1:
                    blocking_others = [
                        conn
                        for conn in candidates
                        if conn.connection_id != active_conns[0].connection_id
                        and conn.status in (ConnectionStatus.UNAVAILABLE, ConnectionStatus.AUTH_REQUIRED)
                    ]
                    if blocking_others:
                        raise AmbiguousConnectionError(
                            "В домене зарегистрировано несколько подключений, одно из которых недоступно "
                            "или требует входа. Уточни подключение явно.",
                            candidate_connection_ids=[conn.connection_id for conn in candidates],
                        )
                    selected = active_conns[0]
                else:
                    auth_needed = [c for c in candidates if c.status == ConnectionStatus.AUTH_REQUIRED]
                    if auth_needed:
                        raise AuthorizationRequiredError(
                            "Подключения в домене требуют авторизации или обновления доступа.",
                            details={"connection_id": auth_needed[0].connection_id},
                        )
                    unavailable = [c for c in candidates if c.status == ConnectionStatus.UNAVAILABLE]
                    if unavailable:
                        raise ProviderUnavailableError(
                            "Подключённые провайдеры домена временно недоступны.",
                            details={"connection_id": unavailable[0].connection_id},
                        )
                    raise ConnectionDisabledError(
                        "Все подключения провайдера в домене отключены.",
                        details={"connection_id": candidates[0].connection_id},
                    )

    if clean_origin_provider is not None and selected.provider_id != clean_origin_provider:
        raise OperationRejectedError(
            "Провайдер подключения изменился и не совпадает с исходным провайдером операции.",
            details={"connection_id": selected.connection_id, "provider_id": selected.provider_id},
        )
    if clean_confirmed_provider is not None and selected.provider_id != clean_confirmed_provider:
        raise OperationRejectedError(
            "Провайдер подключения изменился после подтверждения операции.",
            details={"connection_id": selected.connection_id, "provider_id": selected.provider_id},
        )

    _validate_selected_connection_state(selected)
    _validate_connection_constraints(
        selected,
        required_permissions=required_permissions,
        required_capabilities=required_capabilities,
        disallow_read_only=disallow_read_only,
        allowed_environments=allowed_environments,
        currency=currency,
        asset_type=asset_type,
        amount=amount,
    )
    return selected


__all__ = [
    "ConnectionEnvironment",
    "ConnectionRegistry",
    "ConnectionStatus",
    "TransportKind",
    "TrustedConnection",
    "resolve_connection",
]
