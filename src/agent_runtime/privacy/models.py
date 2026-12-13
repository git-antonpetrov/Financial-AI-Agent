"""Определяет доменные модели, перечисления, форматы токенов и контракты защиты данных."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import re


class EntityCategory(str, Enum):
    """Перечисляет поддерживаемые категории персональных данных, платёжных реквизитов и секретов."""

    AUTH_SECRET = "auth_secret"
    CARD = "card"
    ACCOUNT = "account"
    WALLET = "wallet"
    PHONE = "phone"
    EMAIL = "email"
    PERSON = "person"
    PASSPORT = "passport"
    SNILS = "snils"
    INN = "inn"
    OGRN = "ogrn"
    BIC = "bic"
    ADDRESS = "address"
    ORG = "org"
    GOV_ID = "gov_id"
    IP_ADDR = "ip_addr"
    AMBIGUOUS_NUMBER = "ambiguous_number"


class EntityHandling(str, Enum):
    """Задаёт политику обработки обнаруженного фрагмента по категории и зоне доверия."""

    PSEUDONYMIZE = "pseudonymize"
    IRREVERSIBLE_REJECT = "irreversible_reject"
    IRREVERSIBLE_REDACT = "irreversible_redact"
    IRREVERSIBLE_AMBIGUOUS = "irreversible_ambiguous"


class PrivacyScope(str, Enum):
    """Определяет область изоляции псевдонимов и хранилища соответствий."""

    DIALOG = "dialog"
    OPERATION = "operation"
    TOOL_RESULT = "tool_result"
    RAG_DOC = "rag_doc"
    AUDIT = "audit"


class TrustZone(str, Enum):
    """Обозначает источник и уровень доверия обрабатываемого текста."""

    USER_INPUT = "user_input"
    TRUSTED_TOOL = "trusted_tool"
    UNTRUSTED_RAG = "untrusted_rag"
    MODEL_OUTPUT = "model_output"
    LOG_ERROR = "log_error"


TOKEN_PATTERN_TEXT = r"\[([A-Z]{2,16})_(\d+)_([0-9a-f]{8})\]"
TOKEN_REGEX = re.compile(TOKEN_PATTERN_TEXT)
SAFE_PLACEHOLDERS = frozenset(
    {
        "[REDACTED_SECRET]",
        "[AMBIGUOUS_NUMBER]",
        "[UNTRUSTED_REF]",
        "[CARD_MASKED]",
        "[ACCOUNT_MASKED]",
        "[WALLET_MASKED]",
    }
)


@dataclass(frozen=True)
class PrivacyPrincipal:
    """Связывает владельца данных и область видимости токенов псевдонимизации."""

    owner_client_id: str
    scope: PrivacyScope
    scope_id: str

    def __post_init__(self) -> None:
        """Проверяет непустые идентификаторы владельца, области и корректность перечисления.

        Вызывает:
            ValueError: Идентификатор владельца, области или сама область пусты либо некорректны.
        """
        if not isinstance(self.owner_client_id, str) or not self.owner_client_id.strip():
            raise ValueError("Поле owner_client_id должно быть непустой строкой.")
        if not isinstance(self.scope_id, str) or not self.scope_id.strip():
            raise ValueError("Поле scope_id должно быть непустой строкой.")
        if not isinstance(self.scope, PrivacyScope):
            object.__setattr__(self, "scope", PrivacyScope(self.scope))


@dataclass(frozen=True)
class DetectedSpan:
    """Представляет обнаруженный и классифицированный фрагмент исходного текста."""

    start: int
    end: int
    raw_text: str
    normalized_text: str
    category: EntityCategory
    confidence: float
    rule_id: str
    field_path: str | None = None
    handling: EntityHandling = EntityHandling.PSEUDONYMIZE
    canonical_key: str | None = None
    is_partial_mask: bool = False

    def __post_init__(self) -> None:
        """Проверяет корректность границ фрагмента, категории и оценки уверенности.

        Вызывает:
            ValueError: Индексы границ или уверенность выходят за допустимые пределы.
        """
        if self.start < 0 or self.end < self.start:
            raise ValueError("Границы DetectedSpan должны удовлетворять условию 0 <= start <= end.")
        if not 0.0 <= self.confidence <= 1.0:
            raise ValueError("Оценка confidence должна находиться в диапазоне от 0.0 до 1.0.")
        if not isinstance(self.category, EntityCategory):
            object.__setattr__(self, "category", EntityCategory(self.category))
        if not isinstance(self.handling, EntityHandling):
            object.__setattr__(self, "handling", EntityHandling(self.handling))


@dataclass(frozen=True)
class TokenRecord:
    """Описывает сохранённое соответствие между псевдонимом и исходным значением."""

    token: str
    category: EntityCategory
    original_value: str
    canonical_key: str
    owner_client_id: str
    scope: str
    scope_id: str
    created_at: str
    expires_at: str | None = None


@dataclass(frozen=True)
class DepersonalizedResult:
    """Содержит обезличенный текст и счётчики выполненных замен."""

    text: str
    tokens_used: tuple[str, ...] = ()
    neutralized_forged_count: int = 0
    redacted_secret_count: int = 0
    ambiguous_count: int = 0
    had_entities: bool = False


@dataclass(frozen=True)
class PrivacyDraftBinding:
    """Фиксирует криптографическую привязку черновика операции к защищённым реквизитам."""

    operation_id: str
    client_id: str
    thread_id: str
    domain: str
    draft_hash: str
    details_digest: str
    token_digests: dict[str, str]
    binding_mac: str
    expires_at: str
    consumed: bool = False
    read_only: bool = False
