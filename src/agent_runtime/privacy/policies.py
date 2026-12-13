"""Определяет теги категорий, плейсхолдеры редактирования и правила полей структурных данных."""

from __future__ import annotations

from enum import Enum
import re

from .lexicons import NON_PII_FIELD_PATHS, resolve_field_path_hint
from .models import TOKEN_REGEX, DetectedSpan, EntityCategory

REDACTED_SECRET_PLACEHOLDER = "[REDACTED_SECRET]"
AMBIGUOUS_NUMBER_PLACEHOLDER = "[AMBIGUOUS_NUMBER]"
UNTRUSTED_REF_PLACEHOLDER = "[UNTRUSTED_REF]"

CATEGORY_TO_TAG: dict[EntityCategory, str] = {
    EntityCategory.CARD: "CARD",
    EntityCategory.ACCOUNT: "ACCOUNT",
    EntityCategory.WALLET: "WALLET",
    EntityCategory.PHONE: "PHONE",
    EntityCategory.EMAIL: "EMAIL",
    EntityCategory.PERSON: "PERSON",
    EntityCategory.PASSPORT: "PASSPORT",
    EntityCategory.SNILS: "SNILS",
    EntityCategory.INN: "INN",
    EntityCategory.OGRN: "OGRN",
    EntityCategory.BIC: "BIC",
    EntityCategory.ADDRESS: "ADDRESS",
    EntityCategory.ORG: "ORG",
    EntityCategory.GOV_ID: "GOVID",
    EntityCategory.IP_ADDR: "IPADDR",
}

TAG_TO_CATEGORY: dict[str, EntityCategory] = {tag: category for category, tag in CATEGORY_TO_TAG.items()}

def permits_tool_token(value: str, *categories: EntityCategory) -> bool:
    """Допускает только одиночный токен требуемой категории до расшифровки и проверки владельца."""
    match = TOKEN_REGEX.fullmatch(value.strip())
    return match is not None and TAG_TO_CATEGORY.get(match.group(1)) in categories


PARTIAL_MASK_PLACEHOLDERS: dict[EntityCategory, str] = {
    EntityCategory.CARD: "[CARD_MASKED]",
    EntityCategory.ACCOUNT: "[ACCOUNT_MASKED]",
    EntityCategory.WALLET: "[WALLET_MASKED]",
}

_REDACTED_TAGS_PATTERN = "|".join(("SECRET", *CATEGORY_TO_TAG.values()))
REDACTED_TAG_REGEX = re.compile(rf"\[REDACTED_(?:{_REDACTED_TAGS_PATTERN})\]")

PRESERVED_STRUCTURED_FIELDS: frozenset[str] = NON_PII_FIELD_PATHS | frozenset(
    {
        "contract_id",
        "ticker",
        "symbol",
        "isin",
        "instrument_id",
        "connection_id",
        "environment",
        "action",
        "domain",
        "bank_name",
        "issuing_bank",
        "emitter",
        "balance",
        "available_balance",
        "quantity",
        "lots",
        "price",
        "fee",
        "commission",
        "rate",
        "interest_rate",
        "updated_at",
        "timestamp",
        "bank_account_id",
        "source_account_id",
        "target_account_id",
        "creator_wallet_id",
        "receiver_wallet_id",
        "source_card_id",
        "target_card_id",
        "code",
        "error_code",
        "status_code",
        "account_type",
        "card_type",
        "wallet_type",
        "limit",
        "offset",
        "count",
        "total",
    }
)

PAYMENT_STRUCTURED_FIELDS: dict[str, EntityCategory] = {
    "card": EntityCategory.CARD,
    "card_number": EntityCategory.CARD,
    "pan": EntityCategory.CARD,
    "source_card": EntityCategory.CARD,
    "target_card": EntityCategory.CARD,
    "recipient_card": EntityCategory.CARD,
    "masked_pan": EntityCategory.CARD,
    "masked_card": EntityCategory.CARD,
    "card_mask": EntityCategory.CARD,
    "pan_mask": EntityCategory.CARD,
    "account": EntityCategory.ACCOUNT,
    "account_number": EntityCategory.ACCOUNT,
    "iban": EntityCategory.ACCOUNT,
    "bank_account": EntityCategory.ACCOUNT,
    "corr_account": EntityCategory.ACCOUNT,
    "source_account": EntityCategory.ACCOUNT,
    "target_account": EntityCategory.ACCOUNT,
    "from_account": EntityCategory.ACCOUNT,
    "to_account": EntityCategory.ACCOUNT,
    "payer_account": EntityCategory.ACCOUNT,
    "payee_account": EntityCategory.ACCOUNT,
    "recipient_account": EntityCategory.ACCOUNT,
    "masked_account": EntityCategory.ACCOUNT,
    "account_mask": EntityCategory.ACCOUNT,
    "wallet": EntityCategory.WALLET,
    "wallet_number": EntityCategory.WALLET,
    "recipient_wallet": EntityCategory.WALLET,
    "creator_wallet": EntityCategory.WALLET,
    "receiver_wallet": EntityCategory.WALLET,
    "masked_wallet": EntityCategory.WALLET,
    "wallet_mask": EntityCategory.WALLET,
}

DESTINATION_STRUCTURED_FIELDS: frozenset[str] = frozenset(
    {
        "destination",
        "source",
        "target",
        "receiver",
        "sender",
        "masked_number",
    }
)

STRICT_STRUCTURED_PII_FIELDS: frozenset[str] = frozenset(
    {
        "card_number",
        "pan",
        "account_number",
        "wallet_number",
        "masked_pan",
        "masked_card",
        "masked_account",
        "masked_wallet",
        "masked_number",
    }
)

SIBLING_ID_KEYS: tuple[str, ...] = ("card_id", "account_id", "wallet_id", "id")


class StructuredFieldPolicy(str, Enum):
    """Задаёт способ обработки строкового или числового поля внутри структурированного JSON."""

    PRESERVE = "preserve"
    PAYMENT = "payment"
    DESTINATION = "destination"
    TEXT = "text"


def extract_field_leaf(field_path: str | None) -> str:
    """Извлекает нормализованное имя конечного поля из пути JSON.

    Аргументы:
        field_path: Путь к полю, например ``recipient.card_number`` или ``cards[0].pan``.

    Возвращает:
        Имя конечного поля в нижнем регистре либо пустую строку.
    """
    if not field_path:
        return ""
    cleaned = field_path.strip().replace("[", ".").replace("]", "")
    parts = [part for part in cleaned.split(".") if part and not part.isdigit()]
    if not parts:
        return ""
    return parts[-1].casefold()


def classify_structured_field(field_path: str | None) -> tuple[StructuredFieldPolicy, EntityCategory | None]:
    """Определяет политику обработки поля в структуре данных по его пути.

    Аргументы:
        field_path: Путь к полю в словаре или списке.

    Возвращает:
        Кортеж ``(политика_поля, целевая_категория_или_None)``.
    """
    leaf = extract_field_leaf(field_path)
    if not leaf:
        return (StructuredFieldPolicy.TEXT, None)
    if leaf in PRESERVED_STRUCTURED_FIELDS:
        return (StructuredFieldPolicy.PRESERVE, None)
    if leaf in PAYMENT_STRUCTURED_FIELDS:
        return (StructuredFieldPolicy.PAYMENT, PAYMENT_STRUCTURED_FIELDS[leaf])
    if leaf in DESTINATION_STRUCTURED_FIELDS:
        return (StructuredFieldPolicy.DESTINATION, None)
    hint = resolve_field_path_hint(leaf)
    if hint in (EntityCategory.CARD, EntityCategory.ACCOUNT, EntityCategory.WALLET):
        return (StructuredFieldPolicy.PAYMENT, hint)
    return (StructuredFieldPolicy.TEXT, hint)


def is_pseudonymizable_category(category: EntityCategory) -> bool:
    """Проверяет, допускает ли категория обратимую замену на токен.

    Аргументы:
        category: Категория обнаруженной сущности.

    Возвращает:
        ``True``, если для категории разрешено хранение соответствий в БД.
    """
    return category in CATEGORY_TO_TAG


def redacted_placeholder_for_category(category: EntityCategory, *, is_partial_mask: bool = False) -> str:
    """Возвращает безопасный необратимый плейсхолдер для категории и признака маски.

    Аргументы:
        category: Категория сущности.
        is_partial_mask: Признак частично маскированного номера карты, счёта или кошелька.

    Возвращает:
        Фиксированный плейсхолдер без исходных цифр, букв и символов маски.
    """
    if category == EntityCategory.AUTH_SECRET:
        return REDACTED_SECRET_PLACEHOLDER
    if category == EntityCategory.AMBIGUOUS_NUMBER:
        return AMBIGUOUS_NUMBER_PLACEHOLDER
    if is_partial_mask:
        return PARTIAL_MASK_PLACEHOLDERS.get(category, "[ACCOUNT_MASKED]")
    tag = CATEGORY_TO_TAG.get(category)
    if tag is None:
        return REDACTED_SECRET_PLACEHOLDER
    return f"[REDACTED_{tag}]"


def redacted_placeholder_for_span(span: DetectedSpan) -> str:
    """Возвращает необратимый плейсхолдер редактирования для конкретного фрагмента.

    Аргументы:
        span: Классифицированный фрагмент ``DetectedSpan``.

    Возвращает:
        Строку безопасного плейсхолдера.
    """
    return redacted_placeholder_for_category(span.category, is_partial_mask=span.is_partial_mask)
