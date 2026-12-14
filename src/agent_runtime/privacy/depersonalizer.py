"""Выполняет контекстную деперсонализацию текста и структур данных с выдачей токенов."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
import ipaddress
import re
from typing import Any

from .classifier import PrivacyClassifier
from .context import DetectionContext
from .detector import PrivacyDetector
from .errors import PrivacyAuthSecretInputError, PrivacyBindingError, PrivacyError, PrivacyStorageError
from .lexicons import is_synthetic_identifier, resolve_field_path_hint
from .models import (
    SAFE_PLACEHOLDERS,
    TOKEN_REGEX,
    DepersonalizedResult,
    EntityCategory,
    EntityHandling,
    PrivacyPrincipal,
    TrustZone,
)
from .normalizer import canonicalize_digits, canonicalize_phone, canonicalize_text_key, normalize_preserving_spans
from .policies import (
    AMBIGUOUS_NUMBER_PLACEHOLDER,
    CATEGORY_TO_TAG,
    PAYMENT_STRUCTURED_FIELDS,
    REDACTED_SECRET_PLACEHOLDER,
    SIBLING_ID_KEYS,
    STRICT_STRUCTURED_PII_FIELDS,
    UNTRUSTED_REF_PLACEHOLDER,
    StructuredFieldPolicy,
    classify_structured_field,
    extract_field_leaf,
    redacted_placeholder_for_span,
)
from .store import PrivacyStore

_WHITESPACE_DASH_RE = re.compile(r"[\s-]+")
_DEST_LOCAL_MOBILE_RE = re.compile(r"9\d{9}")
_NUMERIC_STRUCTURED_CATEGORIES = frozenset(
    {
        EntityCategory.CARD,
        EntityCategory.ACCOUNT,
        EntityCategory.WALLET,
        EntityCategory.PHONE,
        EntityCategory.PASSPORT,
        EntityCategory.SNILS,
        EntityCategory.INN,
        EntityCategory.OGRN,
        EntityCategory.BIC,
    }
)


def _compute_expires_at(ttl_seconds: float | None) -> str | None:
    """Вычисляет время истечения срока действия в формате ISO-8601 UTC."""
    if ttl_seconds is None:
        return None
    if not isinstance(ttl_seconds, (int, float)) or ttl_seconds <= 0 or ttl_seconds == float("inf"):
        raise PrivacyStorageError("Параметр ttl_seconds должен быть конечным положительным числом.")
    return (datetime.now(UTC) + timedelta(seconds=float(ttl_seconds))).isoformat()


def compute_canonical_key(
    value: str,
    *,
    category: EntityCategory,
    is_partial_mask: bool = False,
    canonical_hint: str | None = None,
) -> str:
    """Вычисляет детерминированный канонический ключ сущности для хранения в ``privacy_mappings``.

    Аргументы:
        value: Исходное значение сущности.
        category: Категория сущности.
        is_partial_mask: Признак частично маскированного номера карты, счёта или кошелька.
        canonical_hint: Необязательный идентификатор соседнего объекта для различения одинаковых масок.

    Возвращает:
        Непустую строку канонического ключа.
    """
    if is_partial_mask or "*" in value or "•" in value:
        cleaned = normalize_preserving_spans(value).normalized.strip()
        hint = canonical_hint.strip() if canonical_hint else ""
        return f"mask:{category.value}:{hint}:{cleaned}"

    if category in (
        EntityCategory.CARD,
        EntityCategory.WALLET,
        EntityCategory.PASSPORT,
        EntityCategory.SNILS,
        EntityCategory.INN,
        EntityCategory.OGRN,
    ):
        digits = canonicalize_digits(value)
        return digits if digits else canonicalize_text_key(value)
    if category == EntityCategory.BIC:
        digits = canonicalize_digits(value)
        if len(digits) == 9:
            return digits
        return normalize_preserving_spans(value).fold_latin.strip().upper()
    if category == EntityCategory.ACCOUNT:
        folded = normalize_preserving_spans(value).fold_latin
        compact = _WHITESPACE_DASH_RE.sub("", folded).upper()
        if len(compact) >= 15 and compact[:2].isalpha() and compact[:2].isascii():
            return compact
        digits = canonicalize_digits(value)
        return digits if digits else canonicalize_text_key(value)
    if category == EntityCategory.PHONE:
        phone = canonicalize_phone(value)
        return phone if phone else canonicalize_text_key(value)
    if category == EntityCategory.EMAIL:
        return normalize_preserving_spans(value).fold_latin.strip().casefold()
    if category == EntityCategory.IP_ADDR:
        try:
            return str(ipaddress.ip_address(value.strip()))
        except ValueError:
            return value.strip().casefold()
    return canonicalize_text_key(value) or value.strip().casefold()


def _collect_token_candidates(text: str) -> list[tuple[int, int, str, bool]]:
    """Находит прямые и обфусцированные вхождения формата токенов ``[TAG_seq_hex]`` в строке."""
    candidates: list[tuple[int, int, str, bool]] = []
    for match in TOKEN_REGEX.finditer(text):
        candidates.append((match.start(), match.end(), match.group(0), False))

    norm = normalize_preserving_spans(text)
    for source in (norm.normalized, norm.fold_latin):
        for match in TOKEN_REGEX.finditer(source):
            raw_start, raw_end = norm.to_raw_span(match.start(), match.end())
            if raw_start < raw_end:
                token_text = match.group(0)
                is_obfuscated = text[raw_start:raw_end] != token_text
                candidates.append((raw_start, raw_end, token_text, is_obfuscated))

    candidates.sort(key=lambda item: (item[0], -(item[1] - item[0]), item[3]))
    selected: list[tuple[int, int, str, bool]] = []
    for cand in candidates:
        if any(cand[0] < kept[1] and cand[1] > kept[0] for kept in selected):
            continue
        selected.append(cand)
    selected.sort(key=lambda item: (item[0], item[1]))
    return selected


class Depersonalizer:
    """Обезличивает тексты и структуры данных через изолированное хранилище соответствий."""

    def __init__(
        self,
        store: PrivacyStore,
        *,
        detector: PrivacyDetector | None = None,
        classifier: PrivacyClassifier | None = None,
    ) -> None:
        """Связывает деперсонализатор с хранилищем соответствий, детектором и классификатором.

        Аргументы:
            store: Экземпляр ``PrivacyStore`` для выдачи и проверки токенов.
            detector: Необязательный пользовательский ``PrivacyDetector``.
            classifier: Необязательный пользовательский ``PrivacyClassifier``.
        """
        self._store = store
        self._detector = detector if detector is not None else PrivacyDetector()
        self._classifier = classifier if classifier is not None else PrivacyClassifier()

    def _prepare_token_refs(
        self,
        text: str,
        *,
        principal: PrivacyPrincipal,
        allow_existing_tokens: bool,
        allowed_principals: Sequence[PrivacyPrincipal],
    ) -> tuple[str, list[str], int]:
        """Проверяет или нейтрализует существующие токены в тексте до детекции ПДн."""
        candidates = _collect_token_candidates(text)
        if not candidates:
            return text, [], 0

        parts: list[str] = []
        cursor = 0
        verified_tokens: list[str] = []
        neutralized_count = 0

        for start, end, token_text, is_obfuscated in candidates:
            parts.append(text[cursor:start])
            if allow_existing_tokens and not is_obfuscated:
                record = self._store.verify_token(
                    token_text,
                    principal=principal,
                    allowed_principals=allowed_principals,
                )
                if record is not None:
                    parts.append(text[start:end])
                    if token_text not in verified_tokens:
                        verified_tokens.append(token_text)
                    cursor = end
                    continue

            parts.append(UNTRUSTED_REF_PLACEHOLDER)
            neutralized_count += 1
            cursor = end

        parts.append(text[cursor:])
        return "".join(parts), verified_tokens, neutralized_count

    def scan_user_input_or_raise(
        self,
        text: str,
        *,
        principal: PrivacyPrincipal | None = None,
        field_path: str | None = None,
        known_attributes: dict[str, str] | None = None,
    ) -> None:
        """Проверяет пользовательский ввод на наличие секретов без записи в хранилище соответствий.

        Аргументы:
            text: Пользовательский текст.
            principal: Необязательный владелец данных.
            field_path: Необязательный путь поля JSON.
            known_attributes: Известные атрибуты клиента.

        Вызывает:
            PrivacyAuthSecretInputError: В тексте обнаружены секреты или данные аутентификации.
        """
        if not isinstance(text, str) or not text:
            return
        ctx = DetectionContext(
            principal=principal,
            trust_zone=TrustZone.USER_INPUT,
            field_path=field_path,
            known_attributes=known_attributes or {},
        )
        raw_spans = self._detector.detect(text, context=ctx)
        spans = self._classifier.classify_and_resolve(raw_spans, text=text, context=ctx)
        if any(span.handling == EntityHandling.IRREVERSIBLE_REJECT for span in spans):
            raise PrivacyAuthSecretInputError()

    def depersonalize_text(
        self,
        text: str,
        *,
        principal: PrivacyPrincipal,
        trust_zone: TrustZone = TrustZone.USER_INPUT,
        allow_existing_tokens: bool = False,
        allowed_principals: Sequence[PrivacyPrincipal] = (),
        field_path: str | None = None,
        known_attributes: dict[str, str] | None = None,
        structured_hint: str | None = None,
        ttl_seconds: float | None = None,
    ) -> DepersonalizedResult:
        """Обезличивает произвольную строку текста согласно политике зоны доверия.

        Аргументы:
            text: Исходный текст.
            principal: Владелец данных и область изоляции токенов.
            trust_zone: Зона доверия источника текста.
            allow_existing_tokens: Разрешать ли сохранение уже существующих валидных токенов владельца.
            allowed_principals: Дополнительные области того же клиента при ``allow_existing_tokens=True``.
            field_path: Необязательный путь поля для структурного контекста.
            known_attributes: Необязательный словарь известных атрибутов клиента.
            structured_hint: Необязательная текстовая подсказка категории поля.
            ttl_seconds: Необязательный срок жизни создаваемых соответствий в секундах.

        Возвращает:
            Объект ``DepersonalizedResult`` с очищенным текстом, списком токенов и счётчиками.

        Вызывает:
            PrivacyAuthSecretInputError: В пользовательском вводе обнаружен секрет аутентификации.
        """
        if not isinstance(text, str):
            raise PrivacyStorageError("Для деперсонализации текста ожидается строка str.")
        if not text:
            return DepersonalizedResult(text="")

        working_text, tokens_used, neutralized_forged_count = self._prepare_token_refs(
            text,
            principal=principal,
            allow_existing_tokens=allow_existing_tokens,
            allowed_principals=allowed_principals,
        )

        ctx = DetectionContext(
            principal=principal,
            trust_zone=trust_zone,
            field_path=field_path,
            known_attributes=known_attributes or {},
            structured_hint=structured_hint,
        )
        raw_spans = self._detector.detect(working_text, context=ctx)
        spans = self._classifier.classify_and_resolve(raw_spans, text=working_text, context=ctx)

        # Проверяем запрещённые секреты во всех фрагментах строго ДО любых записей в PostgreSQL.
        if any(span.handling == EntityHandling.IRREVERSIBLE_REJECT for span in spans):
            raise PrivacyAuthSecretInputError()

        expires_at = _compute_expires_at(ttl_seconds)
        parts: list[str] = []
        cursor = 0
        redacted_secret_count = 0
        ambiguous_count = 0

        for span in spans:
            parts.append(working_text[cursor:span.start])
            if span.handling == EntityHandling.IRREVERSIBLE_REDACT:
                if span.category == EntityCategory.AUTH_SECRET:
                    parts.append(REDACTED_SECRET_PLACEHOLDER)
                    redacted_secret_count += 1
                else:
                    parts.append(redacted_placeholder_for_span(span))
            elif span.handling == EntityHandling.IRREVERSIBLE_AMBIGUOUS:
                parts.append(AMBIGUOUS_NUMBER_PLACEHOLDER)
                ambiguous_count += 1
            else:
                canonical_key = span.canonical_key or compute_canonical_key(
                    span.raw_text,
                    category=span.category,
                    is_partial_mask=span.is_partial_mask,
                )
                record = self._store.get_or_create_token(
                    principal=principal,
                    category=span.category,
                    original_value=span.raw_text,
                    canonical_key=canonical_key,
                    expires_at=expires_at,
                )
                parts.append(record.token)
                if record.token not in tokens_used:
                    tokens_used.append(record.token)
            cursor = span.end

        parts.append(working_text[cursor:])
        had_entities = bool(spans) or neutralized_forged_count > 0
        return DepersonalizedResult(
            text="".join(parts),
            tokens_used=tuple(tokens_used),
            neutralized_forged_count=neutralized_forged_count,
            redacted_secret_count=redacted_secret_count,
            ambiguous_count=ambiguous_count,
            had_entities=had_entities,
        )

    def tokenize_value(
        self,
        value: str,
        *,
        category: EntityCategory,
        principal: PrivacyPrincipal,
        field_path: str | None = None,
        canonical_hint: str | None = None,
        ttl_seconds: float | None = None,
    ) -> str:
        """Выдаёт контекстный токен вида ``[TAG_seq_hex]`` для конкретного структурированного значения.

        Аргументы:
            value: Исходное значение, включая частично маскированные номера карт, счетов или кошельков.
            category: Целевая категория сущности.
            principal: Владелец данных и область видимости.
            field_path: Необязательный путь поля структуры.
            canonical_hint: Необязательный идентификатор записи для различения одинаковых масок.
            ttl_seconds: Необязательное время жизни соответствия в секундах.

        Возвращает:
            Строку валидного токена ``[TAG_seq_hex]`` без исходных цифр и звёздочек.

        Вызывает:
            PrivacyAuthSecretInputError: Категория ``AUTH_SECRET`` либо в значении обнаружен секрет.
            PrivacyBindingError: Передан неподтверждённый внешний токен.
            PrivacyError: Категория не подлежит обратимой токенизации.
        """
        if category == EntityCategory.AUTH_SECRET:
            raise PrivacyAuthSecretInputError()
        if category == EntityCategory.AMBIGUOUS_NUMBER:
            raise PrivacyError(
                "Неоднозначный номер не подлежит обратимой токенизации.",
                code="privacy_ambiguous_not_tokenizable",
            )
        if category not in CATEGORY_TO_TAG:
            raise PrivacyStorageError(f"Категория {category.value} не поддерживается для токенизации.")
        if not isinstance(value, str) or not value.strip():
            raise PrivacyStorageError("Значение для токенизации должно быть непустой строкой.")

        stripped = value.strip()
        if TOKEN_REGEX.fullmatch(stripped) is not None:
            existing = self._store.verify_token(stripped, principal=principal)
            if existing is None or existing.category != category:
                raise PrivacyBindingError("Передан неподтверждённый или несовместимый по категории токен.")
            return stripped

        ctx = DetectionContext(principal=principal, trust_zone=TrustZone.USER_INPUT, field_path=field_path)
        raw_spans = self._detector.detect(value, context=ctx)
        spans = self._classifier.classify_and_resolve(raw_spans, text=value, context=ctx)
        if any(span.category == EntityCategory.AUTH_SECRET for span in spans):
            raise PrivacyAuthSecretInputError()

        is_mask = ("*" in value or "•" in value) or any(span.is_partial_mask for span in spans)
        canonical_key = compute_canonical_key(
            value,
            category=category,
            is_partial_mask=is_mask,
            canonical_hint=canonical_hint,
        )
        expires_at = _compute_expires_at(ttl_seconds)
        record = self._store.get_or_create_token(
            principal=principal,
            category=category,
            original_value=value,
            canonical_key=canonical_key,
            expires_at=expires_at,
        )
        return record.token

    def depersonalize_structured(
        self,
        data: Any,
        *,
        principal: PrivacyPrincipal,
        trust_zone: TrustZone = TrustZone.TRUSTED_TOOL,
        allow_existing_tokens: bool = False,
        allowed_principals: Sequence[PrivacyPrincipal] = (),
        field_path: str | None = None,
        known_attributes: dict[str, str] | None = None,
        ttl_seconds: float | None = None,
    ) -> Any:
        """Рекурсивно обезличивает словари, списки и строки с учётом политики каждого поля.

        Аргументы:
            data: Структурированные данные ответа инструмента или запроса.
            principal: Владелец данных и область изоляции.
            trust_zone: Зона доверия источника данных.
            allow_existing_tokens: Разрешать ли сохранение валидных токенов владельца.
            allowed_principals: Дополнительные области того же клиента.
            field_path: Начальный путь поля JSON.
            known_attributes: Известные атрибуты клиента.
            ttl_seconds: Необязательное время жизни соответствий в секундах.

        Возвращает:
            Глубокую копию структуры с сохранёнными техническими полями и обезличенными ПДн.
        """
        return self._depersonalize_node(
            data,
            principal=principal,
            trust_zone=trust_zone,
            allow_existing_tokens=allow_existing_tokens,
            allowed_principals=allowed_principals,
            field_path=field_path,
            known_attributes=known_attributes,
            sibling_context=None,
            ttl_seconds=ttl_seconds,
        )

    def _extract_sibling_context(self, mapping: Mapping[Any, Any]) -> str | None:
        """Извлекает локальный идентификатор карты, счёта или кошелька для различения одинаковых масок."""
        for key_name in SIBLING_ID_KEYS:
            if key_name in mapping:
                raw_id = mapping[key_name]
                if isinstance(raw_id, (str, int)) and not isinstance(raw_id, bool):
                    cleaned = str(raw_id).strip()
                    if cleaned:
                        return f"{key_name}={cleaned}"
        return None

    def _depersonalize_node(
        self,
        node: Any,
        *,
        principal: PrivacyPrincipal,
        trust_zone: TrustZone,
        allow_existing_tokens: bool,
        allowed_principals: Sequence[PrivacyPrincipal],
        field_path: str | None,
        known_attributes: dict[str, str] | None,
        sibling_context: str | None,
        ttl_seconds: float | None,
    ) -> Any:
        """Рекурсивно обрабатывает узел структуры данных с прокидыванием пути поля и контекста объекта."""
        if isinstance(node, Mapping):
            local_sibling = self._extract_sibling_context(node) or sibling_context
            result: dict[Any, Any] = {}
            for key, value in node.items():
                key_str = str(key)
                child_path = f"{field_path}.{key_str}" if field_path else key_str
                result[key] = self._depersonalize_node(
                    value,
                    principal=principal,
                    trust_zone=trust_zone,
                    allow_existing_tokens=allow_existing_tokens,
                    allowed_principals=allowed_principals,
                    field_path=child_path,
                    known_attributes=known_attributes,
                    sibling_context=local_sibling,
                    ttl_seconds=ttl_seconds,
                )
            return result

        if isinstance(node, list):
            return [
                self._depersonalize_node(
                    item,
                    principal=principal,
                    trust_zone=trust_zone,
                    allow_existing_tokens=allow_existing_tokens,
                    allowed_principals=allowed_principals,
                    field_path=field_path,
                    known_attributes=known_attributes,
                    sibling_context=sibling_context,
                    ttl_seconds=ttl_seconds,
                )
                for item in node
            ]

        if isinstance(node, tuple):
            return tuple(
                self._depersonalize_node(
                    item,
                    principal=principal,
                    trust_zone=trust_zone,
                    allow_existing_tokens=allow_existing_tokens,
                    allowed_principals=allowed_principals,
                    field_path=field_path,
                    known_attributes=known_attributes,
                    sibling_context=sibling_context,
                    ttl_seconds=ttl_seconds,
                )
                for item in node
            )

        if isinstance(node, int) and not isinstance(node, bool):
            leaf = extract_field_leaf(field_path)
            hint = PAYMENT_STRUCTURED_FIELDS.get(leaf) or resolve_field_path_hint(leaf)
            if leaf in STRICT_STRUCTURED_PII_FIELDS or hint in _NUMERIC_STRUCTURED_CATEGORIES:
                return self._depersonalize_scalar_str(
                    str(node),
                    principal=principal,
                    trust_zone=trust_zone,
                    allow_existing_tokens=allow_existing_tokens,
                    allowed_principals=allowed_principals,
                    field_path=field_path,
                    known_attributes=known_attributes,
                    sibling_context=sibling_context,
                    ttl_seconds=ttl_seconds,
                )
            return node

        if isinstance(node, str):
            return self._depersonalize_scalar_str(
                node,
                principal=principal,
                trust_zone=trust_zone,
                allow_existing_tokens=allow_existing_tokens,
                allowed_principals=allowed_principals,
                field_path=field_path,
                known_attributes=known_attributes,
                sibling_context=sibling_context,
                ttl_seconds=ttl_seconds,
            )

        return node

    def _depersonalize_preserved_str(
        self,
        text: str,
        *,
        principal: PrivacyPrincipal,
        trust_zone: TrustZone,
        allow_existing_tokens: bool,
        allowed_principals: Sequence[PrivacyPrincipal],
        field_path: str | None,
    ) -> str:
        """Сохраняет технические идентификаторы и числа, блокируя секреты и подделанные токены."""
        working, _, _ = self._prepare_token_refs(
            text,
            principal=principal,
            allow_existing_tokens=allow_existing_tokens,
            allowed_principals=allowed_principals,
        )
        ctx = DetectionContext(principal=principal, trust_zone=trust_zone, field_path=field_path)
        raw_spans = self._detector.detect_auth_secrets(working, context=ctx)
        spans = [
            span
            for span in self._classifier.classify_and_resolve(raw_spans, text=working, context=ctx)
            if span.category == EntityCategory.AUTH_SECRET
        ]
        if not spans:
            return working
        if any(span.handling == EntityHandling.IRREVERSIBLE_REJECT for span in spans):
            raise PrivacyAuthSecretInputError()
        parts: list[str] = []
        cursor = 0
        for span in spans:
            parts.append(working[cursor:span.start])
            parts.append(REDACTED_SECRET_PLACEHOLDER)
            cursor = span.end
        parts.append(working[cursor:])
        return "".join(parts)

    def _depersonalize_scalar_str(
        self,
        value: str,
        *,
        principal: PrivacyPrincipal,
        trust_zone: TrustZone,
        allow_existing_tokens: bool,
        allowed_principals: Sequence[PrivacyPrincipal],
        field_path: str | None,
        known_attributes: dict[str, str] | None,
        sibling_context: str | None,
        ttl_seconds: float | None,
    ) -> str:
        """Обрабатывает строковое поле структуры в соответствии с политикой пути поля."""
        if not value.strip():
            return value

        policy, field_cat = classify_structured_field(field_path)
        if policy == StructuredFieldPolicy.PRESERVE:
            return self._depersonalize_preserved_str(
                value,
                principal=principal,
                trust_zone=trust_zone,
                allow_existing_tokens=allow_existing_tokens,
                allowed_principals=allowed_principals,
                field_path=field_path,
            )

        if policy in (StructuredFieldPolicy.PAYMENT, StructuredFieldPolicy.DESTINATION):
            working, verified_tokens, _ = self._prepare_token_refs(
                value,
                principal=principal,
                allow_existing_tokens=allow_existing_tokens,
                allowed_principals=allowed_principals,
            )
            stripped = working.strip()
            if stripped in SAFE_PLACEHOLDERS or (
                TOKEN_REGEX.fullmatch(stripped) is not None and stripped in verified_tokens
            ):
                return working

            ctx = DetectionContext(
                principal=principal,
                trust_zone=trust_zone,
                field_path=field_path,
                known_attributes=known_attributes or {},
            )
            raw_spans = self._detector.detect(working, context=ctx)
            spans = self._classifier.classify_and_resolve(raw_spans, text=working, context=ctx)
            if any(span.handling == EntityHandling.IRREVERSIBLE_REJECT for span in spans):
                raise PrivacyAuthSecretInputError()

            has_secret = any(span.category == EntityCategory.AUTH_SECRET for span in spans)
            mask_spans = [span for span in spans if span.is_partial_mask]
            has_mask_chars = policy == StructuredFieldPolicy.PAYMENT and ("*" in working or "•" in working)
            if not has_secret and (mask_spans or has_mask_chars):
                target_cat = field_cat or (mask_spans[0].category if mask_spans else EntityCategory.ACCOUNT)
                return self.tokenize_value(
                    working,
                    category=target_cat,
                    principal=principal,
                    field_path=field_path,
                    canonical_hint=sibling_context,
                    ttl_seconds=ttl_seconds,
                )

            result = self.depersonalize_text(
                working,
                principal=principal,
                trust_zone=trust_zone,
                allow_existing_tokens=True if verified_tokens else allow_existing_tokens,
                allowed_principals=allowed_principals,
                field_path=field_path,
                known_attributes=known_attributes,
                ttl_seconds=ttl_seconds,
            )
            if not result.had_entities:
                leaf = extract_field_leaf(field_path)
                if policy == StructuredFieldPolicy.PAYMENT and leaf in STRICT_STRUCTURED_PII_FIELDS:
                    if field_cat is not None and not is_synthetic_identifier(stripped):
                        return self.tokenize_value(
                            working,
                            category=field_cat,
                            principal=principal,
                            field_path=field_path,
                            canonical_hint=sibling_context,
                            ttl_seconds=ttl_seconds,
                        )
                elif (
                    policy == StructuredFieldPolicy.DESTINATION
                    and _DEST_LOCAL_MOBILE_RE.fullmatch(stripped) is not None
                ):
                    return self.tokenize_value(
                        stripped,
                        category=EntityCategory.PHONE,
                        principal=principal,
                        field_path=field_path,
                        ttl_seconds=ttl_seconds,
                    )
            return result.text

        result = self.depersonalize_text(
            value,
            principal=principal,
            trust_zone=trust_zone,
            allow_existing_tokens=allow_existing_tokens,
            allowed_principals=allowed_principals,
            field_path=field_path,
            known_attributes=known_attributes,
            ttl_seconds=ttl_seconds,
        )
        return result.text
