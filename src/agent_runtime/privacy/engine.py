"""Предоставляет единый фасад обработки ПДн, контекст владельца и привязки подтверждений."""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from contextlib import contextmanager
import contextvars
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .classifier import PrivacyClassifier
from .context import DetectionContext, EmptyUserAttributeProvider, UserAttributeProvider
from .depersonalizer import Depersonalizer, _collect_token_candidates
from .detector import PrivacyDetector
from .models import (
    DepersonalizedResult,
    EntityCategory,
    EntityHandling,
    PrivacyDraftBinding,
    PrivacyPrincipal,
    TrustZone,
)
from .personalizer import Personalizer
from .policies import (
    AMBIGUOUS_NUMBER_PLACEHOLDER,
    REDACTED_SECRET_PLACEHOLDER,
    UNTRUSTED_REF_PLACEHOLDER,
    redacted_placeholder_for_span,
)
from .store import PrivacyStore, StateCipher
from .validator import EgressValidator, sanitize_exception_message, sanitize_log_text


@dataclass(frozen=True, slots=True)
class ActivePrivacyContext:
    """Хранит активный движок ПДн и допустимых владельцев в текущем ``contextvars``-потоке."""

    engine: "PrivacyEngine"
    principal: PrivacyPrincipal
    extra_allowed_principals: tuple[PrivacyPrincipal, ...] = ()


_ACTIVE_PRIVACY_CONTEXT: contextvars.ContextVar[ActivePrivacyContext | None] = contextvars.ContextVar(
    "agent_runtime_privacy_context",
    default=None,
)


def get_active_privacy_context() -> ActivePrivacyContext | None:
    """Возвращает активный контекст защиты ПДн из ``contextvars`` или ``None``.

    Возвращает:
        Текущий ``ActivePrivacyContext`` либо ``None``, если контекст не установлен.
    """
    return _ACTIVE_PRIVACY_CONTEXT.get()


def validate_active_llm_egress(
    *,
    instruction: str,
    message: str,
    response_schema: dict[str, Any] | None = None,
) -> None:
    """Проверяет исходящий запрос к LLM с учётом активного ``PrivacyEngine`` или автономного валидатора.

    Аргументы:
        instruction: Системная инструкция модели.
        message: Передаваемое сообщение.
        response_schema: Необязательная JSON-схема ответа.

    Вызывает:
        PrivacyEgressViolationError: Обнаружены сырые ПДн, секреты, маски или неподтверждённые токены.
    """
    active = _ACTIVE_PRIVACY_CONTEXT.get()
    if active is not None:
        active.engine.validate_llm_egress(
            instruction=instruction,
            message=message,
            response_schema=response_schema,
            principal=active.principal,
            extra_allowed_principals=active.extra_allowed_principals,
        )
        return
    EgressValidator().validate_llm_egress(
        instruction=instruction,
        message=message,
        response_schema=response_schema,
    )


class PrivacyEngine:
    """Объединяет хранилище, деперсонализацию, восстановление, egress-валидатор и привязки §13."""

    def __init__(
        self,
        store: PrivacyStore,
        *,
        attribute_provider: UserAttributeProvider | None = None,
        detector: PrivacyDetector | None = None,
        classifier: PrivacyClassifier | None = None,
        owns_store: bool = False,
    ) -> None:
        """Инициализирует единый движок защиты персональных данных.

        Аргументы:
            store: Изолированное хранилище соответствий и ключей ``PrivacyStore``.
            attribute_provider: Поставщик известных атрибутов клиента.
            detector: Необязательный детектор ПДн.
            classifier: Необязательный классификатор ПДн.
            owns_store: Закрывать ли переданный ``store`` при вызове ``close()``.
        """
        self._store = store
        self._owns_store = owns_store
        self._attribute_provider: UserAttributeProvider = (
            attribute_provider if attribute_provider is not None else EmptyUserAttributeProvider()
        )
        self._detector = detector if detector is not None else PrivacyDetector()
        self._classifier = classifier if classifier is not None else PrivacyClassifier()
        self._depersonalizer = Depersonalizer(
            self._store,
            detector=self._detector,
            classifier=self._classifier,
        )
        self._personalizer = Personalizer(self._store)
        self._validator = EgressValidator(
            self._store,
            detector=self._detector,
            classifier=self._classifier,
            attribute_provider=self._attribute_provider,
        )

    @classmethod
    def from_db_path(
        cls,
        db_path: str | Path,
        *,
        key_file: str | Path | None = None,
        attribute_provider: UserAttributeProvider | None = None,
    ) -> "PrivacyEngine":
        """Создаёт движок ПДн на базе PostgreSQL.

        Аргументы:
            db_path: Базовый путь локального файла ключа.
            key_file: Необязательный путь к файлу ключа ПДн.
            attribute_provider: Необязательный поставщик известных атрибутов клиента.

        Возвращает:
            Готовый экземпляр ``PrivacyEngine``, владеющий жизненным циклом ``PrivacyStore``.
        """
        store = PrivacyStore(db_path, key_file=key_file)
        return cls(store, attribute_provider=attribute_provider, owns_store=True)

    @classmethod
    def for_runtime(
        cls,
        *,
        attribute_provider: UserAttributeProvider | None = None,
    ) -> "PrivacyEngine":
        """Открывает хранилище PostgreSQL с общим ключом рантайма."""
        store = PrivacyStore()
        return cls(store, attribute_provider=attribute_provider, owns_store=True)

    @property
    def store(self) -> PrivacyStore:
        """Возвращает используемое хранилище соответствий ``PrivacyStore``."""
        return self._store

    @property
    def state_cipher(self) -> StateCipher:
        """Возвращает шифратор прикладного состояния ``StateCipher``."""
        return self._store.state_cipher

    @property
    def validator(self) -> EgressValidator:
        """Возвращает валидатор исходящего трафика к LLM."""
        return self._validator

    @property
    def attribute_provider(self) -> UserAttributeProvider:
        """Возвращает поставщика известных атрибутов клиента."""
        return self._attribute_provider

    @contextmanager
    def use_principal(
        self,
        principal: PrivacyPrincipal,
        extra_allowed_principals: Sequence[PrivacyPrincipal] = (),
    ) -> Iterator[ActivePrivacyContext]:
        """Устанавливает активного владельца и движок ПДн в ``contextvars`` для текущего потока.

        Аргументы:
            principal: Основной владелец данных и область видимости.
            extra_allowed_principals: Дополнительные разрешённые области того же клиента.

        Возвращает:
            Контекстный менеджер с объектом ``ActivePrivacyContext``.
        """
        ctx = ActivePrivacyContext(
            engine=self,
            principal=principal,
            extra_allowed_principals=tuple(extra_allowed_principals),
        )
        token = _ACTIVE_PRIVACY_CONTEXT.set(ctx)
        try:
            yield ctx
        finally:
            _ACTIVE_PRIVACY_CONTEXT.reset(token)

    def close(self) -> None:
        """Закрывает внутреннее хранилище ``PrivacyStore``, если оно принадлежит движку."""
        if self._owns_store:
            self._store.close()

    def __enter__(self) -> "PrivacyEngine":
        """Поддерживает контекстный менеджер ``with`` для закрытия ресурсов движка."""
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Закрывает движок при выходе из блока ``with``."""
        self.close()

    def _known_attributes(self, client_id: str | None) -> dict[str, str]:
        """Загружает известные атрибуты клиента через поставщика без ошибок при ``None``."""
        if not client_id:
            return {}
        return self._attribute_provider.get_user_attributes(client_id)

    def scan_user_input_or_raise(
        self,
        text: str,
        *,
        principal: PrivacyPrincipal | None = None,
        field_path: str | None = None,
    ) -> None:
        """Проверяет пользовательский ввод на наличие секретов ДО любой записи в БД.

        Аргументы:
            text: Исходный пользовательский текст.
            principal: Необязательный владелец контекста.
            field_path: Необязательный путь поля.

        Вызывает:
            PrivacyAuthSecretInputError: В тексте обнаружены секреты аутентификации или ключи.
        """
        known = self._known_attributes(principal.owner_client_id if principal is not None else None)
        self._depersonalizer.scan_user_input_or_raise(
            text,
            principal=principal,
            field_path=field_path,
            known_attributes=known,
        )

    def depersonalize_text(
        self,
        text: str,
        *,
        principal: PrivacyPrincipal,
        trust_zone: TrustZone = TrustZone.USER_INPUT,
        allow_existing_tokens: bool = False,
        allowed_principals: Sequence[PrivacyPrincipal] = (),
        field_path: str | None = None,
        ttl_seconds: float | None = None,
    ) -> DepersonalizedResult:
        """Обезличивает текст согласно зоне доверия и выдаёт токены в области ``principal``.

        Аргументы:
            text: Исходный текст.
            principal: Владелец и область изоляции токенов.
            trust_zone: Зона доверия текста.
            allow_existing_tokens: Допускать ли уже существующие валидные токены этого владельца.
            allowed_principals: Дополнительные области того же клиента при ``allow_existing_tokens=True``.
            field_path: Необязательный путь поля JSON.
            ttl_seconds: Необязательный срок жизни соответствий в секундах.

        Возвращает:
            Результат ``DepersonalizedResult`` с очищенным текстом и перечнем токенов.
        """
        known = self._known_attributes(principal.owner_client_id)
        return self._depersonalizer.depersonalize_text(
            text,
            principal=principal,
            trust_zone=trust_zone,
            allow_existing_tokens=allow_existing_tokens,
            allowed_principals=allowed_principals,
            field_path=field_path,
            known_attributes=known,
            ttl_seconds=ttl_seconds,
        )

    def depersonalize_structured(
        self,
        data: Any,
        *,
        principal: PrivacyPrincipal,
        trust_zone: TrustZone = TrustZone.TRUSTED_TOOL,
        allow_existing_tokens: bool = False,
        allowed_principals: Sequence[PrivacyPrincipal] = (),
        field_path: str | None = None,
        ttl_seconds: float | None = None,
    ) -> Any:
        """Рекурсивно обезличивает словари, списки и поля с сохранением технических идентификаторов.

        Аргументы:
            data: Исходная структура данных.
            principal: Владелец и область изоляции токенов.
            trust_zone: Зона доверия источника данных.
            allow_existing_tokens: Допускать ли сохранение валидных токенов владельца.
            allowed_principals: Дополнительные области того же клиента.
            field_path: Начальный путь поля.
            ttl_seconds: Необязательный срок жизни соответствий в секундах.

        Возвращает:
            Обезличенную глубокую копию структуры данных.
        """
        known = self._known_attributes(principal.owner_client_id)
        return self._depersonalizer.depersonalize_structured(
            data,
            principal=principal,
            trust_zone=trust_zone,
            allow_existing_tokens=allow_existing_tokens,
            allowed_principals=allowed_principals,
            field_path=field_path,
            known_attributes=known,
            ttl_seconds=ttl_seconds,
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
        """Выдаёт контекстный токен для одного структурированного значения или маски.

        Аргументы:
            value: Исходное или частично маскированное значение.
            category: Категория сущности.
            principal: Владелец и область видимости.
            field_path: Необязательный путь поля.
            canonical_hint: Дополнительный идентификатор записи для различения одинаковых масок.
            ttl_seconds: Необязательный срок жизни соответствия в секундах.

        Возвращает:
            Токен формата ``[TAG_seq_hex]``.
        """
        return self._depersonalizer.tokenize_value(
            value,
            category=category,
            principal=principal,
            field_path=field_path,
            canonical_hint=canonical_hint,
            ttl_seconds=ttl_seconds,
        )

    def resolve_token(
        self,
        token: str,
        *,
        principal: PrivacyPrincipal,
        allowed_principals: Sequence[PrivacyPrincipal] = (),
        strict: bool = False,
    ) -> str:
        """Восстанавливает исходное значение одного токена с проверкой прав и срока действия.

        Аргументы:
            token: Токен формата ``[TAG_seq_hex]``.
            principal: Владелец данных и область видимости.
            allowed_principals: Дополнительные области того же клиента.
            strict: Выбрасывать ``PrivacyBindingError`` при отказе проверки.

        Возвращает:
            Исходное значение токена либо ``[UNTRUSTED_REF]`` при ``strict=False``.
        """
        return self._personalizer.resolve_token(
            token,
            principal=principal,
            allowed_principals=allowed_principals,
            strict=strict,
        )

    def personalize_text(
        self,
        text: str,
        *,
        principal: PrivacyPrincipal,
        allowed_principals: Sequence[PrivacyPrincipal] = (),
        strict: bool = False,
    ) -> str:
        """Восстанавливает все подтверждённые токены владельца в тексте.

        Аргументы:
            text: Текст ответа или параметров с токенами.
            principal: Владелец данных и область видимости.
            allowed_principals: Дополнительные области того же клиента.
            strict: Выбрасывать ``PrivacyBindingError`` для чужих, просроченных или подделанных токенов.

        Возвращает:
            Текст с восстановленными значениями или ``[UNTRUSTED_REF]`` (при ``strict=False``).
        """
        return self._personalizer.personalize_text(
            text,
            principal=principal,
            allowed_principals=allowed_principals,
            strict=strict,
        )

    def personalize_structured(
        self,
        data: Any,
        *,
        principal: PrivacyPrincipal,
        allowed_principals: Sequence[PrivacyPrincipal] = (),
        strict: bool = False,
    ) -> Any:
        """Рекурсивно восстанавливает все подтверждённые токены владельца в структуре данных.

        Аргументы:
            data: Структура данных с токенами.
            principal: Владелец данных.
            allowed_principals: Дополнительные области того же клиента.
            strict: Выбрасывать ``PrivacyBindingError`` при невалидных токенах.

        Возвращает:
            Восстановленную структуру данных.
        """
        return self._personalizer.personalize_structured(
            data,
            principal=principal,
            allowed_principals=allowed_principals,
            strict=strict,
        )

    def redact_rag_text(
        self,
        text: str,
        *,
        principal: PrivacyPrincipal | None = None,
        scope_id: str = "rag",
    ) -> str:
        """Необратимо очищает фрагмент документа RAG без записи соответствий в БД.

        Аргументы:
            text: Текст фрагмента из базы знаний или поиска.
            principal: Необязательный владелец контекста для учёта его известных атрибутов.
            scope_id: Необязательный идентификатор контекста документа для диагностики.

        Возвращает:
            Очищенный текст с заменой всех токенов на ``[UNTRUSTED_REF]``, секретов на
            ``[REDACTED_SECRET]`` и ПДн на ``[REDACTED_<TAG>]``.
        """
        _ = scope_id
        known = self._known_attributes(principal.owner_client_id if principal is not None else None)
        return self.redact_fragment(text, self._detector, self._classifier, principal, known)

    @staticmethod
    def redact_fragment(
        text: str,
        detector: PrivacyDetector,
        classifier: PrivacyClassifier,
        principal: PrivacyPrincipal | None,
        known: dict[str, str],
    ) -> str:
        """Очищает автономные выдержки RAG без подключения к хранилищу."""
        if not isinstance(text, str):
            raise TypeError("Для редактирования текста RAG ожидается строка str.")
        if not text:
            return ""

        candidates = _collect_token_candidates(text)
        if candidates:
            buf: list[str] = []
            cursor = 0
            for start, end, _, _ in candidates:
                buf.append(text[cursor:start])
                buf.append(UNTRUSTED_REF_PLACEHOLDER)
                cursor = end
            buf.append(text[cursor:])
            working = "".join(buf)
        else:
            working = text

        ctx = DetectionContext(
            principal=principal,
            trust_zone=TrustZone.UNTRUSTED_RAG,
            known_attributes=known,
        )
        raw_spans = detector.detect(working, context=ctx)
        spans = classifier.classify_and_resolve(raw_spans, text=working, context=ctx)
        if not spans:
            return working

        parts: list[str] = []
        cursor = 0
        for span in spans:
            parts.append(working[cursor:span.start])
            if span.category == EntityCategory.AUTH_SECRET:
                parts.append(REDACTED_SECRET_PLACEHOLDER)
            elif span.handling == EntityHandling.IRREVERSIBLE_AMBIGUOUS:
                parts.append(AMBIGUOUS_NUMBER_PLACEHOLDER)
            else:
                parts.append(redacted_placeholder_for_span(span))
            cursor = span.end
        parts.append(working[cursor:])
        return "".join(parts)

    def redact_error_or_log(self, text_or_exc: str | BaseException) -> str:
        """Санитизирует строку лога или исключение без записи в БД и без раскрытия ``input_value``.

        Аргументы:
            text_or_exc: Текст ошибки/журнала либо экземпляр исключения.

        Возвращает:
            Безопасную очищенную строку.
        """
        if isinstance(text_or_exc, BaseException):
            return sanitize_exception_message(text_or_exc)
        return sanitize_log_text(text_or_exc)

    def validate_llm_egress(
        self,
        *,
        instruction: str,
        message: str,
        response_schema: dict[str, Any] | None = None,
        principal: PrivacyPrincipal | None = None,
        extra_allowed_principals: Sequence[PrivacyPrincipal] = (),
    ) -> None:
        """Проверяет исходящий запрос к LLM перед его отправкой за пределы доверенного контура.

        Аргументы:
            instruction: Системная инструкция модели.
            message: Сообщение для модели.
            response_schema: Необязательная JSON-схема ответа.
            principal: Владелец контекста; при ``None`` берётся из активного ``use_principal``.
            extra_allowed_principals: Дополнительные разрешённые области того же клиента.

        Вызывает:
            PrivacyEgressViolationError: Обнаружены сырые ПДн, секреты, маски или чужие/поддельные токены.
        """
        effective_principal = principal
        effective_extra = tuple(extra_allowed_principals)
        if effective_principal is None:
            active = _ACTIVE_PRIVACY_CONTEXT.get()
            if active is not None and active.engine is self:
                effective_principal = active.principal
                if not effective_extra:
                    effective_extra = active.extra_allowed_principals

        self._validator.validate_llm_egress(
            instruction=instruction,
            message=message,
            response_schema=response_schema,
            principal=effective_principal,
            extra_allowed_principals=effective_extra,
        )

    def create_draft_binding(
        self,
        *,
        operation_id: str,
        client_id: str,
        thread_id: str,
        domain: str,
        draft_hash: str,
        resolved_details: Any,
        tokens: Sequence[str] = (),
        expires_at: str | None = None,
        ttl_seconds: float = 900.0,
        allowed_principals: Sequence[PrivacyPrincipal] = (),
    ) -> PrivacyDraftBinding:
        """Создаёт криптографическую привязку черновика операции §13 к её деталям и токенам.

        Аргументы:
            operation_id: Идентификатор операции.
            client_id: Идентификатор клиента-владельца.
            thread_id: Идентификатор потока диалога.
            domain: Домен операции.
            draft_hash: Хэш черновика.
            resolved_details: Подтверждаемые расшифрованные реквизиты.
            tokens: Токены ПДн, связанные с черновиком.
            expires_at: Необязательное явное время истечения в ISO-8601 UTC.
            ttl_seconds: Срок действия в секундах при отсутствии ``expires_at``.
            allowed_principals: Дополнительные области того же клиента.

        Возвращает:
            Созданный объект ``PrivacyDraftBinding``.
        """
        effective_allowed = list(allowed_principals)
        active = _ACTIVE_PRIVACY_CONTEXT.get()
        if active is not None and active.engine is self:
            if active.principal.owner_client_id == client_id:
                effective_allowed.append(active.principal)
            for extra in active.extra_allowed_principals:
                if extra.owner_client_id == client_id:
                    effective_allowed.append(extra)

        return self._store.create_draft_binding(
            operation_id=operation_id,
            client_id=client_id,
            thread_id=thread_id,
            domain=domain,
            draft_hash=draft_hash,
            resolved_details=resolved_details,
            tokens=tokens,
            expires_at=expires_at,
            ttl_seconds=ttl_seconds,
            allowed_principals=effective_allowed,
        )

    def verify_draft_binding(
        self,
        *,
        operation_id: str,
        client_id: str,
        thread_id: str,
        domain: str,
        draft_hash: str,
        resolved_details: Any,
        consume: bool = False,
        allow_consumed: bool = False,
    ) -> PrivacyDraftBinding:
        """Проверяет привязку подтверждаемой операции §13 и при ``consume=True`` погашает её.

        Аргументы:
            operation_id: Идентификатор операции.
            client_id: Идентификатор клиента-владельца.
            thread_id: Идентификатор потока диалога.
            domain: Домен операции.
            draft_hash: Хэш черновика.
            resolved_details: Фактические расшифрованные детали исполнения.
            consume: Атомарно пометить привязку использованной.
            allow_consumed: Допускать уже погашенную привязку только для read-only сверки.

        Возвращает:
            Проверенный объект ``PrivacyDraftBinding``.

        Вызывает:
            PrivacyBindingError: При любом нарушении привязки, просрочке, подмене или повторе.
        """
        return self._store.verify_draft_binding(
            operation_id=operation_id,
            client_id=client_id,
            thread_id=thread_id,
            domain=domain,
            draft_hash=draft_hash,
            resolved_details=resolved_details,
            consume=consume,
            allow_consumed=allow_consumed,
        )

    def consume_draft_binding(
        self,
        *,
        operation_id: str,
        client_id: str,
        thread_id: str,
        domain: str,
        draft_hash: str,
        resolved_details: Any,
    ) -> PrivacyDraftBinding:
        """Проверяет и атомарно погашает одноразовую привязку подтверждаемой операции §13.

        Аргументы:
            operation_id: Идентификатор операции.
            client_id: Идентификатор клиента-владельца.
            thread_id: Идентификатор потока диалога.
            domain: Домен операции.
            draft_hash: Хэш черновика.
            resolved_details: Фактические расшифрованные детали исполнения.

        Возвращает:
            Погашенный объект ``PrivacyDraftBinding`` с ``consumed=True``.
        """
        return self._store.consume_draft_binding(
            operation_id=operation_id,
            client_id=client_id,
            thread_id=thread_id,
            domain=domain,
            draft_hash=draft_hash,
            resolved_details=resolved_details,
        )
