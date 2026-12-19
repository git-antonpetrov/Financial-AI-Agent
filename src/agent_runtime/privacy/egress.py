"""Реализует проверку исходящего трафика к LLM (egress) и санитизацию логов и исключений."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import logging
import traceback
from typing import Any

from .classifier import PrivacyClassifier
from .context import DetectionContext, UserAttributeProvider
from .depersonalizer import _collect_token_candidates
from .detector import PrivacyDetector
from .errors import PrivacyEgressViolationError, PrivacyError, PrivacyStorageError
from .models import EntityCategory, EntityHandling, PrivacyPrincipal, TrustZone
from .policies import (
    AMBIGUOUS_NUMBER_PLACEHOLDER,
    REDACTED_SECRET_PLACEHOLDER,
    REDACTED_TAG_REGEX,
    redacted_placeholder_for_span,
)
from .store import PrivacyStore

_LOG_DETECTOR = PrivacyDetector()
_LOG_CLASSIFIER = PrivacyClassifier()


def _is_pydantic_validation_error(exc: BaseException) -> bool:
    """Определяет экземпляр Pydantic ``ValidationError`` без импорта ``pydantic`` на уровне модуля."""
    if not callable(getattr(exc, "errors", None)):
        return False
    return any(
        cls.__name__ == "ValidationError" and cls.__module__.startswith("pydantic")
        for cls in type(exc).__mro__
    )


def sanitize_log_text(text: str) -> str:
    """Редактирует секреты, частичные маски и ПДн в строке журнала или ошибки без записи в БД.

    Аргументы:
        text: Исходная строка сообщения журнала или текста ошибки.

    Возвращает:
        Очищенную строку с плейсхолдерами ``[REDACTED_SECRET]``, ``[REDACTED_<TAG>]`` и ``[CARD_MASKED]``.
    """
    if isinstance(text, BaseException):
        return sanitize_exception_message(text)
    raw = text if isinstance(text, str) else str(text)
    if not raw:
        return ""

    ctx = DetectionContext(trust_zone=TrustZone.LOG_ERROR)
    raw_spans = _LOG_DETECTOR.detect(raw, context=ctx)
    spans = _LOG_CLASSIFIER.classify_and_resolve(raw_spans, text=raw, context=ctx)
    if not spans:
        return raw

    parts: list[str] = []
    cursor = 0
    for span in spans:
        parts.append(raw[cursor:span.start])
        if span.category == EntityCategory.AUTH_SECRET:
            parts.append(REDACTED_SECRET_PLACEHOLDER)
        elif span.category == EntityCategory.AMBIGUOUS_NUMBER or span.handling == EntityHandling.IRREVERSIBLE_AMBIGUOUS:
            parts.append(AMBIGUOUS_NUMBER_PLACEHOLDER)
        else:
            parts.append(redacted_placeholder_for_span(span))
        cursor = span.end
    parts.append(raw[cursor:])
    return "".join(parts)


def _format_error_location(loc: Any) -> str:
    """Преобразует кортеж пути ошибки Pydantic в безопасную строку вида ``a.b[0]``."""
    if not isinstance(loc, (list, tuple)):
        return sanitize_log_text(str(loc))
    parts: list[str] = []
    for item in loc:
        if isinstance(item, int):
            if parts:
                parts[-1] = f"{parts[-1]}[{item}]"
            else:
                parts.append(f"[{item}]")
        else:
            parts.append(sanitize_log_text(str(item)))
    return ".".join(parts) if parts else "root"


def sanitize_exception_message(exc: BaseException) -> str:
    """Формирует безопасное сообщение об исключении без утечки ``input_value`` и ПДн.

    Аргументы:
        exc: Возникшее исключение.

    Возвращает:
        Санитизированную строку описания ошибки; для Pydantic ``ValidationError`` сырой ``str(exc)``
        никогда не вызывается.
    """
    if isinstance(exc, PrivacyError):
        return exc.safe_message

    if _is_pydantic_validation_error(exc):
        errors_fn = getattr(exc, "errors")
        try:
            raw_errors = errors_fn(include_url=False, include_context=False, include_input=False)
        except TypeError:
            raw_errors = errors_fn()

        formatted_items: list[str] = []
        if isinstance(raw_errors, Sequence):
            for entry in raw_errors[:8]:
                if not isinstance(entry, Mapping):
                    continue
                loc_str = _format_error_location(entry.get("loc", ()))
                err_type = sanitize_log_text(str(entry.get("type", "validation_error")))
                safe_msg = sanitize_log_text(str(entry.get("msg", "Некорректное значение.")))
                formatted_items.append(f"{loc_str} [{err_type}]: {safe_msg}")
            if len(raw_errors) > 8:
                formatted_items.append(f"... (+{len(raw_errors) - 8})")

        if formatted_items:
            return f"ValidationError: {'; '.join(formatted_items)}"
        return "ValidationError: ошибка валидации входных данных."

    raw_text = str(exc)
    if not raw_text.strip():
        return type(exc).__name__
    return sanitize_log_text(raw_text)


def _sanitize_log_args(args: Any) -> Any:
    """Рекурсивно санитизирует аргументы записи журнала при отказе форматирования."""
    if isinstance(args, BaseException):
        return sanitize_exception_message(args)
    if isinstance(args, str):
        return sanitize_log_text(args)
    if isinstance(args, tuple):
        return tuple(_sanitize_log_args(item) for item in args)
    if isinstance(args, list):
        return [_sanitize_log_args(item) for item in args]
    if isinstance(args, Mapping):
        return {key: _sanitize_log_args(val) for key, val in args.items()}
    return args


class PrivacyLogFilter(logging.Filter):
    """Фильтр стандартного ``logging``, очищающий ``msg``, ``args`` и трассировку исключений."""

    def filter(self, record: logging.LogRecord) -> bool:
        """Санитизирует поля записи журнала на месте и пропускает запись далее.

        Аргументы:
            record: Экземпляр ``logging.LogRecord``.

        Возвращает:
            Всегда ``True``.
        """
        if record.args:
            if isinstance(record.msg, BaseException):
                record.msg = sanitize_exception_message(record.msg)
                record.args = None
            else:
                try:
                    formatted = record.getMessage()
                    record.msg = sanitize_log_text(formatted)
                    record.args = None
                except (TypeError, ValueError):
                    record.msg = sanitize_log_text(str(record.msg))
                    record.args = _sanitize_log_args(record.args)
        else:
            if isinstance(record.msg, BaseException):
                record.msg = sanitize_exception_message(record.msg)
            elif isinstance(record.msg, str):
                record.msg = sanitize_log_text(record.msg)
            else:
                record.msg = sanitize_log_text(str(record.msg))

        if record.exc_text:
            record.exc_text = sanitize_log_text(record.exc_text)

        if isinstance(record.exc_info, tuple) and len(record.exc_info) == 3 and record.exc_info[1] is not None:
            exc_val = record.exc_info[1]
            tb = record.exc_info[2]
            tb_text = "".join(traceback.format_tb(tb)) if tb is not None else ""
            exc_summary = f"{type(exc_val).__name__}: {sanitize_exception_message(exc_val)}"
            combined = f"Traceback (sanitized):\n{tb_text}{exc_summary}" if tb_text else exc_summary
            record.exc_text = sanitize_log_text(combined)
            record.exc_info = None

        if isinstance(record.stack_info, str):
            record.stack_info = sanitize_log_text(record.stack_info)

        return True


def _collect_schema_strings(node: Any, out: list[str]) -> None:
    """Собирает ключи и значения схемы, включая числовые реквизиты в enum и const."""
    if node is None or isinstance(node, bool):
        return
    if isinstance(node, (str, int, float)):
        out.append(str(node))
        return
    if isinstance(node, Mapping):
        for key, value in node.items():
            if not isinstance(key, str):
                raise PrivacyEgressViolationError("В схеме модели допускаются только строковые ключи.")
            out.append(key)
            _collect_schema_strings(value, out)
        return
    if isinstance(node, Sequence) and not isinstance(node, (bytes, bytearray)):
        for item in node:
            _collect_schema_strings(item, out)
        return
    raise PrivacyEgressViolationError("Недопустимый тип данных схемы модели.")


def _inside_redacted_marker(start: int, end: int, text: str) -> bool:
    """Проверяет, находится ли фрагмент целиком внутри безопасного маркера ``[REDACTED_*]``."""
    for match in REDACTED_TAG_REGEX.finditer(text):
        if match.start() <= start and end <= match.end():
            return True
    return False


class EgressValidator:
    """Блокирует передачу незащищённых ПДн, секретов, масок и чужих токенов во внешний LLM."""

    def __init__(
        self,
        store: PrivacyStore | None = None,
        *,
        detector: PrivacyDetector | None = None,
        classifier: PrivacyClassifier | None = None,
        attribute_provider: UserAttributeProvider | None = None,
    ) -> None:
        """Инициализирует валидатор исходящего трафика к модели.

        Аргументы:
            store: Необязательное хранилище соответствий; при его отсутствии токены ПДн запрещены.
            detector: Необязательный детектор ПДн.
            classifier: Необязательный классификатор ПДн.
            attribute_provider: Необязательный поставщик известных атрибутов клиента.
        """
        self._store = store
        self._detector = detector if detector is not None else PrivacyDetector()
        self._classifier = classifier if classifier is not None else PrivacyClassifier()
        self._attribute_provider = attribute_provider

    def _validate_text_surface(
        self,
        text: str,
        *,
        surface: str,
        principal: PrivacyPrincipal | None,
        extra_allowed_principals: Sequence[PrivacyPrincipal],
        known_attributes: dict[str, str],
    ) -> None:
        """Проверяет одну текстовую поверхность перед отправкой в LLM."""
        if not isinstance(text, str):
            raise PrivacyEgressViolationError(f"Параметр {surface} для модели должен быть строкой.")
        if not text:
            return

        for _, _, token_text, is_obfuscated in _collect_token_candidates(text):
            if is_obfuscated:
                raise PrivacyEgressViolationError(
                    f"Обнаружен обфусцированный токен ПДн в параметре {surface} перед отправкой модели."
                )
            if self._store is None or principal is None:
                raise PrivacyEgressViolationError(
                    f"Передача токенов ПДн в {surface} без активного хранилища и владельца запрещена."
                )
            try:
                record = self._store.verify_token(
                    token_text,
                    principal=principal,
                    allowed_principals=extra_allowed_principals,
                )
            except PrivacyStorageError as exc:
                raise PrivacyEgressViolationError(
                    f"Не удалось подтвердить целостность токена ПДн в {surface}."
                ) from exc
            if record is None:
                raise PrivacyEgressViolationError(
                    f"Передача неподтверждённого, просроченного или чужого токена в {surface} заблокирована."
                )

        ctx = DetectionContext(
            principal=principal,
            trust_zone=TrustZone.USER_INPUT,
            known_attributes=known_attributes,
        )
        raw_spans = self._detector.detect(text, context=ctx)
        spans = self._classifier.classify_and_resolve(raw_spans, text=text, context=ctx)
        for span in spans:
            if _inside_redacted_marker(span.start, span.end, text):
                continue
            raise PrivacyEgressViolationError(
                f"Обнаружена попытка передачи незащищённых данных, секрета или маски в {surface}."
            )

    def validate_llm_egress(
        self,
        *,
        instruction: str,
        message: str,
        response_schema: dict[str, Any] | None = None,
        principal: PrivacyPrincipal | None = None,
        extra_allowed_principals: Sequence[PrivacyPrincipal] = (),
    ) -> None:
        """Выполняет fail-closed проверку системной инструкции, сообщения и JSON-схемы перед LLM.

        Аргументы:
            instruction: Системная инструкция для модели.
            message: Пользовательское сообщение или контекст вызова.
            response_schema: Необязательная JSON-схема структурированного ответа.
            principal: Активный владелец данных и область видимости.
            extra_allowed_principals: Дополнительные разрешённые области того же клиента.

        Вызывает:
            PrivacyEgressViolationError: Обнаружены сырые ПДн, секреты, частичные маски
                либо неподтверждённые/чужие токены.
        """
        known_attributes: dict[str, str] = {}
        if principal is not None and self._attribute_provider is not None:
            known_attributes = self._attribute_provider.get_user_attributes(principal.owner_client_id)

        self._validate_text_surface(
            instruction,
            surface="instruction",
            principal=principal,
            extra_allowed_principals=extra_allowed_principals,
            known_attributes=known_attributes,
        )
        self._validate_text_surface(
            message,
            surface="message",
            principal=principal,
            extra_allowed_principals=extra_allowed_principals,
            known_attributes=known_attributes,
        )

        if response_schema is not None:
            schema_strings: list[str] = []
            _collect_schema_strings(response_schema, schema_strings)
            for schema_str in schema_strings:
                self._validate_text_surface(
                    schema_str,
                    surface="response_schema",
                    principal=principal,
                    extra_allowed_principals=extra_allowed_principals,
                    known_attributes=known_attributes,
                )
