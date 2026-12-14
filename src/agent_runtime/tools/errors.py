"""Определяет иерархию безопасных ошибок общего слоя финансовых инструментов."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from enum import Enum
import re
from typing import Any

from ..privacy.models import TOKEN_REGEX
from ..privacy.policies import REDACTED_SECRET_PLACEHOLDER, UNTRUSTED_REF_PLACEHOLDER
from ..privacy.validator import sanitize_exception_message, sanitize_log_text

_MAX_ERROR_MESSAGE_LENGTH = 360
_MAX_DETAIL_STRING_LENGTH = 128

_FORBIDDEN_DETAIL_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "password",
        "passwd",
        "secret",
        "client_secret",
        "api_key",
        "private_key",
        "cookie",
        "cookies",
        "set_cookie",
        "authorization",
        "headers",
        "body",
        "raw_body",
        "raw_response",
        "response_body",
        "traceback",
        "stack_trace",
        "stacktrace",
        "pan",
        "card_number",
        "account_number",
        "wallet_number",
        "pin",
        "cvv",
        "otp",
        "totp",
    }
)

_HTTP_HEADER_VALUE_RE = re.compile(
    r"(?i)\b(?:authorization|cookie|set-cookie|x-proxy-secret|x-bank-signature|x-agent-cert|"
    r"x-api-key|proxy-authorization)\s*[:=]\s*[^\s,;]+"
)
_AUTH_SCHEME_RE = re.compile(r"(?i)\b(?:bearer|basic)\s+[A-Za-z0-9\-._~+/]+=*")
_URL_RE = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
_TRACEBACK_RE = re.compile(r"(?is)traceback\s*\(most recent call last\).*")
_FILE_LINE_RE = re.compile(r'(?i)\bfile\s+"[^"]+",\s+line\s+\d+')
_WIN_PATH_RE = re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:\\[^\s\"'<>|]+")
_POSIX_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9])/(?:app|etc|home|opt|root|run|srv|tmp|usr|var|Users|Windows|mnt|proc)/[^\s\"']+"
)
_WHITESPACE_RE = re.compile(r"\s+")
_RAW_JSON_BODY_RE = re.compile(r'\{[^{}]{80,}\}|\[[^\[\]]{80,}\]')
_HTML_BODY_RE = re.compile(r"(?is)<(?:!doctype|html|head|body)\b.*")


class ToolErrorCode(str, Enum):
    """Перечисляет машиночитаемые коды ошибок выполнения финансовых инструментов."""

    TOOL_NOT_FOUND = "tool_not_found"
    TOOL_UNAVAILABLE = "tool_unavailable"
    PROVIDER_NOT_CONNECTED = "provider_not_connected"
    PROVIDER_UNAVAILABLE = "provider_unavailable"
    CONNECTION_DISABLED = "connection_disabled"
    AMBIGUOUS_CONNECTION = "ambiguous_connection"
    OPERATION_UNSUPPORTED = "operation_unsupported"
    INSUFFICIENT_PERMISSIONS = "insufficient_permissions"
    AUTHORIZATION_REQUIRED = "authorization_required"
    CONFIRMATION_REQUIRED = "confirmation_required"
    CONFIRMATION_EXPIRED = "confirmation_expired"
    PRIVACY_CONSENT_REQUIRED = "privacy_consent_required"
    INVALID_TOOL_PARAMETERS = "invalid_tool_parameters"
    DOMAIN_CONSTRAINT = "domain_constraint"
    IDEMPOTENCY_CONFLICT = "idempotency_conflict"
    OPERATION_REJECTED = "operation_rejected"
    TOOL_TIMEOUT = "tool_timeout"
    UNCERTAIN_OUTCOME = "uncertain_outcome"
    INVALID_PROVIDER_RESPONSE = "invalid_provider_response"
    INTERNAL_EXECUTION = "internal_execution"


def sanitize_tool_error_message(
    message: object,
    *,
    default: str = "Ошибка выполнения финансового инструмента.",
) -> str:
    """Удаляет секреты, ПДн, токены, cookie, HTTP-заголовки, пути ОС, тела ответов и трассировки.

    Аргументы:
        message: Исходное сообщение или экземпляр исключения.
        default: Запасное сообщение при пустом результате очистки.

    Возвращает:
        Безопасную однострочную строку описания ошибки.
    """
    if message is None:
        return default
    if isinstance(message, BaseException):
        text = sanitize_exception_message(message)
    else:
        text = sanitize_log_text(str(message))

    text = _TRACEBACK_RE.sub("", text)
    text = _HTML_BODY_RE.sub("[REDACTED_BODY]", text)
    text = _FILE_LINE_RE.sub("[REDACTED_TRACE]", text)
    text = _HTTP_HEADER_VALUE_RE.sub("[REDACTED_HEADER]", text)
    text = _AUTH_SCHEME_RE.sub(REDACTED_SECRET_PLACEHOLDER, text)
    text = _URL_RE.sub("[REDACTED_URL]", text)
    text = _WIN_PATH_RE.sub("[REDACTED_PATH]", text)
    text = _POSIX_PATH_RE.sub("[REDACTED_PATH]", text)
    text = _RAW_JSON_BODY_RE.sub("[REDACTED_BODY]", text)
    text = TOKEN_REGEX.sub(UNTRUSTED_REF_PLACEHOLDER, text)
    text = sanitize_log_text(text)
    text = _WHITESPACE_RE.sub(" ", text).strip()
    if not text:
        return default
    if len(text) > _MAX_ERROR_MESSAGE_LENGTH:
        return f"{text[: _MAX_ERROR_MESSAGE_LENGTH - 3].rstrip()}..."
    return text


def _sanitize_detail_value(value: Any) -> Any:
    """Санитизирует значение поля деталей ошибки без раскрытия ПДн, токенов и путей."""
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return None
    if isinstance(value, str):
        cleaned = sanitize_tool_error_message(value, default="")
        if len(cleaned) > _MAX_DETAIL_STRING_LENGTH:
            return f"{cleaned[: _MAX_DETAIL_STRING_LENGTH - 3].rstrip()}..."
        return cleaned
    if isinstance(value, Sequence) and not isinstance(value, (bytes, bytearray)):
        items: list[Any] = []
        for item in value[:16]:
            sanitized = _sanitize_detail_value(item)
            if sanitized not in (None, ""):
                items.append(sanitized)
        return items
    return sanitize_tool_error_message(str(value), default="")


def sanitize_error_details(details: Mapping[str, Any] | None) -> dict[str, Any]:
    """Очищает словарь безопасных метаданных ошибки от запрещённых ключей и значений.

    Аргументы:
        details: Исходный словарь дополнительных метаданных ошибки.

    Возвращает:
        Новый словарь только с безопасными примитивами.
    """
    if not details:
        return {}
    cleaned: dict[str, Any] = {}
    for raw_key, raw_value in details.items():
        key = str(raw_key).strip()
        lowered = key.casefold()
        if not key or lowered in _FORBIDDEN_DETAIL_KEYS or any(
            marker in lowered for marker in ("secret", "password", "token", "cookie", "key", "pan", "card", "account")
            if lowered not in ("idempotency_key_conflict", "connection_id", "provider_id")
        ):
            continue
        sanitized = _sanitize_detail_value(raw_value)
        if sanitized is not None and sanitized != "":
            cleaned[key] = sanitized
    return cleaned


class ToolExecutionError(Exception):
    """Определяет базовую безопасную ошибку выполнения инструмента без утечки секретов и ПДн."""

    default_code: ToolErrorCode = ToolErrorCode.INTERNAL_EXECUTION
    default_message: str = "Внутренняя ошибка выполнения финансового инструмента."
    default_retryable: bool = False
    default_requires_user_action: bool = False

    def __init__(
        self,
        message: object | None = None,
        *,
        code: ToolErrorCode | None = None,
        retryable: bool | None = None,
        requires_user_action: bool | None = None,
        safe_reconcile_supported: bool = False,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        """Инициализирует ошибку инструмента с обязательной санитизацией сообщения и деталей.

        Аргументы:
            message: Сообщение об ошибке (подвергается санитизации).
            code: Машиночитаемый код ``ToolErrorCode``.
            retryable: Признак допустимости автоматического повтора.
            requires_user_action: Признак необходимости участия пользователя.
            safe_reconcile_supported: Признак поддержки безопасной сверки результата.
            details: Безопасные структурированные метаданные ошибки.
        """
        resolved_code = code or self.default_code
        resolved_message = sanitize_tool_error_message(
            message if message is not None else self.default_message,
            default=self.default_message,
        )
        super().__init__(resolved_message)
        self.code = resolved_code
        self.safe_message = resolved_message
        self.retryable = self.default_retryable if retryable is None else bool(retryable)
        self.requires_user_action = (
            self.default_requires_user_action if requires_user_action is None else bool(requires_user_action)
        )
        self.safe_reconcile_supported = bool(safe_reconcile_supported)
        self.details = sanitize_error_details(details)

    def __str__(self) -> str:
        """Возвращает только санитизированное сообщение ошибки."""
        return self.safe_message

    def to_payload(self) -> dict[str, Any]:
        """Преобразует ошибку в сериализуемый безопасный словарь."""
        return {
            "code": self.code.value,
            "message": self.safe_message,
            "retryable": self.retryable,
            "requires_user_action": self.requires_user_action,
            "safe_reconcile_supported": self.safe_reconcile_supported,
            "details": dict(self.details),
        }


class ToolNotFoundError(ToolExecutionError):
    """Обозначает обращение к незарегистрированному инструменту."""

    default_code = ToolErrorCode.TOOL_NOT_FOUND
    default_message = "Запрошенный финансовый инструмент не зарегистрирован."


class ToolUnavailableError(ToolExecutionError):
    """Обозначает временную недоступность инструмента в текущей конфигурации рантайма."""

    default_code = ToolErrorCode.TOOL_UNAVAILABLE
    default_message = "Финансовый инструмент временно недоступен."
    default_retryable = True


class ProviderNotConnectedError(ToolExecutionError):
    """Обозначает отсутствие подходящего подключения провайдера у владельца."""

    default_code = ToolErrorCode.PROVIDER_NOT_CONNECTED
    default_message = "Провайдер для данного финансового домена не подключён."
    default_requires_user_action = True


class ProviderUnavailableError(ToolExecutionError):
    """Обозначает транспортную или сервисную недоступность подключённого провайдера."""

    default_code = ToolErrorCode.PROVIDER_UNAVAILABLE
    default_message = "Подключённый финансовый провайдер временно недоступен."
    default_retryable = True


class ConnectionDisabledError(ToolExecutionError):
    """Обозначает обращение к отключённому пользователем или системой подключению."""

    default_code = ToolErrorCode.CONNECTION_DISABLED
    default_message = "Подключение к финансовому провайдеру отключено."
    default_requires_user_action = True


class AmbiguousConnectionError(ToolExecutionError):
    """Обозначает наличие нескольких подходящих подключений без явного выбора."""

    default_code = ToolErrorCode.AMBIGUOUS_CONNECTION
    default_message = "Найдено несколько подходящих подключений провайдера. Уточни выбор подключения."
    default_requires_user_action = True

    def __init__(
        self,
        message: object | None = None,
        *,
        code: ToolErrorCode | None = None,
        retryable: bool | None = None,
        requires_user_action: bool | None = None,
        safe_reconcile_supported: bool = False,
        candidate_connection_ids: Sequence[str] = (),
        details: Mapping[str, Any] | None = None,
    ) -> None:
        """Сохраняет список безопасных идентификаторов кандидатов подключения."""
        merged = dict(details or {})
        raw_candidates: Sequence[Any] = candidate_connection_ids or merged.get("candidate_connection_ids") or ()
        if raw_candidates and "candidate_connection_ids" not in merged:
            merged["candidate_connection_ids"] = list(raw_candidates)
        super().__init__(
            message,
            code=code,
            retryable=retryable,
            requires_user_action=requires_user_action,
            safe_reconcile_supported=safe_reconcile_supported,
            details=merged,
        )
        sanitized_candidates = self.details.get("candidate_connection_ids") or ()
        self.candidate_connection_ids = tuple(
            str(item) for item in sanitized_candidates if str(item).strip()
        )


class OperationUnsupportedError(ToolExecutionError):
    """Обозначает неподдерживаемую операцию, режим или возможность провайдера."""

    default_code = ToolErrorCode.OPERATION_UNSUPPORTED
    default_message = "Операция не поддерживается возможностями выбранного подключения."


class InsufficientPermissionsError(ToolExecutionError):
    """Обозначает нехватку полномочий вызывающего субъекта, владельца или подключения."""

    default_code = ToolErrorCode.INSUFFICIENT_PERMISSIONS
    default_message = "Недостаточно полномочий для выполнения операции."


class AuthorizationRequiredError(ToolExecutionError):
    """Обозначает необходимость авторизации или обновления учётного материала подключения."""

    default_code = ToolErrorCode.AUTHORIZATION_REQUIRED
    default_message = "Требуется авторизация или переподключение провайдера."
    default_requires_user_action = True


class ConfirmationRequiredError(ToolExecutionError):
    """Обозначает попытку исполнения подтверждаемой операции без явного подтверждения."""

    default_code = ToolErrorCode.CONFIRMATION_REQUIRED
    default_message = "Операция требует явного подтверждения пользователя."
    default_requires_user_action = True


class ConfirmationExpiredError(ToolExecutionError):
    """Обозначает истечение срока действия или погашение привязки подтверждения."""

    default_code = ToolErrorCode.CONFIRMATION_EXPIRED
    default_message = "Срок действия подтверждения операции истёк."
    default_requires_user_action = True


class PrivacyConsentRequiredError(ToolExecutionError):
    """Обозначает отсутствие требуемого согласия на раскрытие персональных данных провайдеру."""

    default_code = ToolErrorCode.PRIVACY_CONSENT_REQUIRED
    default_message = "Требуется согласие на передачу защищаемых реквизитов провайдеру."
    default_requires_user_action = True


class InvalidToolParametersError(ToolExecutionError):
    """Обозначает ошибку валидации входной схемы или параметров инструмента."""

    default_code = ToolErrorCode.INVALID_TOOL_PARAMETERS
    default_message = "Параметры финансового инструмента не прошли проверку схемы."


class DomainConstraintError(ToolExecutionError):
    """Обозначает нарушение предметного ограничения, валюты или лимита подключения."""

    default_code = ToolErrorCode.DOMAIN_CONSTRAINT
    default_message = "Параметры операции нарушают ограничения финансового домена или подключения."


class IdempotencyConflictError(ToolExecutionError):
    """Обозначает конфликт ключа идемпотентности или недопустимый повтор операции."""

    default_code = ToolErrorCode.IDEMPOTENCY_CONFLICT
    default_message = "Ключ идемпотентности конфликтует с параметрами или состоянием операции."


class OperationRejectedError(ToolExecutionError):
    """Обозначает явный отказ провайдера или политики в выполнении операции."""

    default_code = ToolErrorCode.OPERATION_REJECTED
    default_message = "Операция отклонена финансовым провайдером или правилами безопасности."


class ToolTimeoutError(ToolExecutionError):
    """Обозначает превышение лимита времени при вызове внешнего провайдера."""

    default_code = ToolErrorCode.TOOL_TIMEOUT
    default_message = "Превышено время ожидания ответа от финансового провайдера."
    default_retryable = True


class UncertainOutcomeError(ToolExecutionError):
    """Обозначает неопределённый итог отправленной операции, требующий сверки или проверки выписки."""

    default_code = ToolErrorCode.UNCERTAIN_OUTCOME
    default_message = "Результат операции не подтверждён однозначно и требует сверки."


class InvalidProviderResponseError(ToolExecutionError):
    """Обозначает некорректный, противоречивый или неполный ответ финансового провайдера."""

    default_code = ToolErrorCode.INVALID_PROVIDER_RESPONSE
    default_message = "Финансовый провайдер вернул некорректный или непроверяемый ответ."


class InternalExecutionError(ToolExecutionError):
    """Обозначает непредвиденную внутреннюю ошибку конвейера выполнения инструмента."""

    default_code = ToolErrorCode.INTERNAL_EXECUTION
    default_message = "Внутренняя ошибка выполнения финансового инструмента."


TOOL_ERROR_CLASSES: dict[ToolErrorCode, type[ToolExecutionError]] = {
    ToolErrorCode.TOOL_NOT_FOUND: ToolNotFoundError,
    ToolErrorCode.TOOL_UNAVAILABLE: ToolUnavailableError,
    ToolErrorCode.PROVIDER_NOT_CONNECTED: ProviderNotConnectedError,
    ToolErrorCode.PROVIDER_UNAVAILABLE: ProviderUnavailableError,
    ToolErrorCode.CONNECTION_DISABLED: ConnectionDisabledError,
    ToolErrorCode.AMBIGUOUS_CONNECTION: AmbiguousConnectionError,
    ToolErrorCode.OPERATION_UNSUPPORTED: OperationUnsupportedError,
    ToolErrorCode.INSUFFICIENT_PERMISSIONS: InsufficientPermissionsError,
    ToolErrorCode.AUTHORIZATION_REQUIRED: AuthorizationRequiredError,
    ToolErrorCode.CONFIRMATION_REQUIRED: ConfirmationRequiredError,
    ToolErrorCode.CONFIRMATION_EXPIRED: ConfirmationExpiredError,
    ToolErrorCode.PRIVACY_CONSENT_REQUIRED: PrivacyConsentRequiredError,
    ToolErrorCode.INVALID_TOOL_PARAMETERS: InvalidToolParametersError,
    ToolErrorCode.DOMAIN_CONSTRAINT: DomainConstraintError,
    ToolErrorCode.IDEMPOTENCY_CONFLICT: IdempotencyConflictError,
    ToolErrorCode.OPERATION_REJECTED: OperationRejectedError,
    ToolErrorCode.TOOL_TIMEOUT: ToolTimeoutError,
    ToolErrorCode.UNCERTAIN_OUTCOME: UncertainOutcomeError,
    ToolErrorCode.INVALID_PROVIDER_RESPONSE: InvalidProviderResponseError,
    ToolErrorCode.INTERNAL_EXECUTION: InternalExecutionError,
}


def tool_error_from_code(
    code: ToolErrorCode,
    message: object | None = None,
    *,
    retryable: bool | None = None,
    requires_user_action: bool | None = None,
    safe_reconcile_supported: bool = False,
    details: Mapping[str, Any] | None = None,
) -> ToolExecutionError:
    """Создаёт профильный подкласс ``ToolExecutionError`` по коду ``ToolErrorCode``.

    Аргументы:
        code: Машиночитаемый код ошибки инструмента.
        message: Исходное или уже санитизированное сообщение.
        retryable: Признак допустимости автоматического повтора.
        requires_user_action: Признак необходимости участия пользователя.
        safe_reconcile_supported: Признак поддержки безопасной сверки результата.
        details: Безопасные структурированные метаданные ошибки.

    Возвращает:
        Экземпляр профильного подкласса ``ToolExecutionError``.
    """
    error_cls = TOOL_ERROR_CLASSES.get(code, ToolExecutionError)
    return error_cls(
        message,
        code=code,
        retryable=retryable,
        requires_user_action=requires_user_action,
        safe_reconcile_supported=safe_reconcile_supported,
        details=details,
    )


__all__ = [
    "AmbiguousConnectionError",
    "AuthorizationRequiredError",
    "ConfirmationExpiredError",
    "ConfirmationRequiredError",
    "ConnectionDisabledError",
    "DomainConstraintError",
    "IdempotencyConflictError",
    "InsufficientPermissionsError",
    "InternalExecutionError",
    "InvalidProviderResponseError",
    "InvalidToolParametersError",
    "OperationRejectedError",
    "OperationUnsupportedError",
    "PrivacyConsentRequiredError",
    "ProviderNotConnectedError",
    "ProviderUnavailableError",
    "TOOL_ERROR_CLASSES",
    "ToolErrorCode",
    "ToolExecutionError",
    "ToolNotFoundError",
    "ToolTimeoutError",
    "ToolUnavailableError",
    "UncertainOutcomeError",
    "sanitize_error_details",
    "sanitize_tool_error_message",
    "tool_error_from_code",
]
