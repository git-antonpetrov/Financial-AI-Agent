"""
Модуль корпоративного клиента LLM с поддержкой Google Vertex AI, Cloudflare Gateway
и автоматической обработкой квот и сбоев (Transient Faults: HTTP 429, 503).
"""

import asyncio
import os
import random
import re
import threading
import time
from typing import Any
from urllib.parse import urlsplit

import google.auth
from google.auth.transport.requests import Request as GoogleAuthRequest
import litellm

try:
    from src.common.logger import log_error, log_info, log_warning
except ImportError:
    try:
        from common.logger import log_error, log_info, log_warning
    except ImportError:

        def log_info(p: str, m: str) -> None:
            print(f"[Info][{p}]: {m}", flush=True)

        def log_warning(p: str, m: str) -> None:
            print(f"[Warning][{p}]: {m}", flush=True)

        def log_error(p: str, m: str) -> None:
            print(f"[Error][{p}]: {m}", flush=True)


_DEFAULT_TIMEOUT_SECONDS = 150.0
_VERTEX_OVERRIDES = ("VERTEXAI_CREDENTIALS", "VERTEXAI_API_BASE")
_CLOUD_PLATFORM_SCOPE = ("https://www.googleapis.com/auth/cloud-platform",)
_BEARER_PATTERN = re.compile(r"(?i)(Bearer\s+)[A-Za-z0-9._\-~+/=]+")
_GATEWAY_HEADER_PATTERN = re.compile(
    r"(?i)(['\"]?X-Gateway-Secret['\"]?\s*[:=]\s*['\"]?)[^'\",\s\[\}\]\\)]+"
)
_AUTH_HEADER_PATTERN = re.compile(
    r"(?i)(['\"]?Authorization['\"]?\s*[:=]\s*['\"]?(?:Bearer\s+)?)[^'\",\s\[\}\]\\)]+"
)
_QUERY_SECRET_PATTERN = re.compile(r"(?i)([?&](?:key|token|access_token|secret)=)[^&\s'\"]+")


class SanitizedLLMError(RuntimeError):
    """Очищенная ошибка LLM без секретов, заголовков и цепочки внутренних причин."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        original_type: str | None = None,
    ) -> None:
        """Инициализирует безопасное исключение с кодом состояния и типом исходной ошибки."""
        super().__init__(message)
        self.status_code = status_code
        self.original_type = original_type


def _extract_https_origin(value: object) -> tuple[str, str, int] | None:
    """Извлекает нормализованный кортеж ``(scheme, host, port)`` из HTTPS-адреса или возвращает None."""
    if not isinstance(value, str) or not value.strip():
        return None
    if "\\" in value or any(ord(ch) <= 32 or ord(ch) == 127 for ch in value):
        return None
    parsed = urlsplit(value)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    if port is not None and not 1 <= port <= 65535:
        return None
    return ("https", parsed.hostname.lower(), port or 443)


def _validate_https_origin(value: str, *, env_name: str) -> str:
    """Проверяет, что адрес является чистым HTTPS origin без пути, параметров и учётных данных."""
    error = f"{env_name} должен содержать HTTPS-адрес без пути и учётных данных."
    if not isinstance(value, str):
        raise ValueError(error)
    if any(character in value for character in "?#\\") or any(
        ord(character) <= 32 or ord(character) == 127 for character in value
    ):
        raise ValueError(error)
    target = urlsplit(value)
    if (
        target.scheme != "https"
        or not target.hostname
        or target.username is not None
        or target.password is not None
        or target.path not in ("", "/")
        or target.query != ""
        or target.fragment != ""
    ):
        raise ValueError(error)
    try:
        port = target.port
    except ValueError:
        raise ValueError(error) from None
    if port is not None and not 1 <= port <= 65535:
        raise ValueError(error)
    return value.rstrip("/")


def sanitize_llm_error_text(error: BaseException | str, secrets: tuple[str, ...] = ()) -> str:
    """Удаляет секреты, токены Bearer и заголовки авторизации из текста ошибки.

    Аргументы:
        error: Исключение или строка ошибки.
        secrets: Дополнительные известные секреты для маскирования.

    Возвращает:
        Очищенную строку сообщения без чувствительных значений.
    """
    message = str(error)
    env_gateway_secret = os.getenv("GATEWAY_SECRET", "").strip()
    all_secrets = sorted(
        {s for s in (*secrets, env_gateway_secret) if isinstance(s, str) and s},
        key=len,
        reverse=True,
    )
    for secret in all_secrets:
        message = message.replace(secret, "[СКРЫТО]")
    message = _BEARER_PATTERN.sub(r"\1[СКРЫТО]", message)
    message = _GATEWAY_HEADER_PATTERN.sub(r"\1[СКРЫТО]", message)
    message = _AUTH_HEADER_PATTERN.sub(r"\1[СКРЫТО]", message)
    message = _QUERY_SECRET_PATTERN.sub(r"\1[СКРЫТО]", message)
    return message


def _sanitize_error_text(error: Exception, secrets: tuple[str, ...]) -> str:
    """Удаляет секреты из текста ошибки перед записью в журнал."""
    return sanitize_llm_error_text(error, secrets)


def _extract_status_code(error: BaseException) -> int | None:
    """Извлекает HTTP-код состояния из исключения или связанного ответа при его наличии."""
    status_code = getattr(error, "status_code", None)
    if isinstance(status_code, int):
        return status_code
    response = getattr(error, "response", None)
    resp_status = getattr(response, "status_code", None)
    return resp_status if isinstance(resp_status, int) else None


def _build_sanitized_exception(error: Exception, secrets: tuple[str, ...]) -> Exception:
    """Создаёт новое исключение без сырых HTTP-объектов, секретов и связанной цепочки причин."""
    sanitized_msg = sanitize_llm_error_text(error, secrets)
    status_code = _extract_status_code(error)
    err_type = type(error)

    rebuilt: Exception | None = None
    if err_type in (RuntimeError, ValueError, TypeError, TimeoutError, ConnectionError, OSError, Exception):
        rebuilt = err_type(sanitized_msg)
    elif hasattr(error, "llm_provider") and hasattr(error, "model"):
        llm_provider = getattr(error, "llm_provider", "vertex_ai")
        model = getattr(error, "model", "unknown")
        try:
            if "status_code" in err_type.__init__.__code__.co_varnames:
                rebuilt = err_type(
                    status_code=status_code or 500,
                    message=sanitized_msg,
                    llm_provider=llm_provider,
                    model=model,
                )
            else:
                rebuilt = err_type(
                    message=sanitized_msg,
                    llm_provider=llm_provider,
                    model=model,
                )
        except Exception:
            rebuilt = None

    if rebuilt is not None:
        all_secrets = [s for s in (*secrets, os.getenv("GATEWAY_SECRET", "").strip()) if s]
        rendered = f"{rebuilt!s} {rebuilt!r}"
        if (
            all(secret not in rendered for secret in all_secrets)
            and getattr(rebuilt, "request", None) is None
            and getattr(rebuilt, "response", None) is None
            and getattr(rebuilt, "headers", None) is None
            and getattr(rebuilt, "litellm_debug_info", None) is None
        ):
            if status_code is not None and getattr(rebuilt, "status_code", None) is None:
                try:
                    setattr(rebuilt, "status_code", status_code)
                except Exception:
                    pass
            return rebuilt

    return SanitizedLLMError(sanitized_msg, status_code=status_code, original_type=err_type.__name__)


class LLMClient:
    """
    Инфраструктурный фасад для взаимодействия с LLM и моделями эмбеддингов через LiteLLM.
    Обеспечивает централизованную настройку роутинга через Cloudflare Gateway,
    ограничение параллелизма и автоматические повторные попытки с Exponential Backoff и Full Jitter.
    """

    def __init__(
        self,
        vertex_project: str | None = None,
        vertex_location: str | None = None,
        vertex_base_url: str | None = None,
        max_retries: int | None = None,
        initial_backoff: float = 2.0,
        max_backoff: float = 60.0,
        backoff_factor: float = 2.0,
        concurrency_limit: int = 3,
        timeout: float = _DEFAULT_TIMEOUT_SECONDS,
        gateway_secret: str | None = None,
    ) -> None:
        """
        Инициализирует клиент LLM параметрами окружения или переданными значениями.
        """
        self.vertex_project = vertex_project or os.getenv("VERTEX_PROJECT")
        self.vertex_location = vertex_location or os.getenv("VERTEX_LOCATION", "global")
        if vertex_base_url is not None:
            raw_base_url = vertex_base_url
        else:
            raw_base_url = os.getenv("VERTEX_BASE_URL", "")
        if not raw_base_url:
            self.vertex_base_url = None
        else:
            self.vertex_base_url = _validate_https_origin(raw_base_url, env_name="VERTEX_BASE_URL")

        if timeout <= 0:
            raise ValueError("Таймаут LLMClient должен быть положительным числом.")
        self.timeout = float(timeout)
        self.gateway_secret = gateway_secret

        env_retries = os.getenv("LLM_MAX_RETRIES")
        if max_retries is not None:
            self.max_retries = max_retries
        elif env_retries is not None and env_retries.isdigit():
            self.max_retries = int(env_retries)
        else:
            self.max_retries = 5

        self.initial_backoff = initial_backoff
        self.max_backoff = max_backoff
        self.backoff_factor = backoff_factor
        self.concurrency_limit = concurrency_limit

        self._async_semaphore: asyncio.Semaphore | None = None
        self._sync_semaphore = threading.Semaphore(self.concurrency_limit)
        self._lock = threading.Lock()

    def _get_async_semaphore(self) -> asyncio.Semaphore:
        """Ленивая инициализация асинхронного семафора в контексте активного event loop."""
        if self._async_semaphore is None:
            with self._lock:
                if self._async_semaphore is None:
                    self._async_semaphore = asyncio.Semaphore(self.concurrency_limit)
        return self._async_semaphore

    def get_vertex_api_base(self, model_name: str) -> str | None:
        """
        Формирует базовый URL запроса к модели Vertex AI через прокси Cloudflare.
        """
        if not self.vertex_base_url or not self.vertex_project:
            return None
        clean_model = model_name.replace("vertex_ai/", "")
        return (
            f"{self.vertex_base_url}/v1/projects/{self.vertex_project}"
            f"/locations/{self.vertex_location}/publishers/google/models/{clean_model}"
        )

    def _is_transient_error(self, error: Exception) -> bool:
        """
        Определяет, относится ли исключение к категории временных сбоев (429 Rate Limit, 503 Service Unavailable).
        """
        rate_types = []
        for attr in ("RateLimitError", "ServiceUnavailableError"):
            val = getattr(litellm, attr, None)
            if isinstance(val, type) and issubclass(val, BaseException):
                rate_types.append(val)

        if rate_types and isinstance(error, tuple(rate_types)):
            return True

        status_code = getattr(error, "status_code", None)
        if status_code in (429, 503):
            return True

        err_str = str(error)
        transient_indicators = (
            "429",
            "503",
            "RESOURCE_EXHAUSTED",
            "Resource exhausted",
            "RateLimitError",
            "rate_limit",
            "ServiceUnavailable",
            "ResourceExhausted",
        )
        return any(indicator in err_str for indicator in transient_indicators)

    def _calculate_backoff(self, attempt: int) -> float:
        """
        Вычисляет интервал задержки с использованием экспоненциального бэкоффа и Full Jitter.
        """
        raw_backoff = min(self.max_backoff, self.initial_backoff * (self.backoff_factor**attempt))
        # Full Jitter: равномерное распределение от 50% до 100% от расчетного времени
        jittered_delay = random.uniform(raw_backoff * 0.5, raw_backoff)
        return round(jittered_delay, 2)

    def _fetch_adc_bearer_token(self) -> str:
        """Получает OAuth2-токен Google ADC для запросов через шлюз Vertex AI."""
        credentials, _ = google.auth.default(scopes=list(_CLOUD_PLATFORM_SCOPE))
        if not getattr(credentials, "valid", False) or not getattr(credentials, "token", None):
            credentials.refresh(GoogleAuthRequest())
        token = getattr(credentials, "token", None)
        if not isinstance(token, str) or not token.strip():
            raise RuntimeError("Не удалось получить токен Google ADC.")
        return token.strip()

    def _resolve_gateway_secret(self) -> str:
        """Возвращает настроенный секрет шлюза или завершается отказом при пустом значении."""
        raw_secret = self.gateway_secret if self.gateway_secret is not None else os.getenv("GATEWAY_SECRET", "")
        secret = raw_secret.strip() if isinstance(raw_secret, str) else ""
        if not secret:
            raise RuntimeError("GATEWAY_SECRET не задан при включённом VERTEX_BASE_URL.")
        return secret

    def _prepare_kwargs(self, model: str, kwargs: dict[str, Any]) -> tuple[dict[str, Any], tuple[str, ...]]:
        """Дополняет параметры вызова Vertex AI, заголовками шлюза и таймаутом клиента."""
        if any(os.environ.get(name) for name in _VERTEX_OVERRIDES):
            raise RuntimeError("Переопределения VERTEXAI_CREDENTIALS и VERTEXAI_API_BASE запрещены.")

        prepared = kwargs.copy()
        secrets_to_mask: list[str] = []

        if "timeout" not in prepared:
            prepared["timeout"] = self.timeout

        raw_extra_headers = prepared.get("extra_headers")
        if isinstance(raw_extra_headers, dict):
            for header_key, header_val in raw_extra_headers.items():
                if isinstance(header_key, str) and isinstance(header_val, str) and header_key.lower() in {
                    "authorization",
                    "x-gateway-secret",
                }:
                    secrets_to_mask.append(header_val)
                    if header_val.lower().startswith("bearer "):
                        secrets_to_mask.append(header_val[7:].strip())

        if self.vertex_base_url:
            trusted_base = _validate_https_origin(self.vertex_base_url, env_name="VERTEX_BASE_URL")
            trusted_origin = _extract_https_origin(trusted_base)
            explicit_api_base = prepared.get("api_base")
            if explicit_api_base is not None:
                # Проверяем origin до загрузки секретов шлюза и ADC, чтобы не привязать их к чужому адресу.
                target_origin = _extract_https_origin(explicit_api_base)
                if target_origin is None or target_origin != trusted_origin:
                    raise RuntimeError("Переданный api_base не относится к доверенному VERTEX_BASE_URL.")
            else:
                api_base = self.get_vertex_api_base(model)
                if not api_base:
                    raise RuntimeError("VERTEX_PROJECT не задан при включённом VERTEX_BASE_URL.")
                prepared["api_base"] = api_base

            gateway_secret = self._resolve_gateway_secret()
            try:
                adc_token = self._fetch_adc_bearer_token()
            except Exception as exc:
                raise SanitizedLLMError(
                    sanitize_llm_error_text(exc, (gateway_secret, *secrets_to_mask)),
                    status_code=_extract_status_code(exc),
                    original_type=type(exc).__name__,
                ) from None
            secrets_to_mask.extend((gateway_secret, adc_token))
            headers = dict(raw_extra_headers or {})
            headers["X-Gateway-Secret"] = gateway_secret
            headers.setdefault("Authorization", f"Bearer {adc_token}")
            prepared["extra_headers"] = headers

        if "vertex_project" not in prepared and self.vertex_project:
            prepared["vertex_project"] = self.vertex_project

        if "vertex_location" not in prepared and self.vertex_location:
            prepared["vertex_location"] = self.vertex_location

        return prepared, tuple(secrets_to_mask)

    async def acompletion(self, model: str, messages: list[dict[str, Any]], **kwargs: Any) -> Any:
        """
        Асинхронный вызов генерации текста (LLM completion) с семафором параллелизма
        и автоматическими повторами при ошибках 429/503.
        """
        call_kwargs, masked = self._prepare_kwargs(model, kwargs)
        sem = self._get_async_semaphore()
        terminal_error: Exception | None = None

        async with sem:
            for attempt in range(self.max_retries + 1):
                try:
                    return await litellm.acompletion(model=model, messages=messages, **call_kwargs)
                except Exception as e:
                    if attempt < self.max_retries and self._is_transient_error(e):
                        delay = self._calculate_backoff(attempt)
                        log_warning(
                            "LLM Resilience",
                            f"Получена ошибка квоты/сервиса ({type(e).__name__}). "
                            f"Попытка {attempt + 1}/{self.max_retries}. Ожидание {delay} сек...",
                        )
                        await asyncio.sleep(delay)
                    else:
                        terminal_error = _build_sanitized_exception(e, masked)
                        log_error(
                            "LLM Resilience",
                            f"Критическая ошибка вызова acompletion для {model}: {terminal_error}",
                        )
                        break

        raise terminal_error  # type: ignore[misc]

    def completion(self, model: str, messages: list[dict[str, Any]], **kwargs: Any) -> Any:
        """
        Синхронный вызов генерации текста (LLM completion) с семафором параллелизма
        и автоматическими повторами при ошибках 429/503.
        """
        call_kwargs, masked = self._prepare_kwargs(model, kwargs)
        terminal_error: Exception | None = None

        with self._sync_semaphore:
            for attempt in range(self.max_retries + 1):
                try:
                    return litellm.completion(model=model, messages=messages, **call_kwargs)
                except Exception as e:
                    if attempt < self.max_retries and self._is_transient_error(e):
                        delay = self._calculate_backoff(attempt)
                        log_warning(
                            "LLM Resilience",
                            f"Получена ошибка квоты/сервиса ({type(e).__name__}). "
                            f"Попытка {attempt + 1}/{self.max_retries}. Ожидание {delay} сек...",
                        )
                        time.sleep(delay)
                    else:
                        terminal_error = _build_sanitized_exception(e, masked)
                        log_error(
                            "LLM Resilience",
                            f"Критическая ошибка вызова completion для {model}: {terminal_error}",
                        )
                        break

        raise terminal_error  # type: ignore[misc]

    async def aembedding(self, model: str, input: str | list[str], **kwargs: Any) -> Any:
        """
        Асинхронный вызов создания эмбеддингов с автоматическими повторами при 429/503.
        """
        input_list = [input] if isinstance(input, str) else input
        call_kwargs, masked = self._prepare_kwargs(model, kwargs)
        sem = self._get_async_semaphore()
        terminal_error: Exception | None = None

        async with sem:
            for attempt in range(self.max_retries + 1):
                try:
                    return await litellm.aembedding(model=model, input=input_list, **call_kwargs)
                except Exception as e:
                    if attempt < self.max_retries and self._is_transient_error(e):
                        delay = self._calculate_backoff(attempt)
                        log_warning(
                            "LLM Resilience",
                            f"Получена ошибка квоты при aembedding. "
                            f"Попытка {attempt + 1}/{self.max_retries}. Ожидание {delay} сек...",
                        )
                        await asyncio.sleep(delay)
                    else:
                        terminal_error = _build_sanitized_exception(e, masked)
                        log_error(
                            "LLM Resilience",
                            f"Критическая ошибка aembedding для {model}: {terminal_error}",
                        )
                        break

        raise terminal_error  # type: ignore[misc]

    def embedding(self, model: str, input: str | list[str], **kwargs: Any) -> Any:
        """
        Синхронный вызов создания эмбеддингов с автоматическими повторами при 429/503.
        """
        input_list = [input] if isinstance(input, str) else input
        call_kwargs, masked = self._prepare_kwargs(model, kwargs)
        terminal_error: Exception | None = None

        with self._sync_semaphore:
            for attempt in range(self.max_retries + 1):
                try:
                    return litellm.embedding(model=model, input=input_list, **call_kwargs)
                except Exception as e:
                    if attempt < self.max_retries and self._is_transient_error(e):
                        delay = self._calculate_backoff(attempt)
                        log_warning(
                            "LLM Resilience",
                            f"Получена ошибка квоты при embedding. "
                            f"Попытка {attempt + 1}/{self.max_retries}. Ожидание {delay} сек...",
                        )
                        time.sleep(delay)
                    else:
                        terminal_error = _build_sanitized_exception(e, masked)
                        log_error(
                            "LLM Resilience",
                            f"Критическая ошибка embedding для {model}: {terminal_error}",
                        )
                        break

        raise terminal_error  # type: ignore[misc]

    def get_embeddings_batch(
        self,
        model: str,
        texts: list[str],
        sleep_between_items: float = 0.0,
        **kwargs: Any,
    ) -> list[list[float]]:
        """
        Последовательно генерирует эмбеддинги для списка текстов с защитой от ошибок размерности
        и автоматическим перезапуском при превышении квот.
        """
        embeddings: list[list[float]] = []
        for text in texts:
            response = self.embedding(model=model, input=[text], **kwargs)
            embeddings.append(response.data[0]["embedding"])
            if sleep_between_items > 0:
                time.sleep(sleep_between_items)
        return embeddings


# Глобальный синглтон-экземпляр по умолчанию
default_llm_client = LLMClient()
