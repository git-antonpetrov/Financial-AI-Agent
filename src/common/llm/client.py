"""
Подключает Google Vertex AI через LiteLLM и повторяет запросы при временных сбоях (HTTP 429, 503).
"""

import asyncio
import os
import random
import re
import threading
import time
from typing import Any

import litellm

try:
    from src.common.logging import log_error, log_warning
except ImportError:
    try:
        from common.logging import log_error, log_warning
    except ImportError:

        def log_warning(p: str, m: str) -> None:
            """Выводит предупреждение в стандартный поток вывода при отсутствии модуля логирования."""
            print(f"[Warning][{p}]: {m}", flush=True)

        def log_error(p: str, m: str) -> None:
            """Выводит ошибку в стандартный поток вывода при отсутствии модуля логирования."""
            print(f"[Error][{p}]: {m}", flush=True)


_DEFAULT_TIMEOUT_SECONDS = 150.0
_VERTEX_OVERRIDES = ("VERTEXAI_CREDENTIALS", "VERTEXAI_API_BASE", "VERTEX_CREDENTIALS", "VERTEX_API_BASE")
_VERTEX_ROUTE_PARAMS = (
    "api_base",
    "base_url",
    "api_key",
    "vertex_credentials",
    "vertex_ai_credentials",
    "custom_llm_provider",
)
_VERTEX_EMBEDDING_2 = "vertex_ai/gemini-embedding-2"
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


def _extract_status_code(error: BaseException) -> int | None:
    """Извлекает HTTP-код состояния из исключения или связанного ответа при его наличии."""
    status_code = getattr(error, "status_code", None)
    if isinstance(status_code, int):
        return status_code
    response = getattr(error, "response", None)
    resp_status = getattr(response, "status_code", None)
    return resp_status if isinstance(resp_status, int) else None


def _build_sanitized_exception(error: Exception) -> Exception:
    """Создаёт новое исключение без сырых HTTP-объектов, секретов и связанной цепочки причин."""
    sanitized_msg = sanitize_llm_error_text(error)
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
        rendered = f"{rebuilt!s} {rebuilt!r}"
        if (
            rendered == sanitize_llm_error_text(rendered)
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


def _vertex_embedding_model(model: str) -> str:
    """Уточняет провайдера и включает поддержку GA Gemini Embedding 2 в LiteLLM 1.83.7."""
    model = model if "/" in model else f"vertex_ai/{model}"
    if model == _VERTEX_EMBEDDING_2 and not litellm.model_cost.get(model, {}).get("uses_embed_content"):
        # В каталоге этой версии есть только preview. GA использует тот же метод embedContent.
        litellm.register_model(
            {
                model: {
                    "litellm_provider": "vertex_ai",
                    "mode": "embedding",
                    "supports_multimodal": True,
                    "uses_embed_content": True,
                }
            }
        )
    return model


class LLMClient:
    """
    Инфраструктурный фасад для взаимодействия с LLM и моделями эмбеддингов через LiteLLM.
    Настраивает прямое подключение к Vertex AI через Google ADC,
    ограничивает параллелизм и повторяет запросы с Exponential Backoff и Full Jitter.
    """

    def __init__(
        self,
        vertex_project: str | None = None,
        vertex_location: str | None = None,
        max_retries: int | None = None,
        initial_backoff: float = 2.0,
        max_backoff: float = 60.0,
        backoff_factor: float = 2.0,
        concurrency_limit: int = 3,
        timeout: float = _DEFAULT_TIMEOUT_SECONDS,
    ) -> None:
        """
        Инициализирует клиент LLM параметрами окружения или переданными значениями.
        """
        self.vertex_project = vertex_project or os.getenv("VERTEX_PROJECT")
        self.vertex_location = vertex_location or os.getenv("VERTEX_LOCATION", "global")
        if timeout <= 0:
            raise ValueError("Таймаут LLMClient должен быть положительным числом.")
        self.timeout = float(timeout)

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

    def _prepare_kwargs(self, kwargs: dict[str, Any]) -> dict[str, Any]:
        """Готовит параметры прямого вызова Vertex AI и отклоняет замену маршрута или ADC."""
        if any(os.environ.get(name) for name in _VERTEX_OVERRIDES):
            raise RuntimeError("Переопределения адреса и учётных данных Vertex AI запрещены.")
        if litellm.api_base or litellm.secret_manager_client or any(kwargs.get(name) for name in _VERTEX_ROUTE_PARAMS):
            raise RuntimeError("Используй прямой вызов Vertex AI через Google ADC.")

        prepared = kwargs.copy()
        prepared.setdefault("timeout", self.timeout)
        prepared.setdefault("no-log", True)

        for key in ("extra_headers", "headers"):
            headers = prepared.get(key)
            if isinstance(headers, dict) and any(
                isinstance(name, str) and name.lower() in {"authorization", "x-gateway-secret", "x-goog-api-key"}
                for name in headers
            ):
                raise RuntimeError("Заголовки авторизации Vertex AI формирует Google ADC.")

        if "vertex_project" not in prepared and self.vertex_project:
            prepared["vertex_project"] = self.vertex_project

        if "vertex_location" not in prepared and self.vertex_location:
            prepared["vertex_location"] = self.vertex_location

        return prepared

    async def acompletion(self, model: str, messages: list[dict[str, Any]], **kwargs: Any) -> Any:
        """
        Асинхронный вызов генерации текста (LLM completion) с семафором параллелизма
        и автоматическими повторами при ошибках 429/503.
        """
        call_kwargs = self._prepare_kwargs(kwargs)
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
                        terminal_error = _build_sanitized_exception(e)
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
        call_kwargs = self._prepare_kwargs(kwargs)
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
                        terminal_error = _build_sanitized_exception(e)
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
        call_kwargs = self._prepare_kwargs(kwargs)
        model = _vertex_embedding_model(model)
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
                        terminal_error = _build_sanitized_exception(e)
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
        call_kwargs = self._prepare_kwargs(kwargs)
        model = _vertex_embedding_model(model)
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
                        terminal_error = _build_sanitized_exception(e)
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
