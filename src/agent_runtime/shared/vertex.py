"""Подключает модель Gemini в Vertex AI через LiteLLM или доверенный шлюз и Google ADC."""

from dataclasses import dataclass
from importlib import import_module
import logging
import os
import re
from types import ModuleType
from typing import Any, get_args

import google.auth
from google.auth.transport.requests import Request as GoogleAuthRequest
import httpx

from .http_pki import validate_https_origin
from .models import ModelCallError, Route

_TIMEOUT_SECONDS = 150.0
_MAX_OUTPUT_TOKENS = 1024
_REQUEST_ERROR = "Модель Vertex AI не вернула пригодный ответ."
_VERTEX_OVERRIDES = ("VERTEXAI_CREDENTIALS", "VERTEXAI_API_BASE")
_CLOUD_PLATFORM_SCOPE = ("https://www.googleapis.com/auth/cloud-platform",)


def _default_route_schema() -> dict[str, Any]:
    """Возвращает JSON-схему ответа маршрутизатора Supervisor."""
    return {
        "type": "object",
        "required": ["route"],
        "properties": {
            "route": {"type": "string", "enum": list(get_args(Route))},
            "text": {"type": "string"},
        },
        "additionalProperties": False,
    }


def _fetch_adc_token() -> str:
    """Возвращает bearer-токен Google ADC для обращения к Vertex AI."""
    credentials, _ = google.auth.default(scopes=list(_CLOUD_PLATFORM_SCOPE))
    if not getattr(credentials, "valid", False) or not getattr(credentials, "token", None):
        credentials.refresh(GoogleAuthRequest())
    token = getattr(credentials, "token", None)
    if not isinstance(token, str) or not token.strip():
        raise ModelCallError(_REQUEST_ERROR)
    return token.strip()


def _extract_gateway_reply(payload: Any) -> str:
    """Проверяет REST-ответ Vertex AI :generateContent и извлекает текст без вызовов инструментов."""
    if not isinstance(payload, dict):
        raise ModelCallError(_REQUEST_ERROR)
    candidates = payload.get("candidates")
    if not isinstance(candidates, list) or len(candidates) != 1 or not isinstance(candidates[0], dict):
        raise ModelCallError(_REQUEST_ERROR)
    candidate = candidates[0]
    if str(candidate.get("finishReason") or "").upper() != "STOP":
        raise ModelCallError(_REQUEST_ERROR)
    content = candidate.get("content")
    if not isinstance(content, dict) or content.get("role") not in (None, "model", "assistant"):
        raise ModelCallError(_REQUEST_ERROR)
    parts = content.get("parts")
    if not isinstance(parts, list) or not parts:
        raise ModelCallError(_REQUEST_ERROR)
    chunks: list[str] = []
    for part in parts:
        if not isinstance(part, dict):
            raise ModelCallError(_REQUEST_ERROR)
        if any(forbidden in part for forbidden in ("functionCall", "functionResponse", "executableCode")):
            raise ModelCallError(_REQUEST_ERROR)
        text = part.get("text")
        if not isinstance(text, str):
            raise ModelCallError(_REQUEST_ERROR)
        chunks.append(text)
    result = "".join(chunks)
    if not result:
        raise ModelCallError(_REQUEST_ERROR)
    return result


@dataclass(frozen=True, slots=True)
class VertexModelConfig:
    """Определяет доверенные параметры модели основной роли."""

    project: str
    model: str
    location: str = "global"
    base_url: str | None = None

    def __post_init__(self) -> None:
        """Ограничивает модель Gemini, проверяет путь Vertex AI и необязательный шлюз.

        Вызывает:
            ValueError: Имя модели, проект, регион или шлюз не соответствуют доверенному формату.
        """
        if re.fullmatch(r"vertex_ai/gemini-[a-z0-9][a-z0-9.-]{0,110}", self.model) is None:
            raise ValueError("Укажи MAIN_MODEL_NAME в формате vertex_ai/gemini-…")
        identifier = r"[a-z0-9][a-z0-9-]{0,127}"
        if re.fullmatch(identifier, self.project) is None or re.fullmatch(identifier, self.location) is None:
            raise ValueError("Проверь идентификаторы VERTEX_PROJECT и VERTEX_LOCATION.")
        if self.base_url is not None:
            object.__setattr__(
                self,
                "base_url",
                validate_https_origin(self.base_url, env_name="VERTEX_BASE_URL"),
            )

    @classmethod
    def from_env(cls) -> "VertexModelConfig":
        """Читает параметры из окружения процесса и оставляет выбор ADC библиотеке Google.

        Возвращает:
            Проверенный экземпляр ``VertexModelConfig``.

        Вызывает:
            ValueError: Обязательные переменные окружения не заданы или имеют неверный формат.
        """
        raw_base_url = os.environ.get("VERTEX_BASE_URL")
        if raw_base_url is None or raw_base_url == "":
            base_url: str | None = None
        else:
            stripped = raw_base_url.strip()
            # Строку из одних пробелов сохраняем для отклонения валидатором origin.
            base_url = stripped if stripped else raw_base_url
        return cls(
            project=os.environ.get("VERTEX_PROJECT", ""),
            model=os.environ.get("MAIN_MODEL_NAME", ""),
            location=os.environ.get("VERTEX_LOCATION", "global"),
            base_url=base_url,
        )


class VertexModel:
    """Выполняет одно обращение к Gemini в выделенном процессе рантайма."""

    def __init__(self, config: VertexModelConfig) -> None:
        """Настраивает прямой вызов через LiteLLM или HTTPS-вызов через доверенный шлюз.

        Аргументы:
            config: Проверенная конфигурация проекта, модели, региона и шлюза Vertex AI.
        """
        self._config = config
        self._sdk = None if config.base_url is not None else _load_litellm()

    def generate(self, instruction: str, message: str) -> str:
        """Возвращает JSON-текст завершённого ответа маршрутизатора или вызывает ModelCallError.

        Аргументы:
            instruction: Системная инструкция маршрутизатора.
            message: Пользовательский запрос.

        Возвращает:
            JSON-строку ответа по схеме ``Route``.

        Вызывает:
            ModelCallError: Вызов SDK прерван, переопределён или вернул некорректный ответ.
        """
        return self.generate_structured(instruction, message, response_schema=_default_route_schema())

    def generate_structured(
        self,
        instruction: str,
        message: str,
        *,
        response_schema: dict[str, Any],
    ) -> str:
        """Возвращает JSON-текст завершённого ответа по переданной JSON-схеме.

        Аргументы:
            instruction: Системная инструкция целевого узла.
            message: Данные или запрос пользователя.
            response_schema: JSON-схема для принудительного структурированного вывода Gemini.

        Возвращает:
            JSON-строку завершённого ответа ассистента без вызовов инструментов.

        Вызывает:
            ModelCallError: Обнаружено переопределение маршрута/обработчиков или отказ модели.
        """
        if any(os.environ.get(name) for name in _VERTEX_OVERRIDES):
            raise ModelCallError(_REQUEST_ERROR)

        if self._config.base_url is not None:
            return self._generate_via_gateway(instruction, message, response_schema=response_schema)

        if (
            self._sdk is None
            or self._sdk.api_base
            or self._sdk.secret_manager_client
            or self._sdk.model_alias_map
            or self._sdk.model_fallbacks
            or any(callback != "cache" for callback in self._sdk.input_callback)
            or self._sdk.callbacks
            or self._sdk.global_disable_no_log_param
        ):
            raise ModelCallError(_REQUEST_ERROR)

        try:
            with httpx.Client(timeout=_TIMEOUT_SECONDS, verify=True, follow_redirects=False, trust_env=False) as http:
                response = self._complete(_http_handler(http), instruction, message, response_schema=response_schema)
            if len(response.choices) != 1 or response.choices[0].finish_reason != "stop":
                raise ModelCallError(_REQUEST_ERROR)
            reply = response.choices[0].message
            if (
                reply.role != "assistant"
                or not isinstance(reply.content, str)
                or reply.tool_calls
                or getattr(reply, "function_call", None)
            ):
                raise ModelCallError(_REQUEST_ERROR)
            return reply.content
        except Exception:
            raise ModelCallError(_REQUEST_ERROR) from None
        finally:
            self._sdk.error_logs.clear()

    def _generate_via_gateway(
        self,
        instruction: str,
        message: str,
        *,
        response_schema: dict[str, Any],
    ) -> str:
        """Выполняет прямой REST-запрос Vertex AI через доверенный шлюз с ADC и X-Gateway-Secret."""
        gateway_secret = os.environ.get("GATEWAY_SECRET", "").strip()
        if not gateway_secret or self._config.base_url is None:
            raise ModelCallError(_REQUEST_ERROR)
        try:
            origin = validate_https_origin(self._config.base_url, env_name="VERTEX_BASE_URL")
            token = _fetch_adc_token()
            model_id = self._config.model.removeprefix("vertex_ai/")
            url = (
                f"{origin}/v1/projects/{self._config.project}"
                f"/locations/{self._config.location}/publishers/google/models/{model_id}:generateContent"
            )
            payload = {
                "contents": [{"role": "user", "parts": [{"text": message}]}],
                "systemInstruction": {"parts": [{"text": instruction}]},
                "generationConfig": {
                    "maxOutputTokens": _MAX_OUTPUT_TOKENS,
                    "responseMimeType": "application/json",
                    "responseJsonSchema": response_schema,
                },
            }
            headers = {
                "Authorization": f"Bearer {token}",
                "X-Gateway-Secret": gateway_secret,
                "Content-Type": "application/json",
            }
            with httpx.Client(timeout=_TIMEOUT_SECONDS, verify=True, follow_redirects=False, trust_env=False) as http:
                response = http.post(url, headers=headers, json=payload)
            if response.status_code != 200:
                raise ModelCallError(_REQUEST_ERROR)
            return _extract_gateway_reply(response.json())
        except Exception:
            raise ModelCallError(_REQUEST_ERROR) from None

    def _complete(
        self,
        client: object,
        instruction: str,
        message: str,
        *,
        response_schema: dict[str, Any] | None = None,
    ):
        """Передаёт LiteLLM параметры модели и схему решения без инструментов."""
        schema = response_schema or _default_route_schema()
        return self._sdk.completion(
            model=self._config.model,
            vertex_project=self._config.project,
            vertex_location=self._config.location,
            messages=[{"role": "user", "content": message}],
            # LiteLLM 1.83.7 может перенести системную инструкцию и схему в текст запроса.
            extra_body={
                "systemInstruction": {"parts": [{"text": instruction}]},
                "generationConfig": {
                    "responseMimeType": "application/json",
                    "responseJsonSchema": schema,
                },
            },
            max_tokens=_MAX_OUTPUT_TOKENS,
            timeout=_TIMEOUT_SECONDS,
            num_retries=0,
            stream=False,
            client=client,
            caching=False,
            cache={"no-cache": True, "no-store": True},
            **{"no-log": True},
        )


def _http_handler(http: httpx.Client) -> object:
    """Передаёт SDK клиент с явной проверкой TLS и без перенаправлений."""
    module = import_module("litellm.llms.custom_httpx.http_handler")
    return module.HTTPHandler(client=http, ssl_verify=True)


def _load_litellm() -> ModuleType:
    """Инициализирует SDK с локальным справочником моделей и без загрузки файла .env."""
    for name in _VERTEX_OVERRIDES:
        if os.environ.get(name) == "":
            del os.environ[name]
    os.environ["LITELLM_MODE"] = "PRODUCTION"
    os.environ["LITELLM_LOCAL_MODEL_COST_MAP"] = "true"
    os.environ["LITELLM_LOG"] = "CRITICAL"
    logging.getLogger("LiteLLM").disabled = True
    sdk = import_module("litellm")
    sdk.telemetry = False
    sdk.suppress_debug_info = True
    return sdk
