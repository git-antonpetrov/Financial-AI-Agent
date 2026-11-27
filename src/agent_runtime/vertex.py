"""Подключает модель Gemini в Vertex AI через LiteLLM и Google ADC."""

import logging
import os
import re
from dataclasses import dataclass
from importlib import import_module
from types import ModuleType
from typing import get_args

import httpx

from .supervisor import ModelCallError, Route

_TIMEOUT_SECONDS = 20.0
_MAX_OUTPUT_TOKENS = 1024
_REQUEST_ERROR = "Модель Vertex AI не вернула пригодный ответ."
_VERTEX_OVERRIDES = ("VERTEXAI_CREDENTIALS", "VERTEXAI_API_BASE")


@dataclass(frozen=True, slots=True)
class VertexModelConfig:
    """Определяет доверенные параметры модели основной роли."""

    project: str
    model: str
    location: str = "global"

    def __post_init__(self) -> None:
        """Ограничивает модель Gemini и проверяет компоненты пути Vertex AI."""
        if re.fullmatch(r"vertex_ai/gemini-[a-z0-9][a-z0-9.-]{0,110}", self.model) is None:
            raise ValueError("Укажи MAIN_MODEL_NAME в формате vertex_ai/gemini-…")
        identifier = r"[a-z0-9][a-z0-9-]{0,127}"
        if re.fullmatch(identifier, self.project) is None or re.fullmatch(identifier, self.location) is None:
            raise ValueError("Проверь идентификаторы VERTEX_PROJECT и VERTEX_LOCATION.")

    @classmethod
    def from_env(cls) -> "VertexModelConfig":
        """Читает параметры из окружения процесса и оставляет выбор ADC библиотеке Google."""
        return cls(
            project=os.environ.get("VERTEX_PROJECT", ""),
            model=os.environ.get("MAIN_MODEL_NAME", ""),
            location=os.environ.get("VERTEX_LOCATION", "global"),
        )


class VertexModel:
    """Выполняет одно обращение к Gemini в выделенном процессе рантайма."""

    def __init__(self, config: VertexModelConfig) -> None:
        """Настраивает LiteLLM для работы без внешних журналов и телеметрии."""
        self._config = config
        self._sdk = _load_litellm()

    def generate(self, instruction: str, message: str) -> str:
        """Возвращает JSON-текст завершённого ответа или вызывает ModelCallError."""
        if (
            any(os.environ.get(name) for name in _VERTEX_OVERRIDES)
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
                response = self._complete(_http_handler(http), instruction, message)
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

    def _complete(self, client: object, instruction: str, message: str):
        """Передаёт LiteLLM параметры модели и схему решения без инструментов."""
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
                    "responseJsonSchema": {
                        "type": "object",
                        "required": ["route"],
                        "properties": {
                            "route": {"type": "string", "enum": list(get_args(Route))},
                            "text": {"type": "string"},
                        },
                        "additionalProperties": False,
                    },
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
