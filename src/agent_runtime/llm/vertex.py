"""Подключает модель Gemini в Vertex AI напрямую через LiteLLM и Google ADC."""

from dataclasses import dataclass
from importlib import import_module
import logging
import os
import re
from types import ModuleType
from typing import Any, get_args

import httpx

from ..privacy.engine import get_active_privacy_context, validate_active_llm_egress
from ..privacy.egress import EgressValidator
from ..shared.models import ModelCallError, Route

_TIMEOUT_SECONDS = 150.0
_MAX_OUTPUT_TOKENS = 1024
_DEFAULT_MODEL = "vertex_ai/gemini-4-neon"
_REQUEST_ERROR = "Модель Vertex AI не вернула пригодный ответ."
_VERTEX_OVERRIDES = ("VERTEXAI_CREDENTIALS", "VERTEXAI_API_BASE", "VERTEX_CREDENTIALS", "VERTEX_API_BASE")


def _default_route_schema(*, external: bool = False) -> dict[str, Any]:
    """Возвращает JSON-схему ответа маршрутизатора Supervisor."""
    schema: dict[str, Any] = {
        "type": "object",
        "required": ["route"],
        "properties": {
            "route": {"type": "string", "enum": list(get_args(Route))},
            "text": {"type": "string"},
            "knowledge_mode": {"type": "string", "enum": ["RAG_ONLY", "WEB_ONLY", "RAG_AND_WEB"]},
            "knowledge_query": {"type": "string"},
        },
        "additionalProperties": False,
    }
    if external:
        schema["properties"]["route"]["enum"].append("external")
        schema["properties"].update({
            "tool_id": {"type": "string"},
            "arguments": {"type": "object", "additionalProperties": True},
            "cancel_operation_id": {"type": "string"},
        })
    return schema


@dataclass(frozen=True, slots=True)
class VertexModelConfig:
    """Определяет доверенные параметры модели основной роли."""

    project: str
    model: str
    location: str = "global"

    def __post_init__(self) -> None:
        """Проверяет идентификаторы модели Gemini, проекта и региона Vertex AI.

        Вызывает:
            ValueError: Имя модели, проект или регион не соответствуют доверенному формату.
        """
        if re.fullmatch(r"vertex_ai/gemini-[a-z0-9][a-z0-9.-]{0,110}", self.model) is None:
            raise ValueError("Укажи MAIN_MODEL_NAME в формате vertex_ai/gemini-…")
        identifier = r"[a-z0-9][a-z0-9-]{0,127}"
        if re.fullmatch(identifier, self.project) is None or re.fullmatch(identifier, self.location) is None:
            raise ValueError("Проверь идентификаторы VERTEX_PROJECT и VERTEX_LOCATION.")

    @classmethod
    def from_env(cls) -> "VertexModelConfig":
        """Читает параметры из окружения процесса и оставляет выбор ADC библиотеке Google.

        Возвращает:
            Проверенный экземпляр ``VertexModelConfig``.

        Вызывает:
            ValueError: Обязательные переменные окружения не заданы или имеют неверный формат.
        """
        return cls(
            project=os.environ.get("VERTEX_PROJECT", ""),
            model=os.environ.get("MAIN_MODEL_NAME", _DEFAULT_MODEL),
            location=os.environ.get("VERTEX_LOCATION", "global"),
        )


class VertexModel:
    """Выполняет одно обращение к Gemini в выделенном процессе рантайма."""

    def __init__(
        self,
        config: VertexModelConfig,
        *,
        egress_validator: EgressValidator | None = None,
    ) -> None:
        """Настраивает прямой вызов через LiteLLM и необязательный валидатор исходящих данных.

        Аргументы:
            config: Проверенная конфигурация проекта, модели и региона Vertex AI.
            egress_validator: Необязательный явный валидатор ПДн; при ``None`` берётся активный контекст.
        """
        self._config = config
        self._egress_validator = egress_validator
        self._sdk = _load_litellm()

    def generate(self, instruction: str, message: str) -> str:
        """Возвращает JSON-текст завершённого ответа маршрутизатора или вызывает ModelCallError.

        Аргументы:
            instruction: Системная инструкция маршрутизатора.
            message: Пользовательский запрос.

        Возвращает:
            JSON-строку ответа по схеме ``Route``.

        Вызывает:
            ModelCallError: Вызов SDK прерван, переопределён или вернул некорректный ответ.
            PrivacyEgressViolationError: Исходящий запрос содержит незащищённые ПДн, секреты или чужие токены.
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
            PrivacyEgressViolationError: Исходящий запрос содержит незащищённые ПДн, секреты или чужие токены.
        """
        if any(os.environ.get(name) for name in _VERTEX_OVERRIDES):
            raise ModelCallError(_REQUEST_ERROR)

        if (
            self._sdk.api_base
            or self._sdk.secret_manager_client
            or self._sdk.model_alias_map
            or self._sdk.model_fallbacks
            or any(callback != "cache" for callback in self._sdk.input_callback)
            or self._sdk.callbacks
            or self._sdk.global_disable_no_log_param
        ):
            raise ModelCallError(_REQUEST_ERROR)

        if self._egress_validator is not None:
            active_ctx = get_active_privacy_context()
            self._egress_validator.validate_llm_egress(
                instruction=instruction,
                message=message,
                response_schema=response_schema,
                principal=active_ctx.principal if active_ctx is not None else None,
                extra_allowed_principals=(
                    active_ctx.extra_allowed_principals if active_ctx is not None else ()
                ),
            )
        else:
            validate_active_llm_egress(
                instruction=instruction,
                message=message,
                response_schema=response_schema,
            )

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
            # LiteLLM 1.83.7 заменяет generationConfig целиком при наложении extra_body.
            extra_body={
                "systemInstruction": {"parts": [{"text": instruction}]},
                "generationConfig": {
                    "maxOutputTokens": _MAX_OUTPUT_TOKENS,
                    "responseMimeType": "application/json",
                    "responseJsonSchema": schema,
                },
            },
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
