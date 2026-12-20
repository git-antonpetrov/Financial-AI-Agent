"""Проверяет параметры LLM в обработчиках анализа документов RAG."""

import asyncio
import json
from importlib import import_module
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import google.auth
import httpx
import pytest


@pytest.mark.parametrize(
    ("handler_name", "schema_name", "request_data", "response_data"),
    [
        (
            "llm_analyze",
            "LLMAnalyze",
            {"text": "Учебный документ"},
            {"system_name": "fz_1_01012026", "short_name": "fz_1"},
        ),
        (
            "llm_find_repealed",
            "LLMRepealed",
            {"snippets": ["Утратил силу закон № 1"]},
            {"short_names": ["fz_1"]},
        ),
    ],
)
@pytest.mark.parametrize("model", ["vertex_ai/gemini-4-hydrogen", "vertex_ai/gemini-2.5-flash"])
def test_rag_handlers_request_structured_response(
    monkeypatch: pytest.MonkeyPatch,
    handler_name: str,
    schema_name: str,
    request_data: dict[str, object],
    response_data: dict[str, object],
    model: str,
) -> None:
    """Передаёт нативные параметры Gemini 4 и сохраняет контракт прежних моделей."""
    server = import_module("src.admin.servers.app.app")
    documents_tools = import_module("src.admin.servers.app.routers.documents_tools")
    monkeypatch.setattr(documents_tools, "RAG_DATA_MODEL_NAME", model)
    monkeypatch.setattr(documents_tools, "RAG_DATA_REASONING_EFFORT", "low")
    request_schema = getattr(server.schemas, f"{schema_name}Request")
    response_schema = getattr(server.schemas, f"{schema_name}Response")
    reply = SimpleNamespace(message=SimpleNamespace(content=json.dumps(response_data)))
    complete = AsyncMock(return_value=SimpleNamespace(choices=[reply]))
    monkeypatch.setattr(server.default_llm_client, "acompletion", complete)

    result = asyncio.run(getattr(server, handler_name)(request_schema(**request_data), current_admin=None))

    assert result.model_dump() == response_data
    complete.assert_awaited_once()
    options = complete.await_args.kwargs
    assert options["model"] == model
    if model == "vertex_ai/gemini-4-hydrogen":
        assert options["extra_body"]["generationConfig"] == {
            "thinkingConfig": {"thinkingLevel": "LOW"},
            "responseMimeType": "application/json",
            "responseJsonSchema": response_schema.model_json_schema(),
        }
        assert {"reasoning_effort", "response_format", "temperature"}.isdisjoint(options)
    else:
        assert options["reasoning_effort"] == "low"
        assert options["response_format"] is response_schema
        assert options["temperature"] == 0.0
        assert "extra_body" not in options


def test_rag_hydrogen_sends_native_vertex_generation_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет прямой HTTPS-запрос анализа документов через закреплённый LiteLLM."""
    from litellm.llms.custom_httpx.http_handler import AsyncHTTPHandler
    from litellm.llms.vertex_ai.gemini import vertex_and_google_ai_studio_gemini

    from src.common.llm import LLMClient

    server = import_module("src.admin.servers.app.app")
    documents_tools = import_module("src.admin.servers.app.routers.documents_tools")
    project = "rag-chat-contract-test"
    credentials = MagicMock(token="test-adc-token", expired=False)
    monkeypatch.setattr(google.auth, "default", lambda scopes: (credentials, project))
    monkeypatch.setattr(documents_tools, "RAG_DATA_MODEL_NAME", "vertex_ai/gemini-4-hydrogen")
    monkeypatch.setattr(documents_tools, "RAG_DATA_REASONING_EFFORT", "low")
    monkeypatch.setattr(server, "default_llm_client", LLMClient(vertex_project=project, max_retries=0))
    response_data = {"system_name": "fz_1_01012026", "short_name": "fz_1"}
    captured: list[httpx.Request] = []

    def send(request: httpx.Request) -> httpx.Response:
        """Сохраняет HTTPS-запрос и возвращает фиктивный ответ Vertex AI."""
        captured.append(request)
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "finishReason": "STOP",
                        "content": {"role": "model", "parts": [{"text": json.dumps(response_data)}]},
                    }
                ],
                "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 10, "totalTokenCount": 20},
            },
        )

    async def analyze() -> dict[str, str]:
        """Вызывает обработчик административного API через транспорт LiteLLM."""
        async with httpx.AsyncClient(transport=httpx.MockTransport(send)) as http:
            monkeypatch.setattr(AsyncHTTPHandler, "create_client", lambda self, **kwargs: http)
            handler = AsyncHTTPHandler()
            monkeypatch.setattr(vertex_and_google_ai_studio_gemini, "get_async_httpx_client", lambda **kwargs: handler)
            request = server.schemas.LLMAnalyzeRequest(text="Учебный документ")
            result = await server.llm_analyze(request, current_admin=None)
            return result.model_dump()

    assert asyncio.run(analyze()) == response_data
    assert len(captured) == 1
    request = captured[0]
    assert request.url.host == "aiplatform.googleapis.com"
    assert request.url.path == (
        f"/v1/projects/{project}/locations/global/publishers/google/models/gemini-4-hydrogen:generateContent"
    )
    assert request.headers["authorization"] == "Bearer test-adc-token"
    assert "x-gateway-secret" not in request.headers
    generation_config = json.loads(request.content)["generationConfig"]
    assert generation_config["thinkingConfig"] == {"thinkingLevel": "LOW"}
    assert generation_config["responseMimeType"] == "application/json"
    assert generation_config["responseJsonSchema"] == server.schemas.LLMAnalyzeResponse.model_json_schema()
