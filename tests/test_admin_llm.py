"""Проверяет параметры LLM в обработчиках анализа документов RAG."""

import asyncio
import json
from importlib import import_module
from types import SimpleNamespace
from unittest.mock import AsyncMock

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
    server = import_module("server")
    monkeypatch.setattr(server, "RAG_DATA_MODEL_NAME", model)
    monkeypatch.setattr(server, "RAG_DATA_REASONING_EFFORT", "low")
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
