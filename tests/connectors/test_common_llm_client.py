"""
Тесты для модуля common.llm.client: проверка устойчивости к сбоям (Retry on RateLimitError 429).
"""

import asyncio
import json
from unittest.mock import MagicMock, patch

import google.auth
import httpx
import pytest

try:
    import litellm
    RateLimitError = getattr(litellm, "RateLimitError", None)
    if RateLimitError is None or isinstance(RateLimitError, MagicMock):
        from litellm.exceptions import RateLimitError
except (ImportError, AttributeError):
    class RateLimitError(Exception):
        def __init__(self, message="Resource exhausted", model="gemini", llm_provider="vertex_ai"):
            super().__init__(message)
            self.status_code = 429
            self.message = message

from src.common.llm import LLMClient


def test_llm_client_initialization():
    """Читает параметры клиента и настройки повторов."""
    client = LLMClient(
        vertex_project="test-project",
        vertex_location="europe-west1",
        max_retries=3,
        initial_backoff=0.01,
    )
    assert client.vertex_project == "test-project"
    assert client.vertex_location == "europe-west1"
    assert client.timeout == 150.0
    assert client.max_retries == 3


def test_llm_client_transient_error_detection():
    client = LLMClient()
    rate_err = RateLimitError(
        message="Resource exhausted",
        model="gemini",
        llm_provider="vertex_ai"
    )
    assert client._is_transient_error(rate_err) is True
    assert client._is_transient_error(ValueError("Invalid argument")) is False
    assert client._is_transient_error(Exception("HTTP 429 Too Many Requests")) is True


def test_llm_client_sync_retry_success():
    """Повторяет синхронный вызов SDK при исчерпании квоты."""
    client = LLMClient(
        vertex_project="test-proj",
        max_retries=3,
        initial_backoff=0.01,
    )

    call_count = 0
    seen_kwargs: list[dict[str, object]] = []

    def mock_litellm_completion(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        seen_kwargs.append(kwargs)
        if call_count < 3:
            raise RateLimitError(
                message="RESOURCE_EXHAUSTED",
                model="gemini",
                llm_provider="vertex_ai"
            )
        mock_resp = MagicMock()
        mock_resp.choices = [MagicMock(message=MagicMock(content="Success!"))]
        return mock_resp

    with patch.object(litellm, "completion", side_effect=mock_litellm_completion):
        res = client.completion(
            model="vertex_ai/gemini-flash",
            messages=[{"role": "user", "content": "hi"}]
        )
        assert res.choices[0].message.content == "Success!"
        assert call_count == 3
        assert seen_kwargs[0]["timeout"] >= 150.0
        assert seen_kwargs[0]["vertex_project"] == "test-proj"
        assert "api_base" not in seen_kwargs[0]
        assert "extra_headers" not in seen_kwargs[0]


def test_llm_client_async_retry_success():
    """Повторяет асинхронный вызов SDK при исчерпании квоты."""
    client = LLMClient(
        vertex_project="test-proj",
        max_retries=3,
        initial_backoff=0.01,
    )

    call_count = 0

    async def mock_litellm_acompletion(*args, **kwargs):
        nonlocal call_count
        call_count += 1
        if call_count < 2:
            raise RateLimitError(
                message="Resource exhausted 429",
                model="gemini",
                llm_provider="vertex_ai"
            )
        mock_resp = MagicMock()
        mock_resp.choices = [MagicMock(message=MagicMock(content="Async Success!"))]
        return mock_resp

    with patch.object(litellm, "acompletion", side_effect=mock_litellm_acompletion):
        res = asyncio.run(client.acompletion(
            model="vertex_ai/gemini-flash",
            messages=[{"role": "user", "content": "hi"}]
        ))
        assert res.choices[0].message.content == "Async Success!"
        assert call_count == 2


@pytest.mark.parametrize(
    "name", ["VERTEXAI_API_BASE", "VERTEX_API_BASE", "VERTEXAI_CREDENTIALS", "VERTEX_CREDENTIALS"]
)
def test_llm_client_rejects_vertex_sdk_environment_override(name: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Отклоняет SDK-переопределения адреса и учётных данных до вызова модели."""
    monkeypatch.setenv(name, "untrusted-test-override")
    client = LLMClient(vertex_project="test-proj")

    with patch.object(litellm, "completion") as complete:
        with pytest.raises(RuntimeError, match="Переопределения"):
            client.completion(model="vertex_ai/gemini-flash", messages=[{"role": "user", "content": "hi"}])
    complete.assert_not_called()


@pytest.mark.parametrize(
    "override",
    [
        {"api_base": "https://example.test/v1"},
        {"vertex_credentials": "untrusted-test-credentials"},
        {"headers": {"Authorization": "Bearer test-token"}},
        {"extra_headers": {"x-goog-api-key": "test-key"}},
    ],
)
def test_llm_client_rejects_explicit_route_or_auth_override(override: dict[str, object]) -> None:
    """Отклоняет пользовательский адрес и переопределение Google ADC ещё до вызова SDK."""
    client = LLMClient(vertex_project="test-proj")

    with patch.object(litellm, "acompletion") as complete:
        with pytest.raises(RuntimeError):
            asyncio.run(
                client.acompletion(model="vertex_ai/gemini-flash", messages=[{"role": "user", "content": "hi"}], **override)
            )
    complete.assert_not_called()


@pytest.mark.parametrize("model", ["gemini-embedding-2", "vertex_ai/gemini-embedding-2"])
def test_gemini_embedding_2_uses_vertex_embed_content(monkeypatch: pytest.MonkeyPatch, model: str) -> None:
    """Отправляет каждый фрагмент через Vertex :embedContent и извлекает его вектор через LiteLLM."""
    from litellm.llms.custom_httpx.http_handler import HTTPHandler
    from litellm.llms.vertex_ai.gemini_embeddings import batch_embed_content_handler

    project = "embedding-contract-test"
    credentials = MagicMock(token="test-adc-token", expired=False)
    monkeypatch.setattr(google.auth, "default", lambda scopes: (credentials, project))
    monkeypatch.setenv("VERTEX_BASE_URL", "https://old-worker.example.test")
    captured: list[httpx.Request] = []

    def send(request: httpx.Request) -> httpx.Response:
        """Сохраняет сформированный SDK запрос и возвращает фиктивный вектор."""
        captured.append(request)
        return httpx.Response(200, json={"embedding": {"values": [float(len(captured)), 0.2]}})

    with httpx.Client(transport=httpx.MockTransport(send)) as http:
        handler = HTTPHandler(client=http)
        monkeypatch.setattr(batch_embed_content_handler, "HTTPHandler", lambda **_kwargs: handler)
        result = LLMClient(vertex_project=project).get_embeddings_batch(
            model, ["Первый фрагмент", "Второй фрагмент"], sleep_between_items=0,
        )

    assert result == [[1.0, 0.2], [2.0, 0.2]]
    assert [json.loads(request.content)["content"]["parts"] for request in captured] == [
        [{"text": "Первый фрагмент"}],
        [{"text": "Второй фрагмент"}],
    ]
    for request in captured:
        assert request.method == "POST"
        assert request.url.host == "aiplatform.googleapis.com"
        assert request.url.path == (
            f"/v1/projects/{project}/locations/global/publishers/google/models/gemini-embedding-2:embedContent"
        )
        assert request.headers["authorization"] == "Bearer test-adc-token"
        assert "x-gateway-secret" not in request.headers


def test_llm_client_sanitizes_secrets_and_suppresses_cause_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Маскирует секреты и обрывает __cause__/__context__ при ошибках LiteLLM."""
    gw_secret = "gw-ultra-secret-999"
    adc_secret = "ya29.super-secret-adc-token"
    monkeypatch.setenv("GATEWAY_SECRET", gw_secret)
    logged: list[tuple[str, str]] = []
    monkeypatch.setattr("src.common.llm.client.log_error", lambda src, msg: logged.append((src, msg)))

    client = LLMClient(
        vertex_project="proj",
        max_retries=0,
    )

    def _failing_call(*args, **kwargs):
        raw_cause = RuntimeError(
            f"httpx request failed headers={{'X-Gateway-Secret': '{gw_secret}', "
            f"'Authorization': 'Bearer {adc_secret}'}}?token=leak-query-secret"
        )
        err = RateLimitError(
            message=f"429 {gw_secret} Bearer {adc_secret} Authorization=Bearer {adc_secret}",
            model="gemini",
            llm_provider="vertex_ai",
        )
        err.status_code = 429
        try:
            raise raw_cause
        except RuntimeError as inner:
            raise err from inner

    with patch.object(litellm, "completion", side_effect=_failing_call):
        with pytest.raises(Exception) as exc_info:
            client.completion(model="vertex_ai/gemini-flash", messages=[{"role": "user", "content": "hi"}])

    exc = exc_info.value
    assert getattr(exc, "status_code", None) == 429
    assert exc.__cause__ is None
    assert exc.__context__ is None
    assert gw_secret not in str(exc) and gw_secret not in repr(exc)
    assert adc_secret not in str(exc) and adc_secret not in repr(exc)
    assert logged and gw_secret not in logged[-1][1] and adc_secret not in logged[-1][1]

    async def _failing_async(*args, **kwargs):
        raise RuntimeError(
            f"Authorization: Bearer {adc_secret} X-Gateway-Secret={gw_secret}&key=abc-secret"
        )

    with patch.object(litellm, "aembedding", side_effect=_failing_async):
        with pytest.raises(RuntimeError) as async_exc_info:
            asyncio.run(client.aembedding(model="vertex_ai/text-embedding-005", input="test"))

    async_exc = async_exc_info.value
    assert async_exc.__cause__ is None
    assert async_exc.__context__ is None
    assert gw_secret not in str(async_exc)
    assert adc_secret not in str(async_exc)
    assert "abc-secret" not in str(async_exc)

