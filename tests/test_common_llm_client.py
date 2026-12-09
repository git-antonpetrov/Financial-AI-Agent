"""
Тесты для модуля common.llm.client: проверка устойчивости к сбоям (Retry on RateLimitError 429).
"""

from unittest.mock import MagicMock, patch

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
    client = LLMClient(
        vertex_project="test-project",
        vertex_location="europe-west1",
        vertex_base_url="https://gateway.example.com",
        max_retries=3,
        initial_backoff=0.01,
    )
    assert client.vertex_project == "test-project"
    assert client.vertex_location == "europe-west1"
    assert client.vertex_base_url == "https://gateway.example.com"
    assert client.timeout == 150.0
    assert client.max_retries == 3
    assert client.get_vertex_api_base("vertex_ai/gemini-2.0-flash") == (
        "https://gateway.example.com/v1/projects/test-project/locations/europe-west1/publishers/google/models/gemini-2.0-flash"
    )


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


def test_llm_client_sync_retry_success(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("GATEWAY_SECRET", "gateway-secret-value")
    creds = MagicMock(valid=True, token="adc-access-token")
    monkeypatch.setattr("src.common.llm.client.google.auth.default", lambda scopes: (creds, "test-proj"))
    client = LLMClient(
        vertex_project="test-proj",
        vertex_base_url="https://gateway.test",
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
        assert seen_kwargs[0]["extra_headers"]["X-Gateway-Secret"] == "gateway-secret-value"
        assert seen_kwargs[0]["extra_headers"]["Authorization"] == "Bearer adc-access-token"


def test_llm_client_async_retry_success(monkeypatch: pytest.MonkeyPatch):
    import asyncio

    monkeypatch.setenv("GATEWAY_SECRET", "gateway-secret-value")
    creds = MagicMock(valid=True, token="adc-access-token")
    monkeypatch.setattr("src.common.llm.client.google.auth.default", lambda scopes: (creds, "test-proj"))
    client = LLMClient(
        vertex_project="test-proj",
        vertex_base_url="https://gateway.test",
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
    "bad_url",
    [
        "http://gateway.example.com",
        "https://user:pass@gateway.example.com",
        "https://gateway.example.com/proxy",
        "https://gateway.example.com?foo=bar",
        "https://gateway.example.com#frag",
        "   ",
    ],
)
def test_llm_client_rejects_untrusted_vertex_base_url(bad_url: str) -> None:
    """Отклоняет небезопасный или некорректный origin в VERTEX_BASE_URL."""
    with pytest.raises(ValueError, match="VERTEX_BASE_URL"):
        LLMClient(vertex_project="test-proj", vertex_base_url=bad_url)


def test_llm_client_fails_closed_when_gateway_secret_missing(monkeypatch: pytest.MonkeyPatch) -> None:
    """Останавливает вызов через шлюз при пустом GATEWAY_SECRET."""
    monkeypatch.delenv("GATEWAY_SECRET", raising=False)
    client = LLMClient(vertex_project="test-proj", vertex_base_url="https://gateway.test")

    with pytest.raises(RuntimeError, match="GATEWAY_SECRET"):
        client.completion(model="vertex_ai/gemini-flash", messages=[{"role": "user", "content": "hi"}])


def test_llm_client_direct_mode_omits_gateway_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Сохраняет прямой вызов Vertex AI без GATEWAY_SECRET при пустом VERTEX_BASE_URL."""
    monkeypatch.delenv("VERTEX_BASE_URL", raising=False)
    monkeypatch.delenv("GATEWAY_SECRET", raising=False)
    client = LLMClient(vertex_project="test-proj", vertex_base_url="")
    captured: list[dict[str, object]] = []

    def mock_completion(*args, **kwargs):
        captured.append(kwargs)
        mock_resp = MagicMock()
        mock_resp.choices = [MagicMock(message=MagicMock(content="Direct"))]
        return mock_resp

    with patch.object(litellm, "completion", side_effect=mock_completion):
        res = client.completion(model="vertex_ai/gemini-flash", messages=[{"role": "user", "content": "hi"}])

    assert res.choices[0].message.content == "Direct"
    assert "api_base" not in captured[0]
    assert "extra_headers" not in captured[0]
    assert captured[0]["timeout"] >= 150.0


def test_llm_client_rejects_missing_project_or_foreign_api_base_without_secrets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Отклоняет вызов без project или с чужим api_base, не запрашивая ADC и секрет шлюза."""
    monkeypatch.setenv("GATEWAY_SECRET", "top-secret-gateway-value")
    adc_calls: list[object] = []

    def _fail_if_adc_called(*args, **kwargs):
        adc_calls.append((args, kwargs))
        raise AssertionError("ADC token must not be requested for untrusted target")

    monkeypatch.setattr("src.common.llm.client.google.auth.default", _fail_if_adc_called)

    # 1. Задан VERTEX_BASE_URL, но отсутствует VERTEX_PROJECT -> fail-closed без обращения к ADC и LiteLLM.
    monkeypatch.delenv("VERTEX_PROJECT", raising=False)
    client_no_project = LLMClient(
        vertex_project="",
        vertex_base_url="https://gateway.example.com",
        max_retries=0,
    )
    with patch.object(litellm, "completion") as mock_completion:
        with pytest.raises(RuntimeError, match="VERTEX_PROJECT"):
            client_no_project.completion(
                model="vertex_ai/gemini-flash",
                messages=[{"role": "user", "content": "hi"}],
            )
    mock_completion.assert_not_called()
    assert adc_calls == []

    # 2. Передан посторонний api_base -> отклоняется до чтения GATEWAY_SECRET/ADC и вызова LiteLLM.
    client_with_project = LLMClient(
        vertex_project="trusted-proj",
        vertex_base_url="https://gateway.example.com",
        max_retries=0,
    )
    with patch.object(litellm, "acompletion") as mock_acompletion:
        import asyncio

        with pytest.raises(RuntimeError, match="VERTEX_BASE_URL"):
            asyncio.run(
                client_with_project.acompletion(
                    model="vertex_ai/gemini-flash",
                    messages=[{"role": "user", "content": "hi"}],
                    api_base="https://evil.example.net/v1",
                )
            )
    mock_acompletion.assert_not_called()
    assert adc_calls == []

    # 3. Доверенный api_base с тем же HTTPS origin проходит и получает заголовки шлюза.
    creds = MagicMock(valid=True, token="adc-trusted-token")
    monkeypatch.setattr("src.common.llm.client.google.auth.default", lambda scopes: (creds, "trusted-proj"))
    captured: list[dict[str, object]] = []

    def _trusted_completion(*args, **kwargs):
        captured.append(kwargs)
        resp = MagicMock()
        resp.choices = [MagicMock(message=MagicMock(content="ok"))]
        return resp

    with patch.object(litellm, "completion", side_effect=_trusted_completion):
        res = client_with_project.completion(
            model="vertex_ai/gemini-flash",
            messages=[{"role": "user", "content": "hi"}],
            api_base="https://gateway.example.com:443/v1/projects/trusted-proj/locations/global/publishers/google/models/gemini-flash",
        )
    assert res.choices[0].message.content == "ok"
    assert captured[0]["extra_headers"]["X-Gateway-Secret"] == "top-secret-gateway-value"
    assert captured[0]["extra_headers"]["Authorization"] == "Bearer adc-trusted-token"


def test_llm_client_sanitizes_secrets_and_suppresses_cause_on_failure(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Маскирует секреты и обрывает __cause__/__context__ при ошибках LiteLLM."""
    import asyncio

    gw_secret = "gw-ultra-secret-999"
    adc_secret = "ya29.super-secret-adc-token"
    monkeypatch.setenv("GATEWAY_SECRET", gw_secret)
    creds = MagicMock(valid=True, token=adc_secret)
    monkeypatch.setattr("src.common.llm.client.google.auth.default", lambda scopes: (creds, "proj"))
    logged: list[tuple[str, str]] = []
    monkeypatch.setattr("src.common.llm.client.log_error", lambda src, msg: logged.append((src, msg)))

    client = LLMClient(
        vertex_project="proj",
        vertex_base_url="https://gateway.example.com",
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

