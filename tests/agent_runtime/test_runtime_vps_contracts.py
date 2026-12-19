"""Регрессионные тесты контрактов рантайма агента перед деплоем на VPS."""

from __future__ import annotations

from datetime import UTC, datetime
import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import google.auth
import httpx
import pytest

import src.agent_runtime as agent_runtime
from src.agent_runtime import (
    AnalyticsAccessDenied,
    AnalyticsResult,
    AnalyticsRuntime,
    AnalyticsStore,
    DynamicRuntime,
    ExternalGateway,
    InMemoryThreadOwnerStore,
    ModelCallError,
    PostgresCheckpointSaver,
    PostgresThreadOwnerStore,
    Supervisor,
    ThreadOwnerStore,
)
from src.agent_runtime.llm.vertex import _TIMEOUT_SECONDS as VERTEX_TIMEOUT_SECONDS
from src.agent_runtime.llm.vertex import VertexModel, VertexModelConfig
from src.agent_runtime.storage import postgres
import src.agent_runtime.tools as runtime_tools

_ORIG_HTTPX_CLIENT = httpx.Client


def _patch_httpx_transport(monkeypatch: pytest.MonkeyPatch, module: Any, handler: Any) -> None:
    """Подменяет ``httpx.Client`` в модуле адаптера на ``MockTransport`` с проверкой флагов безопасности."""

    def _client_factory(*args: Any, **kwargs: Any) -> httpx.Client:
        """Создаёт клиент поверх обработчика, запрещая редиректы и env-прокси."""
        assert kwargs.get("follow_redirects") is False
        assert kwargs.get("trust_env") is False
        kwargs["transport"] = httpx.MockTransport(handler)
        return _ORIG_HTTPX_CLIENT(*args, **kwargs)

    monkeypatch.setattr(module.httpx, "Client", _client_factory)


def test_vertex_model_uses_direct_google_endpoint_and_adc(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет реальный запрос LiteLLM к Vertex AI и отключение маршрута через прежний шлюз."""
    import src.agent_runtime.llm.vertex as vertex_mod

    project = "supervisor-contract-test"
    assert VERTEX_TIMEOUT_SECONDS >= 150.0
    monkeypatch.setenv("VERTEX_PROJECT", project)
    monkeypatch.delenv("MAIN_MODEL_NAME", raising=False)
    monkeypatch.setenv("VERTEX_LOCATION", "global")
    monkeypatch.setenv("VERTEX_BASE_URL", "https://old-worker.example.test")
    credentials = MagicMock(token="test-adc-token", expired=False)
    monkeypatch.setattr(google.auth, "default", lambda scopes: (credentials, project))

    config = VertexModelConfig.from_env()
    assert config.model == "vertex_ai/gemini-4-neon"
    model = VertexModel(config)
    captured: list[httpx.Request] = []

    def send(request: httpx.Request) -> httpx.Response:
        """Сохраняет сформированный SDK запрос и возвращает фиктивный ответ модели."""
        captured.append(request)
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "finishReason": "STOP",
                        "content": {"role": "model", "parts": [{"text": '{"route":"answer","text":"Готово."}'}]},
                    }
                ],
                "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 10, "totalTokenCount": 20},
            },
        )

    _patch_httpx_transport(monkeypatch, vertex_mod, send)
    assert model.generate("Инструкция", "Привет") == '{"route":"answer","text":"Готово."}'
    assert len(captured) == 1
    request = captured[0]
    assert request.url.host == "aiplatform.googleapis.com"
    assert request.url.path == (
        f"/v1/projects/{project}/locations/global/publishers/google/models/gemini-4-neon:generateContent"
    )
    assert request.headers["authorization"] == "Bearer test-adc-token"
    assert "x-gateway-secret" not in request.headers
    payload = json.loads(request.content)
    assert payload["systemInstruction"] == {"parts": [{"text": "Инструкция"}]}
    assert payload["contents"] == [{"role": "user", "parts": [{"text": "Привет"}]}]
    assert payload["generationConfig"]["responseMimeType"] == "application/json"
    assert payload["generationConfig"]["responseJsonSchema"]["required"] == ["route"]
    assert payload["generationConfig"]["maxOutputTokens"] == 1024

    monkeypatch.setenv("VERTEXAI_API_BASE", "https://override.example.test")
    with pytest.raises(ModelCallError):
        model.generate("Инструкция", "Привет")
    assert len(captured) == 1


def test_agent_runtime_public_exports_match_clean_core() -> None:
    """Проверяет актуальные публичные экспорты ``src.agent_runtime`` и отсутствие удалённых легаси-символов."""
    assert AnalyticsRuntime is agent_runtime.AnalyticsRuntime
    assert AnalyticsStore is agent_runtime.AnalyticsStore
    assert AnalyticsResult is agent_runtime.AnalyticsResult
    assert AnalyticsAccessDenied is agent_runtime.AnalyticsAccessDenied
    assert DynamicRuntime is agent_runtime.DynamicRuntime
    assert ExternalGateway is agent_runtime.ExternalGateway
    assert ThreadOwnerStore is agent_runtime.ThreadOwnerStore
    assert InMemoryThreadOwnerStore is agent_runtime.InMemoryThreadOwnerStore
    assert PostgresThreadOwnerStore is agent_runtime.PostgresThreadOwnerStore

    for name in agent_runtime.__all__:
        assert getattr(agent_runtime, name) is not None

    removed_legacy = (
        "BankAccount",
        "BankService",
        "InMemoryBankOperationStore",
        "PostgresBankOperationStore",
        "InvestRuntime",
        "InvestStore",
        "DigitalRuntime",
        "DigitalStore",
    )
    for legacy_name in removed_legacy:
        assert legacy_name not in agent_runtime.__all__
        with pytest.raises(AttributeError):
            getattr(agent_runtime, legacy_name)


def test_runtime_tools_have_no_static_registry_or_builtin_adapters() -> None:
    """Гарантирует отсутствие статического реестра инструментов и встроенных адаптеров в ``src/agent_runtime/tools``."""
    tools_dir = Path(runtime_tools.__file__).resolve().parent
    agents_dir = tools_dir.parent / "agents"

    forbidden_tool_paths = (
        "registry.py",
        "executor.py",
        "capabilities.py",
        "connections.py",
        "contracts.py",
        "errors.py",
        "policies.py",
        "results.py",
        "adapters",
    )
    for rel in forbidden_tool_paths:
        assert not (tools_dir / rel).exists(), f"Неожиданный легаси-артефакт: {tools_dir / rel}"

    for legacy_domain in ("bank", "invest"):
        assert not (agents_dir / legacy_domain).exists(), f"Неожиданный легаси-домен: {agents_dir / legacy_domain}"

    assert set(runtime_tools.__all__) == {"DynamicRuntime", "ExternalGateway"}
    assert (tools_dir / "connectors" / "gateway.py").is_file()
    assert (tools_dir / "connectors" / "runtime.py").is_file()


def test_supervisor_syncs_analytics_checkpoint_and_reentrant_thread_lock(tmp_path: Path) -> None:
    """Проверяет синхронизацию checkpointer для аналитики и реентерабельность блокировки потока."""

    class _RouteModel:
        """Маршрутизирует запрос в аналитическую ветку."""

        def generate(self, _instruction: str, _message: str) -> str:
            """Возвращает решение маршрутизатора."""
            return json.dumps({"route": "analytics"})

    db_path = tmp_path / "sup_state"
    cp = PostgresCheckpointSaver(db_path)
    an_store = AnalyticsStore(db_path)
    owner_store = PostgresThreadOwnerStore(db_path)
    try:
        an_store.save_snapshot(
            client_id="cl-1",
            source="bank",
            connection_id="bank-an-1",
            captured_at=datetime(2026, 12, 4, 12, tzinfo=UTC),
            history_from=None,
            history_to=None,
            payload={"accounts": [{"id": "acc-1", "client_id": "cl-1", "balance": "500.00", "currency": "RUB", "status": "active"}]},
        )
        an_rt = AnalyticsRuntime(an_store)
        sup_an = Supervisor(_RouteModel(), analytics_runtime=an_rt, checkpointer=cp, thread_owner_store=owner_store)
        an_res = sup_an.run("Покажи сводку", client_id="cl-1", thread_id="t-an")
        assert an_res.analytics_data is not None
        snap_an = sup_an._graph.get_state({"configurable": {"thread_id": "t-an"}}).values["result_payload"]
        assert snap_an["analytics_data"] == an_res.analytics_data

        # Повторный захват файловой блокировки того же thread_id в текущем потоке реентерабелен (RLock).
        with sup_an._acquire_thread_lock("t-an"):
            with sup_an._acquire_thread_lock("t-an"):
                resumed = sup_an.resume(thread_id="t-an", client_id="cl-1", approved=True)
                assert resumed.analytics_data == an_res.analytics_data
    finally:
        owner_store.close()
        an_store.close()
        cp.close()


def test_postgres_transaction_rolls_back_on_conflict_and_owner_store_guards_thread(tmp_path: Path) -> None:
    """После конфликта ключа транзакция целиком откатывается, а чужой владелец потока отклоняется."""
    db_path = tmp_path / "owners_contract"
    conn = postgres.open_postgres(db_path)
    insert = "INSERT INTO thread_owners(thread_id, client_id, created_at) VALUES (%s, %s, %s)"
    params = ("th-test", "client-a", "2026-01-01T00:00:00Z")
    try:
        with pytest.raises(postgres.IntegrityError):
            conn.begin_write("operations")
            try:
                conn.execute(insert, params)
                conn.execute(insert, params)
                conn.commit()
            except Exception:
                postgres._rollback_if_active(conn)
                raise
        assert conn.execute("SELECT client_id FROM thread_owners WHERE thread_id=%s", params[:1]).fetchone() is None
    finally:
        conn.close()

    with PostgresThreadOwnerStore(db_path) as store:
        assert store.claim_thread_owner("th-owner-1", "client-a") is True
        assert store.claim_thread_owner("th-owner-1", "client-a") is True
        assert store.claim_thread_owner("th-owner-1", "client-b") is False
