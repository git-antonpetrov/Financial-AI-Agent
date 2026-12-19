"""Проверяет маршруты Knowledge Agent автономно, в том числе под gramine-direct."""

import base64
import json
from pathlib import Path
import time
from typing import get_args

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.agent_runtime.external import ExternalGateway
from src.agent_runtime.rag.knowledge import KnowledgeAgent, choose_mode
from src.common.wire.connector import (
    KnowledgeAction, VerifiedCatalog, WireRequest, canonical_json, knowledge_schemas, verify_catalog,
)


class OfflineGateway(ExternalGateway):
    """Заменяет только хранилище ревизий и транспорт без внешнего ключа или учётных данных."""

    def __init__(self, prefix: str = "fixture", owner: str = "owner") -> None:
        self.owner = owner
        signing = Ed25519PrivateKey.generate()
        key = base64.b64encode(signing.public_key().public_bytes_raw()).decode()
        super().__init__(key=key, directory=Path.cwd(), state="fixture")
        tools = []
        self.calls: list[str] = []
        self.queries: list[str] = []
        self.fail: str | None = None
        self.empty: str | None = None
        self.web_quote = "Срок составляет неделю."
        self.offsets: list[int] = []
        self.pages = 1
        self.conflict = False
        for action in get_args(KnowledgeAction):
            inputs, outputs = knowledge_schemas(action)
            tools.append({
                "tool_id": f"{prefix}.{action}", "domain": "knowledge", "effect": "read",
                "description": "Учебное чтение", "knowledge_action": action,
                "version": 1, "owners": [owner], "connection_id": prefix, "provider_id": prefix,
                "input_schema": inputs, "output_schema": outputs,
            })
        catalog = {"kind": "api", "protocol": 1, "revision": 1, "expires_at": int(time.time()) + 600, "tools": tools}
        signature = signing.sign(canonical_json(catalog))
        self.raw = canonical_json({"catalog": catalog, "signature": base64.b64encode(signature).decode()})

    def _load(self, kind: str) -> VerifiedCatalog:
        return verify_catalog(self.raw, kind, self._key)

    def _admit(self, kind: str, method: str, request: WireRequest, write: bool) -> None:
        assert not write and method == "execute" and request.client_id == self.owner

    def _exchange(self, kind: str, method: str, body: bytes | None = None) -> bytes:
        assert body and kind == "api" and method == "execute"
        request = WireRequest.model_validate_json(body)
        action = request.tool_id.split(".")[-1]
        self.calls.append(action)
        if action == self.fail:
            raise OSError
        if "query" in request.arguments:
            self.queries.append(request.arguments["query"])
        family = action.split("_")[0]
        hit = {"title": "Памятка", "snippet": "Срок составляет неделю.", "source_url": f"https://{family}.test/doc"}
        if family == "rag":
            hit.update(document_id="7", version="v1")
        else:
            hit["snippet"] = self.web_quote
        data = {"status": "empty", "hits": []} if self.empty == action else {"status": "ok", "hits": [hit]}
        if action == "rag_read" and self.pages > 1:
            offset = request.arguments.get("offset", 0)
            assert request.arguments["source_url"] == hit["source_url"]
            self.offsets.append(offset)
            hit["snippet"] = "Продолжение" if offset else "Начало"
            if offset + 100 < self.pages * 100:
                data["next_offset"] = offset + 100
        if action == "rag_search" and self.conflict:
            hit["snippet"] = "Срок 5 дней"
            data["hits"].append(dict(hit, source_url="https://rag.test/doc2", document_id="8", snippet="Срок 7 дней"))
        return canonical_json({"status": "succeeded", "operation_id": request.operation_id, "data": data})


def test_internal_conflict_and_read_budget() -> None:
    """Эскалация касается также расхождения в RAG и незаконченного чтения."""
    gateway = OfflineGateway()
    gateway.conflict = True
    result = KnowledgeAgent(gateway, "owner").run("Найди срок", "RAG_ONLY")
    assert result["mode"] == "RAG_AND_WEB" and "web_search" in gateway.calls and not result["sufficient"]
    assert result["contradictions"] == [["https://rag.test/doc", "https://rag.test/doc2"]]
    for pages, offsets in ((2, [0, 100]), (10, [0, 100, 200])):
        gateway = OfflineGateway()
        gateway.pages = pages
        result = KnowledgeAgent(gateway, "owner").run("Найди инструкцию", "RAG_ONLY")
        assert gateway.offsets == offsets and len(gateway.calls) <= 6
        assert any(item["quote"] == "Продолжение" for item in result["facts"])
        assert result["sufficient"] == (pages == 2)
        assert result["gaps"] == ([] if pages == 2 else ["rag.incomplete"])


def test_invest_news_without_rag(tmp_path: Path) -> None:
    """Проверяет режим информационного задания инвестиционной ветки через Supervisor."""
    from unittest.mock import Mock

    from src.agent_runtime import Supervisor
    from src.agent_runtime.dynamic import DynamicRuntime
    from src.agent_runtime.privacy import PrivacyEngine

    class Model:
        def generate(self, instruction: str, message: str) -> str:
            return json.dumps({"route": "invest", "knowledge_query": "новости дня", "knowledge_mode": "WEB_ONLY"})

    gateway = OfflineGateway()
    invest = Mock()
    invest.has_pending.return_value = False
    invest.run.return_value = {"status": "invest_read", "message": "Портфель", "invest_data": {"count": 1}}
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, str(tmp_path / "state.db"))
        supervisor = Supervisor(Model(), dynamic_runtime=runtime, privacy_engine=privacy, invest_runtime=invest)
        result = supervisor.run("покажи портфель и новости дня", client_id="owner")
        assert result.status == "invest_read" and result.invest_data == {"count": 1}
        invest.run.assert_called_once()
        assert result.route == "invest" and result.knowledge_data["mode"] == "WEB_ONLY"
        assert gateway.queries == ["новости дня"]
        assert gateway.calls == ["web_search", "web_extract"]


def test_signed_routes() -> None:
    """Меняет имена и поставщика без изменений ядра, проверяет отсутствие чтений RAG для новостей."""
    for prefix in ("fixture", "replacement"):
        gateway = OfflineGateway(prefix)
        for query, mode, calls in (
            ("Покажи инструкцию", "RAG_ONLY", ["rag_search", "rag_read"]),
            ("Новости дня", "WEB_ONLY", ["web_search", "web_extract"]),
            ("Проверь актуальность", "RAG_AND_WEB", ["rag_search", "rag_read", "web_search", "web_extract"]),
        ):
            gateway.calls.clear()
            agent = KnowledgeAgent(gateway, "owner")
            result = agent.run(query, choose_mode(query))
            assert result["mode"] == mode and result["sufficient"], result
            assert gateway.calls == calls, gateway.calls
            assert all(fact["quote"] == "Срок составляет неделю." for fact in result["facts"])
        gateway.calls.clear()
        assert not KnowledgeAgent(gateway, "other").run("Новости", "WEB_ONLY")["sufficient"]
        assert not gateway.calls
        gateway.fail = "web_extract"
        assert not KnowledgeAgent(gateway, "owner").run("Проверка", "RAG_AND_WEB")["sufficient"]


def test_conflict_and_bounded_refinement() -> None:
    """Возвращает ссылки на расхождение и ограничивает уточнение пустой выдачи."""
    gateway = OfflineGateway()
    gateway.web_quote = "Срок не составляет неделю."
    result = KnowledgeAgent(gateway, "owner").run("Проверь срок", "RAG_AND_WEB")
    assert not result["sufficient"]
    assert result["contradictions"] == [["https://rag.test/doc", "https://web.test/doc"]]
    gateway.empty = "rag_search"
    gateway.calls.clear()
    result = KnowledgeAgent(gateway, "owner").run("Найди срок", "RAG_ONLY")
    assert gateway.calls == ["rag_search", "rag_search", "web_search", "web_extract"]
    assert gateway.queries[-3:] == ["Найди срок", "срок", "Найди срок"]
    assert not result["sufficient"] and result["gaps"] == ["rag.empty"]


def test_action_requires_both_sources_and_resumes_without_duplicate(tmp_path: Path) -> None:
    """Даже при выборе моделью RAG_ONLY действие требует обоих источников и отдельного решения."""
    from src.agent_runtime import Supervisor
    from src.agent_runtime.dynamic import DynamicRuntime
    from src.agent_runtime.privacy import PrivacyEngine
    from tests.connectors.test_dynamic_runtime import _Gateway, _tool

    search = OfflineGateway(owner="alice")

    class Combined(_Gateway):
        def available(self, client_id: str) -> dict:
            return super().available(client_id) | search.available(client_id)

        def call(self, tool, **kwargs):
            if tool.domain == "knowledge":
                return search.call(tool, **kwargs)
            return super().call(tool, **kwargs)

    class Model:
        def generate(self, instruction: str, message: str) -> str:
            tool, = json.loads(message)["tools"]
            assert tool["tool_id"] == "test.demo"
            return json.dumps({
                "route": "external", "tool_id": tool["tool_id"], "arguments": {"message": "test"},
                "knowledge_query": "условия перевода", "knowledge_mode": "RAG_ONLY",
            })

    gateway = Combined(tmp_path / "calls", _tool())
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, str(tmp_path / "state.db"))
        supervisor = Supervisor(Model(), dynamic_runtime=runtime, privacy_engine=privacy)
        context = {"client_id": "alice", "thread_id": "thread"}
        message = "Проверь условия перевода и выполни поручение"
        for failure in ("rag_search", "web_extract"):
            search.fail = failure
            result = supervisor.run(message, **context)
            assert result.status == "rag_error" and result.confirmation is None
            assert not gateway.path.exists()
        search.fail = None
        search.calls.clear()
        draft = supervisor.run(message, **context)
        assert draft.knowledge_data["sufficient"] and draft.requires_confirmation
        assert not gateway.path.exists() and set(search.queries) == {"условия перевода"}
        refs = {key: draft.confirmation[key] for key in ("operation_id", "draft_hash")}
        for status in ("operation_uncertain", "operation_completed", "operation_completed"):
            assert supervisor.resume(**context, **refs, approved=True).status == status
        assert gateway.path.read_text().count("execute") == 1
        assert search.calls == ["rag_search", "rag_read", "web_search", "web_extract"]


if __name__ == "__main__":
    test_signed_routes()
    print("RAG_ONLY WEB_ONLY RAG_AND_WEB OK")
