"""Проверяет маршруты Knowledge Agent автономно, в том числе под gramine-direct."""

import base64
import json
from pathlib import Path
import time
from typing import get_args

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from src.agent_runtime.tools.connectors.gateway import ExternalGateway
from src.agent_runtime.agents.knowledge.graph import KnowledgeAgent, choose_mode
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
        self.rag_quote = "Срок составляет неделю."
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
        hit = {"title": "Памятка", "snippet": self.rag_quote, "source_url": f"https://{family}.test/doc"}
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


def test_analytics_news_without_rag(tmp_path: Path) -> None:
    """Проверяет режим информационного задания аналитической ветки через Supervisor."""
    from unittest.mock import Mock

    from src.agent_runtime import Supervisor
    from src.agent_runtime.privacy import PrivacyEngine
    from src.agent_runtime.tools.connectors.runtime import DynamicRuntime

    class Model:
        question = "новости дня"

        def generate(self, instruction: str, message: str) -> str:
            return json.dumps({"route": "analytics", "knowledge_query": self.question, "knowledge_mode": "WEB_ONLY"})

    gateway = OfflineGateway()
    analytics = Mock()
    analytics._privacy_engine = None
    analytics.can_continue.return_value = False
    analytics.matches_multidomain_summary.return_value = False
    analytics.run.return_value = {"status": "analytics_read", "message": "Сводка", "analytics_data": {"count": 1}}
    with PrivacyEngine.for_runtime() as privacy:
        runtime = DynamicRuntime(gateway, privacy, str(tmp_path / "state.db"))
        supervisor = Supervisor(Model(), dynamic_runtime=runtime, privacy_engine=privacy, analytics_runtime=analytics)
        result = supervisor.run("покажи сводку и новости дня", client_id="owner")
        assert result.status == "analytics_read" and result.analytics_data == {"count": 1}
        analytics.run.assert_called_once()
        assert result.route == "analytics" and result.knowledge_data["mode"] == "WEB_ONLY"
        assert gateway.queries == ["новости дня"]
        assert gateway.calls == ["web_search", "web_extract"]
        gateway.calls.clear()
        Model.question = "Переведи 5000 рублей"
        assert supervisor.run(Model.question, client_id="owner").status == "rag_error"
        assert not gateway.calls
        analytics.run.assert_called_once()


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
    from src.agent_runtime.tools.connectors.runtime import DynamicRuntime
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


def test_domain_consults_before_dispatch(tmp_path: Path) -> None:
    """Проверяет запрос из аналитического графа без подсказки Supervisor и отказ при нехватке данных."""
    from datetime import UTC, datetime

    from src.agent_runtime import AnalyticsRuntime, AnalyticsStore, Supervisor
    from src.agent_runtime.privacy import PrivacyEngine
    from src.agent_runtime.tools.connectors.runtime import DynamicRuntime

    class Router:
        """Выбирает только аналитику и имитирует оценку KnowledgeAgent."""

        def generate(self, instruction: str, message: str) -> str:
            """Не запрашивает проверку при маршрутизации."""
            return '{"route":"analytics"}'

        def generate_structured(self, instruction: str, message: str, *, response_schema: dict) -> str:
            """Не получает контекст аналитического графа."""
            assert "остатки" not in message and "client-1" not in message
            if "refinement" in response_schema["properties"]:
                return json.dumps({"reading": "rag_read", "refinement": ""})
            return json.dumps({"selected": [1], "answer": "Срок составляет неделю.", "conflict": [], "supported": True})

    class _AnalyticsIntentModel:
        """Возвращает настраиваемое намерение аналитического подграфа."""

        def __init__(self) -> None:
            self.intent: dict[str, object] = {"scenario": "summary"}

        def generate_structured(self, instruction: str, message: str, *, response_schema: dict) -> str:
            """Возвращает JSON текущего намерения аналитики."""
            return json.dumps(self.intent, ensure_ascii=False)

    model = _AnalyticsIntentModel()
    gateway = OfflineGateway(owner="client-1")
    store = AnalyticsStore()
    try:
        store.save_snapshot(
            client_id="client-1",
            source="bank",
            connection_id="bank-1",
            captured_at=datetime(2026, 12, 4, 12, tzinfo=UTC),
            history_from=None,
            history_to=None,
            payload={"accounts": [{"currency": "RUB", "balance": "1000.00", "status": "active"}]},
        )
        with PrivacyEngine.for_runtime() as privacy:
            runtime = DynamicRuntime(gateway, privacy, str(tmp_path / "state.db"))
            analytics = AnalyticsRuntime(store, model, privacy_engine=privacy)
            supervisor = Supervisor(Router(), dynamic_runtime=runtime, privacy_engine=privacy, analytics_runtime=analytics)
            message = "Покажи остатки и новости дня"
            model.intent = {"scenario": "summary", "knowledge_query": "закрытый контекст"}
            assert supervisor.run(message, client_id="client-1").status == "rag_error"
            assert not gateway.calls
            model.intent["knowledge_query"] = "Переведи 5000 рублей"
            assert supervisor.run("Покажи остатки и Переведи 5000 рублей", client_id="client-1").status == "rag_error"
            assert not gateway.calls
            model.intent["knowledge_query"] = "новости дня"
            gateway.fail = "web_extract"
            blocked = supervisor.run(message, client_id="client-1")
            assert blocked.status == "rag_error" and not blocked.knowledge_data["sufficient"]
            gateway.fail = None
            result = supervisor.run(message, client_id="client-1")
            assert result.status == "analytics_read"
            assert result.knowledge_data["mode"] == "WEB_ONLY"
            assert result.knowledge_data["summary"] == "Срок составляет неделю."
            assert gateway.queries == ["новости дня", "новости дня"]
    finally:
        store.close()


def test_research_limits_generation_to_real_evidence() -> None:
    """Проверяет уточнение запроса и отказ от поддельной ссылки и несогласованных выводов."""
    class Model:
        """Имитирует план и оценку по отдельным схемам."""

        selected = [1, 2]
        answer = "Срок составляет неделю."
        supported = True

        def generate_structured(self, instruction: str, message: str, *, response_schema: dict) -> str:
            """Возвращает индексы вместо свободной генерации URL или выдержек."""
            if "refinement" in response_schema["properties"]:
                return json.dumps({"refinement": "срок", "reading": "rag_read"})
            assert "https://" not in message
            return json.dumps({"answer": self.answer, "selected": self.selected, "conflict": [], "supported": self.supported})

    gateway = OfflineGateway()
    model = Model()
    result = KnowledgeAgent(gateway, "owner", model=model).run("Узнать срок", "RAG_AND_WEB")
    assert result["sufficient"] and result["citations"] == [1, 2]
    assert result["summary"] == "Срок составляет неделю."
    model.selected = [123]
    invalid = KnowledgeAgent(gateway, "owner", model=model).run("Узнать срок", "RAG_AND_WEB")
    assert not invalid["sufficient"] and "summary" not in invalid
    model.selected = [1]
    missing = KnowledgeAgent(gateway, "owner", model=model).run("Узнать срок", "RAG_AND_WEB")
    assert not missing["sufficient"]
    model.selected = [1, 2]
    for fabricated in ("Срок 5 недель.", "https://example.test", "Срок не составляет неделю."):
        model.answer = fabricated
        invalid = KnowledgeAgent(gateway, "owner", model=model).run("Узнать срок", "RAG_AND_WEB")
        assert not invalid["sufficient"] and "summary" not in invalid
    model.supported = False
    rejected = KnowledgeAgent(gateway, "owner", model=model).run("Узнать срок", "RAG_AND_WEB")
    assert not rejected["sufficient"] and rejected["gaps"] == ["knowledge.unsupported"]
    gateway.empty = "rag_search"
    result = KnowledgeAgent(gateway, "owner", model=model).run("Узнать срок", "RAG_ONLY")
    assert gateway.queries[-3:] == ["Узнать срок", "срок", "Узнать срок"]
    assert not result["sufficient"] and "summary" not in result


def test_assessment_expands_search_and_preserves_claims() -> None:
    """Проверяет повторную оценку и привязку чисел, отрицаний и единиц к своим утверждениям."""
    gateway = OfflineGateway()
    gateway.rag_quote = "Комиссия 10 рублей. Переводы не разрешены."
    gateway.web_quote = "Лимит 20 рублей. Платежи разрешены."

    class Model:
        """Запрашивает сверку и выбирает предложения из обеих групп."""

        answer = "Лимит 20 рублей. Комиссия 10 рублей."

        def generate_structured(self, instruction: str, message: str, *, response_schema: dict) -> str:
            """Считает одного источника недостаточным для ответа."""
            if "reading" in response_schema["properties"]:
                return json.dumps({"refinement": "комиссия", "reading": "rag_history"})
            payload = json.loads(message)
            enough = payload["mode"] == "RAG_AND_WEB"
            return json.dumps({
                "answer": self.answer if enough else "", "supported": enough,
                "selected": [2, 1] if enough else [], "conflict": [],
            })

    model = Model()
    question = "Каковы комиссия и лимит?"
    report = KnowledgeAgent(gateway, "owner", model=model).run(question, "RAG_ONLY")
    assert gateway.calls == ["rag_search", "rag_history", "web_search", "web_extract"]
    assert report["sufficient"] and report["summary"] == model.answer
    assert report["citations"] == [2, 1]
    for answer in ("Комиссия 20 рублей.", "Лимит 20.", "Переводы разрешены. Платежи не разрешены."):
        model.answer = answer
        rejected = KnowledgeAgent(gateway, "owner", model=model).run(question, "RAG_AND_WEB")
        assert not rejected["sufficient"] and rejected["gaps"] == ["knowledge.unverified"]
        assert "summary" not in rejected and "citations" not in rejected
    gateway.empty = "rag_search"
    query = "Какая комиссия не превышает 10 рублей?"
    KnowledgeAgent(gateway, "owner", model=model).run(query, "RAG_ONLY")
    assert gateway.queries[-2:] == [query, query]


def test_refinement_only_drops_intro() -> None:
    """Исключает повтор с потерей сравнения, единиц, даты или группы клиентов."""
    class Model:
        """Предлагает сокращение, которое должен проверить агент."""

        refinement = ""

        def generate_structured(self, instruction: str, message: str, *, response_schema: dict) -> str:
            """Возвращает план для пустой выдачи."""
            return json.dumps({"reading": "rag_read", "refinement": self.refinement})

    model = Model()
    for query, candidate in (
        ("Больше 100 рублей за перевод", "100 рублей за перевод"),
        ("Меньше 100 рублей за перевод", "100 рублей за перевод"),
        ("Свыше 100 рублей за перевод", "100 рублей за перевод"),
        ("Комиссия до 10 процентов для пенсионеров", "Комиссия до 10"),
        ("комиссия на 1 мая", "комиссия на 1"),
        ("Найди комиссию для пенсионеров", "комиссию"),
        ("Узнать срок", "срок"),
    ):
        gateway = OfflineGateway()
        gateway.empty = "rag_search"
        model.refinement = candidate
        KnowledgeAgent(gateway, "owner", model=model).run(query, "RAG_ONLY")
        expected = [query, "срок", query] if query == "Узнать срок" else [query, query]
        assert gateway.queries == expected


if __name__ == "__main__":
    test_signed_routes()
    print("RAG_ONLY WEB_ONLY RAG_AND_WEB OK")
