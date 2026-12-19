"""Оркестрирует ограниченные чтения по назначению из подписанного каталога."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, date, datetime
import re
import time
from uuid import uuid4

from langgraph.graph import END, START, StateGraph

from ...tools.connectors.gateway import ExternalGateway, ExternalUncertain
from ...privacy.models import SAFE_PLACEHOLDERS, TOKEN_REGEX
from ...shared.models import ModelCallError
from .evidence import assess, conflicts
from .instructions import PLAN
from .models import Mode, Plan, ResearchModel, ResearchState
from .rag.excerpts import RagHit, RagSearchError, redact_rag_text_safe
from .routing import choose_mode, requires_check

__all__ = ["KnowledgeAgent", "Mode", "choose_mode", "requires_check"]

_MAX_CALLS = 6
_DAY = re.compile(r"\b(?:на|от) (\d{4}-\d{2}-\d{2})\b", re.I)
_INTRO = re.compile(r"^(?:покажи|найди|проверь|расскажи про|узнать)\s+", re.I)


class KnowledgeAgent:
    """Выполняет отдельное задание одного владельца без доступа к исполнительным инструментам."""

    def __init__(
        self, gateway: ExternalGateway, owner: str, suggest_topic: Callable[[str], None] | None = None,
        *, model: ResearchModel | None = None,
    ) -> None:
        """Привязывает исследование к владельцу и подписанному каталогу."""
        self.model = model
        self.gateway = gateway
        self.owner = owner
        self.suggest_topic = suggest_topic
        self.deadline = time.monotonic() + 40
        self.tools = [tool for tool in gateway.available(owner).values() if tool.domain == "knowledge"]
        self.calls = 0

    def _call(self, action: str, **arguments: object) -> dict:
        """Исключает неоднозначное назначение и заново проверяет привязку при каждом вызове."""
        tools = [tool for tool in self.tools if tool.knowledge_action == action]
        if len(tools) != 1 or self.calls >= _MAX_CALLS or time.monotonic() >= self.deadline:
            raise RagSearchError
        self.calls += 1
        reply = self.gateway.call(
            tools[0], client_id=self.owner, arguments=arguments, operation_id=str(uuid4()),
        )
        if reply.status != "succeeded" or time.monotonic() >= self.deadline:
            raise RagSearchError
        data = reply.data
        if data["status"] != "partial" and (data["status"] == "empty") != (not data["hits"]):
            raise RagSearchError
        return data

    def read(self, document_id: str, version: str, offset: int = 0) -> str:
        """Читает одну порцию для CLI от имени проверенного владельца."""
        try:
            data = self._call("rag_read", document_id=document_id, version=version, offset=offset)
            hit, = data["hits"]
            if hit.get("document_id") != document_id or hit.get("version") != version:
                raise RagSearchError
            return redact_rag_text_safe(hit["snippet"])
        except (ValueError, ExternalUncertain):
            raise RagSearchError from None

    @staticmethod
    def _facts(data: dict, family: str) -> list[dict]:
        """Создаёт цитаты только из реально полученного текста, без генерации ссылок моделью."""
        facts = []
        for hit in data["hits"]:
            url = hit["source_url"]
            if family == "web" and redact_rag_text_safe(url) != url:
                raise RagSearchError
            source = RagHit(
                document_id=hit.get("document_id", "web"), title=redact_rag_text_safe(hit["title"], max_length=160),
                version=hit.get("version", "web"), snippet=redact_rag_text_safe(hit["snippet"], max_length=8192),
                source_url=url,
            )
            if family == "rag" and not {"document_id", "version"} <= hit.keys():
                raise RagSearchError
            revision = hit.get("revision_date")
            if revision:
                date.fromisoformat(revision)
            cut = len(hit["snippet"]) >= 8192 or len(source.snippet) >= 2048 or data.get("next_offset") is not None
            facts.append({
                "origin": family, "source_url": source.source_url, "title": source.title,
                "document_id": source.document_id, "version": source.version, "revision_date": revision,
                "page": hit.get("page"), "path": redact_rag_text_safe(hit.get("path", "")),
                "locator": redact_rag_text_safe(hit.get("locator", "")), "quote": source.snippet[:2048],
                "_cut": cut,
            })
        return facts

    def _plan(self, state: ResearchState) -> ResearchState:
        """Планирует чтение и один повтор пустого поиска без расширения прав и набора источников."""
        query = state["query"]
        action = "rag_read"
        if re.search(r"истори|редакци[ий] документа", query, re.I):
            action = "rag_history"
        elif re.search(r"связ[аи]|отсылк", query, re.I):
            action = "rag_relations"
        short = _INTRO.sub("", query)
        if self.model is not None and self.tools and time.monotonic() < self.deadline:
            try:
                raw = self.model.generate_structured(PLAN, query, response_schema=Plan.model_json_schema())
                plan = Plan.model_validate_json(raw)
                # Разрешает модели снять только вводную фразу, сохраняя все условия дословно.
                if plan.refinement.strip() != short:
                    short = ""
                if action == "rag_read":
                    action = plan.reading
            except (ValueError, ModelCallError):
                pass
        if short == query or len(short) > 400 or (short and redact_rag_text_safe(short) != short):
            short = ""
        return {"plan": Plan(reading=action, refinement=short)}

    def _lookup(self, state: ResearchState, family: str) -> ResearchState:
        """Уточняет пустой запрос один раз и дочитывает только ссылки текущей выдачи."""
        query = state["query"]
        gaps = list(state.get("gaps", []))
        facts = []
        try:
            args = {}
            day = _DAY.search(query)
            if family == "rag" and day:
                args["as_of"] = date.fromisoformat(day[1]).isoformat()
            limit = 400 if family == "web" else 8192
            short = state["plan"].refinement
            search = query if len(query) <= limit else short
            if not search:
                return {family: [], "gaps": [*gaps, f"{family}.query_too_long"]}
            data = self._call(f"{family}_search", query=search, **args)
            if data["status"] == "empty" and short and short != search:
                data = self._call(f"{family}_search", query=short, **args)
            if data["status"] != "ok":
                gaps.append(f"{family}.{data['status']}")
            facts = self._facts(data, family)
            if not facts and data["status"] == "empty" and family == "rag" and self.suggest_topic:
                self.suggest_topic(query)
            if facts:
                if family == "web":
                    action = "web_extract"
                else:
                    action = state["plan"].reading
                if not self._expand(facts, action):
                    gaps.append(f"{family}.incomplete")
        except (ValueError, ExternalUncertain, RagSearchError):
            gaps.append(f"{family}.unavailable")
        return {family: facts, "gaps": gaps}

    def _expand(self, facts: list[dict], action: str) -> bool:
        """Дочитывает исходную редакцию с резервом двух вызовов на проверку в интернете."""
        first = facts[0]
        family, url = first["origin"], first["source_url"]
        args = {"url": url} if family == "web" else {"source_url": url}
        while True:
            more = self._call(action, **args)
            extra = self._facts(more, family)
            for hit in extra:
                if args.get("offset"):
                    hit["_continued"] = True
                if action in {"web_extract", "rag_read"} and hit["source_url"] != url:
                    raise RagSearchError
                if family == "rag" and hit["source_url"] == url and (
                    hit["document_id"] != first["document_id"] or hit["version"] != first["version"]
                ):
                    raise RagSearchError
            facts.extend(item for item in extra if item not in facts)
            if more["status"] != "ok" or not extra:
                return False
            offset = more.get("next_offset")
            if offset is None:
                return True
            if action != "rag_read" or offset <= args.get("offset", 0) or self.calls >= _MAX_CALLS - 2:
                return False
            args["offset"] = offset

    def _documents(self, state: ResearchState) -> ResearchState:
        """Расширяет проверку при недостатке оснований или старой редакции без исторического среза."""
        result = self._lookup(state, "rag")
        stale = any(
            hit["revision_date"] and (datetime.now(UTC).date() - date.fromisoformat(hit["revision_date"])).days > 365
            for hit in result["rag"]
        )
        if result["gaps"] or conflicts(result["rag"]) or (stale and not _DAY.search(state["query"])):
            result["mode"] = "RAG_AND_WEB"
        return result

    def _evaluate(self, state: ResearchState) -> ResearchState:
        """Направляет недостаточно обоснованный ответ на проверку во втором источнике один раз."""
        report = self._report(state)
        if (
            state["mode"] == "RAG_ONLY" and report["gaps"] == ["knowledge.unsupported"]
            and not report["contradictions"] and self.calls <= _MAX_CALLS - 2
        ):
            return {"mode": "RAG_AND_WEB"}
        return {"report": report}

    def run(self, query: str, mode: Mode) -> dict:
        """Запускает конечный граф чтения и возвращает данные с явными пробелами в подтверждении."""
        graph = StateGraph(ResearchState)
        graph.add_node("documents", self._documents)
        graph.add_node("web", lambda state: self._lookup(state, "web"))
        graph.add_node("plan", self._plan)
        graph.add_edge(START, "plan")
        graph.add_edge("plan", "web" if mode == "WEB_ONLY" else "documents")
        graph.add_node("evaluate", self._evaluate)
        graph.add_conditional_edges("documents", lambda state: "web" if state["mode"] == "RAG_AND_WEB" else "evaluate")
        graph.add_edge("web", "evaluate")
        graph.add_conditional_edges("evaluate", lambda state: END if "report" in state else "web")
        query = TOKEN_REGEX.sub(" ", query)
        for placeholder in SAFE_PLACEHOLDERS:
            query = query.replace(placeholder, " ")
        query = " ".join(query.split())
        if not query or redact_rag_text_safe(query) != query:
            return {"mode": mode, "facts": [], "gaps": ["privacy"], "contradictions": [], "sufficient": False}
        state = graph.compile().invoke({"query": query, "mode": mode}, config={"recursion_limit": 6})
        report = state["report"]
        for fact in report["facts"]:
            fact.pop("_cut", None)
            fact.pop("_continued", None)
        return report

    def _report(self, state: ResearchState) -> dict:
        """Сверяет группы, отмечает пробелы и даёт модели оценить достаточную выдачу."""
        query = state["query"]
        rag, web = state.get("rag", []), state.get("web", [])
        contradictions = conflicts(rag + web)
        gaps = list(state.get("gaps", []))
        sufficient = (bool(rag) or state["mode"] == "WEB_ONLY") and (bool(web) or state["mode"] == "RAG_ONLY")
        report = {
            "mode": state["mode"], "facts": rag + web, "checked_at": datetime.now(UTC).isoformat(),
            "gaps": gaps, "contradictions": contradictions,
            "sufficient": sufficient and not gaps and not contradictions,
        }
        if self.model is not None and report["sufficient"] and time.monotonic() < self.deadline:
            try:
                assess(self.model, query, report)
            except (ValueError, ModelCallError):
                report["gaps"].append("knowledge.unverified")
                report["sufficient"] = False
        if time.monotonic() >= self.deadline:
            report["gaps"].append("knowledge.timeout")
            report["sufficient"] = False
            report.pop("summary", None)
            report.pop("citations", None)
        return report
