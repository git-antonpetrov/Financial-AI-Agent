"""Оркестрирует ограниченные чтения по назначению из подписанного каталога."""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, date, datetime
from itertools import combinations
import re
import time
from typing import Literal, TypedDict
from uuid import uuid4

from langgraph.graph import END, START, StateGraph

from ..external import ExternalGateway, ExternalUncertain
from ..privacy.models import SAFE_PLACEHOLDERS, TOKEN_REGEX
from .graph import RagHit, RagSearchError, redact_rag_text_safe

Mode = Literal["RAG_ONLY", "WEB_ONLY", "RAG_AND_WEB"]
_MAX_CALLS = 6
_NEWS = re.compile(r"\b(?:новост|тенденци|инициатив|событи[яе] дня|тренд|законопроект)", re.I)
_VERIFY = re.compile(r"актуальн|противореч|свер[ьи]|проверь|подтверд|недостаточ|действует ли|устарел", re.I)
_DAY = re.compile(r"\b(?:на|от) (\d{4}-\d{2}-\d{2})\b", re.I)
_NUMBER = re.compile(r"\b\d+(?:[.,]\d+)?\b")


def _contradicts(left: str, right: str) -> bool:
    """Сравнивает одинаковые формулировки с разными числами или отрицанием."""
    a, b = (" ".join(value.casefold().split()) for value in (left, right))
    if a == b:
        return False
    if re.sub(r"\bне ", "", a) == re.sub(r"\bне ", "", b):
        return True
    return _NUMBER.sub("#", a) == _NUMBER.sub("#", b)


def _conflicts(facts: list[dict]) -> list[list[str]]:
    """Сверяет выдержки внутри каждого источника и между источниками."""
    pairs = []
    for left, right in combinations(facts, 2):
        if _contradicts(left["quote"], right["quote"]):
            pair = [left["source_url"], right["source_url"]]
            if pair not in pairs:
                pairs.append(pair)
    return pairs


def choose_mode(query: str, proposed: Mode | None = None, *, mandatory: bool = False) -> Mode:
    """Политика действия имеет приоритет перед необязательной рекомендацией маршрутизатора."""
    if mandatory:
        return "RAG_AND_WEB"
    if _NEWS.search(query):
        return "WEB_ONLY"
    if _VERIFY.search(query):
        return "RAG_AND_WEB"
    return proposed or "RAG_ONLY"


def requires_check(message: str) -> bool:
    """Требует проверки условий перед действием при явном запросе клиента."""
    return bool(_VERIFY.search(message) and re.search(r"услови|правил|регламент|закон|тариф", message, re.I))


class _State(TypedDict, total=False):
    """Содержит только вопрос и результаты одного запуска, без состояния финансовой операции."""

    query: str
    mode: Mode
    rag: list[dict]
    web: list[dict]
    gaps: list[str]


class KnowledgeAgent:
    """Выполняет отдельное задание одного владельца без доступа к исполнительным инструментам."""

    def __init__(
        self, gateway: ExternalGateway, owner: str, suggest_topic: Callable[[str], None] | None = None,
    ) -> None:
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
            facts.append({
                "origin": family, "source_url": source.source_url, "title": source.title,
                "document_id": source.document_id, "version": source.version, "revision_date": revision,
                "page": hit.get("page"), "path": redact_rag_text_safe(hit.get("path", "")),
                "locator": redact_rag_text_safe(hit.get("locator", "")), "quote": source.snippet[:2048],
            })
        return facts

    def _lookup(self, state: _State, family: str) -> _State:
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
            data = self._call(f"{family}_search", query=query[:limit], **args)
            if data["status"] == "empty":
                short = re.sub(r"^(?:покажи|найди|проверь|расскажи про)\s+", "", query, flags=re.I)
                if short and short != query:
                    data = self._call(f"{family}_search", query=short[:limit], **args)
            if data["status"] != "ok":
                gaps.append(f"{family}.{data['status']}")
            facts = self._facts(data, family)
            if not facts and data["status"] == "empty" and family == "rag" and self.suggest_topic:
                self.suggest_topic(query)
            if facts:
                if family == "web":
                    action = "web_extract"
                elif re.search(r"истори|редакци[ий] документа", query, re.I):
                    action = "rag_history"
                elif re.search(r"связ[аи]|отсылк", query, re.I):
                    action = "rag_relations"
                else:
                    action = "rag_read"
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

    def _documents(self, state: _State) -> _State:
        """Расширяет проверку при недостатке оснований или старой редакции без исторического среза."""
        result = self._lookup(state, "rag")
        stale = any(
            hit["revision_date"] and (datetime.now(UTC).date() - date.fromisoformat(hit["revision_date"])).days > 365
            for hit in result["rag"]
        )
        if result["gaps"] or _conflicts(result["rag"]) or (stale and not _DAY.search(state["query"])):
            result["mode"] = "RAG_AND_WEB"
        return result

    def run(self, query: str, mode: Mode) -> dict:
        """Запускает конечный граф чтения и возвращает данные с явными пробелами в подтверждении."""
        graph = StateGraph(_State)
        graph.add_node("documents", self._documents)
        graph.add_node("web", lambda state: self._lookup(state, "web"))
        graph.add_edge(START, "web" if mode == "WEB_ONLY" else "documents")
        graph.add_conditional_edges("documents", lambda state: "web" if state["mode"] == "RAG_AND_WEB" else END)
        graph.add_edge("web", END)
        query = TOKEN_REGEX.sub(" ", query)
        for placeholder in SAFE_PLACEHOLDERS:
            query = query.replace(placeholder, " ")
        query = " ".join(query.split())
        if not query or redact_rag_text_safe(query) != query:
            return {"mode": mode, "facts": [], "gaps": ["privacy"], "contradictions": [], "sufficient": False}
        state = graph.compile().invoke({"query": query, "mode": mode}, config={"recursion_limit": 4})
        rag, web = state.get("rag", []), state.get("web", [])
        conflicts = _conflicts(rag + web)
        gaps = state.get("gaps", [])
        sufficient = (bool(rag) or state["mode"] == "WEB_ONLY") and (bool(web) or state["mode"] == "RAG_ONLY")
        return {
            "mode": state["mode"], "facts": rag + web, "checked_at": datetime.now(UTC).isoformat(),
            "gaps": gaps, "contradictions": conflicts, "sufficient": sufficient and not gaps and not conflicts,
        }
