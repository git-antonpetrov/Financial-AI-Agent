"""Собирает корневой граф Supervisor и формирует итог одного запроса."""

from contextvars import Context
from dataclasses import dataclass
from typing import Literal, Protocol, TypedDict

from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from .instructions import SUPERVISOR_INSTRUCTION
from .rag import RagGraph, RagHit, RagSearch, RagStatus

MAX_MESSAGE_LENGTH = 8192
MAX_DECISION_LENGTH = 16_384
MAX_REPLY_LENGTH = 3000
RECURSION_LIMIT = 4

Route = Literal["answer", "clarify", "rag", "bank", "invest", "digital", "analytics"]
Status = Literal["answer", "clarify", "branch_unavailable", "model_error"] | RagStatus

_BRANCH_NAMES: dict[Route, str] = {
    "rag": "Поиск по базе знаний пока недоступен.",
    "bank": "Банковская ветка пока недоступна.",
    "invest": "Инвестиционная ветка пока недоступна.",
    "digital": "Ветка цифрового рубля пока недоступна.",
    "analytics": "Аналитическая ветка пока недоступна.",
}


class ModelCallError(Exception):
    """Обозначает отказ транспорта или непригодный ответ модельного сервиса."""


class SupervisorModel(Protocol):
    """Определяет границу вызова модели с отдельной системной инструкцией."""

    def generate(self, instruction: str, message: str) -> str:
        """Возвращает одно JSON-решение или вызывает ModelCallError при сбое модели."""


class _Decision(BaseModel):
    """Проверяет недоверенный выбор модели и текст для диалоговых маршрутов."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    route: Route
    text: str | None = Field(default=None, min_length=1, max_length=MAX_REPLY_LENGTH)

    @model_validator(mode="after")
    def _validate_dialog_text(self) -> "_Decision":
        """Требует непустой текст для ответа или уточнения."""
        if self.route in ("answer", "clarify") and self.text is None:
            raise ValueError("Для диалогового маршрута нужен текст.")
        return self


@dataclass(frozen=True, slots=True)
class SupervisorResult:
    """Хранит статус графа и явно отделяет текст модели от ответа рантайма."""

    status: Status
    route: Route | None
    message: str
    model_text: str | None = None
    hits: tuple[RagHit, ...] = ()


class _GraphInput(TypedDict):
    """Ограничивает публичный вход графа одним сообщением."""

    message: str


class _GraphOutput(TypedDict):
    """Ограничивает результат графа пользовательским ответом."""

    result: SupervisorResult


class _GraphState(_GraphInput, total=False):
    """Хранит промежуточное решение и итог текущего запуска."""

    decision: _Decision | None
    result: SupervisorResult


class Supervisor:
    """Выполняет один независимый запрос через корневой граф LangGraph."""

    def __init__(self, model: SupervisorModel, *, rag_search: RagSearch | None = None) -> None:
        """Компилирует граф с заданным модельным клиентом и доступным поиском."""
        self._model = model
        self._rag = RagGraph(rag_search) if rag_search is not None else None
        graph = StateGraph(_GraphState, input_schema=_GraphInput, output_schema=_GraphOutput)
        graph.add_node("decide", self._decide)
        graph.add_node("reply", _reply)
        graph.add_node("branch_unavailable", _branch_unavailable)
        graph.add_node("model_error", _model_error)
        graph.add_edge(START, "decide")
        routes = ["reply", "branch_unavailable", "model_error"]
        if self._rag is not None:
            graph.add_node("rag", self._search_rag)
            graph.add_edge("rag", END)
            routes.append("rag")
        graph.add_conditional_edges("decide", self._next_node, routes)
        graph.add_edge("reply", END)
        graph.add_edge("branch_unavailable", END)
        graph.add_edge("model_error", END)
        self._graph = graph.compile()

    def run(self, message: str) -> SupervisorResult:
        """Возвращает результат, ограничивает размер входа и отключает трассировку графа.

        Вызывает:
            ValueError: Сообщение пустое, содержит некорректный Unicode или превышает предел.
        """
        if not isinstance(message, str) or len(message) > MAX_MESSAGE_LENGTH or not message.strip():
            raise ValueError(f"Введи непустое сообщение длиной до {MAX_MESSAGE_LENGTH} символов.")
        try:
            message.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("Сообщение должно содержать корректный текст UTF-8.") from None

        return Context().run(self._invoke, message)

    def _invoke(self, message: str) -> SupervisorResult:
        """Изолирует запуск от унаследованных наблюдателей вызова."""
        with tracing_context(enabled=False, parent=False):
            output = self._graph.invoke({"message": message}, config={"recursion_limit": RECURSION_LIMIT})
        return output["result"]

    def _decide(self, state: _GraphState) -> dict[str, _Decision | None]:
        """Однократно получает и проверяет решение модели."""
        try:
            raw_decision = self._model.generate(SUPERVISOR_INSTRUCTION, state["message"])
            if not isinstance(raw_decision, str) or len(raw_decision) > MAX_DECISION_LENGTH:
                return {"decision": None}
            return {"decision": _Decision.model_validate_json(raw_decision)}
        except (ModelCallError, ValidationError):
            return {"decision": None}

    def _next_node(self, state: _GraphState) -> Literal["reply", "rag", "branch_unavailable", "model_error"]:
        """Выбирает заданный в коде переход и учитывает доступность поиска."""
        decision = state["decision"]
        if decision is None:
            return "model_error"
        if decision.route in ("answer", "clarify"):
            return "reply"
        if decision.route == "rag" and self._rag is not None:
            return "rag"
        return "branch_unavailable"

    def _search_rag(self, state: _GraphInput) -> _GraphOutput:
        """Передаёт подграфу только исходный запрос и возвращает его выдержки."""
        assert self._rag is not None
        result = self._rag.run(state["message"])
        return {"result": SupervisorResult(result.status, "rag", result.message, hits=result.hits)}


def _reply(state: _GraphState) -> _GraphOutput:
    """Возвращает текст модели с фиксированной маркировкой источника."""
    decision = state["decision"]
    assert decision is not None and decision.route in ("answer", "clarify")
    return {
        "result": SupervisorResult(
            status=decision.route,
            route=decision.route,
            message="Текст модели. Данные счетов и статус операций не проверялись.",
            model_text=decision.text,
        ),
    }


def _branch_unavailable(state: _GraphState) -> _GraphOutput:
    """Сообщает о недоступной ветке без передачи её модельного текста."""
    decision = state["decision"]
    assert decision is not None
    return {"result": SupervisorResult("branch_unavailable", decision.route, _BRANCH_NAMES[decision.route])}


def _model_error(_: _GraphState) -> _GraphOutput:
    """Завершает граф сообщением без ответа модели и деталей транспорта."""
    return {"result": SupervisorResult("model_error", None, "Не удалось обработать запрос с помощью модели.")}
