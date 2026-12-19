"""Описывает состояние исследования и проверяет ограниченные ответы модели."""

from typing import Literal, Protocol, TypedDict

from pydantic import BaseModel, ConfigDict, Field

Mode = Literal["RAG_ONLY", "WEB_ONLY", "RAG_AND_WEB"]


class ResearchModel(Protocol):
    """Определяет структурированный вызов модели без инструментов."""

    def generate_structured(self, instruction: str, message: str, *, response_schema: dict) -> str:
        """Возвращает JSON по переданной схеме."""
        ...


class Plan(BaseModel):
    """Ограничивает длину уточнения для повторного поиска."""

    model_config = ConfigDict(strict=True, extra="forbid")
    reading: Literal["rag_history", "rag_relations", "rag_read"]
    refinement: str = Field(max_length=400)


class Assessment(BaseModel):
    """Ограничивает длину вывода и число ссылок на полученные выдержки."""

    model_config = ConfigDict(strict=True, extra="forbid")
    answer: str = Field(max_length=600)
    selected: list[int] = Field(max_length=3)
    conflict: list[int] = Field(max_length=2)
    supported: bool


class ResearchState(TypedDict, total=False):
    """Содержит только вопрос и результаты одного запуска, без состояния финансовой операции."""

    plan: Plan
    query: str
    mode: Mode
    rag: list[dict]
    web: list[dict]
    gaps: list[str]
    report: dict
