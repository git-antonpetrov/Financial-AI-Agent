"""Формирует результат отдельного подграфа поиска по базе знаний."""

from dataclasses import dataclass
from typing import Annotated, Literal, Protocol, TypedDict
from urllib.parse import urlsplit

from langgraph.graph import END, START, StateGraph
from pydantic import ConfigDict, Field, field_validator
from pydantic.dataclasses import dataclass as validated_dataclass

MAX_RAG_HITS = 5


@validated_dataclass(frozen=True, config=ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True))
class RagHit:
    """Содержит выдержку и реквизиты источника, полученные от сервиса поиска."""

    document_id: Annotated[str, Field(min_length=1, max_length=19)]
    title: Annotated[str, Field(min_length=1, max_length=160)]
    version: Annotated[str, Field(min_length=1, max_length=64)]
    snippet: Annotated[str, Field(min_length=1, max_length=600)]
    source_url: Annotated[str, Field(min_length=1, max_length=2048)]

    @field_validator("source_url")
    @classmethod
    def _validate_source_url(cls, value: str) -> str:
        """Разрешает только ссылки HTTPS на источники без учётных данных."""
        target = urlsplit(value)
        if (
            target.scheme != "https"
            or not target.hostname
            or target.username is not None
            or target.password is not None
            or "\\" in value
            or any(ord(character) <= 32 or ord(character) == 127 for character in value)
        ):
            raise ValueError("Недопустимая ссылка на источник.")
        return value


class RagSearchError(Exception):
    """Обозначает сбой обращения к хранилищу утверждённых документов."""


class RagSearch(Protocol):
    """Определяет доступ рантайма к поиску по утверждённому корпусу."""

    def search(self, query: str) -> tuple[RagHit, ...]:
        """Возвращает ограниченный набор выдержек или сообщает о сбое RagSearchError.

        Аргументы:
            query: Строка поискового запроса.

        Возвращает:
            Кортеж проверенных фрагментов ``RagHit``.

        Вызывает:
            RagSearchError: Поисковый сервис недоступен или вернул некорректный ответ.
        """


RagStatus = Literal["rag_results", "rag_no_results", "rag_error"]


@dataclass(frozen=True, slots=True)
class RagResult:
    """Определяет выход подграфа без внутренних данных сервиса поиска."""

    status: RagStatus
    message: str
    hits: tuple[RagHit, ...] = ()


class _RagInput(TypedDict):
    """Принимает текст поиска, отделённый от состояния Supervisor."""

    query: str


class _RagOutput(TypedDict):
    """Передаёт Supervisor итог поиска по утверждённым документам."""

    result: RagResult


class _RagState(_RagInput, _RagOutput):
    """Хранит текст запроса и результат в пределах подграфа."""


class RagGraph:
    """Выполняет ограниченный поиск без вызова модели или обработки указаний в документах."""

    def __init__(self, search: RagSearch) -> None:
        """Компилирует отдельный граф с переданным источником утверждённых документов.

        Аргументы:
            search: Реализация протокола ``RagSearch``.
        """
        self._search = search
        graph = StateGraph(_RagState, input_schema=_RagInput, output_schema=_RagOutput)
        graph.add_node("search", self._lookup)
        graph.add_edge(START, "search")
        graph.add_edge("search", END)
        self._graph = graph.compile()

    def run(self, query: str) -> RagResult:
        """Возвращает результат ограниченного поиска по переданному тексту.

        Аргументы:
            query: Поисковый запрос пользователя.

        Возвращает:
            Итог поиска ``RagResult`` с найденными выдержками или безопасным статусом ошибки.
        """
        output = self._graph.invoke({"query": query}, config={"recursion_limit": 3})
        return output["result"]

    def _lookup(self, state: _RagInput) -> _RagOutput:
        """Отделяет пустой результат от отказа и возвращает источник вместе с выдержкой."""
        try:
            hits = self._search.search(state["query"])
            if (
                not isinstance(hits, tuple)
                or len(hits) > MAX_RAG_HITS
                or not all(isinstance(hit, RagHit) for hit in hits)
            ):
                raise RagSearchError
        except RagSearchError:
            return {"result": RagResult("rag_error", "Не удалось выполнить поиск по базе знаний.")}
        if not hits:
            return {"result": RagResult("rag_no_results", "В утверждённой базе знаний не найдено подходящих выдержек.")}
        return {"result": RagResult("rag_results", "Найдены выдержки из утверждённой базы знаний.", hits)}
