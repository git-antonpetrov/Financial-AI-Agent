"""Формирует результат отдельного подграфа поиска по базе знаний."""

from dataclasses import dataclass
import threading
from typing import Annotated, Literal, Protocol, TypedDict
from urllib.parse import urlsplit

from langgraph.graph import END, START, StateGraph
from pydantic import ConfigDict, Field, field_validator
from pydantic.dataclasses import dataclass as validated_dataclass

from ..privacy.engine import PrivacyEngine, get_active_privacy_context
from ..privacy.policies import REDACTED_SECRET_PLACEHOLDER

MAX_RAG_HITS = 5
_FALLBACK_RAG_LOCK = threading.Lock()
_FALLBACK_RAG_ENGINE: PrivacyEngine | None = None


def _get_fallback_rag_engine() -> PrivacyEngine:
    """Возвращает общий эфемерный ``PrivacyEngine`` для автономной очистки RAG без записи на диск."""
    global _FALLBACK_RAG_ENGINE
    with _FALLBACK_RAG_LOCK:
        if _FALLBACK_RAG_ENGINE is None:
            _FALLBACK_RAG_ENGINE = PrivacyEngine.ephemeral()
        return _FALLBACK_RAG_ENGINE


def _truncate_redacted_text(text: str, max_length: int) -> str:
    """Ограничивает длину отредактированного текста RAG без разрыва защитного плейсхолдера."""
    if len(text) <= max_length:
        return text
    cut = text[:max_length]
    last_open = cut.rfind("[")
    last_close = cut.rfind("]")
    if last_open > last_close:
        cut = cut[:last_open].rstrip()
    if cut:
        return cut
    return REDACTED_SECRET_PLACEHOLDER[:max_length]


def redact_rag_text_safe(
    text: str,
    *,
    privacy_engine: PrivacyEngine | None = None,
    scope_id: str = "rag",
    max_length: int | None = None,
) -> str:
    """Необратимо редактирует секреты, ПДн и недоверенные токены в тексте выдержки RAG.

    Аргументы:
        text: Исходный текст заголовка или фрагмента из базы знаний.
        privacy_engine: Явный ``PrivacyEngine``; при ``None`` используется активный контекст или фоллбек.
        scope_id: Идентификатор документа для диагностики.
        max_length: Необязательное ограничение максимальной длины результата.

    Возвращает:
        Очищенную строку без сырых ПДн, секретов и неподтверждённых токенов.
    """
    if privacy_engine is not None:
        redacted = privacy_engine.redact_rag_text(text, scope_id=scope_id)
    else:
        active = get_active_privacy_context()
        if active is not None:
            redacted = active.engine.redact_rag_text(text, principal=active.principal, scope_id=scope_id)
        else:
            redacted = _get_fallback_rag_engine().redact_rag_text(text, scope_id=scope_id)
    if max_length is not None:
        return _truncate_redacted_text(redacted, max_length)
    return redacted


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

    def __init__(self, search: RagSearch, *, privacy_engine: PrivacyEngine | None = None) -> None:
        """Компилирует отдельный граф с переданным источником утверждённых документов.

        Аргументы:
            search: Реализация протокола ``RagSearch``.
            privacy_engine: Необязательный движок ПДн для необратимой очистки выдержек RAG.
        """
        self._search = search
        self._privacy_engine = privacy_engine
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

    def _redact_hit(self, hit: RagHit) -> RagHit:
        """Очищает заголовок и выдержку ``RagHit`` от секретов, ПДн и поддельных токенов."""
        safe_title = redact_rag_text_safe(
            hit.title,
            privacy_engine=self._privacy_engine,
            scope_id=hit.document_id,
            max_length=160,
        )
        safe_snippet = redact_rag_text_safe(
            hit.snippet,
            privacy_engine=self._privacy_engine,
            scope_id=hit.document_id,
            max_length=600,
        )
        if safe_title == hit.title and safe_snippet == hit.snippet:
            return hit
        return RagHit(
            document_id=hit.document_id,
            title=safe_title,
            version=hit.version,
            snippet=safe_snippet,
            source_url=hit.source_url,
        )

    def _lookup(self, state: _RagInput) -> _RagOutput:
        """Отделяет пустой результат от отказа и возвращает очищенные выдержки."""
        try:
            hits = self._search.search(state["query"])
            if (
                not isinstance(hits, tuple)
                or len(hits) > MAX_RAG_HITS
                or not all(isinstance(hit, RagHit) for hit in hits)
            ):
                raise RagSearchError
            sanitized_hits = tuple(self._redact_hit(hit) for hit in hits)
        except (RagSearchError, ValueError):
            return {"result": RagResult("rag_error", "Не удалось выполнить поиск по базе знаний.")}
        if not sanitized_hits:
            return {"result": RagResult("rag_no_results", "В утверждённой базе знаний не найдено подходящих выдержек.")}
        return {"result": RagResult("rag_results", "Найдены выдержки из утверждённой базы знаний.", sanitized_hits)}
