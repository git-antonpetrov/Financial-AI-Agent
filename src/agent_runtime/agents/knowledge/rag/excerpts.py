"""Проверяет ссылки и необратимо редактирует выдержки из каталога знаний."""

from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import ConfigDict, Field, field_validator
from pydantic.dataclasses import dataclass as validated_dataclass

from ....privacy.classifier import PrivacyClassifier
from ....privacy.detector import PrivacyDetector
from ....privacy.engine import PrivacyEngine, get_active_privacy_context
from ....privacy.policies import REDACTED_SECRET_PLACEHOLDER

MAX_RAG_HITS = 5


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
            redacted = PrivacyEngine.redact_fragment(text, PrivacyDetector(), PrivacyClassifier(), None, {})
    if max_length is not None:
        return _truncate_redacted_text(redacted, max_length)
    return redacted


@validated_dataclass(frozen=True, config=ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True))
class RagHit:
    """Содержит выдержку и реквизиты источника, полученные от сервиса поиска."""

    document_id: Annotated[str, Field(min_length=1, max_length=36)]
    title: Annotated[str, Field(min_length=1, max_length=160)]
    version: Annotated[str, Field(min_length=1, max_length=64)]
    snippet: Annotated[str, Field(min_length=1, max_length=8192)]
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


RagStatus = Literal["rag_results", "rag_no_results", "rag_error"]
