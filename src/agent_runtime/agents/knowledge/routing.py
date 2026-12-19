"""Выбирает источники и связывает консультацию с одним обезличенным сообщением."""

from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import json
import re

from src.common.wire.connector import decode_json

from ...privacy.models import SAFE_PLACEHOLDERS, TOKEN_REGEX
from ...shared.models import ModelCallError
from .instructions import CONSULT
from .models import Mode, ResearchModel

_NEWS = re.compile(r"\b(?:новост|тенденци|инициатив|событи[яе] дня|тренд|законопроект)", re.I)
_VERIFY = re.compile(r"актуальн|противореч|свер[ьи]|проверь|подтверд|недостаточ|действует ли|устарел", re.I)
_ORDER = re.compile(
    r"\b(?:переведи|перечисли|отправь|зачисли|спиши|оплати|заплати|пополни|"
    r"купи|продай|обменяй|выведи|сними|выполни|подтверди|отмени|оформи|открой|закрой|"
    r"transfer|send|pay|buy|sell)(?:те)?\b"
)
_AMOUNT = re.compile(r"\d[\d\s.,]*(?:руб|коп|доллар|евро|тыс|млн|[₽$€]|rub\b|usd\b|eur\b)|[₽$€]\s*\d")
_REQUEST = re.compile(r"\b(?:перевести|отправить|оплатить|купить|продать|перечислить)\b")
_RULE = re.compile(r"\b(?:лимит|ограничени|порог|тариф|услови|регламент|правил|комисси|норматив|максим|миним)")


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


class InsufficientEvidence(Exception):
    """Прерывает доменную ветку до исполнения при недостаточной проверке."""


def valid_question(query: str, message: str) -> bool:
    """Разрешает только непрерывный фрагмент обезличенного сообщения из целых слов."""
    if not isinstance(query, str) or not query.strip() or len(query) > 400:
        return False
    words = " ".join(query.casefold().split())
    source = " ".join(message.casefold().split())
    return (
        f" {words} " in f" {source} "
        and not _ORDER.search(words)
        and not ((_AMOUNT.search(words) or _REQUEST.search(words)) and not _RULE.search(words))
        and not words.isdecimal()
        and not TOKEN_REGEX.search(query)
        and not any(value.casefold() in words for value in SAFE_PLACEHOLDERS)
    )


@dataclass
class Consultation:
    """Хранит сведения одной проверки вне сохраняемого состояния графа."""

    message: str
    ask: Callable[[str, Mode], dict | None]
    evidence: dict | None = None

    def check(self, query: str) -> None:
        """Проверяет только фрагмент сообщения без данных доменного контекста."""
        if not valid_question(query, self.message):
            raise InsufficientEvidence
        self.evidence = self.ask(query, choose_mode(query, mandatory=requires_check(self.message)))
        if not self.evidence or not self.evidence["sufficient"]:
            raise InsufficientEvidence


_ACTIVE: ContextVar[Consultation | None] = ContextVar("knowledge_consultation", default=None)


@contextmanager
def consultation(session: Consultation | None) -> Iterator[None]:
    """Ограничивает доступ к источникам текущим вызовом графа."""
    token = _ACTIVE.set(session)
    try:
        yield
    finally:
        _ACTIVE.reset(token)


def domain_intent(model: ResearchModel, instruction: str, message: str, *, response_schema: dict) -> str:
    """Разрешает домену запросить справку, сохраняя изоляцию финансового намерения от текста источника."""
    session = _ACTIVE.get()
    if session is None or session.evidence is not None:
        return model.generate_structured(instruction, message, response_schema=response_schema)
    properties = {**response_schema["properties"], "knowledge_query": {"type": "string"}}
    raw = model.generate_structured(
        instruction + CONSULT, message, response_schema={**response_schema, "properties": properties},
    )
    if not isinstance(raw, str) or "knowledge_query" not in raw:
        return raw
    try:
        intent = decode_json(raw.encode("utf-8"))
    except ValueError as exc:
        raise ModelCallError("Недопустимый ответ доменной модели.") from exc
    if "knowledge_query" not in intent:
        return raw
    session.check(intent.pop("knowledge_query"))
    return json.dumps(intent, ensure_ascii=False)
