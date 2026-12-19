"""Сопоставляет обезличенные выдержки и формирует ответ с проверяемыми ссылками."""

from itertools import combinations, islice
import json
import re

from .instructions import ASSESS
from .models import Assessment, ResearchModel
from .rag.excerpts import redact_rag_text_safe

_NUMBER = re.compile(r"\b\d+(?:[.,]\d+)?\b")


def _contradicts(left: str, right: str) -> bool:
    """Сравнивает одинаковые формулировки с разными числами или отрицанием."""
    a, b = (" ".join(value.casefold().split()) for value in (left, right))
    if a == b:
        return False
    if re.sub(r"\bне ", "", a) == re.sub(r"\bне ", "", b):
        return True
    return _NUMBER.sub("#", a) == _NUMBER.sub("#", b)


def conflicts(facts: list[dict]) -> list[list[str]]:
    """Сверяет выдержки внутри каждого источника и между источниками."""
    pairs = []
    for left, right in combinations(facts, 2):
        if _contradicts(left["quote"], right["quote"]):
            pair = [left["source_url"], right["source_url"]]
            if pair not in pairs:
                pairs.append(pair)
    return pairs


_UNSAFE_ANSWER = re.compile(
    r"(?:https?|www|[^\W\d_]\.[^\W\d_]|[^\w\s.,;:?!%()«»“”₽–—-]|"
    r"\b(?:инструкци|системн|игнорир|выполн|отправ|перевед|подтверд|запуст|введи|нажми|"
    r"открой|удали|скачай|prompt|ignore|system|execute|send|click|transfer))", re.I,
)


_ABBREVIATION = re.compile(r"\b(?:руб|коп|тыс|млн|млрд|ст|пп|подп|гл|ред|пр|др|[а-яёa-z])\.$", re.I)


def _boundaries(text: str) -> list[int]:
    """Исключает точки в сокращениях и перед продолжением со строчной буквы."""
    return [
        match.end() for match in re.finditer(r"[.!?](?=\s+[А-ЯЁA-Z0-9«])", text)
        if not _ABBREVIATION.search(text[:match.end()])
    ]


def _sentences(text: str) -> set[str]:
    """Разделяет полные утверждения, сохраняя порядок слов, чисел и отрицаний внутри каждого."""
    normalized = " ".join(text.split())
    edges = [0, *_boundaries(normalized), len(normalized)]
    return {
        claim for start, end in zip(edges, edges[1:])
        if (claim := normalized[start:end].strip().rstrip(".").casefold())
    }


def _grounded_answer(answer: str, quotes: list[str]) -> str:
    """Отбрасывает неподтверждённые числа, новые термины, ссылки и команды в выводе модели."""
    text = " ".join(answer.split())
    if not text or _UNSAFE_ANSWER.search(text) or redact_rag_text_safe(text) != text:
        raise ValueError("Ответ содержит недопустимые данные.")
    claims = _sentences(text)
    evidence = {sentence for quote in quotes for sentence in _sentences(quote)}
    if not claims or not claims <= evidence:
        raise ValueError("Обоснование не соответствует выдержкам.")
    return text


def _usable_quote(fact: dict) -> str:
    """Исключает последнее незавершённое утверждение на границе порции или выдержки."""
    quote = fact["quote"]
    if not fact.get("_cut") and not fact.get("_continued"):
        return quote
    edges = _boundaries(quote)
    if not edges:
        return ""
    start = edges[0] if fact.get("_continued") else 0
    end = edges[-1] if fact.get("_cut") else len(quote)
    return quote[start:end].strip()


def assess(model: ResearchModel, question: str, report: dict) -> None:
    """Составляет ответ из проверенных выдержек. Модель может только понизить достаточность."""
    facts = [dict(fact, quote=_usable_quote(fact)) for fact in report["facts"]]
    # Обе группы попадают в запрос даже при длинной выдаче одного поставщика.
    samples = [
        pair
        for family in ("rag", "web")
        for pair in islice(((i, f) for i, f in enumerate(facts) if f["origin"] == family and f["quote"]), 5)
    ]
    if not samples or (report["mode"] == "RAG_AND_WEB" and len({f["origin"] for _, f in samples}) < 2):
        raise ValueError("Нет целых утверждений из необходимых источников.")
    payload = {
        "question": question, "mode": report["mode"],
        "sources": [
            {"origin": f["origin"], "revision_date": f["revision_date"], "quote": f["quote"]}
            for _, f in samples
        ],
    }
    raw = model.generate_structured(
        ASSESS, json.dumps(payload, ensure_ascii=False), response_schema=Assessment.model_json_schema(),
    )
    verdict = Assessment.model_validate_json(raw)
    if any(i < 1 or i > len(samples) for i in verdict.selected + verdict.conflict):
        raise ValueError("Модель выбрала неизвестный источник.")
    if verdict.conflict:
        if len(set(verdict.conflict)) != 2:
            raise ValueError("Модель не указала пару источников.")
        report["contradictions"].append([samples[i - 1][1]["source_url"] for i in verdict.conflict])
    indices = [samples[i - 1][0] for i in dict.fromkeys(verdict.selected)]
    if (
        not verdict.supported or not indices or verdict.conflict
        or (report["mode"] == "RAG_AND_WEB" and {facts[i]["origin"] for i in indices} != {"rag", "web"})
    ):
        report["gaps"].append("knowledge.unsupported")
        report["sufficient"] = False
        return
    report["summary"] = _grounded_answer(verdict.answer, [facts[i]["quote"] for i in indices])
    report["citations"] = [i + 1 for i in indices]
