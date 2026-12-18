"""Повторно ранжирует ограниченное окно RRF без внешнего сервиса и словаря корпуса."""

import re
from typing import Protocol, TypeVar


class Passage(Protocol):
    """Описывает текст кандидата после проверки доступа."""

    @property
    def text(self) -> str:
        """Возвращает проверенный фрагмент."""
        ...


_T = TypeVar("_T", bound=Passage)
_WORD = re.compile(r"\d+(?:\.\d+)*|[^\W\d_]+")
_STOP = frozenset("как для мне что ли когда мой можно у по от в к а до из с и на".split())


def _terms(text: str) -> list[str]:
    """Выделяет слова без частотных служебных слов и сохраняет десятичные номера."""
    return [w for w in _WORD.findall(text.casefold().replace("ё", "е")) if w not in _STOP]


def _features(words: list[str], width: int) -> set[str]:
    """Строит подсловные признаки, не смешивая разные числа."""
    if not width:
        return set(words)
    features = set()
    for w in words:
        if w[0].isdigit() or len(w) <= width:
            features.add(w)
        else:
            features.update(w[i : i + width] for i in range(len(w) - width + 1))
    return features


def rerank(query: str, hits: list[_T], *, width: int = 3) -> list[_T]:
    """Уточняет порядок RRF по покрытию вопроса, оставляя его при отсутствии совпадений."""
    terms = _features(_terms(query), width)
    if not terms:
        return hits

    def score(item: tuple[int, _T]) -> float:
        """Сочетает приоритет исходной выдачи с долей совпавших признаков."""
        rank, hit = item
        features = _features(_terms(hit.text), width)
        return 1 / (rank + 4) + len(terms & features) / len(terms)

    return [hit for _, hit in sorted(enumerate(hits), key=score, reverse=True)]
