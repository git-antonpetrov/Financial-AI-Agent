"""Разрешает только однозначные словарные подмены печатных символов OCR."""

from functools import lru_cache
import re

_WORD = re.compile(r"\b[А-Яа-яЁёA-Za-z]{5,48}\b")
_MIXED = re.compile(r"\b(?=[A-Za-z]*[А-Яа-яЁё])(?=[А-Яа-яЁё]*[A-Za-z])[А-Яа-яЁёA-Za-z]+\b")
_CONTEXT = re.compile(
    r"(?:\d|[№#]|(?:\b(?:ооо|пао|ао|ип|инн|бик|огрн|кпп|снилс|реквизит\w*|договор|сч[её]т|статья|пункт|ст|п)\b\.?))"
    r"\s*[:№#]?\s*$",
    re.I,
)
_CYRILLIC = re.compile(r"[а-яё]+")
_BREAK = re.compile(r"\b([а-яё]{2,24})(?:-\n|\u00ad\n?)([а-яё]{2,24})\b", re.I)
_LOOKALIKE = dict(zip("aceopxy", "асеорху", strict=True))
_SUBSTITUTIONS = {"л": "п", "п": "л", "и": "н", "н": "и", "ш": "щ", "щ": "ш", **_LOOKALIKE}
# Даже явная опечатка в модальном слове, сроке или единице остаётся в оригинале.
_PROTECTED = re.compile(
    r"(?:не|ни|без|исключ|кроме|прав|обяз|долж|мож|мог|вправ|запре|разреш|допус|треб|следу|подлеж|"
    r"воспрещ|надлеж|дозвол|запрет|возбран|требу|противопоказ|возмож|обязыв|разреш|предпис|"
    r"квартал|полугод|декад|литр|метр|грамм|килограмм|тонн|единиц|штук|гектар|ватт|"
    r"отказ|соглас|нельзя|только|услов|срок|день|дн|сут|месяц|недел|час|минут|секунд|год|лет|"
    r"календар|рабоч|банковск|поздн|ранее|свыше|менее|более|миним|максим|стать|пункт|част|"
    r"подпункт|закон|кодекс|раздел|приложен|руб|копе|процент|милли|тысяч|доллар|евро|сумм|счёт|счет|"
    r"реквизит|перв|втор|трет|четвер|пят|шест|сем|восьм|девят|десят|двадц|тридц|сорок|пять|шесть|"
    r"восем|девять|сот|пяти|двух|трёх|трех|январ|феврал|март|апрел|июн|июл|август|сентябр|октябр|ноябр|декабр)"
)
_ID_EDGE = frozenset("_-/\\@#№+=%²³")


@lru_cache(maxsize=1)
def _morph():
    """Открывает локальный словарь только при первом запросе корректора."""
    from pymorphy3 import MorphAnalyzer

    return MorphAnalyzer()


@lru_cache(maxsize=32768)
def _known(word: str) -> bool:
    return _morph().word_is_known(word)


def _neutral(word: str) -> bool:
    """Отсекает имена, сокращения, числа и юридически значимые леммы."""
    if _PROTECTED.match(word):
        return False
    for form in _morph().parse(word):
        if _PROTECTED.match(form.normal_form) or form.tag.POS in {"NUMR", "PRCL", "PREP", "CONJ"}:
            return False
        if form.tag.grammemes.intersection({"Name", "Surn", "Patr", "Geox", "Orgn", "Abbr", "Anum"}):
            return False
    return True


def _free(text: str, start: int, end: int) -> bool:
    context = text[max(0, start - 96) : start]
    if _CONTEXT.search(context) or context.rstrip().endswith(("«", "„", "“", '"', "'")):
        return False
    if start and (text[start - 1].isalnum() or text[start - 1] in _ID_EDGE):
        return False
    if end < len(text) and (text[end].isalnum() or text[end] in _ID_EDGE):
        return False
    if text[end : end + 1] == "." and text[end + 1 : end + 2].isalnum():
        return False
    if start > 1 and text[start - 1] == "." and text[start - 2].isalnum():
        return False
    return True


def _join(match: re.Match[str]) -> str:
    word = "".join(match.groups())
    if not _free(match.string, *match.span()) or not word.islower() or len(word) < 5:
        return match[0]
    if _known(word) and _neutral(word) and not all(_known(part) for part in match.groups()):
        return word
    return match[0]


def normalize(text: str) -> str:
    """Нормализует наборный текст, не сливая цифры, строки и разделители таблиц."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    text = _BREAK.sub(_join, text)
    text = re.sub(r"(?<=[А-Яа-яЁё])[ \u00a0\u202f]+(?=[А-Яа-яЁё])", " ", text)
    return re.sub(r"(?<=[А-Яа-яЁё])\u2010(?=[А-Яа-яЁё])", "-", text)


@lru_cache(maxsize=8192)
def _candidates(word: str) -> tuple[str, ...]:
    if not (word.islower() or word.istitle()) or len(re.findall("[а-яё]", word.lower())) < len(word) - 1:
        return ()
    lower = word.lower()
    if _known(lower):
        return ()
    candidates = []
    for i, char in enumerate(lower):
        if char not in _SUBSTITUTIONS:
            continue
        trial = lower[:i] + _SUBSTITUTIONS[char] + lower[i + 1 :]
        if _CYRILLIC.fullmatch(trial) and _known(trial):
            candidates.append(trial.capitalize() if word.istitle() else trial)
    return tuple(candidates)


def allowed(text: str, offset: int, original: str, replacement: str) -> bool:
    """Сверяет координаты и всю лексему, даже если модель вернула одну букву."""
    if type(offset) is not int or not isinstance(original, str) or not isinstance(replacement, str):
        return False
    end = offset + len(original)
    if offset < 0 or not 1 <= len(original) <= 48 or len(original) != len(replacement) or text[offset:end] != original:
        return False
    start = offset
    while start and text[start - 1].isalpha() and offset - start < 48:
        start -= 1
    match = _WORD.match(text, start)
    if not match or match.end() < end or not _free(text, *match.span()):
        return False
    proposed = text[start:offset] + replacement + text[end : match.end()]
    return _candidates(match[0]) == (proposed,) and _neutral(proposed.lower())


def suggestions(text: str) -> list[tuple[int, str, str]]:
    """Предлагает детерминированные замены омоглифов и пары л/п."""
    result = []
    for match in _WORD.finditer(text):
        word = match[0]
        candidates = _candidates(word)
        if len(candidates) != 1:
            continue
        proposed = candidates[0]
        if any(a != b and a.lower() in {"л", "п", *_LOOKALIKE} for a, b in zip(word, proposed, strict=True)):
            if allowed(text, match.start(), word, proposed):
                result.append((match.start(), word, proposed))
    return result


def ambiguous(text: str) -> bool:
    """Сигнализирует о словарной гипотезе OCR, не считая ошибкой любой незнакомый термин."""
    return bool(_MIXED.search(text)) or any(_candidates(match[0]) for match in _WORD.finditer(text))
