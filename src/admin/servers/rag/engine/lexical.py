"""Готовит позиционный индекс и обязательные реквизиты без передачи слов в PostgreSQL."""

from functools import lru_cache
import hmac
import re

from pymorphy3 import MorphAnalyzer

from src.admin.servers.shared.legal.extract import Key, _DATE, _date

_WORD = re.compile(r"\d+(?:\.\d+)*|[^\W\d_]+")
_DAY = re.compile(rf"(?<!\d){_DATE}")
_ACT = re.compile(
    r"(?<!\w)(?:(?:№|n(?=\s|\d))\s*([а-яa-z0-9]+(?:\s*[-/]\s*[а-яa-z0-9]+)*)"
    r"|(\d+\s*-\s*(?:фз|фкз|п|у|и|р|т|н|оз|кз|пп|па))|(?:фз|фкз)\s*-\s*(\d+))\b"
)
_PART = re.compile(
    r"\b((?P<sub>подпункт\w*|подп\.|пп\.)|пункт\w*|п\.|част[ьиуеям]\w*|ч\.|стать[яеию]\w*|ст\.)"
    r'\s*№?\s*(?P<value>\d+(?:\.\d+)*|[«"][а-я][»"]|(?(sub)[а-я]|(?!)))(?!\w)'
)
_ORGANIZATIONS = {
    "цбр": r"\b(?:центральн\w+ банк\w* (?:российской федерации|рф)|банк\w* россии|цб(?: рф)?|цбр)\b",
    "фнс": r"\b(?:федеральн\w+ налогов\w+ служб\w*|фнс)(?: россии)?\b",
    "росфинмониторинг": r"\b(?:федеральн\w+ служб\w+ по финансовому мониторингу|росфинмониторинг\w*)\b",
    "иис": r"\bиндивидуальн\w+ инвестиционн\w+ счет\w*\b",
    "ндфл": r"\bналог\w* на доходы физических лиц\b",
    "фз": r"\bфедеральн\w+ закон\w*\b",
}
_SYNONYMS = {
    "депозит": "вклад",
    "вкладчик": "депозитор",
    "займ": "заем",
    "ссуда": "кредит",
    "оплата": "платеж",
    "плата": "комиссия",
    "удостоверение": "идентификация",
}


@lru_cache(maxsize=1)
def _morph() -> MorphAnalyzer:
    """Открывает словарь один раз на процесс."""
    return MorphAnalyzer()


@lru_cache(maxsize=8192)
def _lemma(word: str) -> str:
    """Сохраняет короткие индексы и нормализует русские словоформы."""
    if not re.fullmatch("[а-я]{3,48}", word):
        return word
    lemma = _morph().normal_forms(word)[0].replace("ё", "е")
    return _SYNONYMS.get(lemma, lemma)


def _normalize(text: str) -> str:
    """Приводит тире, регистр и пробелы к общей форме."""
    return re.sub("[‐‑–—−]", "-", " ".join(text.casefold().replace("ё", "е").split()))


def _labels(path: str) -> list[str]:
    """Разделяет номер статьи, части, пункта и буквенный индекс подпункта."""
    result = []
    for match in _PART.finditer(path):
        kind = match[1]
        value = match["value"].strip('«»"')
        if kind.startswith(("под", "пп")):
            prefix = "подпункт"
        else:
            prefix = {"с": "статья", "п": "пункт", "ч": "часть"}[kind[0]]
        result.append(prefix + ":" + value)
    return result


class Index:
    """Создаёт одинаковые метки документа и запроса с ключом реестра."""

    def __init__(self, key: bytes) -> None:
        """Отделяет ключ поиска от шифрования оригиналов."""
        self._salt = hmac.digest(key, b"registry:terms:v1", "sha256")

    def _hash(self, term: str) -> str:
        """Сохраняет совместимость точного поиска по одиночным словам."""
        return hmac.digest(self._salt, term.encode(), "sha256").hex()

    def facets(self, law: Key | None, path: str) -> list[str]:
        """Индексирует только собственные реквизиты и путь, исключая цитаты других статей."""
        values = _labels(_normalize(path))
        if law:
            values.extend(("акт:" + _normalize(law.number), "дата:" + law.act_date.isoformat()))
        return [self._hash(value) for value in values]

    def _words(self, text: str) -> list[set[str]]:
        """Учитывает исходное написание и лемму на одной позиции."""
        text = _normalize(text)
        for abbreviation, pattern in _ORGANIZATIONS.items():
            text = re.sub(pattern, abbreviation, text)
        return [{self._hash(word), self._hash(_lemma(word))} for word in _WORD.findall(text)]

    def vector(self, title: str, issuer: str, text: str) -> str:
        """Кодирует позиции и веса в синтаксисе tsvector, используя только hex-лексемы."""
        entries = []
        position = 0
        for section, weight in ((title, "A"), (issuer, "B"), (text, "D")):
            for variants in self._words(section):
                position += 1
                entries.extend(f"{word}:{position}{weight}" for word in variants)
            position += 16
        return " ".join(entries)

    def query(self, text: str) -> tuple[list[str], str, str]:
        """Выносит однозначные ссылки из свободного текста и ограничивает размер tsquery."""
        text = _normalize(text)
        labels = _labels(text)
        text = _PART.sub(" ", text)
        for value in _DAY.findall(text):
            day = _date(value)
            labels.append("дата:" + (day.isoformat() if day else "invalid"))
        text = _DAY.sub(" ", text)
        for match in _ACT.finditer(text):
            number = match[1] or match[2] or (match[3] + "-" + match[0].split("-")[0].strip())
            labels.append("акт:" + number.replace(" ", ""))
        text = _ACT.sub(" ", text)
        if labels:
            text = re.sub(r"\b(?:от|по|из|в|закона|федерального|фз)\b", " ", text)
        words = self._words(text)[:64]
        groups = ["(" + " | ".join(sorted(variants)) + ")" for variants in words]
        return [self._hash(label) for label in labels], " | ".join(sorted(set().union(*words))), " & ".join(groups)
