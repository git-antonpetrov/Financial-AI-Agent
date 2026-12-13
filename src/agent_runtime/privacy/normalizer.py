"""Выполняет Unicode-нормализацию текста, снятие обфускации и канонизацию ключей."""

from __future__ import annotations

from dataclasses import dataclass
import re
import unicodedata

_ZERO_WIDTH_CODEPOINTS = frozenset(
    {
        *range(0x200B, 0x2010),
        *range(0x202A, 0x202F),
        *range(0x2060, 0x2070),
        0x00AD,
        0x034F,
        0x061C,
        0x180E,
        0xFEFF,
        *range(0xFE00, 0xFE10),
    }
)

_NON_STANDARD_SPACES = frozenset(
    {
        0x00A0,
        0x1680,
        *range(0x2000, 0x200B),
        0x202F,
        0x205F,
        0x3000,
    }
)

_DASH_CODEPOINTS = frozenset(
    {
        *range(0x2010, 0x2016),
        0x2212,
        0xFE63,
        0xFF0D,
    }
)

_CYRILLIC_TO_LATIN_MAP: dict[str, str] = {
    "А": "A",
    "В": "B",
    "Е": "E",
    "К": "K",
    "М": "M",
    "Н": "H",
    "О": "O",
    "Р": "P",
    "С": "C",
    "Т": "T",
    "У": "Y",
    "Х": "X",
    "І": "I",
    "Ѕ": "S",
    "Ј": "J",
    "а": "a",
    "е": "e",
    "о": "o",
    "р": "p",
    "с": "c",
    "у": "y",
    "х": "x",
    "і": "i",
    "ѕ": "s",
    "ј": "j",
    "ԛ": "q",
    "ԝ": "w",
    # Греческие символы-двойники
    "Α": "A",
    "Β": "B",
    "Ε": "E",
    "Ζ": "Z",
    "Η": "H",
    "Ι": "I",
    "Κ": "K",
    "Μ": "M",
    "Ν": "N",
    "Ο": "O",
    "Ρ": "P",
    "Τ": "T",
    "Χ": "X",
    "α": "a",
    "ε": "e",
    "ι": "i",
    "κ": "k",
    "ο": "o",
    "ρ": "p",
    "τ": "t",
    "χ": "x",
}

_LATIN_TO_CYRILLIC_MAP: dict[str, str] = {
    "A": "А",
    "B": "В",
    "C": "С",
    "E": "Е",
    "H": "Н",
    "K": "К",
    "M": "М",
    "O": "О",
    "P": "Р",
    "T": "Т",
    "X": "Х",
    "Y": "У",
    "a": "а",
    "c": "с",
    "e": "е",
    "o": "о",
    "p": "р",
    "x": "х",
    "y": "у",
    # Греческие двойники в кириллицу
    "Α": "А",
    "Β": "В",
    "Ε": "Е",
    "Η": "Н",
    "Κ": "К",
    "Μ": "М",
    "Ο": "О",
    "Ρ": "Р",
    "Τ": "Т",
    "Χ": "Х",
    "α": "а",
    "ε": "е",
    "ο": "о",
    "ρ": "р",
    "χ": "х",
}

_NON_RUSSIAN_CYRILLIC_HOMOGLYPHS = frozenset("іІїЇєЄѕЅјЈԛԝ")
_RECOMPOSE_CYRILLIC = {
    ("и", "\u0306"): "й",
    ("И", "\u0306"): "Й",
    ("е", "\u0308"): "ё",
    ("Е", "\u0308"): "Ё",
}

_TOKEN_RE = re.compile(r"[^\W_]+|\W+|_", re.UNICODE)
_WHITESPACE_RE = re.compile(r"\s+")
_PHONE_NON_DIGIT_RE = re.compile(r"\D+")


def _is_cyrillic_letter(ch: str) -> bool:
    """Проверяет, относится ли символ к кириллическому алфавиту."""
    code = ord(ch)
    return 0x0400 <= code <= 0x052F


def _is_latin_letter(ch: str) -> bool:
    """Проверяет, относится ли символ к базовому или расширенному латинскому алфавиту."""
    code = ord(ch)
    return (0x0041 <= code <= 0x005A) or (0x0061 <= code <= 0x007A) or (0x00C0 <= code <= 0x024F)


def _is_greek_homoglyph(ch: str) -> bool:
    """Проверяет, относится ли символ к греческим двойникам."""
    code = ord(ch)
    return 0x0370 <= code <= 0x03FF


def _normalize_single_char(ch: str) -> str:
    """Нормализует одиночный видимый символ без порчи знака ``№`` и валютных символов."""
    code = ord(ch)
    if code in _NON_STANDARD_SPACES:
        return " "
    if code in _DASH_CODEPOINTS:
        return "-"
    if 0xFF01 <= code <= 0xFF5E:
        return chr(code - 0xFEE0)
    if ch.isdecimal() and not ch.isascii():
        return str(unicodedata.digit(ch))
    if 0x1D400 <= code <= 0x1D7FF:
        return unicodedata.normalize("NFKC", ch)
    if ch == "\u2116":
        return ch
    if unicodedata.category(ch) == "Nd":
        return str(unicodedata.digit(ch))
    return ch


def _fold_mixed_tokens(text: str) -> tuple[str, str, int]:
    """Строит версии ``fold_latin`` и ``fold_cyrillic`` только для токенов со смешанным письмом."""
    latin_parts: list[str] = []
    cyrillic_parts: list[str] = []
    homoglyph_count = 0

    for match in _TOKEN_RE.finditer(text):
        token = match.group(0)
        if not token or not token.isalnum():
            latin_parts.append(token)
            cyrillic_parts.append(token)
            continue

        cyr_count = sum(1 for ch in token if _is_cyrillic_letter(ch))
        lat_count = sum(1 for ch in token if _is_latin_letter(ch))
        greek_count = sum(1 for ch in token if _is_greek_homoglyph(ch))
        non_ru_cyr = sum(1 for ch in token if ch in _NON_RUSSIAN_CYRILLIC_HOMOGLYPHS)

        is_mixed = (cyr_count > 0 and lat_count > 0) or greek_count > 0 or non_ru_cyr > 0
        if not is_mixed:
            latin_parts.append(token)
            cyrillic_parts.append(token)
            continue

        if cyr_count > 0 and lat_count > 0:
            homoglyph_count += min(cyr_count, lat_count)
        elif greek_count > 0:
            homoglyph_count += greek_count
        else:
            homoglyph_count += non_ru_cyr

        folded_lat = "".join(_CYRILLIC_TO_LATIN_MAP.get(ch, ch) for ch in token)
        folded_cyr = "".join(_LATIN_TO_CYRILLIC_MAP.get(ch, ch) for ch in token)
        latin_parts.append(folded_lat)
        cyrillic_parts.append(folded_cyr)

    return "".join(latin_parts), "".join(cyrillic_parts), homoglyph_count


@dataclass(frozen=True)
class NormalizedText:
    """Хранит нормализованный текст, таблицы отображения границ и алфавитные свёртки."""

    raw: str
    normalized: str
    raw_starts: tuple[int, ...]
    raw_ends: tuple[int, ...]
    homoglyph_count: int
    fold_latin: str
    fold_cyrillic: str

    def to_raw_span(self, norm_start: int, norm_end: int) -> tuple[int, int]:
        """Преобразует границы среза в ``normalized`` в точный диапазон индексов исходного текста.

        Аргументы:
            norm_start: Начальный индекс в нормализованной строке.
            norm_end: Конечный индекс в нормализованной строке.

        Возвращает:
            Кортеж ``(raw_start, raw_end)`` в координатах строки ``raw``.

        Вызывает:
            ValueError: Переданы некорректные или выходящие за границы индексы.
        """
        norm_len = len(self.normalized)
        if norm_start < 0 or norm_end < norm_start or norm_end > norm_len:
            raise ValueError("Индексы нормализованного фрагмента выходят за допустимые границы.")
        if norm_start == norm_end:
            if norm_len == 0:
                return (0, 0)
            if norm_start == norm_len:
                end_pos = self.raw_ends[-1]
                return (end_pos, end_pos)
            start_pos = self.raw_starts[norm_start]
            return (start_pos, start_pos)
        return (self.raw_starts[norm_start], self.raw_ends[norm_end - 1])


def normalize_preserving_spans(text: str) -> NormalizedText:
    """Нормализует текст со снятием невидимых символов, диакритики и смешанных гомоглифов.

    Аргументы:
        text: Исходная строка текста.

    Возвращает:
        Экземпляр ``NormalizedText`` с точным отображением координат в ``raw``.
    """
    if not text:
        return NormalizedText(
            raw="",
            normalized="",
            raw_starts=(),
            raw_ends=(),
            homoglyph_count=0,
            fold_latin="",
            fold_cyrillic="",
        )

    norm_chars: list[str] = []
    starts: list[int] = []
    ends: list[int] = []

    for idx, ch in enumerate(text):
        code = ord(ch)
        if code in _ZERO_WIDTH_CODEPOINTS:
            continue

        category = unicodedata.category(ch)
        if category in ("Mn", "Mc", "Me"):
            if norm_chars:
                recomposed = _RECOMPOSE_CYRILLIC.get((norm_chars[-1], ch))
                if recomposed is not None:
                    norm_chars[-1] = recomposed
                ends[-1] = idx + 1
            continue

        mapped = _normalize_single_char(ch)
        for out_ch in mapped:
            norm_chars.append(out_ch)
            starts.append(idx)
            ends.append(idx + 1)

    normalized = "".join(norm_chars)
    fold_latin, fold_cyrillic, homoglyph_count = _fold_mixed_tokens(normalized)
    return NormalizedText(
        raw=text,
        normalized=normalized,
        raw_starts=tuple(starts),
        raw_ends=tuple(ends),
        homoglyph_count=homoglyph_count,
        fold_latin=fold_latin,
        fold_cyrillic=fold_cyrillic,
    )


def canonicalize_digits(text: str) -> str:
    """Извлекает только ASCII-цифры после снятия обфускации и fullwidth-преобразования.

    Аргументы:
        text: Исходная строка с цифрами и возможными разделителями или обфускацией.

    Возвращает:
        Строку из десятичных ASCII-цифр ``0-9``.
    """
    if not text:
        return ""
    norm = normalize_preserving_spans(text).normalized
    return "".join(ch for ch in norm if "0" <= ch <= "9")


def canonicalize_phone(text: str) -> str:
    """Приводит телефонный номер к каноническому виду для дедупликации токенов.

    Аргументы:
        text: Исходная строка телефонного номера.

    Возвращает:
        Канонизированный телефон, например ``+79991234567`` для российских номеров.
    """
    if not text:
        return ""
    norm = normalize_preserving_spans(text).normalized.strip()
    has_plus = norm.startswith("+")
    digits = _PHONE_NON_DIGIT_RE.sub("", norm)
    if not digits:
        return ""
    if len(digits) == 11 and digits[0] in ("7", "8"):
        return f"+7{digits[1:]}"
    if len(digits) == 10 and digits[0] == "9" and not has_plus:
        return f"+7{digits}"
    if has_plus:
        return f"+{digits}"
    return digits


def canonicalize_text_key(text: str) -> str:
    """Приводит текстовую сущность к устойчивому каноническому ключу сравнения.

    Аргументы:
        text: Исходная строка имени, адреса, организации или адреса электронной почты.

    Возвращает:
        Нормализованную строку в нижнем регистре с удалёнными лишними пробелами.
    """
    if not text:
        return ""
    norm = normalize_preserving_spans(text)
    out_parts: list[str] = []
    for match in _TOKEN_RE.finditer(norm.normalized):
        token = match.group(0)
        if not token or not token.isalnum():
            out_parts.append(token)
            continue
        lat_count = sum(1 for ch in token if _is_latin_letter(ch))
        cyr_count = sum(1 for ch in token if _is_cyrillic_letter(ch))
        if lat_count > cyr_count:
            out_parts.append(norm.fold_latin[match.start() : match.end()])
        else:
            out_parts.append(norm.fold_cyrillic[match.start() : match.end()])

    collapsed = _WHITESPACE_RE.sub(" ", "".join(out_parts)).strip()
    return collapsed.replace("ё", "е").replace("Ё", "Е").casefold()
