"""Сверяет символы PDF с командами рисования и независимым извлечением."""

from collections.abc import Callable
from dataclasses import dataclass
from math import isfinite
import re
from unicodedata import category, normalize

import pymupdf


@dataclass(frozen=True)
class Layer:
    """Описывает видимые глифы в повёрнутых координатах страницы и результат проверки текста."""

    boxes: list[tuple[float, float, float, float]]
    flags: tuple[str, ...]
    broken: bool
    replacement: str | None


def _damaged(char: str) -> bool:
    return char == "\ufffd" or (not char.isspace() and category(char) in {"Co", "Cs", "Cc", "Cn"})


def _issues(text: str) -> set[str]:
    """Различает повреждения кодировки и признаки, которые могут быть частью обычного текста."""
    flags = set()
    if any(map(_damaged, text)):
        flags.add("invalid_unicode")
    if re.search(r"[a-z][а-яё]|[а-яё][a-z]", text, re.I):
        flags.add("mixed_alphabets")
    if re.search(r"(?:\(cid:\d+\)|(?:[РС][\u0080-\u00ffА-Яа-я]){5}|[?·□]{4,})", text):
        flags.add("unreadable_text")
    if re.search(r"(?:\b[^\W\d_][ \t]+){4}[^\W\d_]\b|[^\W\d_]-\s*\n[а-яёa-z]", text):
        flags.add("split_words")
    return flags


def _compact(text: str) -> str:
    return "".join(normalize("NFC", text).split())


def _recover(primary: str, other: str) -> str | None:
    """Допускает замену только утраченных букв с сохранением цифр, пунктуации и пробелов."""
    first, second = _compact(primary), _compact(other)
    if len(first) < 4 or len(first) != len(second) or len(primary) != len(normalize("NFC", primary)):
        return None
    if sum(map(_damaged, first)) * 4 > len(first) or _issues(other):
        return None
    for left, right in zip(first, second):
        if _damaged(left):
            if not right.isalpha():
                return None
        elif left != right:
            return None
    chars = iter(second)
    return "".join(c if c.isspace() else next(chars) for c in primary)


def inspect_layer(page: pymupdf.Page, alternative: Callable[[], str]) -> Layer:
    """Сравнивает видимые символы с извлечёнными строками, исключая невидимый слой из покрытия."""
    primary = page.get_text("text")
    flags = _issues(primary)
    area, rotation = page.rect, page.rotation_matrix
    positions = {}
    boxes = []
    duplicates = 0
    previous = None
    commands = page.get_bboxlog()
    for span in page.get_texttrace():
        size = span["size"]
        if not span["font"] or not isfinite(size) or size < 1 or span["font"].endswith(".notdef"):
            flags.add("suspect_font")
        if span["type"] == 3 or span["opacity"] < 0.05:
            flags.add("hidden_text")
            continue
        if span["color"] in ((1.0,), (1.0, 1.0, 1.0), (0.0, 0.0, 0.0, 0.0)):
            flags.add("white_text")
        span_rect = pymupdf.Rect(span["bbox"])
        if previous is not None and span_rect.y1 < previous.y0 - size:
            flags.add("reading_order")
        previous = span_rect
        # Ближайшее последующее изображение может закрыть весь цифровой слой.
        start = span["seqno"] + 1
        if any(kind == "fill-image" and span_rect in pymupdf.Rect(rect) for kind, rect in commands[start : start + 16]):
            flags.add("overlapping_text")
            continue
        for code, glyph, origin, bounds in span["chars"]:
            if chr(code).isspace():
                continue
            if glyph == 0:
                flags.add("suspect_font")
            box = (pymupdf.Rect(bounds) * rotation) & area
            if box.is_empty or not all(map(isfinite, box)):
                flags.add("incomplete_lines")
                continue
            point = tuple(round(v, 1) for v in origin)
            if point in positions:
                if positions[point] == code:
                    duplicates += 1
                    flags.add("duplicate_text")
                    continue
                if not category(chr(code)).startswith("M"):
                    flags.add("overlapping_text")
            positions[point] = code
            boxes.append(tuple(box))

    compact = _compact(primary)
    difference = len(compact) - len(boxes)
    if difference < 0 or difference > duplicates:
        flags.add("incomplete_lines")
    if not flags:
        return Layer(boxes, (), False, None)

    broken = bool(
        flags
        & {
            "hidden_text",
            "overlapping_text",
            "invalid_unicode",
            "unreadable_text",
            "incomplete_lines",
            "white_text",
            "suspect_font",
        }
    )
    replacement = None
    try:
        other = alternative()
    except MemoryError:
        raise
    except Exception:
        flags.add("alternative_failed")
    else:
        flags.add("alternative_compared")
        if _compact(other) != compact:
            flags.add("alternative_disagrees")
        if "invalid_unicode" in flags and not flags.intersection(
            {"hidden_text", "overlapping_text", "incomplete_lines", "white_text", "unreadable_text"}
        ):
            replacement = _recover(primary, other)
            if replacement:
                broken = False
                flags.add("alternative_recovered")
    return Layer(boxes, tuple(sorted(flags)), broken, replacement)
