"""Проверяет локальные предложения OCR на исходных координатах каждого прохода."""

from collections.abc import Iterator
from difflib import SequenceMatcher
from hashlib import sha256
import re
from typing import Any, Literal

from ..contracts import Block, Correction
from .guard import allowed, ambiguous, normalize, suggestions

Method = Literal["rules", "sage", "qwen", "verify"]
_FIELDS = {"version", "block_id", "offset", "original", "replacement"}
_PART = re.compile(r"\w+|\s+|[^\w\s]")
_MAX_PATCHES = 8


def _windows(text: str, engine: Any, limit: int) -> Iterator[tuple[int, str]]:
    """Делит по токенам, включая разделитель в левое окно без пропуска символов."""
    start = 0
    while start < len(text):
        end = min(len(text), start + 512)
        while engine.tokens(text[start:end]) > limit:
            if end == start + 1:
                raise ValueError("Один символ превышает бюджет токенов")
            end = (start + end) // 2
        if end < len(text) and not text[end].isspace():
            for pos in range(end, start, -1):
                if text[pos - 1].isspace() and engine.tokens(text[start:pos]) <= limit:
                    end = pos
                    break
        yield start, text[start:end]
        start = end


def _diff(source: str, target: str) -> Iterator[tuple[int, str, str]]:
    """Выделяет замены слов, оставляя вставки и удаления для явного отклонения."""
    left, right = _PART.findall(source), _PART.findall(target)
    offsets = [0]
    for part in left:
        offsets.append(offsets[-1] + len(part))
    for op, a, b, c, d in SequenceMatcher(None, left, right, autojunk=False).get_opcodes():
        if op != "equal":
            yield offsets[a], "".join(left[a:b]), "".join(right[c:d])


def _proposal(offset: int, old: str, new: str, method: str, accepted: bool) -> Correction:
    return Correction(offset=offset, original=old, replacement=new, method=method, accepted=accepted)


def _check(text: str, start: int, chunk: str, changes: list[tuple[int, str, str]], method: str) -> Iterator[Correction]:
    """Принимает только непересекающиеся точечные правки с исходным контекстом."""
    ordered = sorted(changes)
    overlap = any(a + len(old) > b for (a, old, _), (b, _, _) in zip(ordered, ordered[1:]))
    excessive = method != "rules" and len(changes) > _MAX_PATCHES
    stale = any(not 0 <= pos <= len(chunk) or chunk[pos : pos + len(old)] != old for pos, old, _ in ordered)
    for pos, old, new in ordered:
        exact = 0 <= pos <= len(chunk) and chunk[pos : pos + len(old)] == old
        if not exact:
            yield _proposal(start, chunk, new, method, False)
            continue
        ok = (
            not stale
            and not overlap
            and not excessive
            and 0 < len(old) == len(new) <= 64
            and sum(a != b for a, b in zip(old, new, strict=True)) == 1
            and allowed(text, start + pos, old, new)
        )
        yield _proposal(start + pos, old, new, method, ok)


def _qwen(payload: dict, engine: Any) -> list[tuple[int, str, str]]:
    """Отбрасывает весь пакет при ошибке адресации или структуры ответа."""
    version, identifier = payload["version"], payload["block_id"]
    patches = engine.propose(payload)
    if not isinstance(patches, list) or len(patches) > _MAX_PATCHES:
        return [(-1, "", "")]
    changes = []
    for patch in patches:
        if (
            not isinstance(patch, dict)
            or patch.keys() != _FIELDS
            or patch["version"] != version
            or patch["block_id"] != identifier
            or type(patch["offset"]) is not int
            or not all(isinstance(patch[key], str) and len(patch[key]) <= 64 for key in ("original", "replacement"))
        ):
            return [(-1, "", "")]
        changes.append((patch["offset"], patch["original"], patch["replacement"]))
    return changes


def _model(block: Block, text: str, method: Method, engine: Any, before: str, after: str) -> Iterator[Correction]:
    """Сопоставляет локальные координаты модели с полной строкой блока."""
    uncertain = _uncertain(block)
    alternatives = [v[:120] for r in block.readings for v in r.alternatives][:3]
    if method == "qwen" and not (uncertain or alternatives or ambiguous(text)):
        return
    raw_start = 0
    for offset, chunk in _windows(text, engine, 128 if method == "sage" else 192):
        if method == "qwen":
            raw_end = raw_start + len(chunk)
            if len(block.raw_text) != len(text):
                # Нормализация удаляет пробелы и переносы, сохраняя число букв и цифр.
                count = sum(char.isalnum() for char in chunk)
                raw_end = raw_start
                while count and raw_end < len(block.raw_text):
                    count -= block.raw_text[raw_end].isalnum()
                    raw_end += 1
                while raw_end < len(block.raw_text) and not block.raw_text[raw_end].isalnum():
                    raw_end += 1
            original = block.raw_text[raw_start:raw_end]
            raw_start = raw_end
        if not chunk.strip():
            continue
        if method == "sage":
            candidate = engine.correct(chunk)
            if not isinstance(candidate, str) or len(candidate) > 1024:
                yield _proposal(offset, chunk, "", method, False)
                continue
            changes = list(_diff(chunk, candidate))
        else:
            if not (uncertain or alternatives or ambiguous(chunk)):
                continue
            end = offset + len(chunk)
            payload = {
                "version": sha256(f"{block.block_id}:{offset}:{chunk}".encode()).hexdigest(),
                "block_id": block.block_id,
                "text": chunk,
                "original": original[:512],
                "before": (before[-120:] + text[max(0, offset - 120) : offset])[-120:],
                "after": (text[end : end + 120] + after[:120])[:120],
                "alternatives": alternatives,
            }
            changes = _qwen(payload, engine)
        yield from _check(text, offset, chunk, changes, method)


def _uncertain(block: Block) -> bool:
    return "ocr_uncertain" in block.quality_flags or any(r.uncertain for r in block.readings)


def process(block: Block, method: Method, engine: Any, before: str = "", after: str = "") -> Block:
    """Возвращает проверенный блок, оставляя исходный текст и последовательность решений."""
    if "ocr_gap" in block.quality_flags:
        # Только оператор заменяет маркер, но конвейер требует итоговое поле для каждого блока.
        return block.model_copy(update={"corrected_text": block.raw_text})
    if block.table is not None:
        return block
    text = next(value for value in (block.corrected_text, block.normalized_text, block.raw_text) if value is not None)
    updates = {}
    if method == "verify":
        flags = block.quality_flags
        if (_uncertain(block) or ambiguous(text)) and "correction_uncertain" not in flags:
            flags += ("correction_uncertain",)
        return block.model_copy(update={"quality_flags": flags})
    if method == "rules":
        if not block.corrections and block.corrected_text is None and "table_cells" not in block.quality_flags:
            text = normalize(text)
            updates["normalized_text"] = text
        changes = _check(text, 0, text, suggestions(text), method)
    elif method in ("sage", "qwen"):
        if engine is None:
            return block
        changes = _model(block, text, method, engine, before, after)
    else:
        raise ValueError("Неизвестный этап коррекции")
    history = list(block.corrections)
    for change in changes:
        if len(history) >= 4096:
            raise ValueError("Слишком много предложений коррекции")
        history.append(change)
        text = change.replay(text)
    updates.update(corrected_text=text, corrections=tuple(history))
    return Block.model_validate(block.model_copy(update=updates))
