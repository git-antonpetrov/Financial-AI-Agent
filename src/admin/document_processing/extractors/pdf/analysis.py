"""Сопоставляет слои одной PDF-страницы и направляет непокрытые области на OCR."""

from collections import Counter
from collections.abc import Callable, Iterable
from math import sqrt
from typing import TypeAlias

from ...contracts import Block, BoundingBox, Page, Preparation, ProblemArea, Retry, Table
from ...contracts.stages import GAP_MARKER
from ...ocr.pipeline import LocalOCR, label_figures
from ...pipeline.progress import mark
from .inventory import check_size

OCR: TypeAlias = Callable[[bytes, int, BoundingBox], Iterable[Block]]


def _bbox(rect, page) -> BoundingBox:
    import pymupdf

    clipped = pymupdf.Rect(rect) & page.rect
    return BoundingBox(left=clipped.x0, top=clipped.y0, right=clipped.x1, bottom=clipped.y1)


def _covered(a: BoundingBox, b: BoundingBox) -> float:
    area = max(0, min(a.right, b.right) - max(a.left, b.left)) * max(0, min(a.bottom, b.bottom) - max(a.top, b.top))
    return area / ((a.right - a.left) * (a.bottom - a.top))


def _preserves_values(table: Table, previous: list[Block]) -> bool:
    """Не позволяет замене сетки удалить или переставить известные значения."""
    cells = {(cell.row, cell.column): cell.text.split() for cell in table.cells}
    tokens = Counter(token for value in cells.values() for token in value)
    for item in previous:
        if not item.table:
            tokens.subtract(item.raw_text.split())
            continue
        if item.table.rows > table.rows or item.table.columns > table.columns:
            return False
        for cell in item.table.cells:
            if cell.text.strip() and cells.get((cell.row, cell.column)) != cell.text.split():
                return False
    return all(count >= 0 for count in tokens.values())


def _unique(items: list[Block]) -> list[Block]:
    """Убирает дубли на одном месте, сохраняя одинаковый текст в разных строках."""
    seen = {}
    result = []
    for item in items:
        key = (item.block_type == "table", "".join(item.raw_text.split()).casefold())
        boxes = seen.setdefault(key, [])
        if item.bounding_box and item.block_type != "image":
            if any(max(_covered(item.bounding_box, b), _covered(b, item.bounding_box)) > 0.6 for b in boxes):
                continue
            boxes.append(item.bounding_box)
        result.append(item)
    return result


def _read_area(page, area: ProblemArea, ocr: OCR) -> list[Block]:
    """Рендерит только нужную область и проверяет ответ обработчика."""
    import pymupdf

    box = area.region
    zoom = min(4, sqrt(16000000 / ((box.right - box.left) * (box.bottom - box.top))))
    clip = pymupdf.Rect(box.left, box.top, box.right, box.bottom)
    png = page.get_pixmap(matrix=pymupdf.Matrix(zoom, zoom), clip=clip, alpha=False, annots=False).tobytes("png")
    items = []
    mark("ocr")
    response = (
        ocr.recognize(png, page.number + 1, box, table=area.reason == "scanned_table")
        if isinstance(ocr, LocalOCR)
        else ocr(png, page.number + 1, box)
    )
    for item in response:
        if len(items) >= 10000:
            raise ValueError("Слишком много блоков OCR.")
        item = Block.model_validate(item)
        b = item.bounding_box
        if (
            item.page_number != page.number + 1
            or b is None
            or b.left < box.left
            or b.top < box.top
            or b.right > box.right
            or b.bottom > box.bottom
        ):
            raise ValueError("Блок OCR вне запрошенной области.")
        if item.raw_text.strip() and (isinstance(ocr, LocalOCR) or item.block_type not in {"image", "chart"}):
            items.append(
                item.model_copy(
                    update={"source_address": f"ocr:{page.number + 1}:{box.left}:{box.top}", "parent_id": None}
                )
            )
    if area.reason == "scanned_table":
        tables = [item for item in items if item.table is not None]
        if len(tables) != 1:
            raise ValueError("Нет однозначной структуры таблицы.")
        table = tables[0].table
        if sum(cell.row_span * cell.column_span for cell in table.cells) != table.rows * table.columns:
            raise ValueError("Неполная сетка таблицы.")
        if table.rows * table.columns < 2 or not any(cell.text.strip() for cell in table.cells):
            raise ValueError("Нет содержимого таблицы.")
        items = tables
    return items


def analyze_page(
    page, native: list[tuple], alternative: Callable[[], str], ocr: OCR | None
) -> tuple[Page, list[Block], list[str]]:
    """Сверяет символы с растром и возвращает нерешённые области в контракте страницы."""
    import cv2
    import numpy as np
    import pymupdf
    from .layer import inspect_layer
    from .vision import analyze

    cv2.setNumThreads(1)
    number = page.number + 1
    w, h = page.rect.width, page.rect.height
    check_size((w, h))
    zoom = min(120 / 72, sqrt(6000000 / (w * h)), 8192 / max(w, h))
    pix = page.get_pixmap(matrix=pymupdf.Matrix(zoom, zoom), colorspace=pymupdf.csGRAY, alpha=False, annots=False)
    gray = np.frombuffer(pix.samples_mv, dtype=np.uint8).reshape(pix.height, pix.width)
    layer = inspect_layer(page, alternative)
    items = []
    images = []
    for rect, kind, text, table, address in native:
        display = pymupdf.Rect(rect)
        if not address.startswith("link:"):
            display = display * page.rotation_matrix
        if not display.intersects(page.rect):
            continue
        if kind == "image":
            images.append(tuple(display))
        elif layer.broken or layer.replacement:
            continue
        items.append(
            Block(
                block_id="native",
                reading_order=0,
                page_number=number,
                bounding_box=_bbox(display, page),
                raw_text=text,
                block_type=kind,
                table=table,
                source_address=f"page:{number}/{address}",
                quality_flags=layer.flags,
            )
        )
    visual = analyze(gray, w, h, [] if layer.broken else layer.boxes, images)
    notes = [f"{flag}:{number}" for flag in layer.flags]
    full = _bbox(page.rect, page)
    if layer.replacement and not layer.broken:
        items.append(
            Block(
                block_id="replacement",
                reading_order=0,
                page_number=number,
                bounding_box=full,
                raw_text=layer.replacement,
                source_address=f"alternative:{number}",
                quality_flags=layer.flags,
            )
        )
    has_text = any(i.block_type != "image" and i.raw_text.strip() and "/link:" not in i.source_address for i in items)
    if visual.blank and not has_text and not layer.broken and not images:
        return (
            Page(
                number=number,
                width=w,
                height=h,
                orientation=page.rotation,
                content_type="blank",
                coverage=1,
                method="none",
            ),
            [],
            notes,
        )
    tables = [i.bounding_box for i in items if i.table and i.raw_text.strip()]
    areas = []
    for rect in visual.tables:
        box = _bbox(rect, page)
        if rect in visual.missing or not any(_covered(box, t) > 0.75 for t in tables):
            areas.append(ProblemArea(region=box, reason="scanned_table"))
    for rect in visual.missing:
        box = _bbox(rect, page)
        if not any(_covered(box, t.region) > 0.8 for t in areas):
            areas.append(ProblemArea(region=box, reason="missing_text"))
    if layer.broken or (visual.blank and has_text):
        kind = "broken_text_layer"
        items = [item for item in items if item.block_type == "image"]
        has_text = False
        if not visual.tables:
            areas = [ProblemArea(region=full, reason="broken_text_layer")]
    elif not has_text:
        kind = "scanned" if images else "outlined_text"
        if not areas:
            areas = [ProblemArea(region=full, reason="image_only" if images else "outlined_text")]
    else:
        kind = "mixed" if images or areas else "digital"
        if not areas and visual.coverage <= 0:
            areas.append(ProblemArea(region=full, reason="missing_text"))
    unresolved = []
    retries = []
    recognized = False
    local_review = isinstance(ocr, LocalOCR) and ocr.local_pdf_review
    remaining_attempts = 32
    has_gaps = False
    recognized_boxes = []
    for area in areas:
        if ocr is None:
            unresolved.append(area)
            continue
        try:
            found = _read_area(page, area, ocr)
            covered = [item.bounding_box for item in found if item.block_type not in {"image", "chart"}]
            if found and not visual.covers(area.region, covered, w, h) and (
                not local_review or area.reason == "scanned_table"
            ):
                found = []
        except MemoryError:
            raise
        except Exception:
            found = []
        box = area.region
        if local_review and area.reason != "scanned_table":
            covered = [item.bounding_box for item in found if item.block_type not in {"image", "chart"}]
            gaps, _ = visual.gaps(box, covered, w, h)
            for gap in gaps[:remaining_attempts]:
                remaining_attempts -= 1
                try:
                    extra = _read_area(page, ProblemArea(region=gap, reason="missing_text"), ocr)
                except MemoryError:
                    raise
                except Exception:
                    extra = []
                lines = [item for item in extra if item.block_type not in {"image", "chart"}]
                found.extend(lines)
                covered.extend(item.bounding_box for item in lines)
                retries.append(
                    Retry(
                        engine="ocr",
                        region=gap,
                        preparation=Preparation(dpi=round(72 * min(4, sqrt(
                            16000000 / ((gap.right - gap.left) * (gap.bottom - gap.top))
                        )))),
                        confidence=min((i.confidence for i in lines if i.confidence is not None), default=None),
                        warning="ocr_uncertain" if not lines else None,
                    )
                )
            if gaps:
                gaps, _ = visual.gaps(box, covered, w, h)
                has_gaps |= bool(gaps)
                found.extend(
                    Block(
                        block_id="gap",
                        reading_order=0,
                        page_number=number,
                        bounding_box=gap,
                        raw_text=GAP_MARKER,
                        source_address=f"ocr:{number}:{gap.left}:{gap.top}",
                        quality_flags=("ocr_uncertain", "ocr_gap"),
                    )
                    for gap in gaps
                )
        if found and area.reason == "scanned_table":
            partial = [
                i
                for i in items
                if i.block_type not in {"image", "chart"}
                and not i.source_address.startswith("alternative:")
                and _covered(i.bounding_box, box) > 0.75
            ]
            table = found[0].table
            if not _preserves_values(table, partial):
                found = []
            else:
                items = [item for item in items if item not in partial]
        dpi = max(1, round(72 * min(4, sqrt(16000000 / ((box.right - box.left) * (box.bottom - box.top))))))
        uncertain = any("ocr_uncertain" in item.quality_flags for item in found)
        retries.append(
            Retry(
                engine="ocr",
                region=box,
                preparation=Preparation(dpi=dpi),
                confidence=min((item.confidence for item in found if item.confidence is not None), default=None),
                warning="ocr_uncertain" if uncertain else None if found else "ocr_failed",
            )
        )
        if found:
            recognized = True
            items.extend(found)
            recognized_boxes.extend(
                item.bounding_box for item in found
                if item.block_type not in {"image", "chart"} and "ocr_gap" not in item.quality_flags
            )
        if uncertain and "ocr_uncertain" not in notes:
            notes.append("ocr_uncertain")
        if not found and (not local_review or area.reason == "scanned_table"):
            unresolved.append(area)
    coverage = 1 if recognized and not unresolved else visual.coverage
    if has_gaps:
        # Подсказки оператора не участвуют в измерении покрытия автоматического OCR.
        native_boxes = [
            _bbox(rect, page) for rect in layer.boxes if not layer.broken and pymupdf.Rect(rect).intersects(page.rect)
        ]
        _, coverage = visual.gaps(full, native_boxes + recognized_boxes, w, h)
        if not coverage:
            unresolved.append(ProblemArea(region=full, reason="ocr_required"))
    if unresolved:
        notes.append("ocr_required")
    elif recognized:
        # Полностраничный скан служит подложкой распознанных блоков.
        items = [
            item
            for item in items
            if not (
                item.block_type == "image"
                and (item.source_address or "").startswith("page:")
                and _covered(full, item.bounding_box) >= 0.95
            )
        ]
    method = ("mixed" if has_text else "ocr") if recognized else ("native" if has_text else "none")
    unique = label_figures(_unique(items))
    unique.sort(key=lambda b: (b.bounding_box.top, b.bounding_box.left))
    return (
        Page(
            number=number,
            width=w,
            height=h,
            orientation=page.rotation,
            content_type=kind,
            method=method,
            coverage=coverage,
            retries=tuple(retries),
            problem_areas=tuple(unresolved),
        ),
        unique,
        notes,
    )
