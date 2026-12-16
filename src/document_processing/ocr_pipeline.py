"""Собирает блоки OCR из локальных моделей и восстанавливает координаты оригинала."""

from pathlib import Path
import re
from typing import TYPE_CHECKING

from .contracts import Block
from .layout import BoundingBox
from .models import Component
from .ocr import Reading
from .preprocessing import Preparation
from .tables import Cell, Table

if TYPE_CHECKING:
    from .ocr_grid import Box
    from .ocr_lines import Line

_KINDS = {
    "paragraph_title": "heading",
    "doc_title": "heading",
    "footnote": "footnote",
    "header": "header",
    "footer": "footer",
    "figure_title": "caption",
    "table_title": "caption",
    "chart_title": "caption",
}
_MARKERS = {"image": "[Изображение]", "chart": "[График]", "diagram": "[Диаграмма]", "scheme": "[Схема]"}


def label_figures(items: list[Block]) -> list[Block]:
    """Уточняет тип рисунка по ближайшей явной подписи, сохраняя саму подпись и источник."""
    captions = []
    for item in items:
        match = re.match(r"^(график|диаграмма|схема)\b", item.raw_text.strip(), re.I)
        if match and item.bounding_box:
            captions.append((item.bounding_box, match[1].capitalize()))
    for i, item in enumerate(items):
        box = item.bounding_box
        if item.block_type not in {"image", "chart"} or not box:
            continue
        candidates = [
            (min(abs(c.top - box.bottom), abs(box.top - c.bottom)), label)
            for c, label in captions
            if c.left < box.right and box.left < c.right
        ]
        if candidates and min(candidates)[0] <= 36:
            items[i] = item.model_copy(update={"block_type": "chart", "raw_text": f"[{min(candidates)[1]}]"})
    return items


def _inside(inner: "Box", outer: "Box") -> bool:
    """Проверяет принадлежность центра строки области структуры."""
    a, b, c, d = inner
    x, y, r, s = outer
    return x <= (a + c) / 2 < r and y <= (b + d) / 2 < s


def _matches_line(box: "Box", lines: list["Line"]) -> bool:
    """Отличает ложный рисунок на узком фрагменте от текста на настоящем графике."""
    x, y, r, s = box
    for line in lines:
        a, b, c, d = line.box
        overlap = max(0, min(c, r) - max(a, x)) * max(0, min(d, s) - max(b, y))
        if overlap >= 0.45 * (r - x) * (s - y):
            return True
        if r - x >= 3 * (s - y) and s - y <= 2.5 * (d - b) and overlap >= 0.6 * (c - a) * (d - b):
            return True
    return False


class LocalOCR:
    """Открывает пакет на первом вызове в процессе парсера и переиспользует до конца документа."""

    def __init__(self, directory: Path):
        """Запоминает каталог весов без загрузки движка в родительский процесс."""
        self.directory = directory
        self.engine = None

    @property
    def models(self) -> tuple[Component, ...]:
        """Возвращает версию пакета, если хотя бы одна область потребовала OCR."""
        if self.engine is None:
            return ()
        return (Component(name="PaddleOCR", version=self.engine.version),)

    def __call__(self, png: bytes, number: int, region: BoundingBox) -> list[Block]:
        """Обрабатывает обычный растр без подсказки о наличии таблицы."""
        return self.recognize(png, number, region, table=False)

    def recognize(self, png: bytes, number: int, region: BoundingBox, *, table: bool) -> list[Block]:
        """Восстанавливает координаты строк после преобразования изображения и поворота."""
        import cv2
        import numpy as np
        from .ocr_lines import orient, read_lines, restore

        cv2.setNumThreads(1)
        if self.engine is None:
            from .paddle_cpu import PaddleCPU

            self.engine = PaddleCPU(self.directory)
        original = cv2.imdecode(np.frombuffer(png, dtype=np.uint8), cv2.IMREAD_COLOR)
        if original is None:
            raise ValueError("Нет растра для OCR")
        height, width = original.shape[:2]
        image, turns, raw = orient(self.engine, original)
        lines = read_lines(self.engine, image, raw=raw)
        layout = self.engine.layout(image)
        dpi = max(1, round(72 * width / (region.right - region.left)))
        rotation = (f"rotate_ccw_{turns * 90}",) if turns else ()

        def project(rect: "Box") -> BoundingBox:
            """Переводит координаты пикселей в пункты исходной страницы."""
            a, b, c, d = restore(rect, turns, width, height)
            sx = (region.right - region.left) / width
            sy = (region.bottom - region.top) / height
            return BoundingBox(
                left=max(region.left, region.left + a * sx),
                top=max(region.top, region.top + b * sy),
                right=min(region.right, region.left + c * sx),
                bottom=min(region.bottom, region.top + d * sy),
            )

        def reading(line: "Line") -> Reading:
            """Сохраняет сведения о преобразованиях и проверенных вариантах строки."""
            return Reading(
                text=line.text,
                bounding_box=project(line.box),
                confidence=line.confidence,
                preparation=Preparation(dpi=dpi, filters=rotation + line.filters),
                alternatives=line.alternatives,
                uncertain=line.uncertain,
            )

        blocks = []

        def add(kind, text, bounds, readings=(), structure=None, confidence=None):
            """Оценивает блок по наименее уверенно распознанной строке."""
            index = len(blocks)
            blocks.append(
                Block(
                    block_id=f"ocr-{index}",
                    reading_order=index,
                    block_type=kind,
                    raw_text=text,
                    page_number=number,
                    bounding_box=bounds,
                    confidence=min((r.confidence for r in readings), default=confidence),
                    quality_flags=("ocr_uncertain",) if any(r.uncertain for r in readings) else (),
                    table=structure,
                    readings=tuple(readings),
                )
            )

        if table:
            grids = [(0, 0, image.shape[1], image.shape[0])]
        else:
            grids = [box for box, label, score in layout if label == "table" and score >= 0.5]
        for box in grids:
            members = [line for line in lines if _inside(line.box, box)]
            structure, text, selected = _table(self.engine, image, box, members)
            readings = [reading(line) for line in selected]
            bounds = [project(box), *(r.bounding_box for r in readings)]
            enclosing = BoundingBox(
                left=min(b.left for b in bounds),
                top=min(b.top for b in bounds),
                right=max(b.right for b in bounds),
                bottom=max(b.bottom for b in bounds),
            )
            add("table", text, enclosing, readings, structure)
            lines = [line for line in lines if not _inside(line.box, box)]
        for box, label, score in layout:
            if label in _MARKERS and score >= 0.5 and not table and not _matches_line(box, lines):
                add("image" if label == "image" else "chart", _MARKERS[label], project(box), confidence=score)
        for line in lines:
            kind = next(
                (
                    _KINDS[label]
                    for box, label, score in layout
                    if label in _KINDS and score >= 0.5 and _inside(line.box, box)
                ),
                "text",
            )
            item = reading(line)
            add(kind, line.text, item.bounding_box, (item,))
        return label_figures(sorted(blocks, key=lambda b: (b.bounding_box.top, b.bounding_box.left)))


def _table(engine, image, box: "Box", lines: list["Line"]) -> tuple[Table, str, list["Line"]]:
    """Повторно читает спорные ячейки отдельно от соседних значений."""
    from dataclasses import replace
    from .ocr_grid import grid
    from .ocr_lines import read_lines

    x, y, r, s = box
    patch = image[y:s, x:r]
    xs, ys = grid(patch, engine.table(patch))
    cells = []
    chosen = []
    rows = []
    assigned = 0
    for row, (b, d) in enumerate(zip(ys, ys[1:])):
        values = []
        for column, (a, c) in enumerate(zip(xs, xs[1:])):
            located = [line for line in lines if _inside(line.box, (x + a, y + b, x + c, y + d))]
            assigned += len(located)
            if not located or any(line.uncertain for line in located):
                again = read_lines(engine, patch[b:d, a:c])
                if again:
                    previous = " ".join(line.text for line in located)
                    current = " ".join(line.text for line in again)
                    if not previous or previous == current:
                        located = [
                            replace(
                                line,
                                box=(x + a + u, y + b + v, x + a + w, y + b + h),
                                filters=("cell_crop",) + line.filters,
                            )
                            for line in again
                            for u, v, w, h in [line.box]
                        ]
                    else:
                        located = [
                            replace(line, alternatives=(*line.alternatives, current), uncertain=True)
                            for line in located
                        ]
            value = " ".join(line.text for line in located)
            chosen.extend(located)
            values.append(value)
            cells.append(Cell(row=row, column=column, text=value))
        rows.append("\t".join(values))
    if not chosen or assigned != len(lines):
        raise ValueError("Ячейки не покрывают текст таблицы")
    return Table(rows=len(ys) - 1, columns=len(xs) - 1, cells=tuple(cells)), "\n".join(rows), chosen
