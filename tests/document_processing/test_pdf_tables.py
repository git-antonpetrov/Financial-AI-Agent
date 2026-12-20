"""Проверяет геометрию таблиц при чтении исходных PDF."""

from pathlib import Path

import pymupdf

from src.admin.document_processing.extractors.visual import extract


def test_merged_headers(tmp_path: Path) -> None:
    """Двухуровневая шапка со span оставляет пустую ячейку в теле таблицы."""
    path = tmp_path / "head.pdf"
    with pymupdf.open() as doc:
        page = doc.new_page()
        for x in (30, 150, 270, 390):
            page.draw_line((x, 70 if x == 270 else 30), (x, 190))
        for y in (30, 70, 110, 150, 190):
            page.draw_line((150 if y == 70 else 30, y), (390, y))
        for x, y, value in [
            (40, 55, "Bank"),
            (160, 55, "Rates"),
            (160, 95, "Cash"),
            (280, 95, "Card"),
            (40, 135, "Alpha"),
            (160, 135, "10"),
            (40, 175, "Beta"),
            (160, 175, "12"),
            (280, 175, "14"),
        ]:
            page.insert_text((x, y), value)
        doc.save(path)
    _, blocks, _ = extract(path, "pdf")
    (table,) = [block.table for block in blocks if block.table]
    assert (table.rows, table.columns) == (4, 3)
    cells = {(c.row, c.column): c for c in table.cells}
    assert cells[0, 0].row_span == 2 and cells[0, 1].column_span == 2
    assert cells[1, 2].header and not cells[2, 0].header
    assert cells[2, 2].text == "" and cells[3, 2].text == "14"
    assert sum(c.row_span * c.column_span for c in table.cells) == 12


def test_without_rules(tmp_path: Path) -> None:
    """Распознаёт только выровненные значения и сохраняет соседние колонки прозы."""
    path = tmp_path / "values.pdf"
    with pymupdf.open() as doc:
        page = doc.new_page()
        for row, items in enumerate([("Bank", "Rate", "Term"), ("Alpha", "10%", "30"), ("Beta", "", "40")]):
            for col, text in enumerate(items):
                if text:
                    page.insert_text((30 + col * 120, 40 + row * 25), text)
        for i in range(3):
            page.insert_text((30, 210 + i * 20), "Left column")
            page.insert_text((270, 210 + i * 20), "Right column")
        doc.save(path)
    _, blocks, _ = extract(path, "pdf")
    items = list(blocks)
    (table,) = [block.table for block in items if block.table]
    assert [cell.text for cell in table.cells] == ["Bank", "Rate", "Term", "Alpha", "10%", "30", "Beta", "", "40"]
    assert sum(block.raw_text == "Left column" for block in items) == 3
