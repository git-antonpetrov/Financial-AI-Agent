"""Проверяет длинный PDF с единственной сканированной таблицей через публичный API."""

from io import BytesIO
from pathlib import Path

from PIL import Image, ImageDraw
import pymupdf
import pytest

from src.admin.document_processing import Block, extract_file, read_artifact
from src.admin.document_processing.layout import BoundingBox
from src.admin.document_processing.tables import Cell, Table

_SCAN = 67
_COUNT = 121


def _scan() -> bytes:
    image = Image.new("L", (900, 660), "white")
    pen = ImageDraw.Draw(image)
    for x in (90, 450, 810):
        pen.line((x, 90, x, 570), 0, 4)
    for y in (90, 330, 570):
        pen.line((90, y, 810, y), 0, 4)
    for x, y, value in [(140, 140, "100"), (510, 140, "200"), (140, 400, "300"), (510, 400, "400")]:
        pen.text((x, y), value, fill=0, font_size=44)
    out = BytesIO()
    image.save(out, "PNG")
    return out.getvalue()


def _table_response(png: bytes, number: int, region: BoundingBox) -> list[Block]:
    """Детерминированный ответ тестового OCR только для исходной сетки 2×2."""
    assert number == _SCAN
    with Image.open(BytesIO(png)) as image:
        assert image.format == "PNG" and image.width > 500 and image.height > 350
        assert image.convert("L").getextrema() == (0, 255)
    cells = tuple(Cell(row=i // 2, column=i % 2, text=str(100 * (i + 1))) for i in range(4))
    return [
        Block(
            block_id="grid",
            reading_order=0,
            page_number=number,
            bounding_box=region,
            block_type="table",
            table=Table(rows=2, columns=2, cells=cells),
            raw_text="100\t200\n300\t400",
        )
    ]


@pytest.mark.parametrize("recognize", [False, True])
def test_one_scanned_table(tmp_path: Path, recognize: bool) -> None:
    """Требует учёта каждой страницы и блокировки результата до получения таблицы."""
    path = tmp_path / "long.pdf"
    with pymupdf.open() as pdf:
        for number in range(1, _COUNT + 1):
            page = pdf.new_page(width=300, height=220)
            if number == _SCAN:
                page.insert_image(page.rect, stream=_scan())
            elif number != 90:
                page.insert_text((25, 54), f"Article {number}. Payment deadline.")
        pdf.save(path)
    out = BytesIO()
    header = extract_file(path, out, ocr=_table_response if recognize else None)
    out.seek(0)
    blocks = []
    with path.open("rb") as original:
        restored, result, _ = read_artifact(out, original, blocks.append)
    assert header == restored
    assert [p.number for p in header.pages] == list(range(1, _COUNT + 1))
    assert [p.number for p in header.pages if p.content_type == "blank"] == [90]
    assert [p.number for p in header.pages if p.content_type == "scanned"] == [_SCAN]
    assert sum(p.content_type == "digital" for p in header.pages) == _COUNT - 2
    assert all(b.bounding_box for b in blocks)
    statuses = {stage.name: stage.status for stage in result.stages}
    scan = header.pages[_SCAN - 1]
    if recognize:
        assert statuses["pdf_validation"] == statuses["ocr"] == "completed"
        assert scan.method == "ocr" and not scan.problem_areas
        assert [b.page_number for b in blocks if b.table] == [_SCAN]
        assert [b.block_type for b in blocks if b.page_number == _SCAN] == ["table"]
    else:
        assert [b.block_type for b in blocks if b.page_number == _SCAN] == ["image"]
        assert statuses["pdf_validation"] == statuses["ocr"] == "pending"
        assert [area.reason for area in scan.problem_areas] == ["scanned_table"]
        assert "ocr_required" in header.warnings
