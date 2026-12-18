"""Проверяет локальные веса на русских сканах через публичную точку входа."""

import argparse
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

from PIL import Image, ImageDraw, ImageFont
import pymupdf

from src.admin.document_processing import extract_file, read_artifact


def _scan(font: Path, grid: bool) -> Image.Image:
    image = Image.new("RGB", (1100, 500), "white")
    pen = ImageDraw.Draw(image)
    face = ImageFont.truetype(str(font), 44)
    if grid:
        for x in (60, 550, 1040):
            pen.line((x, 50, x, 450), "black", 4)
        for y in (50, 250, 450):
            pen.line((60, y, 1040, y), "black", 4)
        for i, word in enumerate(("Банк", "Кредит", "Сумма", "Договор")):
            pen.text((125 + 490 * (i % 2), 120 + 200 * (i // 2)), word, "black", font=face)
    else:
        pen.text((90, 100), "Банковский договор", "black", font=face)
        pen.text((90, 260), "Сумма платежа 12500 рублей", "black", font=face)
    return image


def check(directory: Path, font: Path) -> None:
    """Сверяет чтение, геометрию, статус и строки в сохранённом артефакте."""
    with TemporaryDirectory() as folder:
        png = Path(folder) / "scan.png"
        pdf = Path(folder) / "scan.pdf"
        grid_pdf = Path(folder) / "grid.pdf"
        _scan(font, False).save(png)
        with pymupdf.open() as document:
            for grid in (False, True):
                image = BytesIO()
                _scan(font, grid).save(image, format="PNG")
                page = document.new_page(width=275, height=125)
                page.insert_image(page.rect, stream=image.getvalue())
                document.save(grid_pdf if grid else pdf)
        for source in (png, pdf, grid_pdf):
            output = BytesIO()
            extract_file(source, output, model_dir=directory)
            output.seek(0)
            blocks = []
            with source.open("rb") as original:
                header, result, _ = read_artifact(output, original, blocks.append)
            print(source.name, result.stages, header.warnings)
            print([(b.page_number, b.raw_text, b.confidence, b.quality_flags) for b in blocks])
            assert header.models
            uncertain = any(r.uncertain for b in blocks for r in b.readings)
            if uncertain:
                assert source == grid_pdf and "ocr_required" in header.warnings
                assert {s.name for s in result.stages if s.status == "pending"} == {"ocr", "pdf_validation"}
                assert header.pages[1].problem_areas
            else:
                assert all(s.status == "completed" for s in result.stages)
            lines = [r for b in blocks if b.page_number == 1 for r in b.readings]
            assert [r.text for r in lines] == ["Банковский договор", "Сумма платежа 12500 рублей"]
            assert lines[0].bounding_box.bottom < lines[1].bounding_box.top
            for block in blocks:
                for reading in block.readings:
                    assert reading.confidence > 0
                    assert not reading.uncertain or "ocr_uncertain" in block.quality_flags
                    header.pages[block.page_number - 1].check_bounds(reading.bounding_box)
            if source == grid_pdf:
                (table,) = [b for b in blocks if b.page_number == 2 and b.table]
                assert [c.text for c in table.table.cells] == ["Банк", "Кредит", "Сумма", "Договор"]
                assert len(table.readings) == 4


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("font", type=Path)
    args = parser.parse_args()
    check(args.directory, args.font)
