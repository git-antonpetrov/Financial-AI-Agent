"""Интеграция CPU-конвейера с областями, кадрами и проверяемым потоком блоков."""

from io import BytesIO
from pathlib import Path

from PIL import Image
import pytest

from src.admin.document_processing import Block, extract_file, read_artifact
from src.admin.document_processing.contracts import BoundingBox
from src.admin.document_processing.extractors.visual import extract
from src.admin.document_processing.ocr.pipeline import LocalOCR


class _Engine:
    """Задаёт ответы моделей на пустом тестовом растре в координатах пикселей."""

    version = "test"

    def lines(self, image):
        """Возвращает подпись и источник иллюстрации."""
        return [((10, 10, 80, 25), "Схема работы", 0.99), ((10, 150, 80, 170), "Источник", 0.98)]

    def layout(self, image):
        """Помещает рисунок под подписью."""
        return [((10, 30, 190, 140), "image", 0.92), ((0, 0, 100, 26), "figure_title", 0.96)]


class _Grid(_Engine):
    """Описывает сетку из четырёх подписанных ячеек."""

    def lines(self, image):
        """Помещает одну строку в каждую ячейку."""
        return [
            ((5, 5, 40, 25), "Альфа", 0.99),
            ((105, 5, 170, 25), "Бета", 0.98),
            ((5, 105, 40, 125), "Гамма", 0.97),
            ((105, 105, 170, 125), "Дельта", 0.96),
        ]

    def table(self, image):
        """Возвращает границы ячеек в пикселях."""
        return [(0, 0, 100, 100), (100, 0, 200, 100), (0, 100, 100, 200), (100, 100, 200, 200)]


def _png() -> bytes:
    """Создаёт однородный растр без повода для фильтрации."""
    output = BytesIO()
    Image.new("RGB", (200, 200), "white").save(output, format="PNG")
    return output.getvalue()


def test_grid(tmp_path: Path):
    """Сохраняет координаты каждой строки сетки относительно исходной страницы."""
    ocr = LocalOCR(tmp_path)
    ocr.engine = _Grid()
    area = BoundingBox(left=40, top=50, right=140, bottom=150)
    (block,) = ocr.recognize(_png(), 2, area, table=True)
    assert block.page_number == 2 and block.bounding_box == area
    assert [cell.text for cell in block.table.cells] == ["Альфа", "Бета", "Гамма", "Дельта"]
    assert block.confidence == 0.96
    assert block.readings[-1].bounding_box == BoundingBox(left=92.5, top=102.5, right=125, bottom=112.5)
    assert block.readings[0].preparation.dpi == 144


def test_caption(tmp_path: Path):
    """Уточняет маркер по подписи, сохраняет исходный текст и координаты."""
    ocr = LocalOCR(tmp_path)
    ocr.engine = _Engine()
    blocks = ocr(_png(), 1, BoundingBox(left=0, top=0, right=200, bottom=200))
    assert [(b.block_type, b.raw_text) for b in blocks] == [
        ("caption", "Схема работы"),
        ("chart", "[Схема]"),
        ("text", "Источник"),
    ]
    assert blocks[1].bounding_box.top == 30


def test_false_chart(tmp_path: Path):
    """Не выдаёт маркеры поверх уверенно распознанных строк."""
    ocr = LocalOCR(tmp_path)
    ocr.engine = _Engine()
    ocr.engine.layout = lambda image: [((0, 0, 100, 30), "chart", 0.72), ((10, 150, 80, 170), "image", 0.95)]
    blocks = ocr(_png(), 1, BoundingBox(left=0, top=0, right=200, bottom=200))
    assert [block.raw_text for block in blocks] == ["Схема работы", "Источник"]


def _frame(png, number, box):
    """Имитирует сомнительное чтение второго кадра."""
    assert png.startswith(b"\x89PNG")
    return [
        Block(
            block_id="line",
            reading_order=0,
            page_number=number,
            bounding_box=box,
            raw_text="Текст",
            confidence=0.7 if number == 2 else 0.99,
            quality_flags=("ocr_uncertain",) if number == 2 else (),
        )
    ]


def test_frames(tmp_path: Path) -> None:
    """Отличает спорное чтение второго кадра от отсутствующего текста."""
    path = tmp_path / "pages.tiff"
    image = Image.new("RGB", (200, 200), "white")
    image.save(path, save_all=True, append_images=[image])
    out = BytesIO()
    doc = extract_file(path, out, ocr=_frame)
    assert "ocr_uncertain" in doc.warnings and "ocr_required" not in doc.warnings
    assert not doc.pages[0].problem_areas and doc.pages[1].problem_areas
    out.seek(0)
    blocks = []
    with path.open("rb") as original:
        _, result, _ = read_artifact(out, original, blocks.append)
    assert result.stages[-1].status == "completed"
    assert [(b.source_address, b.page_number) for b in blocks] == [("frame:0", 1), ("frame:1", 2)]
    assert blocks[1].confidence == 0.7


def test_raster(tmp_path: Path):
    """Передаёт готовые чтения в сериализованные блоки кадра."""
    path = tmp_path / "page.png"
    path.write_bytes(_png())
    ocr = LocalOCR(tmp_path)
    ocr.engine = _Engine()
    pages, blocks, warnings = extract(path, "png", ocr)
    assert not warnings and pages[0].method == "ocr"
    assert list(blocks)[0].readings[0].text == "Схема работы"


def test_exclusive_model_dir(tmp_path: Path):
    """Отклоняет неоднозначную конфигурацию движка до открытия документа."""
    with pytest.raises(ValueError, match="Одновременно"):
        extract_file(tmp_path / "unused", BytesIO(), ocr=_frame, model_dir=tmp_path)
