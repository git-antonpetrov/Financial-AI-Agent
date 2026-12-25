"""Проверяет сверку страниц, обработку недоступных областей и повтор OCR."""

from io import BytesIO
from pathlib import Path

import pymupdf
import pytest

from src.admin.document_processing import Block, extract_file, read_artifact
from src.admin.document_processing.contracts import BoundingBox
from src.admin.document_processing.extractors import visual as visual_formats
from src.admin.document_processing.extractors.pdf.inventory import pdf_inventory
from src.admin.document_processing.pipeline.runner import _worker


def _recognize(png: bytes, number: int, region: BoundingBox) -> list[Block]:
    """Имитирует повтор одной строки локальным движком."""
    assert png.startswith(b"\x89PNG")
    item = Block(block_id="repeat", reading_order=0, page_number=number, bounding_box=region, raw_text="OCR")
    return [item, item]


def _uncertain(png: bytes, number: int, region: BoundingBox) -> list[Block]:
    """Имитирует полное покрытие области с сомнительным чтением."""
    return [_recognize(png, number, region)[0].model_copy(update={"quality_flags": ("ocr_uncertain",)})]


def _empty(*args):
    return []


def _fixture(path: Path) -> None:
    with pymupdf.open() as pdf:
        page = pdf.new_page()
        page.insert_text((50, 50), "Native")
        page.set_rotation(90)
        page = pdf.new_page()
        page.insert_text((55, 55), "Hidden", render_mode=3)
        pdf.new_page()
        pdf.save(path)


@pytest.mark.parametrize("engine", [_empty, _recognize, _uncertain])
def test_retry(tmp_path: Path, engine) -> None:
    """Различает успешный и пустой ответ обработчика, сохраняя пустую страницу."""
    path = tmp_path / "hidden.pdf"
    _fixture(path)
    out = BytesIO()
    doc = extract_file(path, out, ocr=engine)
    out.seek(0)
    blocks = []
    with path.open("rb") as original:
        _, result, _ = read_artifact(out, original, blocks.append)
    assert [p.content_type for p in doc.pages] == ["digital", "broken_text_layer", "blank"]
    assert doc.pages[0].orientation == 90
    assert doc.pages[1].retries
    assert bool(doc.pages[1].problem_areas) == (engine is _empty)
    assert [b.raw_text for b in blocks] == (["Native"] if engine is _empty else ["Native", "OCR"])
    assert result.stages[-1].status == ("pending" if engine is _empty else "completed")
    if engine is _uncertain:
        assert "ocr_uncertain" in doc.warnings and "ocr_required" not in doc.warnings
        assert doc.pages[1].coverage == 1 and doc.pages[1].retries[0].warning == "ocr_uncertain"
        assert "ocr_uncertain" in blocks[-1].quality_flags


@pytest.mark.parametrize("recover", [True, False])
def test_local_review_preserves_partial_page(tmp_path: Path, monkeypatch, recover: bool) -> None:
    """Проверяет повторное чтение штрихов и сохранение координат оставшейся области."""
    from src.admin.document_processing.ocr.pipeline import LocalOCR

    path = tmp_path / "scan.pdf"
    with pymupdf.open() as source:
        page = source.new_page(width=200, height=100)
        page.insert_text((20, 50), "First line    Other words")
        raster = page.get_pixmap().tobytes("png")
    with pymupdf.open() as scan:
        page = scan.new_page(width=200, height=100)
        page.insert_image(page.rect, stream=raster)
        scan.save(path)
    engine = LocalOCR(tmp_path, local_pdf_review=True)
    calls = []

    def recognize(png, number, region, *, table):
        """Имитирует пропуск правой части строки при полном проходе."""
        calls.append(region)
        if len(calls) == 1:
            left = region.model_copy(update={"right": 65})
            return _recognize(png, number, left)
        return _recognize(png, number, region) if recover else []

    monkeypatch.setattr(engine, "recognize", recognize)
    pages, blocks, notes = visual_formats.extract(path, "pdf", engine)
    items = list(blocks)
    assert len(calls) >= 2 and calls[1].left > calls[0].left
    assert items[0].raw_text == "OCR"
    assert "ocr_required" not in notes and "pdf_incomplete" not in notes
    if recover:
        assert pages[0].coverage == 1 and "ocr_uncertain" not in notes
        assert len(items) == len(calls)
    else:
        assert 0 < pages[0].coverage < 1 and "ocr_uncertain" in notes
        assert "ocr_gap" in items[1].quality_flags
        assert items[1].bounding_box.model_dump() == pytest.approx(calls[1].model_dump())


def _digital(path: Path) -> None:
    """Создаёт одностраничный цифровой PDF с читаемым текстом."""
    with pymupdf.open() as pdf:
        pdf.new_page().insert_text((50, 50), "Native")
        pdf.save(path)


def _syntax_warnings(monkeypatch) -> None:
    """Подменяет предупреждения pikepdf, которые Acrobat обычно открывает."""
    import pikepdf

    original = pikepdf.open

    def open_with_warnings(*args, **kwargs):
        """Возвращает открытый документ с ложными предупреждениями синтаксиса."""
        document = original(*args, **kwargs)
        document.check_pdf_syntax = lambda: [
            "WARNING: linearized file contains an uncompressed object after a compressed one"
        ]
        document.get_warnings = lambda: ["WARNING: first shared object offset mismatch"]
        return document

    monkeypatch.setattr(pikepdf, "open", open_with_warnings)


def test_truncated(tmp_path: Path) -> None:
    """Даже после автоматического восстановления не выдаёт обрыв за полный оригинал."""
    path = tmp_path / "truncated.pdf"
    _fixture(path)
    path.write_bytes(path.read_bytes().split(b"%%EOF")[0])
    doc = extract_file(path, BytesIO())
    assert "pdf_incomplete" in doc.warnings


def test_truncated_original_stays_incomplete_after_qpdf_recovery(tmp_path: Path, monkeypatch) -> None:
    """Оставляет обрыв оригинала без %%EOF даже если qpdf собрал читаемую копию."""
    from hashlib import sha256

    path = tmp_path / "truncated.pdf"
    _digital(path)
    path.write_bytes(path.read_bytes().split(b"%%EOF")[0])
    native = visual_formats._pdf

    def fail_original(source: Path, spool, ocr=None):
        """Роняет основной разбор оригинала и пропускает чтение восстановленной копии."""
        if source.name != "repaired.pdf":
            raise ValueError("Ошибка парсера")
        return native(source, spool, ocr) if ocr else native(source, spool)

    monkeypatch.setattr(visual_formats, "_pdf", fail_original)
    pages, blocks, notes = visual_formats.extract(path, "pdf")
    assert [page.content_type for page in pages] == ["digital"]
    assert [block.raw_text for block in blocks] == ["Native"]
    assert "qpdf_repaired" in notes
    assert "pdf_incomplete" in notes
    assert "pdf_truncated" in notes
    dest = tmp_path / "result.jsonl"
    digest = sha256(path.read_bytes()).hexdigest()
    monkeypatch.setattr("src.admin.document_processing.pipeline.runner.offline", lambda: None)
    _worker(path, dest, path.name, digest, "truncated-doc", None)
    with path.open("rb") as original, dest.open("rb") as artifact:
        header, result, _ = read_artifact(artifact, original, lambda _: None)
    statuses = {stage.name: stage.status for stage in result.stages}
    assert "pdf_incomplete" in header.warnings
    assert statuses["pdf_validation"] == "failed"


def test_syntax_warnings_do_not_fail_readable_pdf(tmp_path: Path, monkeypatch) -> None:
    """Пропускает читаемый PDF, если pikepdf сообщает только предупреждения синтаксиса."""
    from hashlib import sha256

    path = tmp_path / "syntax.pdf"
    _digital(path)
    _syntax_warnings(monkeypatch)
    assert len(pdf_inventory(path)) == 1
    pages, blocks, notes = visual_formats.extract(path, "pdf")
    assert [page.content_type for page in pages] == ["digital"]
    assert [block.raw_text for block in blocks] == ["Native"]
    assert "pdf_incomplete" not in notes
    assert "pdf_page_count_unverified" not in notes
    dest = tmp_path / "result.jsonl"
    digest = sha256(path.read_bytes()).hexdigest()
    monkeypatch.setattr("src.admin.document_processing.pipeline.runner.offline", lambda: None)
    _worker(path, dest, path.name, digest, "syntax-doc", None)
    with path.open("rb") as original, dest.open("rb") as artifact:
        header, result, _ = read_artifact(artifact, original, lambda _: None)
    statuses = {stage.name: stage.status for stage in result.stages}
    assert "pdf_incomplete" not in header.warnings
    assert statuses["pdf_validation"] == "completed"


def test_nonblank_page_without_text(tmp_path: Path, monkeypatch) -> None:
    """Отклоняет непустую страницу, с которой после извлечения не получен текст."""
    path = tmp_path / "hollow.pdf"
    _digital(path)
    analyze = visual_formats.analyze_page

    def hollow(page, *args):
        """Оставляет страницу непустой и убирает извлечённый текст."""
        report, items, warnings = analyze(page, *args)
        empty = report.model_copy(
            update={"content_type": "digital", "method": "native", "coverage": 0, "problem_areas": ()}
        )
        return empty, [], warnings

    monkeypatch.setattr(visual_formats, "analyze_page", hollow)
    pages, blocks, warnings = visual_formats.extract(path, "pdf")
    assert pages[0].content_type == "digital"
    assert list(blocks) == []
    assert "pdf_incomplete" in warnings
    assert "pdf_missing_content:1" in warnings


def test_damaged_page(tmp_path: Path, monkeypatch) -> None:
    """Проверяет продолжение анализа после отказа на средней странице."""
    path = tmp_path / "damaged.pdf"
    _fixture(path)
    analyze = visual_formats.analyze_page

    def fail(page, *args):
        if page.number == 1:
            raise ValueError("Повреждение")
        return analyze(page, *args)

    monkeypatch.setattr(visual_formats, "analyze_page", fail)
    pages, blocks, warnings = visual_formats.extract(path, "pdf")
    assert [p.content_type for p in pages] == ["digital", "unreadable", "blank"]
    assert "pdf_incomplete" in warnings
    assert [b.raw_text for b in blocks] == ["Native"]


@pytest.mark.parametrize("answer", ["text", "empty", "partial", "changed", "complete"])
def test_partial_grid(tmp_path: Path, monkeypatch, answer: str) -> None:
    """Требует структуру вместо надписи при неполном цифровом слое таблицы."""
    from src.admin.document_processing.contracts import Cell, Table
    from src.admin.document_processing.extractors.pdf import vision as pdf_vision
    from tests.document_processing.test_visual_formats import _sample

    path = tmp_path / "grid.pdf"
    _sample(path)
    grid = (30, 130, 230, 210)
    original = pdf_vision.analyze

    def missing(gray, width, height, boxes, images):
        if images:
            return pdf_vision.Visual(False, 0.8, [grid], [grid])
        return original(gray, width, height, boxes, images)

    monkeypatch.setattr(pdf_vision, "analyze", missing)

    def recognize(png, number, region):
        text = _recognize(png, number, region)[0]
        if answer == "text":
            return [text]
        values = {
            "empty": [""] * 4,
            "partial": ["A B C"],
            "changed": ["A", "C", "", "D"],
            "complete": ["A", "C", "", "B"],
        }[answer]
        cells = tuple(Cell(row=i // 2, column=i % 2, text=v) for i, v in enumerate(values))
        table = Table(rows=2, columns=2, cells=cells)
        return [text, text.model_copy(update={"block_type": "table", "table": table, "raw_text": "A C B"})]

    pages, blocks, notes = visual_formats.extract(path, "pdf", recognize)
    items = list(blocks)
    assert len([b for b in items if b.table]) == 1
    if answer == "complete":
        assert not pages[0].problem_areas and "ocr_required" not in notes
        assert next(i for i in items if i.table).raw_text == "A C B"
        assert all(b.raw_text != "OCR" for b in items)
    else:
        assert pages[0].problem_areas[0].reason == "scanned_table"
        assert "ocr_required" in notes


@pytest.mark.parametrize("mode", ["broken", "alternative", "partial"])
def test_grid_and_prose(tmp_path: Path, monkeypatch, mode: str) -> None:
    """Требует отдельное покрытие строк вокруг сетки при повреждении слоя."""
    from src.admin.document_processing.contracts import Cell, Table
    from src.admin.document_processing.extractors.pdf import layer as pdf_layer
    from tests.document_processing.test_visual_formats import _sample

    path = tmp_path / "prose.pdf"
    _sample(path)
    inspect = pdf_layer.inspect_layer

    def damaged(page, alternative):
        layer = inspect(page, alternative)
        if page.number:
            return layer
        if mode == "alternative":
            return pdf_layer.Layer(layer.boxes, (), False, "Recovered paragraph")
        return pdf_layer.Layer(layer.boxes, (), True, None)

    def recognize(png, number, region):
        item = _recognize(png, number, region)[0]
        if region.top < 140 and region.bottom > 200:
            cells = (Cell(row=0, column=0, column_span=2, text="A"), Cell(row=1, column=0, column_span=2, text="B"))
            table = Table(rows=2, columns=2, cells=cells)
            return [item.model_copy(update={"block_type": "table", "table": table, "raw_text": "A B"})]
        if mode == "partial":
            narrow = region.model_copy(update={"right": region.left + 1})
            return [item.model_copy(update={"bounding_box": narrow})]
        return [item]

    monkeypatch.setattr(pdf_layer, "inspect_layer", damaged)
    pages, blocks, _ = visual_formats.extract(path, "pdf", recognize)
    items = [item for item in blocks if item.page_number == 1]
    assert len([item for item in items if item.table]) == 1
    assert bool(pages[0].problem_areas) == (mode == "partial")
    if mode == "broken":
        lines = [item.bounding_box for item in items if item.raw_text == "OCR"]
        assert any(box.top < 100 for box in lines) and any(box.top > 210 for box in lines)
    elif mode == "alternative":
        assert any(item.raw_text == "Recovered paragraph" for item in items)


def test_render_failure_in_reserve(tmp_path: Path, monkeypatch) -> None:
    """Проверяет рендер PDFium после отказа основного движка и восстановления."""
    import pypdfium2

    path = tmp_path / "reserve.pdf"
    with pymupdf.open() as doc:
        for i in range(3):
            doc.new_page().insert_text((30, 40), f"Page {i + 1}")
        doc.save(path)

    def fail(*args):
        raise ValueError("Недоступно")

    monkeypatch.setattr(visual_formats, "_pdf", fail)
    original = pypdfium2.PdfPage.render
    calls = []

    def render(self, **kwargs):
        calls.append(True)
        if len(calls) == 2:
            raise ValueError("Отказ рендера")
        return original(self, **kwargs)

    monkeypatch.setattr(pypdfium2.PdfPage, "render", render)
    pages, blocks, notes = visual_formats.extract(path, "pdf")
    assert len(calls) == 3 and "pdf_incomplete" in notes
    assert [p.content_type for p in pages] == ["digital", "unreadable", "digital"]
    assert [b.page_number for b in blocks] == [1, 3]
