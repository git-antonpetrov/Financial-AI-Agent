"""Проверяет цифровое извлечение PDF, восстановление копии и адресацию кадров."""

from io import BytesIO
from pathlib import Path

from PIL import Image
import pytest

from src.admin.document_processing import extract_file, read_artifact
from src.admin.document_processing.extractors import visual


def _read(path: Path):
    """Пропускает документ через отдельный процесс и проверку артефакта."""
    output = BytesIO()
    header = extract_file(path, output)
    output.seek(0)
    blocks = []
    with path.open("rb") as source:
        restored, result, _ = read_artifact(output, source, blocks.append)
    assert header == restored
    return header, blocks, result


@pytest.mark.parametrize("fmt", ["png", "jpeg", "bmp", "webp", "tiff"])
def test_raster_frames(tmp_path: Path, fmt: str) -> None:
    """Проверяет размер и номер каждого кадра, не выдавая маркер за распознанный текст."""
    path = tmp_path / f"скан.{fmt}"
    first = Image.new("RGB", (128, 64), "white")
    if fmt == "tiff":
        first.save(path, save_all=True, append_images=[Image.new("RGB", (90, 120), "blue")])
    else:
        first.save(path)
    header, blocks, result = _read(path)
    assert header.actual_format == fmt
    assert len(header.pages) == (2 if fmt == "tiff" else 1)
    assert header.pages[0].width == pytest.approx(2 * header.pages[0].height)
    assert [block.source_address for block in blocks] == [f"frame:{i}" for i in range(len(header.pages))]
    assert all(page.method == "none" and page.coverage == 0 for page in header.pages)
    assert result.stages[-1].name == "ocr" and result.stages[-1].status == "pending"


def _sample(path: Path) -> None:
    """Создаёт цифровой оригинал с сеткой, ссылкой и встроенным растром."""
    import pymupdf

    with pymupdf.open() as pdf:
        page = pdf.new_page()
        page.insert_text((30, 42), "Heading", fontsize=20)
        page.insert_text((30, 75), "Digital paragraph with a reference.", fontsize=11)
        page.insert_text((30, 95), "1. Item", fontsize=11)
        page.insert_text((30, 115), "* note", fontsize=7)
        page.insert_link(
            {"kind": pymupdf.LINK_URI, "from": pymupdf.Rect(30, 65, 90, 76), "uri": "https://example.invalid/offline"}
        )
        for x in (30, 130, 230):
            page.draw_line((x, 130), (x, 210))
        for y in (130, 170, 210):
            page.draw_line((30, y), (230, y))
        page.insert_text((40, 150), "A")
        page.insert_text((140, 190), "B")
        data = BytesIO()
        Image.new("RGB", (16, 16), "blue").save(data, format="PNG")
        page.insert_image(pymupdf.Rect(30, 230, 70, 270), stream=data.getvalue())
        page.insert_text((30, 290), "Figure 1")
        pdf.new_page().insert_text((30, 42), "Next")
        pdf.save(path)


def test_pdf_structure(tmp_path: Path) -> None:
    """Сохраняет структуру и адрес ссылки без запроса к внешнему ресурсу."""
    path = tmp_path / "document.pdf"
    _sample(path)
    header, blocks, _ = _read(path)
    assert [page.content_type for page in header.pages] == ["mixed", "digital"]
    kinds = {block.block_type for block in blocks}
    assert {"heading", "list_item", "footnote", "table", "image", "caption"} <= kinds
    assert "https://example.invalid/offline" in {block.raw_text for block in blocks}
    assert blocks[-1].raw_text == "Next"
    table = next(block.table for block in blocks if block.table)
    assert (table.rows, table.columns) == (2, 2)
    assert [cell.text for cell in table.cells] == ["A", "", "", "B"]
    assert not any(block.raw_text == "A" for block in blocks)


@pytest.mark.parametrize("engine", ["pdfium", "pypdf"])
def test_pdf_alternatives(tmp_path: Path, engine: str) -> None:
    """Оба резервных движка читают исходный файл без промежуточного рендера."""
    path = tmp_path / "document.pdf"
    _sample(path)
    stream = BytesIO()
    pages, notes = visual._alternative(path, stream, engine)
    assert len(pages) == 2 and notes == [f"pdf_text_only:{engine}"]
    assert "Heading" in stream.getvalue().decode()


def test_recovery_preserves_original(tmp_path: Path, monkeypatch) -> None:
    """Проверяет запуск qpdf при ошибке первичного чтения и неизменность оригинала."""
    path = tmp_path / "document.pdf"
    _sample(path)
    initial = path.read_bytes()
    native = visual._pdf

    def fail_once(source: Path, spool):
        if source == path:
            spool.write(b"partial")
            raise ValueError("Ошибка парсера")
        return native(source, spool)

    monkeypatch.setattr(visual, "_pdf", fail_once)
    pages, blocks, notes = visual.extract(path, "pdf")
    assert len(pages) == 2 and list(blocks)[-1].raw_text == "Next"
    assert "qpdf_repaired" in notes and "pdf_incomplete" not in notes
    assert path.read_bytes() == initial


def test_encrypted_pdf(tmp_path: Path) -> None:
    """Запрещает обход пароля и вывод частичного артефакта."""
    import pymupdf

    path = tmp_path / "private.pdf"
    with pymupdf.open() as pdf:
        pdf.new_page()
        pdf.save(path, encryption=pymupdf.PDF_ENCRYPT_AES_256, user_pw="sample", owner_pw="owner")
    out = BytesIO()
    with pytest.raises(ValueError):
        extract_file(path, out)
    assert not out.getvalue()
