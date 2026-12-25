"""Проверяет прямое чтение офисных форматов на синтетических документах."""

from io import BytesIO
from pathlib import Path
import struct
from zipfile import ZIP_DEFLATED, BadZipFile, ZipFile

from defusedxml.common import DTDForbidden
from docx import Document
from docx.opc.constants import RELATIONSHIP_TYPE
from openpyxl import Workbook
from PIL import Image
from pptx import Presentation
import pytest

from src.admin.document_processing import extract_file, read_artifact
from src.admin.document_processing.extractors.office import FormatLimit, extract


def _image() -> BytesIO:
    image = BytesIO()
    Image.new("RGB", (10, 10)).save(image, "PNG")
    image.seek(0)
    return image


def test_word(tmp_path: Path) -> None:
    """Читает текст, иллюстрацию, ссылку и таблицу в одном документе."""
    file = tmp_path / "test.docx"
    doc = Document()
    doc.add_heading("Приказ", level=1)
    doc.add_paragraph("Пункт", style="List Number")
    doc.add_table(rows=1, cols=1).cell(0, 0).text = "Значение"
    doc.add_picture(_image())
    doc.add_paragraph("Рисунок", style="Caption")
    link = "https://example.invalid/reference"
    doc.part.relate_to(link, RELATIONSHIP_TYPE.HYPERLINK, is_external=True)
    doc.save(file)
    blocks = list(extract(file, "docx"))
    assert [block.reading_order for block in blocks] == list(range(len(blocks)))
    assert all(block.source_address and block.page_number is None for block in blocks)
    assert {block.block_type for block in blocks} >= {"heading", "list_item", "table", "caption", "image"}
    assert link in {block.raw_text for block in blocks}
    assert next(block.table for block in blocks if block.table).cells[0].text == "Значение"

    result = BytesIO()
    header = extract_file(file, result)
    assert header.actual_format == "docx"
    result.seek(0)
    restored = []
    with file.open("rb") as original:
        read_artifact(result, original, restored.append)
    assert restored == blocks


def test_workbook(tmp_path: Path) -> None:
    """Проверяет разбиение листа и чтение формул без пересчёта."""
    file = tmp_path / "test.xlsx"
    book = Workbook()
    sheet = book.active
    sheet.title = "Отчёт"
    sheet.append(["Сумма", "=1+2"])
    sheet["A1"].hyperlink = "https://example.invalid/amount"
    for i in range(128):
        sheet.append([i])
    book.save(file)
    blocks = list(extract(file, "xlsx"))
    assert blocks[0].raw_text == "Отчёт"
    tables = [block.table for block in blocks if block.table]
    assert [table.rows for table in tables] == [128, 1]
    assert tables[0].cells[1].text == "=1+2"
    assert tables[1].cells[0].text == "127"
    assert any(block.raw_text == "https://example.invalid/amount" for block in blocks)


def test_slides(tmp_path: Path) -> None:
    """Сохраняет название слайда, таблицу и заметки докладчика."""
    file = tmp_path / "test.pptx"
    deck = Presentation()
    slide = deck.slides.add_slide(deck.slide_layouts[5])
    slide.shapes.title.text = "Слайд"
    slide.shapes.add_table(1, 1, 0, 0, 500000, 500000).table.cell(0, 0).text = "Строка"
    slide.notes_slide.notes_text_frame.text = "Заметка"
    deck.save(file)
    blocks = list(extract(file, "pptx"))
    assert [(b.block_type, b.raw_text) for b in blocks] == [
        ("heading", "Слайд"),
        ("table", "Строка"),
        ("footnote", "Заметка"),
    ]


def _odt(path: Path, body: str) -> Path:
    with ZipFile(path, "w") as archive:
        archive.writestr("mimetype", "application/vnd.oasis.opendocument.text")
        archive.writestr("content.xml", body)
    return path


def test_odt(tmp_path: Path) -> None:
    """Сохраняет списки, сноски, подписи, изображения и таблицы ODT."""
    file = _odt(
        tmp_path / "test.odt",
        """<text xmlns="urn:test">
    <h>Глава</h><list-item><p>Пункт</p></list-item><note-body><p>Сноска</p></note-body>
    <image href="Pictures/icon.png"/><desc>Подпись</desc>
    <table><table-row><table-cell><p>Ячейка</p></table-cell></table-row></table>
    </text>""",
    )
    assert [b.block_type for b in extract(file, "odt")] == [
        "heading",
        "list_item",
        "footnote",
        "image",
        "caption",
        "table",
    ]


def test_odt_separators(tmp_path: Path) -> None:
    """Проверяет явные разделители в абзаце и ячейке, включая хвост вложенного элемента."""
    paragraph = (
        '<text:p>статья<text:s/>7<text:tab/>пункт<text:s text:c="2"/>'
        '<text:span>1<text:line-break/>строка</text:span>.</text:p>'
    )
    file = _odt(
        tmp_path / "spaces.odt",
        f'<doc xmlns:text="urn:oasis:names:tc:opendocument:xmlns:text:1.0">{paragraph}'
        f"<table><table-row><table-cell>{paragraph}</table-cell></table-row></table></doc>",
    )
    text, table = extract(file, "odt")
    assert text.raw_text == table.table.cells[0].text == "статья 7\tпункт  1\nстрока."
    file = _odt(file, '<p><s c="999999999"/></p>')
    with pytest.raises(FormatLimit):
        list(extract(file, "odt"))


def test_guard(tmp_path: Path) -> None:
    """Ограничивает повторы и запрещает внешние сущности до открытия библиотекой."""
    file = _odt(tmp_path / "test.odt", '<!DOCTYPE a SYSTEM "https://example.invalid/dtd"><a/>')
    with pytest.raises(DTDForbidden):
        list(extract(file, "odt"))
    file = _odt(file, '<table><table-row number-rows-repeated="99999999"/></table>')
    with pytest.raises(FormatLimit):
        list(extract(file, "odt"))


def test_rtf(tmp_path: Path) -> None:
    """Восстанавливает буквальный Windows-1251 и управляющие символы."""
    file = tmp_path / "test.rtf"
    file.write_bytes(r"{\rtf1\ansi\ansicpg1251 Первый\par Второй\par}".encode("cp1251"))
    assert [b.raw_text for b in extract(file, "rtf")] == ["Первый", "Второй"]


def _spoof_zip_uncompressed_size(path: Path, entry_name: str, fake_size: int) -> None:
    """Подменяет заявленный размер распакованной записи в заголовках ZIP."""
    raw = bytearray(path.read_bytes())
    target = entry_name.encode("utf-8")

    # Local file header: signature PK\x03\x04, uncompressed size at offset +22 (4 bytes LE), name length at +26.
    pos = 0
    while True:
        idx = raw.find(b"PK\x03\x04", pos)
        if idx == -1:
            break
        name_len = struct.unpack_from("<H", raw, idx + 26)[0]
        if raw[idx + 30 : idx + 30 + name_len] == target:
            struct.pack_into("<I", raw, idx + 22, fake_size)
        pos = idx + 4

    # Central directory header: signature PK\x01\x02, uncompressed size at offset +24 (4 bytes LE), name length at +28.
    pos = 0
    while True:
        idx = raw.find(b"PK\x01\x02", pos)
        if idx == -1:
            break
        name_len = struct.unpack_from("<H", raw, idx + 28)[0]
        if raw[idx + 46 : idx + 46 + name_len] == target:
            struct.pack_into("<I", raw, idx + 24, fake_size)
        pos = idx + 4

    path.write_bytes(bytes(raw))


def test_zip_bounded_stream_rejects_spoofed_file_size_and_archive_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Отклоняет ZIP при превышении фактических байт записи, бюджета архива и заниженном file_size."""
    from src.admin.document_processing.extractors import office

    # 1. Прямой тест _BoundedStream: фактический поток > entry_limit отклоняется с ValueError до конца чтения.
    bounded = office._BoundedStream(BytesIO(b"A" * 4096), entry_limit=512)
    with pytest.raises(ValueError, match="Превышен лимит распакованной записи ZIP"):
        bounded.read(16384)

    # 2. Реальный ODT с фактическим размером content.xml > MAX_ENTRY_BYTES отклоняется с ValueError.
    oversized = tmp_path / "oversized.odt"
    payload = "<text><p>" + ("A" * 4096) + "</p></text>"
    with ZipFile(oversized, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("mimetype", "application/vnd.oasis.opendocument.text")
        archive.writestr("content.xml", payload)

    monkeypatch.setattr(office, "MAX_ENTRY_BYTES", 512)
    monkeypatch.setattr(office, "MAX_ARCHIVE_BYTES", 2048)
    with pytest.raises(ValueError, match="Превышен лимит распакованной записи ZIP"):
        list(extract(oversized, "odt"))

    # 3. Заниженный ZipInfo.file_size (16 байт) при сжатом теле > 512 байт:
    # в Python 3.11 отклоняется ValueError в _BoundedStream, в Python 3.14 — BadZipFile в zipfile.
    spoofed = tmp_path / "spoofed.odt"
    spoofed.write_bytes(oversized.read_bytes())
    _spoof_zip_uncompressed_size(spoofed, "content.xml", 16)
    with ZipFile(spoofed) as archive:
        assert archive.getinfo("content.xml").file_size == 16
    with pytest.raises((ValueError, BadZipFile)):
        list(extract(spoofed, "odt"))

    # 4. Каждая запись меньше лимита записи, но суммарный объём архива превышает MAX_ARCHIVE_BYTES.
    combined = tmp_path / "combined.odt"
    part = "<text><p>" + ("B" * 350) + "</p></text>"
    with ZipFile(combined, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("mimetype", "application/vnd.oasis.opendocument.text")
        archive.writestr("styles.xml", part)
        archive.writestr("content.xml", part)

    monkeypatch.setattr(office, "MAX_ENTRY_BYTES", 512)
    monkeypatch.setattr(office, "MAX_ARCHIVE_BYTES", 600)
    with pytest.raises(ValueError, match="Превышен лимит распакованных данных ZIP-архива"):
        list(extract(combined, "odt"))
