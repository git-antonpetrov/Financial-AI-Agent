"""Проверяет чтение цифровых документов в отдельном процессе без офисного пакета."""

from io import BytesIO
from pathlib import Path
from zipfile import ZipFile

import pytest

from src.admin.document_processing import Block, detect_format, extract_file, read_artifact


def test_progress_reports_only_actual_steps(tmp_path: Path) -> None:
    """Проверяет передачу событий дочернего процесса без фиктивных OCR и коррекции."""
    path = tmp_path / "prices.csv"
    path.write_text("service,price\nA,10\nB,20", encoding="utf8")
    stages = []
    extract_file(path, BytesIO(), progress=stages.append)
    assert stages == ["validation"]


def _read(path: Path, data: bytes) -> list[Block]:
    path.write_bytes(data)
    out = BytesIO()
    doc = extract_file(path, out)
    assert doc.filename == path.name and not doc.pages
    blocks = []
    out.seek(0)
    header, report, _ = read_artifact(out, BytesIO(data), blocks.append)
    assert header == doc
    assert report.stages[0].status == "completed"
    assert all(b.page_number is None and b.source_address for b in blocks)
    return blocks


@pytest.mark.parametrize("codec", ["utf-16", "utf-8-sig", "cp1251", "utf-16-le", "utf-16-be"])
def test_text(tmp_path: Path, codec: str) -> None:
    """Оставляет кириллицу и порядок пунктов в исходной кодировке."""
    blocks = _read(tmp_path / "sample.txt", "Правила перевода\n1. Банк\n2. Клиент".encode(codec))
    assert [b.raw_text for b in blocks] == ["Правила перевода", "1. Банк", "2. Клиент"]
    assert blocks[1].block_type == "list_item"


@pytest.mark.parametrize("codec", ["utf-16-le", "utf-16-be"])
def test_cyrillic_without_bom_or_zeros(tmp_path: Path, codec: str) -> None:
    """Распознаёт старший байт кириллицы даже без ASCII и пробелов."""
    blocks = _read(tmp_path / "sample.txt", "Банк".encode(codec))
    assert [b.raw_text for b in blocks] == ["Банк"]


def test_markup(tmp_path: Path) -> None:
    """Оставляет ссылки как данные и исключает код из извлечённого текста."""
    data = """<h1>Норма</h1><ul><li>А</li></ul><script>hidden()</script>
    <p><a href="https://example.invalid">закон</a></p><img alt="знак" src="https://example.invalid/img">
    <figcaption>Подпись</figcaption><p class="footnote">Сноска</p>
    <table><tr><th colspan="2">Банк</th></tr><tr><td>1</td><td>2</td></tr></table>"""
    blocks = _read(tmp_path / "index.html", data.encode())
    assert [b.block_type for b in blocks] == ["heading", "list_item", "text", "image", "caption", "footnote", "table"]
    assert "https://example.invalid" in blocks[2].raw_text and "знак" in blocks[3].raw_text
    assert blocks[-1].table.cells[0].column_span == 2
    assert "hidden" not in str(blocks)


def test_xml(tmp_path: Path) -> None:
    """Читает XML и запрещает внешние сущности."""
    blocks = _read(tmp_path / "doc.xml", b"<act><title>Title</title><note>Note</note></act>")
    assert [b.block_type for b in blocks] == ["heading", "footnote"]
    with pytest.raises(ValueError):
        _read(tmp_path / "doc.xml", b'<!DOCTYPE a [<!ENTITY x SYSTEM "file:///private">]><a>&x;</a>')


def test_csv(tmp_path: Path) -> None:
    """Читает CSV с кавычками и разбивает таблицу по целым строкам."""
    rows = 'a;b\n"c;d";e\n' + "f;g\n" * 300
    blocks = _read(tmp_path / "data.csv", rows.encode())
    assert len(blocks) == 2
    assert blocks[0].table.cells[2].text == "c;d"
    assert blocks[1].source_address == "row:257"


def test_markdown(tmp_path: Path) -> None:
    """Сохраняет семантику Markdown."""
    blocks = _read(tmp_path / "data.md", b"# Heading\n\n- First\n- Second\n\n[link](https://example.invalid)")
    assert [b.block_type for b in blocks] == ["heading", "list_item", "list_item", "text"]
    assert "https://example.invalid" in blocks[-1].raw_text
    notes = _read(tmp_path / "note.md", b"Reference[^1]\n\n[^1]: Source")
    assert notes[-1].block_type == "footnote" and "Source" in notes[-1].raw_text


def test_long_prefix(tmp_path: Path) -> None:
    """Определяет кодировку, если первые 64 КиБ не содержат кириллицы."""
    blocks = _read(tmp_path / "large.txt", b"A" * 300000 + "\nБанк России".encode("cp1251"))
    assert blocks[-1].raw_text == "Банк России"
    assert len(blocks) == 3


def test_nested_xml(tmp_path: Path) -> None:
    """Сохраняет раздельные адреса элементов неизвестной схемы."""
    blocks = _read(tmp_path / "act.xml", b"<act><date>2026</date><number>24</number></act>")
    assert [b.raw_text for b in blocks] == ["2026", "24"]
    assert blocks[0].source_address != blocks[1].source_address


def test_unsafe_source(tmp_path: Path) -> None:
    """Отклоняет подмену формата и попытку обхода каталога в ZIP."""
    path = tmp_path / "data.txt"
    path.write_bytes(b"%PDF-1.7\n")
    with pytest.raises(ValueError, match="Расширение"):
        detect_format(path)
    path = tmp_path / "data.docx"
    with ZipFile(path, "w") as archive:
        archive.writestr("../other", "bad")
    with pytest.raises(ValueError, match="ZIP"):
        detect_format(path)


def test_timeout(tmp_path: Path) -> None:
    """При остановке дочернего парсера не выдаёт частичный JSONL."""
    path = tmp_path / "data.txt"
    path.write_text("text", encoding="utf8")
    output = BytesIO()
    with pytest.raises(TimeoutError):
        extract_file(path, output, timeout=0.000001)
    assert not output.getvalue()


def test_short_write(tmp_path: Path) -> None:
    """Не подтверждает сохранение при короткой записи принимающего потока."""

    class ShortWrite(BytesIO):
        def write(self, data: bytes) -> int:
            return super().write(data[:-1])

    path = tmp_path / "data.txt"
    path.write_text("text", encoding="utf8")
    with pytest.raises(OSError, match="полностью"):
        extract_file(path, ShortWrite())


def test_timeout_refreshes_descendants(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Находит JVM, стартовавшую между проверкой памяти и срабатыванием тайм-аута."""
    from unittest.mock import Mock

    import psutil

    from src.admin.document_processing.pipeline import runner as reader

    context, parser, jvm = Mock(), Mock(), Mock()
    child = context.Process.return_value
    child.is_alive.return_value = True
    parser.children.return_value = [jvm]
    wait = Mock()
    monkeypatch.setattr(reader, "get_context", lambda _: context)
    monkeypatch.setattr(psutil, "Process", lambda _: parser)
    monkeypatch.setattr(psutil, "wait_procs", wait)
    with pytest.raises(TimeoutError):
        reader._run(tmp_path, tmp_path, "data.doc", "", "", -1)
    parser.suspend.assert_called_once()
    parser.children.assert_called_once_with(recursive=True)
    jvm.kill.assert_called_once()
    child.kill.assert_called_once()
    child.join.assert_called_once()
    wait.assert_called_once_with({jvm}, timeout=3)


def test_xml_rejects_lowercase_doctype(tmp_path: Path) -> None:
    """Отклоняет DOCTYPE в XML независимо от регистра символов."""
    from src.admin.document_processing.extractors.text import extract

    path = tmp_path / "doc.xml"
    path.write_text("<?xml version='1.0'?><!doctype foo [<!ENTITY x 'y'>]><foo/>", encoding="utf8")
    with pytest.raises(ValueError, match="DTD"):
        list(extract(path, "xml"))


@pytest.mark.parametrize("attr,value", [("colspan", "0"), ("colspan", "1025"), ("rowspan", "0"), ("rowspan", "2000")])
def test_html_table_rejects_out_of_range_span(tmp_path: Path, attr: str, value: str) -> None:
    """Ограничивает colspan и rowspan диапазоном 1..1024."""
    from src.admin.document_processing.extractors.text import extract

    path = tmp_path / "table.html"
    path.write_text(f"<table><tr><td {attr}='{value}'>x</td></tr></table>", encoding="utf8")
    with pytest.raises(ValueError, match="1..1024"):
        list(extract(path, "html"))
