"""Проверяет структуру документов через штатный поток извлечения."""

from io import BytesIO
from pathlib import Path

from src.admin.document_processing import Block, Page, extract_file, read_artifact
from src.admin.document_processing.layout import BoundingBox
from src.admin.document_processing.reading_order import structure
from src.admin.document_processing.tables import Cell, Table


def test_markup(tmp_path: Path) -> None:
    """Сохраняет вложенность списка и заголовок таблицы."""
    path = tmp_path / "act.html"
    path.write_text(
        "<ul><li>Банк<ul><li>Условия</li></ul></li><li>Клиент</li></ul>"
        "<table><caption>Тарифы</caption><thead><tr><td>Сумма</td></tr></thead>"
        "<tr><td>100</td></tr></table>",
        encoding="utf8",
    )
    result = BytesIO()
    extract_file(path, result)
    result.seek(0)
    blocks = []
    with path.open("rb") as original:
        read_artifact(result, original, blocks.append)
    assert blocks[1].parent_id == blocks[0].block_id
    assert blocks[2].parent_id is None
    assert blocks[3].block_type == "caption" and blocks[3].raw_text == "Тарифы"
    assert blocks[4].table.cells[0].header


def test_pages() -> None:
    """Связывает строки соседних страниц после разметки полей и колонок."""
    pages = [Page(number=i, width=600, height=800, content_type="digital", method="native", coverage=1) for i in [1, 2]]
    blocks = []

    def line(p, x, y, text, width=200):
        blocks.append(
            Block(
                block_id=str(len(blocks)),
                reading_order=len(blocks),
                page_number=p,
                raw_text=text,
                bounding_box=BoundingBox(left=x, top=y, right=x + width, bottom=y + 12),
            )
        )

    line(1, 100, 10, "Правила")
    line(1, 50, 100, "1. Правила¹")
    line(1, 330, 100, "2. Условия")
    line(1, 50, 150, "1.1 Сроки")
    line(1, 330, 150, "Банк обязан")
    line(1, 50, 700, "¹ Не позже пятницы", 500)
    line(1, 280, 775, "1")
    line(2, 100, 10, "Правила")
    line(2, 50, 100, "предоставить выписку")
    line(2, 490, 100, "Важно: срок", 100)
    line(2, 50, 210, "Приложение № 2")
    line(2, 50, 250, "1. Уведомление")
    line(2, 280, 775, "2")
    result = list(structure(blocks, pages))
    assert [b.reading_order for b in result] == list(range(len(blocks)))
    assert [b.block_id for b in result[:5]] == ["0", "1", "3", "2", "4"]
    assert result[2].parent_id == "1"
    assert result[5].block_type == "footnote" and result[5].parent_id == "1"
    assert result[6].block_type == "footer" and result[7].block_type == "header"
    assert result[8].parent_id == "4" and "continued" in result[8].quality_flags
    assert result[9].block_type == "section" and result[10].parent_id == "10"
    assert result[-1].parent_id == "8" and "side_note" in result[-1].quality_flags


def test_amounts_at_bottom() -> None:
    """Сохраняет суммы и числа на разных позициях в тексте."""
    pages = [Page(number=i, width=600, height=800, content_type="digital", method="native", coverage=1) for i in (1, 2)]
    blocks = [
        Block(
            block_id=str(i),
            reading_order=i,
            page_number=p,
            raw_text=value,
            bounding_box=BoundingBox(left=x, top=760, right=x + 50, bottom=775),
        )
        for i, (p, x, value) in enumerate([(1, 50, "12500"), (1, 200, "1"), (2, 50, "25000"), (2, 400, "2")])
    ]
    assert all(item.block_type == "text" for item in structure(blocks, pages))


def test_table_footnote() -> None:
    """Ссылка на ячейку действует в пределах исходной страницы."""
    pages = [Page(number=i, width=600, height=800, content_type="digital", method="native", coverage=1) for i in (1, 2)]
    table = Table(rows=1, columns=1, cells=(Cell(row=0, column=0, text="120¹"),))
    blocks = [
        Block(block_id="t", reading_order=0, page_number=1, block_type="table", raw_text="120¹", table=table),
        Block(block_id="a", reading_order=1, page_number=1, raw_text="¹ За месяц"),
        Block(block_id="b", reading_order=2, page_number=2, raw_text="¹ За неделю"),
    ]
    _, first, second = structure(blocks, pages)
    assert first.block_type == "footnote" and first.parent_id == "t"
    assert second.parent_id is None


def test_numbering_scope() -> None:
    """Разделяет родительские ссылки повторной нумерации и приложений."""
    lines = ["1. A", "1.1. B", "1. C", "1.1.1. D", "Приложение № 1", "1.1. E", "Приложение № 2", "1.1.1. F"]
    blocks = [
        Block(block_id=str(i), reading_order=i, raw_text=line, source_address=f"line:{i}")
        for i, line in enumerate(lines)
    ]
    assert [item.parent_id for item in structure(blocks, ())] == [None, "0", None, None, None, "4", None, "6"]
