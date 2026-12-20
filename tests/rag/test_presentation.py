"""Проверяет читаемый и поисковый контекст поверх исходных блоков."""

from io import BytesIO
from pathlib import Path

import pytest

from src.admin.document_processing import Block, extract_file, read_artifact
from src.admin.document_processing.artifacts.presentation import present
from src.admin.document_processing.contracts import Cell, Table


def _view(*blocks):
    return list(present(BytesIO(b"".join(b.model_dump_json().encode() + b"\n" for b in blocks))))


def _block(index, text, kind="text", page=1, **fields):
    return Block(block_id=str(index), reading_order=index, page_number=page, raw_text=text, block_type=kind, **fields)


def test_nested_headers(tmp_path: Path):
    """Проверяет путь от HTML до повторного чтения собранного документа."""
    path = tmp_path / "fees.html"
    path.write_text(
        """<!doctype html><html><head><meta charset="utf-8"></head><body>
    <table><caption>Таблица 1. Тарифы, руб.</caption>
    <tr><th rowspan="2">Срок</th><th colspan="2">Комиссия</th></tr>
    <tr><th>Банк</th><th>Клиент</th></tr>
    <tr><th>Год</th><td>100</td><td></td></tr></table>
    <p>Примечание. Только для резидентов.</p></body></html>""",
        encoding="utf8",
    )
    output = BytesIO()
    extract_file(path, output)
    output.seek(0)
    blocks = []
    with path.open("rb") as original:
        read_artifact(output, original, blocks.append)
    (view,) = [v for v in _view(*blocks) if v.block.table]
    assert "Комиссия / Банк: 100" in view.search
    assert "Срок: Год" in view.search and "Комиссия / Клиент:" in view.search
    assert "Тарифы, руб." in view.search and "Только для резидентов" in view.search
    assert "| Год | 100 |  |" in view.markdown


def test_context():
    """Связывает пункт с приложением, условиями родителя и сноской только своей страницы."""
    views = _view(
        _block(0, "Приложение 2", "section"),
        _block(1, "1. При наличии согласия¹", "list_item", parent_id="0"),
        _block(2, "1.1. Перевод", "list_item", parent_id="1", page=2),
        _block(3, "¹ Только письменно", "footnote"),
        _block(4, "¹ Другой раздел", "footnote", page=2),
    )
    assert views[2].related == ("0", "1", "3")
    assert "письменно" in views[2].search and "Другой" not in views[2].search


@pytest.mark.parametrize("number", [2, 3])
def test_continuation(number):
    """Переносит единицы и подпись при явном продолжении, не смешивает соседние таблицы."""

    def grid(*values):
        return Table(
            rows=len(values), columns=1, cells=tuple(Cell(row=i, column=0, text=v) for i, v in enumerate(values))
        )

    views = _view(
        _block(0, "Таблица 2. Вклады", "caption"),
        _block(1, "Ставка, %\n12", "table", table=grid("Ставка, %", "12")),
        _block(2, f"Продолжение таблицы {number}", "caption", 2),
        _block(3, "13", "table", 2, table=grid("13")),
        _block(4, "14", "table", 3, table=grid("14")),
    )
    assert ("Вклады" in views[3].search) == (number == 2)
    assert ("Ставка, %: 13" in views[3].search) == (number == 2)
    assert "Ставка" not in views[4].search


def test_bounds():
    """Ограничивает раскрытие огромной разреженной таблицы."""
    with pytest.raises(ValueError, match="предел"):
        _view(_block(0, "1", "table", table=Table(rows=1000000, columns=1, cells=())))
