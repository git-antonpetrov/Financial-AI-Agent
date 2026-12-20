"""Проверяет адресность фрагментов и связи внутри одного документа."""

from hashlib import sha256
from io import BytesIO

import pytest

from src.admin.servers.rag.engine.structure import Chunk, build, markdown
from src.admin.document_processing import Block
from src.admin.document_processing.contracts import Cell, Table


def _build(*blocks: Block) -> list[Chunk]:
    """Воспроизводит перемотку JSONL после извлечения правовых реквизитов."""
    stream = BytesIO()
    for block in blocks:
        stream.write(block.model_dump_json().encode() + b"\n")
    return build(stream, {})


def test_legal_hierarchy() -> None:
    """Находит условие, исключение, подпункт, приложение и соседей внутри одного блока."""
    text = (
        "Раздел II\nГлава 3\nСтатья 7. Договор\nЧасть 2\nПункт 4. Оплата по приложению № 2\n"
        "а) Срок составляет месяц\nб) Расчёт см. в пункте 4\nВыплата производится при условии регистрации\n"
        "Исключение для детей\nСтатья 8. Сроки\nЕсли срок истёк\nПриложение 2\nКалендарь"
    )
    chunks = _build(Block(block_id="act", reading_order=0, raw_text=text, page_number=3))
    assert chunks[5].path == "Раздел II / Глава 3 / Статья 7 / Часть 2 / Пункт 4 / Подпункт а"
    assert chunks[5].search == chunks[5].path + "\nа) Срок составляет месяц"
    assert chunks[5].locator == "act, стр. 3, строка 6, символ 1"
    assert chunks[5].source_id == sha256(b"act").hexdigest() + ":5"
    assert {0, 1, 2, 3, 4, 6, 7, 8} <= set(chunks[5].links)
    assert 10 not in chunks[5].links
    assert 11 in chunks[4].links
    assert chunks[-1].path == "Приложение 2"


def test_token_limit_and_address() -> None:
    """Делит длинные абзацы с повторяющимися словами, сохраняя точку входа и родителя."""
    words = "слово " * 600
    chunks = _build(
        Block(block_id="a", reading_order=0, raw_text="# Услуги\n## Вклады", source_address="doc/1"),
        Block(block_id="b", reading_order=1, raw_text=words, source_address="doc/2"),
    )
    assert [len(c.text.split()) for c in chunks[2:]] == [253, 253, 94]
    assert all(c.path == "Услуги / Вклады" and 1 in c.links for c in chunks[2:])
    assert chunks[3].locator == "b, doc/2, строка 1, символ 1519"
    assert len({c.locator for c in chunks}) == len(chunks)


def test_table_context() -> None:
    """Привязывает таблицу к сноске и подписи даже при несмежных позициях."""
    table = Table(
        rows=2,
        columns=1,
        cells=(Cell(row=0, column=0, text="Цена", header=True), Cell(row=1, column=0, text="120¹")),
    )
    chunks = _build(
        Block(block_id="c", reading_order=0, raw_text="Таблица 1", block_type="caption", page_number=1),
        Block(block_id="t", reading_order=1, raw_text="Цена\n120¹", block_type="table", table=table, page_number=1),
        Block(block_id="n", reading_order=2, raw_text="см. таблицу 1", page_number=1),
        Block(block_id="f", reading_order=3, raw_text="¹ За месяц", block_type="footnote", page_number=1),
    )
    assert "Цена: 120¹\n¹ За месяц" in chunks[1].search
    assert {0, 3} <= set(chunks[1].links)
    assert 0 in chunks[2].links


def test_explicit_target() -> None:
    """Уточняет номер пункта по указанной статье и раскрывает приложение за заголовком."""
    text = (
        "Статья 1\n1. Первый\n2. Второй\n3. По пункту 1 статьи 2 и приложению 3\n"
        "Статья 2\n1. Целевой\nПриложение 3\nНачало\nПродолжение"
    )
    chunks = _build(Block(block_id="act", reading_order=0, raw_text=text, page_number=3))
    assert {5, 6} <= set(chunks[3].links)
    assert 1 not in chunks[3].links
    assert {7, 8} <= set(chunks[6].links)


def test_legacy_markdown() -> None:
    """Учитывает длинный заголовок в бюджете последующих фрагментов."""
    parts = markdown("# " + "Тариф " * 800 + "\n" + "сумма " * 500)
    assert all(len(part.split()) <= 256 for part in parts)
    assert sum(part.count("сумма") for part in parts) == 500
    assert parts[-1].startswith("Тариф")


def test_numbered_part_and_appendix() -> None:
    """Различает часть, пункт и подпункт, сохраняя удалённое условие и все строки приложения."""
    text = "\n".join(
        [
            "Статья 3. Тарифы",
            "1. Обязательна регистрация",
            *["Пояснение"] * 9,
            "1) Платёж",
            "а) Согласно приложению 2",
            "Приложение 2",
            "1. Вводный",
            "2. Основной",
            "3. Последний",
        ]
    )
    chunks = _build(Block(block_id="a", reading_order=0, raw_text=text, page_number=3))
    assert chunks[12].path == "Статья 3 / Часть 1 / Пункт 1 / Подпункт а"
    assert {1, 11, 13} <= set(chunks[12].links)
    assert {14, 15, 16} <= set(chunks[13].links)


def test_caption_does_not_replace_cells() -> None:
    """Проверяет содержимое ячеек при отдельной подписи и отклоняет закрытое представление."""

    def grid(label: str) -> Block:
        """Возвращает таблицу с заголовком и одной строкой."""
        table = Table(
            rows=2,
            columns=1,
            cells=(Cell(row=0, column=0, text=label, header=True), Cell(row=1, column=0, text="123")),
        )
        return Block(
            block_id="a", reading_order=0, raw_text="Таблица 1", block_type="table", table=table, page_number=3
        )

    (chunk,) = _build(grid("Сумма"))
    assert all(word in chunk.text for word in ("Таблица 1", "Сумма", "123"))
    assert chunk.source_id == sha256(b"a").hexdigest() + ":0"
    with pytest.raises(ValueError, match="не допускается"):
        _build(grid("Текущий баланс"))
