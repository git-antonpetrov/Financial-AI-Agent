"""Проверяет автоматическую приёмку точечных предложений без загрузки весов."""

from types import SimpleNamespace

import pytest

from src.admin.document_processing import Block
from src.admin.document_processing.correction.proposals import process


def _block(text: str, **kwargs) -> Block:
    return Block(block_id="b", reading_order=0, raw_text=text, source_address="line:1", **kwargs)


def test_sage():
    """Применяет словарное исправление, но отклоняет замену суммы в той же строке."""
    source = _block("докумеит на 12500 рублей")
    engine = SimpleNamespace(tokens=len, correct=lambda text: "документ на 12501 рублей")
    block = process(source, "sage", engine)
    assert block.raw_text == source.raw_text
    assert block.corrected_text == "документ на 12500 рублей"
    assert [change.accepted for change in block.corrections] == [True, False]
    assert Block.model_validate_json(block.model_dump_json()) == block


def test_windows():
    """Не пропускает знаки и пробелы на стыках даже при сверхдлинном слове."""
    text = "начало\n" + "я" * 330 + "  конец\nдокумеит"
    chunks = []

    def correct(chunk):
        assert len(chunk) <= 128
        chunks.append(chunk)
        return chunk.replace("докумеит", "документ")

    block = process(_block(text), "sage", SimpleNamespace(tokens=len, correct=correct))
    assert "".join(chunks) == text
    assert block.corrected_text == text.replace("докумеит", "документ")


@pytest.mark.parametrize(
    "override",
    [
        {"block_id": "other"},
        {"version": "stale"},
        {"offset": False},
        {"offset": -1},
        {"original": "иной"},
        {"replacement": "расходы"},
        {"replacement": "документ не требуется"},
        {"extra": True},
    ],
)
def test_qwen_rejections(override):
    """Не доверяет адресам и свободным правкам, полученным от модели."""
    source = _block("докумеит")

    def propose(payload):
        return [
            dict(
                {
                    "block_id": "b",
                    "version": payload["version"],
                    "offset": 0,
                    "original": "докумеит",
                    "replacement": "документ",
                },
                **override,
            )
        ]

    block = process(source, "qwen", SimpleNamespace(tokens=len, propose=propose))
    assert block.corrected_text == source.raw_text
    assert len(block.corrections) == 1 and not block.corrections[0].accepted
    assert "correction_uncertain" in process(block, "verify", None).quality_flags


def test_qwen_stale_batch():
    """Отклоняет обе замены до воспроизведения журнала с устаревшей подстрокой."""
    source = _block("докумеит и банк")

    def propose(payload):
        address = {"block_id": "b", "version": payload["version"]}
        return [
            {**address, "offset": 0, "original": "докумеит", "replacement": "документ"},
            {**address, "offset": 11, "original": "неверно", "replacement": "что-то"},
        ]

    block = process(source, "qwen", SimpleNamespace(tokens=len, propose=propose))
    assert block.corrected_text == source.raw_text
    assert [change.accepted for change in block.corrections] == [False, False]
    assert Block.model_validate_json(block.model_dump_json()) == block


def test_qwen_without_sage():
    """Проверяет исходник, контекст и итог при отключённом SAGE."""
    original = "лереработка  докумеит"
    source = process(_block(original), "rules", None)
    assert source.corrected_text == "переработка докумеит"

    def propose(payload):
        assert payload["before"] == "До" and payload["after"] == "После"
        assert payload["original"] == original
        return [
            {
                "block_id": "b",
                "version": payload["version"],
                "offset": payload["text"].index("докумеит"),
                "original": "докумеит",
                "replacement": "документ",
            }
        ]

    block = process(source, "qwen", SimpleNamespace(tokens=len, propose=propose), "До", "После")
    assert block.corrected_text == "переработка документ"
    assert process(block, "verify", None).quality_flags == ()


def test_table_spaces():
    """Не меняет позиции ячеек при подготовке временного текстового блока."""
    source = _block("переработка  данных\t\tтекст", quality_flags=("table_cells",))
    assert process(source, "rules", None).corrected_text == source.raw_text
