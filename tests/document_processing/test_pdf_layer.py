"""Калибрует проверку цифрового слоя на страницах с известными дефектами."""

from unittest.mock import Mock

import pymupdf
import pytest

from src.admin.document_processing.extractors.pdf.layer import _issues, inspect_layer


@pytest.mark.parametrize("angle", [0, 90, 180, 270])
def test_visible_text(angle: int) -> None:
    """Учитывает ориентацию страницы и не вызывает второй движок на чистом тексте."""
    with pymupdf.open() as pdf:
        page = pdf.new_page(width=400, height=200)
        page.insert_text((33, 80), "Digital 123")
        page.set_rotation(angle)
        fallback = Mock()
        layer = inspect_layer(page, fallback)
        assert len(layer.boxes) == 10
        assert all(pymupdf.Rect(box) in page.rect for box in layer.boxes)
        assert not layer.broken and not layer.flags
        fallback.assert_not_called()


def test_empty_and_hidden() -> None:
    """Пустая страница не маскирует появление скрытых команд рисования."""
    with pymupdf.open() as pdf:
        page = pdf.new_page()
        assert not inspect_layer(page, lambda: "").broken
        page.insert_text((20, 50), "secret", render_mode=3)
        layer = inspect_layer(page, lambda: "secret")
        assert layer.broken and not layer.boxes
        assert {"hidden_text", "alternative_compared"} <= set(layer.flags)


def test_overprint() -> None:
    """Отличает дублирующую печать от наложения разных чисел."""
    with pymupdf.open() as pdf:
        page = pdf.new_page()
        for _ in range(2):
            page.insert_text((100, 30), "45")
        duplicate = inspect_layer(page, lambda: "45")
        assert "duplicate_text" in duplicate.flags and len(duplicate.boxes) == 2
        assert not duplicate.broken
        page.insert_text((100, 30), "46")
        overlap = inspect_layer(page, lambda: "46")
        assert overlap.broken and "overlapping_text" in overlap.flags


def test_recovery() -> None:
    """Принимает альтернативную букву, отклоняет изменение реквизитов или подстановку цифры."""
    with pymupdf.open() as pdf:
        page = pdf.new_page()
        page.insert_text((20, 30), "Bank 123")
        proxy = Mock(wraps=page, rect=page.rect, rotation_matrix=page.rotation_matrix)
        proxy.get_text.return_value = "Ba\ufffdk 123"
        assert inspect_layer(proxy, lambda: "Bank 123").replacement == "Bank 123"
        for other in ("Bank 124", "Ba1k 123", ""):
            layer = inspect_layer(proxy, lambda: other)
            assert layer.broken and not layer.replacement
        assert "alternative_failed" in inspect_layer(proxy, Mock(side_effect=ValueError)).flags


def test_character_diagnostics() -> None:
    """Сигнализирует о смешении алфавитов внутри слова, переносах и неверных кодах."""
    assert _issues("Банк API 115-ФЗ") == set()
    assert _issues("бaнк пере-\nвод (cid:50) \ue000") == {
        "mixed_alphabets",
        "split_words",
        "unreadable_text",
        "invalid_unicode",
    }
