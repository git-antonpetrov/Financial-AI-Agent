"""Проверяет извлечение объединённых ячеек и отказ при неполном покрытии."""

from types import SimpleNamespace

import numpy as np
import pytest

from src.admin.document_processing.ocr_grid import grid
from src.admin.document_processing.ocr_lines import Line
from src.admin.document_processing.ocr_pipeline import _table


def _image():
    return np.full((210, 310, 3), 255, np.uint8)


def test_ruled():
    """Сохраняет двухуровневый заголовок и пустое значение."""
    image = _image()
    image[5:206, [5, 105, 305]] = 0
    image[105:206, 205] = 0
    image[[5, 205], 5:306] = 0
    image[105, 105:306] = 0
    engine = SimpleNamespace(table=lambda _: [], lines=lambda _: [])
    lines = [
        Line((10, 10, 60, 25), "Вклад", 0.98),
        Line((160, 25, 250, 55), "Ставки", 0.95),
        Line((130, 120, 180, 160), "Июнь", 0.98),
    ]
    table, text, selected = _table(engine, image, (0, 0, 310, 210), lines)
    assert [cell.row_span for cell in table.cells] == [2, 1, 1, 1]
    assert [cell.column_span for cell in table.cells] == [1, 2, 1, 1]
    assert text == "Вклад\tСтавки\t\n\tИюнь\t"
    assert selected == lines


def test_unruled():
    """Восстанавливает границы разной ширины по рамкам детектора."""
    cells = [(5, 5, 105, 205), (105, 5, 305, 104), (105, 105, 175, 205), (175, 105, 305, 205)]
    assert grid(_image(), cells).spans == [(0, 0, 1, 2), (1, 0, 3, 1), (1, 1, 2, 2), (2, 1, 3, 2)]


@pytest.mark.parametrize("last", [[], [(105, 105, 305, 205)] * 2])
def test_missing_or_duplicate(last):
    """Блокирует неполные и противоречивые прогнозы."""
    with pytest.raises(ValueError):
        grid(_image(), [(5, 5, 105, 205), (105, 5, 305, 104), *last])
