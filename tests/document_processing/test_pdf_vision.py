"""Калибрует визуальные признаки на страницах с известным расположением содержимого."""

import cv2
import numpy as np
import pymupdf
import pytest

from src.admin.document_processing.contracts import BoundingBox
from src.admin.document_processing.extractors.pdf.vision import analyze


@pytest.mark.parametrize("dpi", [96, 120, 144])
def test_digital_coverage(dpi: int) -> None:
    """Проверяет цифровое покрытие и отдельную строку, отсутствующую в слое."""
    with pymupdf.open() as doc:
        page = doc.new_page(width=220, height=160)
        page.insert_text((20, 42), "Article 1. Amount: 10.25")
        page.insert_text((20, 92), "Payment date 2026-01-01")
        boxes = [
            char["bbox"]
            for block in page.get_text("rawdict")["blocks"]
            for line in block["lines"]
            for span in line["spans"]
            for char in span["chars"]
        ]
        pix = page.get_pixmap(dpi=dpi, colorspace=pymupdf.csGRAY)
        gray = np.frombuffer(pix.samples, dtype=np.uint8).reshape(pix.height, pix.width)
    complete = analyze(gray, 220, 160, boxes, [])
    assert not complete.blank and not complete.missing and complete.coverage == 1
    mixed = analyze(gray, 220, 160, [box for box in boxes if box[1] < 50], [])
    assert 0.2 < mixed.coverage < 0.8 and mixed.missing
    assert all(60 < box[1] < 95 for box in mixed.missing)


def test_single_scanned_table() -> None:
    """Сетка без цифровых символов направляется на OCR как единая область."""
    gray = np.full((400, 600), 255, np.uint8)
    for y in (100, 180, 260):
        cv2.line(gray, (100, y), (500, y), 0, 2)
    for x in (100, 300, 500):
        cv2.line(gray, (x, 100), (x, 260), 0, 2)
    cv2.putText(gray, "125.00", (125, 150), cv2.FONT_HERSHEY_SIMPLEX, 0.7, 190, 1)
    image = [(40, 40, 260, 140)]
    scan = analyze(gray, 300, 200, [], image)
    assert len(scan.tables) == 1 and scan.missing == scan.tables
    assert scan.tables[0] == pytest.approx((50, 50, 250, 130), abs=2)
    digital = analyze(gray, 300, 200, [(55, 60, 130, 80)], [])
    assert digital.tables == scan.tables and not digital.missing


def test_blank_and_graphic() -> None:
    """Пустота требует белого фона, а рамка сама по себе не образует таблицу."""
    gray = np.full((300, 300), 255, np.uint8)
    assert analyze(gray, 200, 200, [], []).blank
    cv2.rectangle(gray, (25, 25), (250, 250), 0, 2)
    result = analyze(gray, 200, 200, [], [])
    assert not result.blank and not result.tables


def test_ocr_line_coverage() -> None:
    """Одного слова недостаточно, пока видимые штрихи соседнего слова не покрыты."""
    gray = np.full((280, 600), 255, np.uint8)
    for x in (120, 320):
        cv2.putText(gray, "Amount", (x, 145), cv2.FONT_HERSHEY_SIMPLEX, 0.8, 0, 2)
    scan = analyze(gray, 300, 140, [], [])
    region = BoundingBox(left=50, top=50, right=240, bottom=90)
    first = BoundingBox(left=55, top=55, right=125, bottom=80)
    second = BoundingBox(left=155, top=55, right=225, bottom=80)
    assert not scan.covers(region, [first], 300, 140)
    assert not scan.covers(region, [second], 300, 140)
    assert scan.covers(region, [first, second], 300, 140)


def test_wrong_render() -> None:
    """Не допускает многоканальный растр вместо яркости."""
    with pytest.raises(ValueError):
        analyze(np.zeros((100, 100, 3), dtype=np.uint8), 100, 100, [], [])
