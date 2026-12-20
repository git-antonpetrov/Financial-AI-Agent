"""Проверяет подготовку растра и привязку к исходным пикселям."""

import cv2
import numpy as np
import pytest

from src.admin.document_processing.ocr.preparation import prepare


def test_blank() -> None:
    """Однородная область сохраняет координаты."""
    result = prepare(np.full((100, 150, 3), 255, np.uint8))
    assert not result.filters
    assert result.original((0, 0, 150, 100)) == (0, 0, 150, 100)
    with pytest.raises(ValueError):
        result.original((3, 0, 151, 1))


def test_punctuation() -> None:
    """Сохраняет точку, процент и надстрочный индекс на затенённой бумаге."""
    image = np.empty((70, 260, 3), np.uint8)
    image[:] = np.linspace(140, 255, 260)[:, None]
    cv2.putText(image, "11", (10, 40), 0, 0.4, (40,) * 3)
    cv2.putText(image, "%", (80, 40), 0, 0.4, (40,) * 3)
    cv2.putText(image, "1", (105, 33), 0, 0.25, (40,) * 3)
    image[40, 50] = 30
    original = image.copy()
    result = prepare(image)
    assert np.array_equal(image, original)
    assert "illumination" in result.filters
    assert result.image.shape == (140, 520, 3)
    for y, x in np.argwhere(original[:, :, 0] <= 40):
        assert result.image[2 * y, 2 * x, 0] < 100
    assert result.original((100, 80, 102, 82)) == (50, 40, 51, 41)


@pytest.mark.parametrize("shape", ["bend", "skew"])
def test_lines(shape: str) -> None:
    """Выпрямляет строки, сохраняя исходные координаты всех точек."""
    image = np.full((400, 600, 3), 255, np.uint8)
    x = np.arange(10, 590)
    y = 100 + np.rint((x - 300) ** 2 / 5000 if shape == "bend" else x * 0.08).astype(int)
    for shift in range(0, 250, 50):
        image[y + shift, x] = 0
    result = prepare(image)
    assert result.filters
    rows, cols = np.where(result.image[:, :, 0] < 150)
    band = rows < rows.min() + 45
    assert np.ptp(rows[band]) <= 4
    box = result.original(
        (int(cols[band].min()), int(rows.min()), int(cols[band].max() + 1), int(rows[band].max() + 1))
    )
    assert box[0] <= x.min() + 1 and box[2] >= x.max() - 1
    assert box[1] <= y.min() + 1 and box[3] >= y.max() - 1


def test_sheet() -> None:
    """Исправляет перспективу листа с суженной верхней стороной."""
    image = np.zeros((500, 500, 3), np.uint8)
    cv2.fillConvexPoly(image, np.int32([[75, 40], [425, 40], [470, 460], [30, 460]]), (255,) * 3)
    result = prepare(image)
    assert "perspective" in result.filters
    sheet = cv2.connectedComponents((result.image[:, :, 0] > 180).astype(np.uint8))[1]
    y, x = np.where(sheet == sheet[sheet.shape[0] // 2, sheet.shape[1] // 2])
    assert abs(np.ptp(x[y == y.min() + 5]) - np.ptp(x[y == y.max() - 5])) <= 3


def test_noise() -> None:
    """Корректирует слабый контраст и шум."""
    image = np.random.default_rng(10).normal(190, 10, (80, 200)).astype(np.uint8)
    result = prepare(cv2.cvtColor(image, cv2.COLOR_GRAY2BGR))
    assert {"bilateral", "clahe"} <= set(result.filters)
