"""Проверяет декодирование и отказ до загрузки неподтверждённых весов."""

from pathlib import Path

import numpy as np
import pytest

from src.admin.document_processing.ocr.models import MODELS, catalog_size
from src.admin.document_processing.ocr.paddle_cpu import PaddleCPU, _ctc, _regions


def test_catalog_size() -> None:
    """Фиксирует сумму закреплённых файлов PaddleOCR по каталогу."""
    assert catalog_size() == 148027811
    assert all(size > 0 for _, files in MODELS.values() for _, size in files.values())


def test_ctc() -> None:
    """Различает повтор метки и две одинаковые цифры через пустую метку."""
    scores = np.eye(4, dtype=np.float32)[[1, 1, 0, 1, 2, 3, 0]]
    assert _ctc(scores, ["", "0", " ", "Б"]) == ("00 Б", 1)
    with pytest.raises(ValueError, match="Словарь"):
        _ctc(scores, ["", "0"])


def test_scale_boxes() -> None:
    """Приводит границы к исходному разрешению и отсекает слабые контуры."""
    prob = np.zeros((40, 100), np.float32)
    prob[0:10, :40] = 1
    prob[20:30, 50:90] = 0.4
    assert _regions(prob, 200, 120) == [(0, 0, 92, 48)]


def test_corrupt_package(tmp_path: Path) -> None:
    """Отказывает до инициализации Paddle, если нарушена целостность файлов."""
    folder = tmp_path / next(iter(MODELS))
    folder.mkdir()
    (folder / "inference.json").write_bytes(b"{}")
    with pytest.raises(ValueError, match="SHA-256"):
        PaddleCPU(tmp_path)
