"""Проверяет повороты, повторы и защиту критичных символов в OCR."""

from types import SimpleNamespace

import numpy as np
import pytest

from src.admin.document_processing.ocr import lines as ocr_lines


class Engine:
    """Возвращает заданные чтения по порядку вызовов."""

    def __init__(self, *responses):
        """Запоминает ответы для последовательных растров."""
        self.responses = iter(responses)
        self.calls = 0

    def lines(self, image):
        """Проверяет формат переданного растра."""
        self.calls += 1
        assert image.ndim == 3 and image.shape[2] == 3
        return next(self.responses)


@pytest.fixture
def image(monkeypatch):
    """Отключает фильтры, чтобы отделить повторы от диагностики растра."""
    monkeypatch.setattr(ocr_lines, "prepare", lambda data: SimpleNamespace(filters=()))
    return np.zeros((30, 80, 3), dtype=np.uint8)


@pytest.mark.parametrize(
    "turns,box",
    [(1, (5, 20, 25, 70)), (2, (20, 5, 70, 25)), (3, (5, 10, 25, 60))],
)
def test_orientation(image, turns, box):
    """Проверяет возврат рамок в исходную систему координат для всех поворотов."""
    results = {turns: [(box, "Документ", 0.99)]}
    engine = Engine(*(results.get(n, []) for n in [0, 2, 1, 3]))
    (line,) = ocr_lines.read_lines(engine, image)
    assert line.box == (10, 5, 60, 25)
    assert line.filters == (f"rotate_ccw_{turns * 90}",)


@pytest.mark.parametrize("text", ["не взимается", "ст. 15", "05.06.2026", "100,01%", "без комиссии", "сноска¹"])
def test_critical(image, text):
    """Повторяет критичное чтение на увеличенной вырезке даже при высокой уверенности."""
    engine = Engine([((8, 8, 108, 48), text, 0.98)])
    raw = [((10, 5, 60, 25), text, 0.99)]
    (line,) = ocr_lines.read_lines(engine, image, raw=raw)
    assert line.filters == ("crop_resize",)
    assert not line.uncertain and line.text == text


def test_conflict(image, monkeypatch):
    """Не заменяет значимое исходное чтение после потери символов фильтром."""
    box = (10, 5, 60, 25)
    prepared = SimpleNamespace(filters=("contrast",), image=image, original=lambda rect: rect)
    monkeypatch.setattr(ocr_lines, "prepare", lambda data: prepared)
    engine = Engine([(box, "1000", 0.999)], [((8, 8, 108, 48), "10.00%", 0.98)])
    (line,) = ocr_lines.read_lines(engine, image, raw=[(box, "10.00%", 0.99)])
    assert line.uncertain and line.text == "10.00%"
    assert line.alternatives == ("1000",)


def test_unconfirmed(image):
    """Не подтверждает число по ответу соседней строки."""
    engine = Engine([((0, 0, 10, 6), "12", 1.0)])
    (line,) = ocr_lines.read_lines(engine, image, raw=[((10, 5, 60, 25), "12", 0.99)])
    assert line.uncertain and line.text == "12"


def test_moved_negation(image):
    """Не переносит отрицание между действиями даже при совпадении всех маркеров."""
    original = "не списывать, зачислить"
    engine = Engine([((8, 8, 108, 48), "списывать, не зачислить", 0.99)])
    (line,) = ocr_lines.read_lines(engine, image, raw=[((10, 5, 60, 25), original, 0.98)])
    assert line.uncertain and line.text == original


def test_fragmented_line(image, monkeypatch):
    """Не заменяет целую строку одним из двух фрагментов с большей уверенностью."""
    prepared = SimpleNamespace(filters=("clahe",), image=image, original=lambda box: box)
    monkeypatch.setattr(ocr_lines, "prepare", lambda _: prepared)
    engine = Engine(
        [((10, 5, 35, 25), "Банк", 0.99), ((35, 5, 60, 25), "платит", 0.98)], [((8, 8, 108, 48), "Банк платит", 0.96)]
    )
    (line,) = ocr_lines.read_lines(engine, image, raw=[((10, 5, 60, 25), "Банк платит", 0.97)])
    assert line.uncertain and line.text == "Банк платит"
    assert line.alternatives == ("Банк", "платит")


def test_low_confidence(image):
    """Сохраняет слабую гипотезу при выборе более уверенного варианта."""
    engine = Engine([((8, 8, 108, 48), "Документ", 0.98)])
    (line,) = ocr_lines.read_lines(engine, image, raw=[((10, 5, 60, 25), "Докумепт", 0.5)])
    assert not line.uncertain and line.text == "Документ"
    assert line.alternatives == ("Докумепт",)
