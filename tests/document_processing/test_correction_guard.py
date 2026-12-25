"""Проверяет нормализацию и словарные кандидаты OCR на синтетических русских фрагментах."""

from src.admin.document_processing.correction.guard import _MIXED, _WORD, _candidates, normalize


def test_normalization() -> None:
    """Не изменяет представление сумм и полей таблицы при удалении книжного переноса."""
    source = "перера-\r\nботка\u00a0  данных\t12\u202f000,01 %\r\nбанк‐агент"
    result = "переработка данных\t12\u202f000,01 %\nбанк-агент"
    assert normalize(source) == result
    assert normalize(result) == result


def test_normalization_does_not_join_negation() -> None:
    """Не склеивает перенос защищённого отрицания."""
    assert normalize("не-\nплатёж") == "не-\nплатёж"


def test_candidates_and_mixed_script() -> None:
    """Находит однозначные словарные подмены и слова со смешанной раскладкой."""
    assert _candidates("лереработка") == ("переработка",)
    assert _candidates("докумеит") == ("документ",)
    assert _candidates("документ") == ()
    assert _MIXED.search("дoкумент") is not None
    assert _MIXED.search("документ") is None
    assert [m[0] for m in _WORD.finditer("лереработка, документ")] == ["лереработка", "документ"]
