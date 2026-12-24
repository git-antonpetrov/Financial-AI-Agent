"""Проверяет словарные допуски исторического разбора на синтетических русских фрагментах."""

import pytest

from src.admin.document_processing.correction.guard import allowed, ambiguous, normalize, suggestions


def test_normalization():
    """Не изменяет представление сумм и полей таблицы при удалении книжного переноса."""
    source = "перера-\r\nботка\u00a0  данных\t12\u202f000,01 %\r\nбанк‐агент"
    result = "переработка данных\t12\u202f000,01 %\nбанк-агент"
    assert normalize(source) == result
    assert normalize(result) == result


def test_normalization_does_not_join_negation():
    assert normalize("не-\nплатёж") == "не-\nплатёж"


def test_rules():
    """Индексы предложений относятся к прежнему тексту и не сдвигаются после замены."""
    source = "лереработка, дoкумент"
    assert suggestions(source) == [(0, "лереработка", "переработка"), (13, "дoкумент", "документ")]
    assert allowed(source, 0, "л", "п")
    assert not ambiguous("переработка, документ")


def test_model_only():
    """Проверяет словарную гипотезу из более широкой группы подмен модели."""
    assert not suggestions("докумеит")
    assert ambiguous("докумеит")
    assert allowed("докумеит", 0, "докумеит", "документ")


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ("статья", "статьи"),
        ("1,00", "1.00"),
        ("3%", "8%"),
        ("№115-ФЗ", "№116-ФЗ"),
        ("не", "ни"),
        ("лраво", "право"),
        ("обязаиность", "обязанность"),
        ("процеит", "процент"),
        ("приложеиие", "приложение"),
        ("пункт", "лункт"),
        ("рабочнх", "рабочих"),
        ("документ", "документы"),
        ("лереработка", "переборка"),
        ("лереработка", "Переработка"),
        ("решение", "лишение"),
        ("три", "два"),
        ("докумеит", "докумеит"),
    ],
)
def test_reject(before, after):
    assert not allowed(before, 0, before, after)


@pytest.mark.parametrize(
    "message",
    ["123лереработка", "лереработка2", "/лереработка", "лереработка.рф", "лереработка@example.org", "A_лереработка"],
)
def test_identifier(message):
    assert not suggestions(message)
    assert not allowed(message, message.index("л"), "л", "п")


def test_offsets():
    assert not allowed("лереработка", False, "л", "п")
    assert not allowed("лереработка", -1, "л", "п")
    assert not allowed("лереработка", 1, "л", "п")
    assert not allowed("лереработка", 0, "", "")
    assert not allowed("лереработка", 0, "лерер", "перерр")


@pytest.mark.parametrize(
    ("text", "original", "replacement"),
    [
        ("10 квартaлов", "квартaлов", "кварталов"),
        ("10 литрoв", "литрoв", "литров"),
        ("Реквизит № лереработка", "лереработка", "переработка"),
        ("ООО «Лереработка»", "Лереработка", "Переработка"),
        ("вoспрещается", "вoспрещается", "воспрещается"),
        ("иадлежит", "иадлежит", "надлежит"),
        ("нe", "нe", "не"),
        ("бeз", "бeз", "без"),
    ],
)
def test_protected_candidate(text, original, replacement):
    assert not suggestions(text)
    assert not allowed(text, text.index(original), original, replacement)
    assert ambiguous(text)


def test_separate_sentences():
    source = "Банк получил докумеит. Сумма платежа не превышает 12500 рублей."
    assert allowed(source, source.index("докумеит"), "докумеит", "документ")
    assert not ambiguous(source.replace("докумеит", "документ"))
