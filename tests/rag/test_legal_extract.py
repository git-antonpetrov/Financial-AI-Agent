"""Проверяет извлечение реквизитов и осторожное применение оснований без внешних источников."""

from datetime import date

import pytest

from src.admin.servers.shared.legal.extract import Key, extract

_TARGET = "Федерального закона от 07.08.2001 № 115-ФЗ"
_LAW = "Федеральный закон от 3 марта 2025 года № 42-ФЗ"
_START = "Настоящий Федеральный закон вступает в силу с 01.05.2025."
_KEY = Key("РФ", "Федеральный закон", "Российская Федерация", "115-ФЗ", date(2001, 8, 7))


def _parse(*lines):
    """Передаёт текст в том же порядке, что и серверная нарезка по абзацам."""
    law = extract((str(n), line) for n, line in enumerate(lines))
    assert law
    return law


def test_dates():
    """Различает одноимённые законы и даты редакции, публикации и действия."""
    first = _parse(
        "Российская Федерация",
        "Федеральный закон от 7 августа 2001 г. N 115‑ФЗ",
        "Принят Государственной Думой 13 июля 2001 года.",
        "Официально опубликован: 08.08.2001.",
        "Редакция от 03.03.2025.",
        *(["Текст приложения."] * 1000),
        _START,
        "Действует по 31.12.2025 включительно.",
    )
    other = _parse("Федеральный закон № 115-ФЗ от 25.07.2002", _START)
    assert first.key == _KEY != other.key and first.alias == other.alias
    assert first.adopted == date(2001, 7, 13)
    assert first.published == date(2001, 8, 8)
    assert first.consolidated and first.edition == date(2025, 3, 3)
    assert first.start == date(2025, 5, 1) and first.end == date(2026, 1, 1)
    assert not first.issues


@pytest.mark.parametrize(
    ("phrase", "kind"),
    [
        ("Признать утратившим силу Федеральный закон от 07.08.2001 № 115-ФЗ", "repeal"),
        ("Признать утратившей силу статью 2 " + _TARGET, "partial_repeal"),
        ("Внести в статью 2 " + _TARGET + " изменения", "amend"),
        ("Заменить в статье 2 " + _TARGET + " слова", "replace"),
        ("Приостановить действие статьи 2 " + _TARGET, "suspend"),
        ("Продлить действие статьи 2 " + _TARGET, "extend"),
        ("Разъяснить применение статьи 2 " + _TARGET, "explain"),
        ("Согласно статье 2 " + _TARGET, "reference"),
        ("Во исполнение статьи 2 " + _TARGET, "execute"),
    ],
)
def test_relation(phrase, kind):
    """Сохраняет основание и целевое положение без отмены всего акта."""
    until = " до 01.09.2025" if kind in ("suspend", "extend") else ""
    law = _parse(_LAW, phrase + " с 01.06.2025" + until, _START)
    assert not law.consolidated and not law.issues
    (change,) = law.changes
    assert change.target == _KEY and change.block_id == "1"
    assert phrase in change.fragment and change.kind == kind and not change.ambiguous
    assert change.start == date(2025, 6, 1)
    assert change.end == (date(2025, 9, 1) if until else None)
    assert change.provision == (None if kind == "repeal" else "статья 2")


def test_uncertain():
    """Не связывает акт только по номеру и не отменяет само основание."""
    law = _parse(_LAW, "Признать утратившим силу Федеральный закон № 115-ФЗ с 01.07.2025", _START)
    assert law.changes[0].ambiguous and law.issues
    assert law.repealed is None
    negative = _parse(
        _LAW, "Не признавать утратившим силу Федеральный закон от 07.08.2001 № 115-ФЗ с 01.07.2025.", _START
    )
    assert negative.repealed is None and negative.changes[0].ambiguous
    assert _parse(_LAW, "Настоящий Федеральный закон утрачивает силу с 01.07.2025.", _START).repealed == date(
        2025, 7, 1
    )
    assert _parse(_LAW, _START, "Вступает в силу с 02.05.2025").start is None
    assert _parse(_LAW, "Вступает в силу с 31.02.2025").start is None
    assert extract([("a", "Памятка клиенту.")]) is None


def test_provisions():
    """Проверяет отдельную дату статьи и её дочерние пункты."""
    law = _parse(
        _LAW,
        "Статья 2. Требования",
        "1. Порядок",
        "Продолжение",
        "Статья 3. Начало",
        _START,
        "Статья 2 вступает в силу с 01.06.2025.",
    )
    assert law.provisions["3"] == "статья 2 пункт 1"
    (change,) = law.changes
    assert change.kind == "commence" and change.target == law.key and change.start == date(2025, 6, 1)
    assert change.provision == "статья 2" and not change.ambiguous


def test_protected_identity_and_scope():
    """Не приписывает основанию даты чужой нормы и не расширяет область отмены."""
    for scope in ("главу 2", "приложение 3"):
        law = _parse(_LAW, f"Признать утратившей силу {scope} {_TARGET} с 01.06.2025.", _START)
        assert law.changes[0].ambiguous and law.repealed is None
    law = _parse(_LAW, "Признать утратившей силу статью 7", _TARGET + " с 01.06.2025.", _START)
    assert law.changes[0].target == _KEY and law.changes[0].provision == "статья 7"
    law = _parse(
        _LAW,
        "Статья 1. Согласно статье 2 " + _TARGET + " (ред. от 01.01.2024).",
        "Доверенность действует до 01.01.2026.",
        _START,
        "Настоящий Федеральный закон утрачивает силу с 01.06.2025 или с 02.07.2025.",
    )
    assert law.repealed is None and law.end is None and law.edition is None and not law.consolidated


@pytest.mark.parametrize(
    "clause",
    [
        "Срок действия договора до 03.05.2025.",
        "Настоящая доверенность действует до 01.01.2026.",
        "Договор вступает в силу с 01.01.2026.",
    ],
)
def test_foreign_subject(clause):
    """Срок упомянутого объекта не меняет даты самого закона."""
    law = _parse("Федеральный закон от 01.03.2025 № 45-ФЗ. Вступает в силу с 01.05.2025.", clause)
    assert law.start == date(2025, 5, 1) and law.end is None
    assert _parse(_LAW, _START, "Срок действия настоящего закона до 01.01.2026.").end == date(2026, 1, 1)


@pytest.mark.parametrize(
    "clause",
    [
        "Настоящая доверенность утрачивает силу с 01.06.2025.",
        "Настоящий договор приостановлен с 01.06.2025.",
        "Приостановить действие статьи 7 настоящего договора с 01.06.2025.",
    ],
)
def test_unrelated_repeal(clause):
    """Не переносит отмену чужого документа на акт, содержащий текст."""
    law = _parse(_LAW, _START, clause)
    assert law.repealed is None and law.end is None
    assert law.changes[0].target is None and law.changes[0].ambiguous
    own = _parse(_LAW, _START, "Приостановить действие настоящего Федерального закона с 01.06.2025.")
    assert own.changes[0].target == own.key and not own.changes[0].ambiguous


def test_publication():
    """Не выводит вступление в силу из неизвестной даты опубликования."""
    text = "Вступает в силу со дня его официального опубликования."
    assert _parse(_LAW, text).start is None
    law = _parse("Указание Банка России от 03.02.2025 № 3456-У", text, "Опубликовано 01.03.2025")
    assert law.key == Key("РФ", "Указание", "Банк России", "3456-У", date(2025, 2, 3))
    assert law.start == date(2025, 3, 1)
