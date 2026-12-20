"""Проверяет защищённый лексический индекс, точные ограничения и порционное чтение."""

from datetime import date
import os

from src.admin.servers.shared.legal.validity import candidates, read, search
from src.admin.servers.shared.legal.extract import Key
from src.admin.servers.rag.engine.lexical import Index
from tests.document_processing.test_document_registry import registries, registry_sessions  # noqa: F401
from tests.rag.test_legal_registry import LAW, START, _index


def test_scope() -> None:
    """Различает даты актов и составные номера, не отбрасывая буквенный индекс."""
    index = Index(os.urandom(32))
    law = Key("РФ", "Федеральный закон", "РФ", "115-ФЗ", date(2001, 8, 7))
    labels = index.facets(law, "Статья 7.7 / Часть 2 / Пункт 3 / Подпункт а")
    exact, terms, _ = index.query("подп. «а» п. 3 ч. 2 ст. 7.7 № 115-ФЗ от 7 августа 2001")
    assert len(labels) == 6 and set(exact) == set(labels) and not terms
    assert not set(index.query("ст. 7 ФЗ-115 от 2002-07-25")[0]) <= set(labels)
    assert index.query("ФЗ-115")[0] == index.query("№ 115-ФЗ")[0]


def test_free_text_is_not_a_required_facet() -> None:
    """Сохраняет предлоги и числовые обороты без привязки запроса к конкретному акту."""
    index = Index(os.urandom(32))
    for phrase in ("90-дневный вклад", "вычет 3-НДФЛ", "статья о вкладе", "пункт в договоре"):
        labels, terms, _ = index.query(phrase)
        assert not labels and terms
    for number in ("115-ФЗ", "1-ФКЗ", "762-П", "6000-У"):
        assert index.query(number)[0] == index.query("№ " + number)[0]
    assert index.query("подпункт б")[0] == index.query("подп. «б»")[0] != []
    assert index.query("пункт «а»")[0]


def test_dictionary() -> None:
    """Сопоставляет синоним, сокращение и односимвольную метку, скрывая исходные слова."""
    index = Index(os.urandom(32))
    vector = index.vector("А", "Банк России", "условия вкладов")
    assert "вклад" not in vector
    for term in ("депозиты", "ЦБ РФ", "а", "условие"):
        assert any(word in vector for word in index.query(term)[1].split(" | "))


def test_hybrid_registry(registries) -> None:  # noqa: F811
    """Фильтрует оба канала по статье и рубрике и подтверждает позицию до чтения страницы."""
    admin, _ = registries
    args = admin.db, admin.search_key
    day = date(2026, 1, 1)
    text = f"{LAW}. {START}\nСтатья 7. О вкладах\nСтатья 7.7. О вкладах\n" + "Абзац\n" * 50
    rev, gen = _index(registries, text)
    query = "ст. 7 115-ФЗ от 07.08.2001 депозиты"
    (hit,) = search(*args, query, day, category="laws")
    assert hit.position == 1 and hit.path == "Статья 7" and "/1" in hit.locator
    assert not search(*args, query, day, category="brokers")
    assert candidates(*args, query, day, [(gen, 2), (gen, 1), (gen, 1)]) == [hit]
    assert not candidates(*args, query, day, [(gen, 1)], category="brokers")
    page = read(*args, rev, gen, day, 1, offset=2)
    assert page.count("Абзац") == 32
    assert read(*args, rev, gen, day, 1, offset=100) is None


def test_proximity(registries) -> None:  # noqa: F811
    """Предпочитает близкие слова на одинаковом уровне документа."""
    admin, _ = registries
    _index(registries, "Памятка\nДосрочное полное или частичное погашение\nДосрочное погашение")
    results = search(admin.db, admin.search_key, "досрочного погашения", date(2026, 1, 1))
    assert [item.position for item in results] == [2, 1]
