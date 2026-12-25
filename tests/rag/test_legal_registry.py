"""Проверяет юридическую применимость и смену поколения в одноразовой PostgreSQL."""

from datetime import date
from hashlib import sha256
from io import BytesIO
from uuid import uuid4

from src.admin.servers.rag.engine.validity import read, search, stage_stream
from src.admin.servers.shared.documents.registry import Registry
from src.admin.document_processing import Block
from tests.document_processing.test_document_registry import _save, registries, registry_sessions  # noqa: F401

LAW = "Федеральный закон от 07.08.2001 № 115-ФЗ"
START = "Вступает в силу с 01.01.2002."


def _index(pair: tuple[Registry, Registry], text: str, success: bool = True) -> tuple[str, str]:
    """Строит отдельный индекс, как при каждой новой загрузке."""
    admin, vector = pair
    doc, revision = str(uuid4()), str(uuid4())
    digest = sha256(text.encode()).hexdigest()
    admin.create_revision(doc, revision, digest, "акт.txt", "txt", f"v2/{doc}/original/{digest}", len(text.encode()))
    _save(admin, doc, revision)
    generation, _ = vector.start_index(revision)
    block = Block(block_id="1", source_address="/1", reading_order=0, raw_text=text)
    stage_stream(vector, generation, BytesIO(block.model_dump_json().encode() + b"\n"))
    vector.finish_index(generation, success)
    return revision, generation


def test_large_source_preserves_matched_position(registries):  # noqa: F811
    """Удерживает совпадение в конце большого документа в пределах лимита клиента."""
    admin, _ = registries
    lookup = admin.db, admin.search_key
    day = date(2025, 1, 1)
    text = f"{LAW}. {START}\n" + ("Положение " * 200 + "\n") * 300 + "Заключение."
    revision, generation = _index(registries, text)
    (hit,) = search(*lookup, "Заключение", day)
    source = read(*lookup, revision, generation, day, hit.position)
    assert source.startswith("[Выдержка из источника]\n")
    assert source.endswith("Заключение.")
    assert len(source.encode()) <= 1024 * 1024
    assert read(*lookup, revision, generation, day, hit.position + 1) is None


def test_new_edition_failure(registries):  # noqa: F811
    """Не возвращает истёкшие данные при отказе нового поколения и повторной загрузке."""
    admin, _ = registries
    lookup = admin.db, admin.search_key
    assert search(*lookup, "Старый", date(2025, 5, 31)) is None
    original = f"{LAW}. {START}\nСтатья 1. Старый текст."
    _index(registries, original)
    first = _index(registries, original)
    before, after = date(2025, 5, 31), date(2025, 6, 1)
    edition = f"{LAW} (ред. от 01.05.2025). Редакция вступает в силу с 01.06.2025.\nСтатья 1. Новый текст."
    _index(registries, edition, False)
    assert len(search(*lookup, "Старый", before)) == 1
    assert read(*lookup, *first, before, 0)
    assert not read(*lookup, *first, after, 0)
    assert not search(*lookup, "Новый", after)
    _index(registries, edition)
    assert len(search(*lookup, "Новый", after)) == 1
    assert not search(*lookup, "Старый", after)


def test_partial_repeal(registries):  # noqa: F811
    """Основание раньше цели не затрагивает другую статью или одноимённый номер."""
    admin, _ = registries
    lookup = admin.db, admin.search_key
    before, after = date(2025, 6, 30), date(2025, 7, 1)
    _index(
        registries,
        "Федеральный закон от 01.04.2025 № 47-ФЗ. Признать утратившей силу статью 7 "
        "Федерального закона от 07.08.2001 № 115-ФЗ с 01.07.2025. Вступает в силу с 01.05.2025.",
    )
    original = f"{LAW}. {START}\nСтатья 7. Кредитование.\nСтатья 7.7. Залог."
    first = _index(registries, original)
    _index(registries, original.replace("07.08.2001", "25.07.2002").replace("01.01.2002", "01.01.2003"))
    assert len(search(*lookup, "Кредитование", before)) == 2
    assert len(search(*lookup, "Кредитование", after)) == 1
    assert "Залог" in read(*lookup, *first, after, 0)
    assert "Кредитование" not in read(*lookup, *first, after, 0)
    _index(
        registries,
        "Федеральный закон от 01.04.2025 № 47-ФЗ (ред. от 01.08.2025). Редакция вступает в силу с 01.09.2025.",
    )
    assert "Кредитование" not in read(*lookup, *first, date(2026, 1, 1), 0)


def test_failed_generation_preserves_facts(registries):  # noqa: F811
    """Ошибка переиндексации не меняет реквизиты уже опубликованной редакции."""
    admin, vector = registries
    first = _index(registries, f"{LAW}. {START}\nСтатья 7. Переводы.")
    generation, _ = vector.start_index(first[0])
    block = Block(block_id="x", source_address="/x", reading_order=0, raw_text=f"{LAW}. Вступает в силу с 01.01.2030.")
    stage_stream(vector, generation, BytesIO(block.model_dump_json().encode() + b"\n"))
    vector.finish_index(generation, False)
    assert "Переводы" in read(admin.db, admin.search_key, *first, date(2026, 1, 1), 0)


def test_article_period(registries):  # noqa: F811
    """Применяет собственные границы статьи и временное приостановление другой нормы."""
    admin, _ = registries
    lookup = admin.db, admin.search_key
    text = (
        f"{LAW}. {START}\nСтатья 7. Налог.\nСтатья 7.7. Кредит.\n"
        "Статья 7 вступает в силу с 01.02.2025.\nСтатья 7 действует до 01.06.2025."
    )
    original = _index(registries, text)
    _index(
        registries,
        "Федеральный закон от 01.04.2025 № 21-ФЗ. Вступает в силу с 01.05.2025.\n"
        "Приостановить действие статьи 7.7 Федерального закона от 07.08.2001 № 115-ФЗ с 01.05.2025 до 01.06.2025.",
    )
    assert "Налог" not in read(*lookup, *original, date(2025, 1, 31), 0)
    assert "Налог" in read(*lookup, *original, date(2025, 2, 1), 0)
    assert "Кредит" not in read(*lookup, *original, date(2025, 5, 1), 0)
    assert "Кредит" in read(*lookup, *original, date(2025, 6, 1), 0)
    assert "Налог" not in read(*lookup, *original, date(2025, 6, 1), 0)
