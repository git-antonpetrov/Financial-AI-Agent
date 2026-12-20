"""Проверяет автоматическую классификацию до публикации в общем корпусе."""

from pathlib import Path

import pytest

from src.admin.servers.rag.engine.categories import Profile, classify, is_reference
from src.admin.servers.shared.legal.extract import Legal, extract
from tests.document_processing.test_document_registry import registry_sessions  # noqa: F401


def _classify(text: str) -> Profile:
    """Воспроизводит вход классификатора для извлечённых строк."""
    lines = [(str(i), value) for i, value in enumerate(text.splitlines())]
    law = None if is_reference(lines) else extract(lines)
    law = law or Legal(None, "", None, None, None, None, None, None, False, {}, (), ("unknown_identity",))
    return classify(lines, law)


def test_profile() -> None:
    """Разделяет издателя, организацию, продукт, клиента и область применения."""
    profile = _classify(
        "Памятка Банка России о цифровом рубле\nОрганизация: Учебный банк\n"
        "Категория клиента: ИП\nОбласть применения: Переводы"
    )
    assert set(profile.categories) == {"memos", "cbr", "digital_ruble", "banks"}
    assert profile.publisher == "Банк России"
    assert profile.organization == "Учебный банк"
    assert profile.product == "Цифровой рубль"
    assert profile.client_category == "ИП"
    assert profile.scope == "Переводы"
    assert profile.informational and profile.authority == "справочный материал"
    assert profile.title == "Памятка"


def test_authority() -> None:
    """Сохраняет статус закона независимо от тематических совпадений."""
    profile = _classify("Федеральный закон от 07.08.2001 № 115-ФЗ\nСтатья 1. Памятка для брокеров.")
    assert set(profile.categories) >= {"laws", "brokers"}
    assert profile.publisher == "Российская Федерация"
    assert not profile.informational and profile.authority == "нормативный акт"
    assert not _classify("Положение Банка России № 123. Памятка").informational
    assert not _classify("Инструкция Банка России № 123").informational
    assert not _classify("Неизвестный материал").informational
    reference = _classify("Банковские процедуры\nФедеральный закон от 07.08.2001 № 115-ФЗ")
    assert reference.informational and reference.categories == ("banking",)


def test_category_migration(registry_sessions) -> None:  # noqa: F811
    """Проверяет сохранность ручной привязки при дополнении прежнего справочника."""
    sessions, _, roles, _ = registry_sessions
    ddl = Path("src/infra/storage/postgres/document_registry.sql").read_text("utf-8")
    for name, role in roles.items():
        ddl = ddl.replace(name, role)
    ddl = ddl.replace("document_registry", "existing_registry")
    with sessions[0] as db, db.cursor() as cur:
        cur.execute("RESET ROLE")
        cur.execute(ddl.split("ALTER TABLE existing_registry.categories")[0])
        cur.execute("INSERT INTO existing_registry.documents(document_id) VALUES (gen_random_uuid())")
        cur.execute("INSERT INTO existing_registry.categories VALUES (gen_random_uuid(),'Банки') RETURNING category_id")
        (category_id,) = cur.fetchone()
        cur.execute(
            "INSERT INTO existing_registry.document_categories SELECT document_id,%s FROM existing_registry.documents",
            (category_id,),
        )
        cur.execute(ddl)
        cur.execute(ddl)
        cur.execute("SELECT count(*), count(DISTINCT section) FROM existing_registry.categories")
        assert cur.fetchone() == (20, 6)
        cur.execute(
            """SELECT category_id, code FROM existing_registry.document_categories
               JOIN existing_registry.categories USING(category_id)"""
        )
        assert cur.fetchall() == [(category_id, "banks")]


@pytest.mark.parametrize(
    "text",
    [
        "Выписка по счёту клиента",
        "Текущий баланс: 120 руб.",
        "Котировка акции: 100 рублей",
        "USD/RUB 80.25",
        "Пользовательский документ",
        "Документ пользователя",
        "SBER 250,21 ₽",
        "Паспорт 0000 000000",
        "ФИО: Тестовый Клиент",
        "Номер счета: 123456",
    ],
)
def test_exclusions(text: str) -> None:
    """Отклоняет запрещённые данные даже в конце допущенного по заголовку материала."""
    with pytest.raises(ValueError, match="общий корпус"):
        _classify("Памятка\n" + "Пример\n" * 300 + text)
