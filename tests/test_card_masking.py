"""Проверяет маскирование номера карты и отказ генератора при сплошных коллизиях."""

import asyncio
from decimal import Decimal
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi import HTTPException

from src.simulations.api.routers import bank as bank_router
from src.simulations.api.routers.bank import TransferRequest, generate_unique_card_number, mask_card_number


def test_mask_card_number_keeps_edges_of_full_pan():
    """Проверяет, что номер от восьми знаков оставляет видимыми первые и последние четыре."""
    assert mask_card_number("4276123456789012") == "4276********9012"
    assert mask_card_number("12345678") == "1234********5678"


def test_mask_card_number_hides_short_value():
    """Проверяет, что короткий номер не раскрывает ни одного знака."""
    assert mask_card_number("1234567") == "****"
    assert mask_card_number("") == "****"


def test_generate_unique_card_number_returns_free_candidate():
    """Проверяет, что свободный кандидат возвращается как 16-значный номер с префиксом 4276."""

    async def _run():
        db = MagicMock()
        db.scalar = AsyncMock(return_value=None)
        number = await generate_unique_card_number(db)
        assert len(number) == 16
        assert number.startswith("4276")
        assert number.isdigit()
        db.scalar.assert_awaited()

    asyncio.run(_run())


def test_generate_unique_card_number_rejects_exhausted_collisions():
    """Проверяет, что занятые номера заканчиваются отказом, а не повтором чужой карты."""

    async def _run():
        db = MagicMock()
        db.scalar = AsyncMock(return_value="existing-card")
        with pytest.raises(HTTPException) as captured:
            await generate_unique_card_number(db, max_attempts=3)
        assert captured.value.status_code == 500
        assert db.scalar.await_count == 3

    asyncio.run(_run())


@pytest.mark.parametrize(
    ("transfer_type", "destination"),
    [("card", "4276111122229999"), ("phone", "79990000000"), ("account", "40817810000000000001")],
)
def test_transfer_404_omits_destination_from_log(
    monkeypatch: pytest.MonkeyPatch,
    transfer_type: str,
    destination: str,
) -> None:
    """Исключает реквизит получателя из журнала при отказе 404 для каждого способа перевода."""
    logged_errors: list[tuple[str, str]] = []

    class _DbSessionCtx:
        """Минимальный async-менеджер сессии для проверки маршрута без БД."""

        async def __aenter__(self) -> "_DbSessionCtx":
            """Возвращает объект-заглушку сессии."""
            return self

        async def __aexit__(self, exc_type, exc, tb) -> None:
            """Завершает контекстный менеджер без действий."""
            return None

        async def scalar(self, stmt) -> None:
            """Возвращает отсутствие записи, чтобы дойти до ветки 404."""
            return None

    monkeypatch.setattr(bank_router, "get_db", _DbSessionCtx)
    monkeypatch.setattr(bank_router, "log_error", lambda tag, msg: logged_errors.append((tag, msg)))

    req = TransferRequest(
        from_account_id="acc-1",
        amount=Decimal("100.00"),
        transfer_type=transfer_type,
        destination=destination,
        idempotency_key="idem-404-log",
    )

    async def _run() -> None:
        with pytest.raises(HTTPException) as exc_info:
            await bank_router.transfer_money(req, request=None, response=None, x_idempotency_key="idem-404-log")
        assert exc_info.value.status_code == 404

    asyncio.run(_run())
    assert len(logged_errors) == 1
    assert logged_errors[0] == ("BankAPI", "Получатель перевода не найден")
