"""Определяет общие типы маршрутизации, исключения моделей и проверку идентификаторов и сумм."""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
from typing import Literal

Route = Literal["answer", "clarify", "rag", "bank", "invest", "digital", "analytics"]

_MAX_IDENTIFIER_LENGTH = 128
_FORBIDDEN_ID_FRAGMENTS = ("/", "\\", "?", "#", "%", "..")


class ModelCallError(Exception):
    """Обозначает отказ транспорта или непригодный ответ модельного сервиса."""


class AnalyticsAccessDenied(Exception):
    """Обозначает явный отказ источника в доступе к аналитическим данным."""


def validate_approval(value: object) -> bool:
    """Принимает только явное логическое решение, исключая неявное согласие по непустой строке."""
    if not isinstance(value, bool):
        raise ValueError("Требуется явное согласие или отказ.")
    return value


def validate_identifier(value: object, *, field_name: str = "id") -> str:
    """Проверяет идентификатор пути и потока на отсутствие инъекций и опасных символов.

    Аргументы:
        value: Проверяемое значение идентификатора.
        field_name: Имя поля для сообщения об ошибке.

    Возвращает:
        Очищенный непустой идентификатор.

    Вызывает:
        ValueError: Значение пустое, равно ``.``/``..``, слишком длинное или содержит запрещённые символы.
    """
    if not isinstance(value, str):
        raise ValueError(f"Поле {field_name} должно быть строкой.")
    cleaned = value.strip()
    if not cleaned or len(cleaned) > _MAX_IDENTIFIER_LENGTH:
        raise ValueError(f"Поле {field_name} должно содержать от 1 до {_MAX_IDENTIFIER_LENGTH} символов.")
    if cleaned in (".", "..") or any(fragment in cleaned for fragment in _FORBIDDEN_ID_FRAGMENTS):
        raise ValueError(f"Поле {field_name} содержит запрещённые символы пути.")
    if any(ord(ch) <= 32 or ord(ch) == 127 for ch in cleaned):
        raise ValueError(f"Поле {field_name} содержит управляющие или пробельные символы.")
    return cleaned


def mask_account_number(account_number: object) -> str:
    """Возвращает сокращённое маскированное представление номера счёта.

    Аргументы:
        account_number: Номер счёта или пустое значение.

    Возвращает:
        Строку вида ``****0001`` или ``****``.
    """
    if account_number is None:
        return "****"
    cleaned = str(account_number).strip()
    if len(cleaned) >= 4:
        return f"****{cleaned[-4:]}"
    return "****"


def validate_money(
    value: object,
    *,
    require_positive: bool = True,
    allow_more_decimals: bool = False,
) -> Decimal:
    """Преобразует денежное значение в точный Decimal и проверяет его границы.

    Аргументы:
        value: Денежная величина в виде ``Decimal``, ``int`` или строки.
        require_positive: Требовать строго положительное значение (``> 0``).
        allow_more_decimals: Допускать округление с более чем двумя знаками после запятой.

    Возвращает:
        Нормализованный ``Decimal`` с двумя знаками после запятой.

    Вызывает:
        ValueError: Значение не является конечной допустимой суммой.
    """
    if isinstance(value, bool) or value is None:
        raise ValueError("Денежная сумма должна быть числом или строкой.")
    if isinstance(value, Decimal):
        parsed = value
    elif isinstance(value, int):
        parsed = Decimal(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("Денежная сумма не может быть пустой.")
        try:
            parsed = Decimal(text)
        except InvalidOperation:
            raise ValueError("Некорректный формат денежной суммы.") from None
    else:
        raise ValueError("Неподдерживаемый тип денежной суммы.")

    if not parsed.is_finite():
        raise ValueError("Денежная сумма должна быть конечным числом.")
    if require_positive and parsed <= Decimal("0"):
        raise ValueError("Денежная сумма должна быть строго больше нуля.")
    if not require_positive and parsed < Decimal("0"):
        raise ValueError("Денежная сумма не может быть отрицательной.")
    exponent = parsed.as_tuple().exponent
    if not allow_more_decimals and isinstance(exponent, int) and exponent < -2:
        raise ValueError("Денежная сумма не может содержать более двух знаков после запятой.")
    try:
        return parsed.quantize(Decimal("0.01"))
    except InvalidOperation:
        raise ValueError("Денежная сумма выходит за допустимые пределы точности.") from None


def format_money(amount: Decimal) -> str:
    """Форматирует денежную сумму в строку с двумя знаками после запятой.

    Аргументы:
        amount: Конечная сумма ``Decimal``.

    Возвращает:
        Строку вида ``1000.00``.

    Вызывает:
        ValueError: Сумма не является конечным ``Decimal`` или выходит за точность контекста.
    """
    if not isinstance(amount, Decimal) or not amount.is_finite():
        raise ValueError("Денежная сумма должна быть конечным числом.")
    try:
        return f"{amount.quantize(Decimal('0.01')):.2f}"
    except InvalidOperation:
        raise ValueError("Денежная сумма выходит за допустимые пределы точности.") from None
