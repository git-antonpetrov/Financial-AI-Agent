"""Определяет общие типы маршрутизации, исключения моделей и проверку идентификаторов и сумм."""

from __future__ import annotations

from decimal import Decimal, InvalidOperation
import re
from typing import Literal

Route = Literal["answer", "clarify", "rag", "bank", "invest", "digital", "analytics"]
MAX_MESSAGE_LENGTH = 8192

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


_MASKED_PAN_PATTERN = re.compile(r"\d{4}\*{4,11}\d{4}")
_PAN_SEPARATOR_CHARACTERS = r"\s\-\u00ad\u2010-\u2015\u2212\ufe63\uff0d"
_PAN_SEPARATOR_PATTERN = re.compile(rf"[{_PAN_SEPARATOR_CHARACTERS}]")
_MASKED_WALLET_IN_TEXT_PATTERN = re.compile(
    rf"\d{{4}}[{_PAN_SEPARATOR_CHARACTERS}]*\*{{4,11}}[{_PAN_SEPARATOR_CHARACTERS}]*\d{{4}}"
)
_DIGIT_RUN_PATTERN = re.compile(rf"\d+(?:[{_PAN_SEPARATOR_CHARACTERS}]+\d+)*")
_DIGIT_GROUP_PATTERN = re.compile(r"\d+")


def _mask_pan_like_number(value: object, *, require_ascii: bool) -> str:
    """Маскирует 13–19-значный номер карты или кошелька, оставляя первые и последние четыре цифры."""
    if value is None:
        return "****"
    cleaned = _PAN_SEPARATOR_PATTERN.sub("", str(value))
    if require_ascii and not cleaned.isascii():
        return "****"
    if _MASKED_PAN_PATTERN.fullmatch(cleaned) is not None:
        return f"{cleaned[:4]}********{cleaned[-4:]}"
    if cleaned.isdigit() and 13 <= len(cleaned) <= 19:
        return f"{cleaned[:4]}********{cleaned[-4:]}"
    return "****"


def mask_card_number(card_number: object) -> str:
    """Маскирует номер карты из 13–19 цифр, оставляя не более первых и последних четырёх цифр.

    Аргументы:
        card_number: Номер карты, уже маскированная строка или произвольное значение.

    Возвращает:
        Маскированный номер вида ``4276********9012`` или ``****`` для коротких/неподходящих значений.
    """
    return _mask_pan_like_number(card_number, require_ascii=False)


def mask_wallet_number(wallet_number: object) -> str:
    """Маскирует номер кошелька из 13–19 цифр, оставляя не более первых и последних четырёх цифр.

    Аргументы:
        wallet_number: Исходный номер кошелька, уже маскированная строка или произвольное значение.

    Возвращает:
        Маскированный номер вида ``5987********8765`` или ``****`` для коротких и неподходящих значений.
    """
    return _mask_pan_like_number(wallet_number, require_ascii=True)


def normalize_wallet_identifier(identifier: str) -> str:
    """Сводит 13–19-значный номер кошелька с разделителями к компактной цифровой строке.

    Аргументы:
        identifier: Строковый идентификатор или номер кошелька получателя.

    Возвращает:
        Компактную строку цифр при 13–19 ASCII-цифрах либо очищенный исходный идентификатор.
    """
    cleaned = identifier.strip()
    compact = _PAN_SEPARATOR_PATTERN.sub("", cleaned)
    if compact.isascii() and compact.isdigit() and 13 <= len(compact) <= 19:
        return compact
    return cleaned


def _add_digit_span(spans: list[tuple[int, int, bool]], start: int, stop: int) -> None:
    """Добавляет непересекающийся фрагмент либо скрывает объединённую неоднозначную область."""
    if spans and start < spans[-1][1]:
        previous_start, previous_stop, _ = spans[-1]
        spans[-1] = (previous_start, max(previous_stop, stop), False)
    else:
        spans.append((start, stop, True))


def _collect_digit_spans(run: str) -> list[tuple[int, int, bool]]:
    """Объединяет пересечения кандидатов 13–19 цифр и помечает неоднозначные области."""
    groups = list(_DIGIT_GROUP_PATTERN.finditer(run))
    spans: list[tuple[int, int, bool]] = []
    for start, first in enumerate(groups):
        first_size = len(first.group())
        if 13 <= first_size <= 19:
            _add_digit_span(spans, first.start(), first.end())
        if not 4 <= first_size <= 6:
            continue
        total = first_size
        for offset, group in enumerate(groups[start + 1 : start + 6], 1):
            size = len(group.group())
            total += size
            if total > 19:
                break
            if total >= 13 and (size <= 7 or (offset == 1 and size <= 15)):
                _add_digit_span(spans, first.start(), group.end())
            if not 3 <= size <= 8:
                break
    if not spans and len(groups) > 1 and 13 <= sum(len(group.group()) for group in groups) <= 19:
        return [(0, len(run), False)]
    return spans


def mask_card_references(text: str) -> tuple[str, dict[str, str | None]]:
    """Скрывает номера карт и возвращает локальные соответствия однозначных масок."""
    parts: list[str] = []
    references: dict[str, str | None] = {}
    cursor = 0
    for run in _DIGIT_RUN_PATTERN.finditer(text):
        for begin, end, unambiguous in _collect_digit_spans(run.group()):
            start, stop = run.start() + begin, run.start() + end
            digits = "".join(character for character in text[start:stop] if character.isdecimal())
            mask = mask_card_number(digits) if unambiguous else "****"
            if unambiguous and digits.isascii():
                previous = references.setdefault(mask, digits)
                if previous != digits:
                    references[mask] = None
            parts.extend((text[cursor:start], mask))
            cursor = stop
    for existing in _MASKED_PAN_PATTERN.finditer(text):
        mask = mask_card_number(existing.group())
        if mask in references:
            references[mask] = None
    parts.append(text[cursor:])
    return "".join(parts), references


def sanitize_card_text(text: str | None, *, raw_card: str | None = None) -> str | None:
    """Маскирует номера карт (13–19 цифр), если они встретились в текстовом описании.

    Аргументы:
        text: Исходный текст или ``None``.
        raw_card: Явный номер карты, который также требуется заменить на маску.

    Возвращает:
        Текст с замаскированными номерами карт либо ``None``.
    """
    if text is None:
        return None
    sanitized = text
    if raw_card and sum(ch.isdigit() for ch in raw_card) >= 12:
        sanitized = sanitized.replace(raw_card, mask_card_number(raw_card))
    return mask_card_references(sanitized)[0]


def mask_wallet_references(text: str) -> tuple[str, dict[str, str | None]]:
    """Скрывает 13–19-значные номера кошельков и возвращает соответствия однозначных масок.

    Аргументы:
        text: Исходный текст сообщения или описания.

    Возвращает:
        Кортеж ``(маскированный_текст, словарь_соответствий)``, где неоднозначные маски
        помечены значением ``None``.
    """
    parts: list[str] = []
    references: dict[str, str | None] = {}
    cursor = 0
    for run in _DIGIT_RUN_PATTERN.finditer(text):
        for begin, end, unambiguous in _collect_digit_spans(run.group()):
            start, stop = run.start() + begin, run.start() + end
            digits = "".join(character for character in text[start:stop] if character.isdecimal())
            mask = mask_wallet_number(digits) if unambiguous and digits.isascii() else "****"
            if unambiguous and digits.isascii() and mask != "****":
                previous = references.setdefault(mask, digits)
                if previous != digits:
                    references[mask] = None
            parts.extend((text[cursor:start], mask))
            cursor = stop
    for existing in _MASKED_WALLET_IN_TEXT_PATTERN.finditer(text):
        mask = mask_wallet_number(existing.group())
        if mask in references:
            references[mask] = None
    parts.append(text[cursor:])
    return "".join(parts), references


def sanitize_wallet_text(text: str | None, *, raw_wallet: str | None = None) -> str | None:
    """Маскирует номера кошельков и карт (13–19 цифр), если они встретились в тексте.

    Аргументы:
        text: Исходный текст или ``None``.
        raw_wallet: Явный номер кошелька, который также требуется заменить на маску.

    Возвращает:
        Текст с замаскированными номерами кошельков либо ``None``.
    """
    if text is None:
        return None
    sanitized = text
    if raw_wallet and sum(ch.isdigit() for ch in raw_wallet) >= 12:
        sanitized = sanitized.replace(raw_wallet, mask_wallet_number(raw_wallet))
    return mask_wallet_references(sanitized)[0]
