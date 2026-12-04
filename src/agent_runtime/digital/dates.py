"""Проверяет дату и время условий контракта перед выбором шаблона или автором."""

import re
from datetime import UTC, datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_DATE_WITH_TIME = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}")


def parse_contract_datetime(raw: str | None, timezone: str) -> datetime | None:
    """Возвращает ISO-дату с явным смещением или однозначным местным временем.

    Вызывает:
        ValueError: Время отсутствует, пояс неизвестен или местное время неоднозначно либо пропущено.
    """
    if raw is None:
        return None
    text = raw.strip()
    if not _DATE_WITH_TIME.match(text):
        raise ValueError("Укажи дату и время в формате ГГГГ-ММ-ДДTЧЧ:ММ.")
    try:
        zone = ZoneInfo(timezone)
        parsed = datetime.fromisoformat(text)
    except (ZoneInfoNotFoundError, ValueError):
        raise ValueError("Некорректная дата, время или часовой пояс контракта.") from None
    if parsed.tzinfo is not None:
        return parsed

    first = parsed.replace(tzinfo=zone, fold=0)
    second = parsed.replace(tzinfo=zone, fold=1)
    if first.utcoffset() != second.utcoffset():
        first_round_trip = first.astimezone(UTC).astimezone(zone).replace(tzinfo=None)
        if first_round_trip != parsed:
            raise ValueError("Местное время пропущено при смене часового пояса. Укажи другое время.")
        raise ValueError("У местного времени два возможных смещения. Укажи смещение в ISO-дате.")
    return first
