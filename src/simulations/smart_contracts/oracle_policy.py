"""Проверяет источники именованных событий учебного смарт-контракта."""

import re
from collections.abc import Mapping
from typing import Any

_NAME = re.compile(r"[A-Za-z0-9_.-]{1,64}")


def contract_event_name(value: object) -> str:
    """Возвращает каноническое имя события или явно указанного источника."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Имя события или источника не может быть пустым")
    if _NAME.fullmatch(value.strip()) is None:
        raise ValueError("Имя события или источника содержит недопустимые символы")
    return value.strip()


def contract_oracle_name(value: str | None) -> str:
    """Возвращает имя источника, применяя стандартное имя при его отсутствии."""
    return contract_event_name((value or "").strip() or "default_oracle")


def _names(value: object) -> frozenset[str]:
    """Возвращает множество имён из списка условий контракта."""
    if value is None:
        return frozenset()
    if not isinstance(value, (list, tuple)):
        raise ValueError("Имена событий и источников задаются списком")
    return frozenset(contract_event_name(item) for item in value)


def contract_oracle_sources(spec: Mapping[str, Any]) -> dict[str, frozenset[str]]:
    """Возвращает разрешённые источники для каждого объявленного именованного события.

    Общий список источников действует для всех событий при отсутствии отдельной карты.
    Непустая карта покрывает все события, а её значения входят в общий список.
    """
    required = _names(spec.get("required_events"))
    allowed = _names(spec.get("allowed_events")) or required
    trusted = _names(spec.get("trusted_oracles"))
    if not required.issubset(allowed):
        raise ValueError("Обязательное событие отсутствует в списке разрешённых событий")
    if allowed and not trusted:
        raise ValueError("Именованные события требуют доверенных источников")

    raw_mapping = spec.get("event_oracles")
    if raw_mapping is None:
        return dict.fromkeys(allowed, trusted)
    if not isinstance(raw_mapping, Mapping):
        raise ValueError("Карта источников должна быть словарём")
    if not raw_mapping:
        return dict.fromkeys(allowed, trusted)

    mapping: dict[str, frozenset[str]] = {}
    for event, sources in raw_mapping.items():
        name = contract_event_name(event)
        valid_sources = _names(sources)
        if name in mapping or name not in allowed or not valid_sources or not valid_sources.issubset(trusted):
            raise ValueError("Карта содержит неоднозначное событие или недопустимые источники")
        mapping[name] = valid_sources
    if mapping.keys() != allowed:
        raise ValueError("Карта источников должна содержать все разрешённые события")
    return mapping
