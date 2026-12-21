"""Описывает договорённые единицы параллелизма обработчиков и передач."""


def descriptor(value: int, editable: bool = True) -> dict:
    """Передаёт UI диапазон, значение, единицу и доступность настройки."""
    return {"value": value, "min": 1, "max": 32, "unit": "files", "editable": editable}


def transfers(profile: dict) -> int:
    """Использует три передачи для старых профилей и повреждённой настройки."""
    value = profile.get("transfer_limit")
    return value if type(value) is int and 1 <= value <= 32 else 3
