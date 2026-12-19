"""Предоставляет консольный журнал и разбор безопасных технических деталей."""

from collections.abc import Callable

__all__ = [
    "log_error",
    "log_info",
    "log_success",
    "log_warning",
]


def __getattr__(name: str) -> Callable[[str, str], None]:
    """Загружает консольный журнал по запросу, чтобы сборщик метрик работал без colorama."""
    if name not in __all__:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")

    from . import console

    return getattr(console, name)
