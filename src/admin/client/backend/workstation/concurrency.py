"""Ограничивает число обработчиков на всей рабочей станции."""

from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path

from .settings import _MAX_FILES, _lock, load

_RESERVATIONS: ContextVar[tuple[int, ...]] = ContextVar("workstation_reservations", default=())


@contextmanager
def slot(root: Path) -> Iterator[None]:
    """Считает и старшие занятые места после уменьшения общего лимита."""
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _lock(root, "admission.lock", wait=True):
        limit = load(root)["limit"]
        occupied = 0
        free = None
        for i in range(_MAX_FILES):
            name = f"document-{i}.lock"
            if free and not (root / name).exists():
                continue
            try:
                with _lock(root, name):
                    free = free or name
            except BlockingIOError:
                occupied += 1
                if occupied >= limit:
                    raise BlockingIOError("Лимит одновременной обработки исчерпан") from None
        if free is None:
            raise BlockingIOError("Все места заняты")
        reservation = _lock(root, free)
        descriptor = reservation.__enter__()
        _RESERVATIONS.set((*_RESERVATIONS.get(), descriptor))
    try:
        yield
    finally:
        _RESERVATIONS.set(tuple(fd for fd in _RESERVATIONS.get() if fd != descriptor))
        reservation.__exit__(None, None, None)
