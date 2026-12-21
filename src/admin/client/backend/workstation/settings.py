"""Хранит профиль и результаты измерений рабочей станции."""

import json
import math
import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from tempfile import NamedTemporaryFile

_MODELS = ("qwen3-1.7b", "qwen3-4b", "qwen2.5-7b", "qwen3-8b")
_GIB = 1 << 30
_MAX_FILES = 32


def root_path() -> Path:
    """Выбирает каталог рабочей станции, общий между процессами и сеансами."""
    if os.name == "nt":
        parent = Path(os.environ.get("PROGRAMDATA", "C:/ProgramData"))
    else:
        parent = Path("/Library/Application Support" if sys.platform == "darwin" else "/var/lib")
    return Path(os.environ.get("FAA_WORKSTATION_ROOT", parent / "Financial-AI-Agent" / "workstation")).resolve()


def _defaults() -> dict:
    """Возвращает настройки до первого выбора."""
    return {"configured": False, "location": "server", "model": _MODELS[0], "limit": 1, "benchmark": ""}


def _validate(location: str, model: str, limit: int) -> None:
    """Проверяет модель, место и лимит обработки."""
    if (
        location not in ("local", "server")
        or model not in _MODELS
        or type(limit) is not int
        or not 1 <= limit <= _MAX_FILES
    ):
        raise ValueError("Недопустимые параметры обработки документов")


def load(root: Path) -> dict:
    """Читает атомарно опубликованный выбор или безопасные исходные значения."""
    try:
        data = json.loads((root / "workstation.json").read_text(encoding="utf-8"))
        _validate(data["location"], data["model"], data["limit"])
        if type(data["configured"]) is not bool or not isinstance(data["benchmark"], str):
            return _defaults()
        return {key: data[key] for key in (*_defaults(), "measurement", "transfer_limit") if key in data}
    except (FileNotFoundError, TypeError, KeyError, ValueError):
        return _defaults()


def _publish(root: Path, data: dict) -> None:
    """Атомарно заменяет настройки после записи на диск."""
    file = NamedTemporaryFile(mode="w", dir=root, encoding="utf8", delete=False)
    path = Path(file.name)
    try:
        with file:
            json.dump(data, file, ensure_ascii=False, allow_nan=False)
            file.flush()
            os.fsync(file.fileno())
        path.replace(root / "workstation.json")
    finally:
        path.unlink(missing_ok=True)


@contextmanager
def _lock(root: Path, name: str, wait: bool = False) -> Iterator[int]:
    """Закрытие дескриптора освобождает блокировку и при аварии процесса."""
    with (root / name).open("a+b") as stream:
        if os.name == "nt":
            import msvcrt

            stream.seek(0)
            try:
                msvcrt.locking(stream.fileno(), msvcrt.LK_LOCK if wait else msvcrt.LK_NBLCK, 1)
            except PermissionError as exc:
                raise BlockingIOError("Ресурс занят") from exc
        else:
            import fcntl

            fcntl.flock(stream, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        yield stream.fileno()


def save(
    root: Path,
    location: str,
    model: str,
    limit: int,
    benchmark: str | None = None,
    *,
    transfer_limit: int | None = None,
) -> None:
    """Сохраняет выбор независимо от рекомендации и наличия весов."""
    _validate(location, model, limit)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _lock(root, "admission.lock", wait=True):
        data = load(root)
        measured = data.get("measurement", {})
        if not isinstance(measured, dict) or measured.get("model", data["model"]) != model or benchmark is not None:
            data.pop("measurement", None)
            data["benchmark"] = benchmark or ""
        if transfer_limit is not None:
            _validate(location, model, transfer_limit)
            data["transfer_limit"] = transfer_limit
        data.update(configured=True, location=location, model=model, limit=limit)
        _publish(root, data)


def save_benchmark(root: Path, model: str, seconds: float, peak: int, stable: bool) -> None:
    """Запоминает фактический прогон, не меняя выбор и лимит администратора."""
    _validate("local", model, 1)
    if not math.isfinite(seconds) or seconds < 0 or type(peak) is not int or peak < 0 or type(stable) is not bool:
        raise ValueError("Некорректный результат теста")
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    with _lock(root, "admission.lock", wait=True):
        data = load(root)
        data["measurement"] = {"model": model, "peak": peak, "seconds": seconds, "stable": stable}
        status = "успешно" if stable else "ошибка"
        data["benchmark"] = f"{model} — {status}, {seconds:.1f} с, пик ОЗУ {peak / _GIB:.2f} ГиБ"
        _publish(root, data)
