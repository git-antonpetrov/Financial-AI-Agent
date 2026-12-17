"""Выполняет один проход исправлений над проверенным артефактом."""

from collections.abc import Iterator
from hashlib import file_digest, sha256
import os
from pathlib import Path
import stat
from tempfile import TemporaryFile
from typing import BinaryIO

from .contracts import Block, Result, Stage
from .models import Component
from .pipeline import read_artifact, write_artifact

_LIMIT = 512 << 20
_VERSION = "1"


def private_path(path: Path, *, directory: bool = False) -> None:
    """Отклоняет подмены и открытый для других пользователей кэш POSIX."""
    if directory:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("Недопустимый объект контрольной точки")
    if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise PermissionError("Для контрольной точки нужен приватный каталог и закрытые файлы")


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def checkpoint(directory: Path, method: str, previous: Path, models: Path) -> Path:
    """Разделяет результаты по входному артефакту, версии алгоритма и весам."""
    key = sha256(f"{_VERSION}/{method}/{_digest(previous)}".encode())
    path = models / ("qwen.gguf" if method == "qwen" else "sage")
    if method in {"sage", "qwen"}:
        key.update(b"enabled" if path.exists() else b"disabled")
        files = sorted(path.rglob("*")) if method == "sage" else [path]
        for item in files:
            if item.is_file():
                key.update(str(item.relative_to(models)).encode())
                key.update(_digest(item).encode())
    return directory / f"{method}-{key.hexdigest()}.jsonl"


def _change(block: Block, method: str, engine, before: str, after: str) -> Block:
    from .proposals import process

    if block.table is None:
        return process(block, method, engine, before, after)
    # В таблицах разрешены лишь равнодлинные замены. Исходные ячейки сохраняются.
    plain = block.model_copy(
        update={"table": None, "block_type": "text", "quality_flags": (*block.quality_flags, "table_cells")}
    )
    updated = process(plain, method, engine, before, after)
    if updated.corrected_text is not None and len(updated.corrected_text) != len(block.raw_text):
        raise ValueError("Нарушена привязка исправлений таблицы")
    return updated.model_copy(
        update={
            "table": block.table,
            "block_type": "table",
            "quality_flags": tuple(flag for flag in updated.quality_flags if flag != "table_cells"),
        }
    )


def _blocks(stream: BinaryIO) -> Iterator[Block]:
    stream.seek(0)
    for line in stream:
        yield Block.model_validate_json(line)


def _correct(stream: BinaryIO, output: BinaryIO, method: str, engine) -> bool:
    """Передаёт соседние фрагменты без загрузки всего документа в память."""
    blocks = _blocks(stream)
    current = next(blocks, None)
    before = ""
    uncertain = False
    while current is not None:
        following = next(blocks, None)
        after = following.raw_text[:120] if following else ""
        updated = _change(current, method, engine, before, after)
        uncertain |= "correction_uncertain" in updated.quality_flags
        line = updated.model_dump_json().encode() + b"\n"
        if len(line) > 16 << 20 or output.tell() + len(line) > _LIMIT:
            raise ValueError("Превышен размер исправленного текста")
        output.write(line)
        before = current.raw_text[-120:]
        current = following
    return uncertain


def _engine(method: str, models: Path):
    if method == "sage" and (models / "sage").is_dir():
        from .local_correctors import Sage

        return Sage(models)
    if method == "qwen" and (models / "qwen.gguf").is_file():
        from .local_correctors import Qwen

        return Qwen(models)
    return None


def run_pass(source: Path, output: Path, previous: Path, models: Path, method: str) -> None:
    """Проверяет вход и формирует контрольную точку только для завершённой стадии."""
    with TemporaryFile() as data, TemporaryFile() as corrected:

        def spool(block: Block) -> None:
            data.write(block.model_dump_json().encode() + b"\n")

        with previous.open("rb") as artifact, source.open("rb") as original:
            header, result, _ = read_artifact(artifact, original, spool)

        engine = _engine(method, models)
        skipped = engine is None and method in {"sage", "qwen"}
        uncertain = not skipped and _correct(data, corrected, method, engine)
        stage = Stage(
            name=method,
            status="skipped" if skipped else "pending" if uncertain else "completed",
            warnings=("correction_uncertain",) if uncertain else (),
        )
        if engine is not None:
            component = Component(name=method, version=engine.version)
            header = header.model_copy(update={"models": (*header.models, component)})
        marker = Component(name=f"correction-{method}", version=_VERSION, sha256=output.stem.split("-")[-1])
        header = header.model_copy(update={"algorithms": (*header.algorithms, marker)})
        final = Result(stages=(*result.stages, stage), warnings=result.warnings)
        with (
            source.open("rb") as original,
            open(output, "xb", opener=lambda path, flags: os.open(path, flags, 0o600)) as stream,
        ):
            write_artifact(stream, original, header, _blocks(data if skipped else corrected), final)


def verify_checkpoint(path: Path, source: Path, method: str) -> None:
    """Отвергает обрыв сохранённого файла и результат другой стадии."""
    private_path(path)
    with path.open("rb") as artifact, source.open("rb") as original:
        header, result, _ = read_artifact(artifact, original, lambda _: None)
        expected = Component(name=f"correction-{method}", version=_VERSION, sha256=path.stem.split("-")[-1])
        if result.stages[-1].name != method or not header.algorithms or header.algorithms[-1] != expected:
            raise ValueError("Неверная стадия контрольной точки")
