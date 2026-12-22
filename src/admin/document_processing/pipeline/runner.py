"""Ограничивает работу парсеров отдельным процессом и выдаёт только завершённый JSONL."""

from collections.abc import Callable, Iterable, Iterator
from contextlib import suppress
from hashlib import sha256
from math import isfinite
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic
from typing import BinaryIO
from uuid import uuid4

from . import progress as stages_log
from ..artifacts.jsonl import write_artifact
from ..artifacts.reading_order import structure
from ..contracts import Block, Document, Result, Stage
from ..extractors.pdf.analysis import OCR
from .formats import MAX_SOURCE, detect_format
from .offline import offline

_MAX_OUTPUT = 512 << 20
_MAX_RSS = 1536 << 20


def _parse(path: Path, fmt: str, ocr: OCR | None):
    """Выбирает профильный парсер по фактическому формату источника."""
    if fmt in {"png", "jpeg", "tiff", "bmp", "webp", "pdf"}:
        from ..extractors.visual import extract

        return extract(path, fmt, ocr)
    if fmt in {"doc", "xls", "ppt"}:
        from ..extractors.poi import extract
    elif fmt in {"docx", "xlsx", "pptx", "odt", "rtf"}:
        from ..extractors.office import extract
    else:
        from ..extractors.text import extract
    return (), extract(path, fmt), ()


def _bounded(blocks: Iterable[Block], output: BinaryIO) -> Iterator[Block]:
    """Ограничивает число блоков и размер выходного потока при записи артефакта."""
    for i, block in enumerate(blocks):
        if i >= 500000 or output.tell() > _MAX_OUTPUT:
            raise ValueError("Превышен лимит результата")
        if block.table is not None:
            stages_log.mark("tables")
        yield block


def _worker(
    source: Path,
    dest: Path,
    name: str,
    digest: str,
    identifier: str,
    ocr: OCR | None,
    correction: tuple[Path, Path, str] | None = None,
) -> None:
    """Изолирует ошибки сторонних библиотек, не передавая содержимое исключений в журнал."""
    try:
        offline()
        if correction:
            from ..correction.runner import run_pass

            run_pass(source, dest, *correction)
            return
        stages_log.start(dest.with_suffix(".stages"))
        fmt = detect_format(source)
        pages, blocks, warnings = _parse(source, fmt, ocr)
        from ..ocr.pipeline import LocalOCR

        header = Document(
            document_id=identifier,
            original_sha256=digest,
            filename=name,
            actual_format=fmt,
            pages=pages,
            models=ocr.models if isinstance(ocr, LocalOCR) else (),
            warnings=warnings,
        )
        stages = [Stage(name="extraction", status="completed")]
        if "ocr_required" in warnings:
            stages.append(Stage(name="ocr", status="pending"))
        elif any(page.method in {"ocr", "mixed"} for page in pages):
            stages.append(Stage(name="ocr", status="completed"))
        if fmt == "pdf":
            state = (
                "failed" if "pdf_incomplete" in warnings else "pending" if "ocr_required" in warnings else "completed"
            )
            stages.append(Stage(name="pdf_validation", status=state))
        with source.open("rb") as original, dest.open("wb") as output:
            stages_log.mark("structure")
            ordered = structure(blocks, pages)
            write_artifact(output, original, header, _bounded(ordered, output), Result(stages=tuple(stages)))
    except Exception as exc:
        # Между процессами передаётся только имя класса ошибки, без произвольных данных парсера.
        dest.with_suffix(".error").write_text(type(exc).__name__, encoding="utf-8")
        raise SystemExit(1) from None


def _run(
    source: Path,
    dest: Path,
    name: str,
    digest: str,
    identifier: str,
    timeout: float,
    ocr: OCR | None = None,
    correction: tuple[Path, Path, str] | None = None,
    progress: Callable[[str], None] | None = None,
) -> None:
    """Запускает дочерний процесс извлечения или коррекции под контролем времени и памяти."""
    import psutil

    delivered = set()
    events = dest.with_suffix(".stages")

    def notify() -> None:
        if progress is None or not events.is_file():
            return
        with events.open("rb") as stream:
            for stage in stream.read(64).split(b"\n")[:-1]:
                if stage in {b"ocr", b"structure", b"tables"} and stage not in delivered:
                    progress(stage.decode("ascii"))
                    delivered.add(stage)

    child = get_context("spawn").Process(target=_worker, args=(source, dest, name, digest, identifier, ocr, correction))
    limit = {"sage": 3 << 30, "qwen": 7 << 30}.get(correction[2], _MAX_RSS) if correction else _MAX_RSS
    deadline = monotonic() + timeout
    child.start()
    children = []
    try:
        while child.is_alive():
            if monotonic() > deadline:
                raise TimeoutError("Истекло время извлечения документа")
            try:
                process = psutil.Process(child.pid)
                children = process.children(recursive=True)
                if sum(p.memory_info().rss for p in [process, *children]) > limit:
                    raise ValueError("Парсер превысил лимит памяти")
            except psutil.NoSuchProcess:
                pass
            child.join(timeout=0.1)
            notify()
        notify()
        if child.exitcode != 0 or not dest.exists():
            error = dest.with_suffix(".error")
            reason = error.read_text(encoding="utf-8")[:64] if error.is_file() else "сбой парсера"
            if reason == "PasswordRequired":
                raise ValueError("PDF защищён паролем.")
            raise ValueError(f"Не удалось извлечь документ ({reason})")
        if not 0 < dest.stat().st_size <= _MAX_OUTPUT:
            raise ValueError("Превышен лимит размера результата")
    finally:
        descendants = set(children)
        try:
            if child.is_alive():
                # После последней проверки памяти парсер мог успеть запустить JVM.
                with suppress(psutil.NoSuchProcess):
                    process = psutil.Process(child.pid)
                    process.suspend()
                    descendants.update(process.children(recursive=True))
            for process in descendants:
                with suppress(psutil.NoSuchProcess):
                    process.kill()
        finally:
            if child.is_alive():
                child.kill()
            child.join()
            child.close()
            # В POSIX потомки могут оставаться зомби до завершения их родителя.
            if descendants:
                psutil.wait_procs(descendants, timeout=3)


def extract_file(
    path: Path,
    output: BinaryIO,
    *,
    document_id: str | None = None,
    timeout: float = 120,
    ocr: OCR | None = None,
    model_dir: Path | None = None,
    correction_dir: Path | None = None,
    checkpoint_dir: Path | None = None,
    local_pdf_review: bool = False,
    progress: Callable[[str], None] | None = None,
) -> Document:
    """Извлекает документ с локальными моделями или переданным обработчиком областей."""
    if checkpoint_dir is not None and correction_dir is None:
        raise ValueError("Для контрольных точек нужен каталог коррекции")
    if model_dir is not None:
        from ..ocr.pipeline import LocalOCR

        if ocr is not None:
            raise ValueError("Одновременно заданы обработчик и каталог моделей OCR")
        ocr = LocalOCR(model_dir.resolve(strict=True), local_pdf_review=local_pdf_review)
    if not isfinite(timeout) or timeout <= 0:
        raise ValueError("Нужно положительное время ожидания")
    if not path.is_file() or not 0 < path.stat().st_size <= MAX_SOURCE:
        raise ValueError("Необходим непустой файл размером до 256 МиБ")
    if output.seekable() and output.seek(0, 2):
        raise ValueError("Нужен пустой поток для результата")
    with TemporaryDirectory(prefix="document-") as temp:
        source = Path(temp) / ("source" + path.suffix)
        dest = Path(temp) / "result.jsonl"
        digest = sha256()
        with path.open("rb") as stream, source.open("wb") as snapshot:
            for data in iter(lambda: stream.read(1 << 20), b""):
                if snapshot.tell() + len(data) > MAX_SOURCE:
                    raise ValueError("Превышен лимит размера источника")
                snapshot.write(data)
                digest.update(data)
        identifier = document_id or str(uuid4())
        if progress:
            progress("extraction")
        _run(source, dest, path.name, digest.hexdigest(), identifier, timeout, ocr, progress=progress)
        if correction_dir is not None:
            from ..correction.runner import checkpoint, private_path, verify_checkpoint

            if progress:
                progress("correction")
            models = correction_dir.resolve(strict=True)
            if not models.is_dir():
                raise ValueError("Некорректный каталог коррекции")
            directory = checkpoint_dir or Path(temp)
            private_path(directory, directory=True)
            for method in ("rules", "sage", "qwen", "verify"):
                saved = checkpoint(directory, method, dest, models)
                if saved.exists():
                    verify_checkpoint(saved, source, method)
                else:
                    with TemporaryDirectory(dir=directory) as work:
                        pending = Path(work) / saved.name
                        _run(
                            source,
                            pending,
                            path.name,
                            digest.hexdigest(),
                            identifier,
                            timeout,
                            correction=(dest, models, method),
                        )
                        pending.replace(saved)
                dest = saved
        if progress:
            progress("quality")
        with dest.open("rb") as result:
            header = Document.model_validate_json(result.readline(16 << 20))
            result.seek(0)
            for data in iter(lambda: result.read(1 << 20), b""):
                if output.write(data) != len(data):
                    raise OSError("Не удалось полностью записать результат извлечения")
            output.flush()
            return header
