"""Завершает обработку одной редакции до передачи в индексатор."""

from collections.abc import Callable
import errno
import os
from pathlib import Path
from shutil import copyfileobj
from tempfile import TemporaryDirectory, TemporaryFile
from uuid import UUID, uuid5

from src.admin.document_processing import Result, extract_file, read_artifact
from src.admin.document_processing.correction.models import DEEPSEEK, VISUAL_FORMATS, identify, verify
from src.admin.document_processing.correction.runner import private_path
from src.admin.document_processing.extractors.poi import bundle_path
from src.admin.document_processing.ocr.models import verify_models

from src.admin.servers.shared.documents.store import DocumentStore
from src.admin.servers.shared.documents.uploads import materialize


class ResourcesUnavailable(RuntimeError):
    """Требует ожидания ресурсов без списания попытки обработки файла."""


def _models(fmt: str) -> tuple[Path, Path]:
    ocr = Path(os.environ.get("DOCUMENT_OCR_DIR", "/models/ocr"))
    correction = Path(os.environ.get("DOCUMENT_CORRECTION_DIR", "/models/correction"))
    try:
        verify_models(ocr)
        identify(correction)
        verify(correction / "deepseek.gguf", DEEPSEEK.sha256)
        verify(correction / "deepseek.mmproj.gguf", DEEPSEEK.mmproj_sha256)
        if fmt in {"doc", "xls", "ppt"}:
            root = bundle_path()
            java = root / "runtime" / "bin" / ("java.exe" if os.name == "nt" else "java")
            if not java.is_file() or not (root / "lib" / "OfficeReader.class").is_file():
                raise FileNotFoundError("Отсутствует Apache POI")
    except (OSError, ValueError) as error:
        raise ResourcesUnavailable("Компоненты обработчика не готовы") from error
    return ocr, correction


def _complete(report: Result, fmt: str) -> bool:
    """Проверяет завершение всех обязательных этапов для автоматической публикации.

    Для изображения стадии paddle, deepseek и qwen должны быть completed. Для
    PDF дополнительно требуется pdf_validation. Цифровой PDF без OCR принимает
    skipped у стадий каскада. Скан PDF после OCR имеет стадию ocr и требует
    completed. Для TXT, Office и других форматов без растра skipped допустим.
    """
    required = {"extraction", "paddle", "deepseek", "qwen"}
    if fmt == "pdf":
        required.add("pdf_validation")
    statuses = {stage.name: stage.status for stage in report.stages}
    finished = all(status in {"completed", "skipped"} for status in statuses.values())
    if not finished:
        return False
    if fmt not in VISUAL_FORMATS:
        return required <= {name for name, status in statuses.items() if status in {"completed", "skipped"}}
    if fmt == "pdf" and statuses.get("pdf_validation") != "completed":
        return False
    cascade_done = all(statuses.get(name) == "completed" for name in ("paddle", "deepseek", "qwen"))
    cascade_skipped = all(statuses.get(name) == "skipped" for name in ("paddle", "deepseek", "qwen"))
    if fmt != "pdf":
        return statuses.get("extraction") == "completed" and cascade_done
    if cascade_done:
        return statuses.get("extraction") == "completed"
    return (
        statuses.get("extraction") == "completed"
        and cascade_skipped
        and statuses.get("ocr") not in {"pending", "completed"}
    )


def process(
    store: DocumentStore,
    revision_id: str,
    result_id: str | None,
    work: Path,
    *,
    job_id: str = "initial",
    progress: Callable[[str], None] | None = None,
) -> str:
    """Повторно использует сохранённый результат при восстановлении того же задания."""
    if progress:
        progress("validation")
    revision = store.registry.original(revision_id)
    fmt = revision.actual_format
    server_id = str(uuid5(UUID(revision_id), "server:" + job_id))
    if store.registry.artifacts(revision_id, server_id):
        if not _complete(store.read(revision_id, server_id, lambda _: None), fmt):
            raise ValueError("Сохранён неполный результат обработки")
        return server_id
    if result_id == str(uuid5(UUID(revision_id), "result")):
        if progress:
            progress("revision")
        materialize(store, revision_id, result_id)
    if result_id and _complete(store.read(revision_id, result_id, lambda _: None), fmt):
        return result_id

    ocr, correction = _models(fmt)
    try:
        private_path(work, directory=True)
        with TemporaryDirectory(dir=work) as directory, TemporaryFile(dir=work) as output:
            name = revision.filename
            if not name or name in {".", ".."} or any(c in name for c in "/\\:"):
                raise ValueError("Недопустимое имя оригинала")
            path = Path(directory) / name
            with store.original(revision_id) as source, path.open("xb") as snapshot:
                copyfileobj(source, snapshot, length=1 << 20)
            extract_file(
                path,
                output,
                document_id=revision.document_id,
                timeout=float(os.environ.get("DOCUMENT_TIMEOUT_SECONDS", "1800")),
                model_dir=ocr,
                correction_dir=correction,
                checkpoint_dir=work / "checkpoints",
                progress=progress,
            )
            if progress:
                progress("revision")
            output.seek(0)
            with path.open("rb") as original:
                header, report, _ = read_artifact(output, original, lambda _: None)
                if not _complete(report, fmt):
                    raise ValueError("Не завершены обязательные проверки")
                output.seek(0)
                original.seek(0)
                store.validate(header, original, output, report)
            output.seek(0)
            return store.save(revision_id, output, result_id=server_id)
    except OSError as error:
        if error.errno in {errno.ENOSPC, errno.ENOMEM, errno.EDQUOT}:
            raise ResourcesUnavailable("Недостаточно ресурсов обработчика") from error
        raise
    except MemoryError as error:
        raise ResourcesUnavailable("Недостаточно памяти обработчика") from error
