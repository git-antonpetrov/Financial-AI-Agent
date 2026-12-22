"""Завершает обработку одной редакции до передачи в индексатор."""

from collections.abc import Callable
import errno
import os
from pathlib import Path
from shutil import copyfileobj
from tempfile import TemporaryDirectory, TemporaryFile
from uuid import UUID, uuid5

from src.admin.document_processing import Result, extract_file, read_artifact
from src.admin.document_processing.correction.models import QWEN_MODELS, SAGE_FILES, verify
from src.admin.document_processing.correction.runner import private_path
from src.admin.document_processing.extractors.poi import bundle_path
from src.admin.document_processing.ocr.models import verify_models

from src.admin.servers.shared.documents.store import DocumentStore, ReviewRequiredError
from src.admin.servers.shared.documents.uploads import materialize


class ResourcesUnavailable(RuntimeError):
    """Требует ожидания ресурсов без списания попытки обработки файла."""


class NeedsReviewError(RuntimeError):
    """Сообщает, что результат сохранён и требует подтверждения оператора до индексации."""

    def __init__(self, result_id: str, *, finalized: bool = False) -> None:
        """Сохраняет идентификатор результата и признак уже обновлённого статуса загрузки."""
        super().__init__("Требуется подтверждение спорных фрагментов оператором.")
        self.result_id = result_id
        self.finalized = finalized


def _models(fmt: str) -> tuple[Path, Path]:
    ocr = Path(os.environ.get("DOCUMENT_OCR_DIR", "/models/ocr"))
    correction = Path(os.environ.get("DOCUMENT_CORRECTION_DIR", "/models/correction"))
    try:
        verify_models(ocr)
        for name, digest in SAGE_FILES.items():
            verify(correction / "sage" / name, digest)
        weights = correction / "qwen.gguf"
        size = weights.stat().st_size
        choices = {info[1]: info[2] for info in QWEN_MODELS.values()}
        if size not in choices:
            raise ValueError("Неизвестные веса Qwen")
        verify(weights, choices[size])
        if fmt in {"doc", "xls", "ppt"}:
            root = bundle_path()
            java = root / "runtime" / "bin" / ("java.exe" if os.name == "nt" else "java")
            if not java.is_file() or not (root / "lib" / "OfficeReader.class").is_file():
                raise FileNotFoundError("Отсутствует Apache POI")
    except (OSError, ValueError) as error:
        raise ResourcesUnavailable("Компоненты обработчика не готовы") from error
    return ocr, correction


def _complete(report: Result, fmt: str) -> bool:
    """Проверяет завершение всех обязательных этапов для автоматической публикации."""
    required = {"extraction", "rules", "sage", "qwen", "verify"}
    if fmt == "pdf":
        required.add("pdf_validation")
    return required <= {stage.name for stage in report.stages if stage.status == "completed"} and all(
        stage.status in {"completed", "skipped"} for stage in report.stages
    )


def _reviewable_complete(report: Result, fmt: str) -> bool:
    """Проверяет, что обязательная обработка выполнена и допускает только спорные pending-этапы."""
    statuses = {stage.name: stage.status for stage in report.stages}
    if statuses.get("extraction") != "completed":
        return False
    if fmt == "pdf" and statuses.get("pdf_validation") != "completed":
        return False
    correction = {"rules", "sage", "qwen", "verify"}
    if not all(statuses.get(name) in {"completed", "pending"} for name in correction):
        return False
    reviewable = correction | {"ocr"}
    return all(
        status in ({"completed", "skipped", "pending"} if name in reviewable else {"completed", "skipped"})
        for name, status in statuses.items()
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
        try:
            if not _complete(store.read(revision_id, server_id, lambda _: None), fmt):
                raise ValueError("Сохранён неполный результат обработки")
            return server_id
        except ReviewRequiredError:
            report = store.read(revision_id, server_id, lambda _: None, allow_review=True)
            if not _reviewable_complete(report, fmt):
                raise ValueError("Сохранён неполный результат обработки") from None
            raise NeedsReviewError(server_id, finalized=False) from None
    if result_id == str(uuid5(UUID(revision_id), "result")):
        if progress:
            progress("revision")
        if materialize(store, revision_id, result_id):
            raise NeedsReviewError(result_id, finalized=True)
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
                local_pdf_review=True,
                correction_dir=correction,
                checkpoint_dir=work / "checkpoints",
                progress=progress,
            )
            if progress:
                progress("revision")
            output.seek(0)
            needs_review = False
            with path.open("rb") as original:
                header, report, _ = read_artifact(output, original, lambda _: None)
                if not _reviewable_complete(report, fmt):
                    raise ValueError("Не завершены обязательные проверки")
                output.seek(0)
                original.seek(0)
                try:
                    if not _complete(report, fmt):
                        raise ReviewRequiredError("Требуется подтверждение спорных фрагментов.")
                    store.validate(header, original, output, report)
                except ReviewRequiredError:
                    needs_review = True
                    output.seek(0)
                    original.seek(0)
                    store.validate(header, original, output, report, allow_review=True)
            output.seek(0)
            if needs_review:
                saved_id = store.save(revision_id, output, result_id=server_id, allow_review=True)
                raise NeedsReviewError(saved_id, finalized=False)
            return store.save(revision_id, output, result_id=server_id)
    except OSError as error:
        if error.errno in {errno.ENOSPC, errno.ENOMEM, errno.EDQUOT}:
            raise ResourcesUnavailable("Недостаточно ресурсов обработчика") from error
        raise
    except MemoryError as error:
        raise ResourcesUnavailable("Недостаточно памяти обработчика") from error
