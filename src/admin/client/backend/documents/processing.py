"""Получает и проверяет результат локального обработчика."""

from collections.abc import Callable
from pathlib import Path
from threading import Event, Thread
from typing import Literal

from src.admin.document_processing import read_artifact
from src.admin.document_processing.packages.manager import PackageManager, processor_command

from ..workstation import concurrency, processor, resources

FallbackReason = Literal["resources", "timeout", "mismatch", "incomplete"]
Progress = Callable[[str, str, str], None]
_CRITICAL_WARNINGS = frozenset({"ocr_required", "ocr_failed"})
_REVIEW_WARNINGS = frozenset({"correction_uncertain", "ocr_uncertain"})


def _is_incomplete(document: object, report: object) -> bool:
    """Определяет, требует ли локальный артефакт отката к отправке оригинала."""
    warnings = set(getattr(document, "warnings", ())) | set(getattr(report, "warnings", ()))
    for stage in report.stages:
        warnings.update(stage.warnings)
    if warnings & _CRITICAL_WARNINGS:
        return True
    if any(stage.status == "failed" for stage in report.stages):
        return True
    incomplete_stages = [stage for stage in report.stages if stage.status not in ("completed", "skipped")]
    if not incomplete_stages:
        return False
    if any(stage.status != "pending" for stage in incomplete_stages):
        return True
    return not bool(warnings & _REVIEW_WARNINGS)


def process(
    root: Path,
    source: Path,
    output: Path,
    actual_format: str,
    settings: dict,
    progress: Progress,
    cancelled: Event | None = None,
) -> FallbackReason | None:
    """Проверяет артефакт до отправки. Сетевые ошибки загрузки здесь не перехватываются."""
    with concurrency.slot(root):
        if not resources.resources_available(settings, source.stat().st_size):
            resources.require_disk_space(source.stat().st_size)
            return "resources"
        with PackageManager(root / "packages").lease(settings["model"]) as directory:
            stop = Event()
            reported = set()

            def notify(stage: str) -> None:
                """Передаёт известный этап только при первом появлении."""
                if stage not in reported and stage in {
                    "extraction",
                    "structure",
                    "ocr",
                    "tables",
                    "correction",
                    "quality",
                    "pdf_validation",
                }:
                    progress(source.name, "processing", stage)
                    reported.add(stage)

            def monitor() -> None:
                """Читает сообщения до завершения дочернего процесса."""
                log = output.with_suffix(".jsonl.progress")
                while True:
                    finished = stop.wait(0.3)
                    try:
                        with log.open("rb") as stream:
                            for line in stream.read(4096).splitlines():
                                notify(line.decode("ascii", errors="replace"))
                    except OSError:
                        pass
                    if finished:
                        return

            watcher = Thread(target=monitor, daemon=True)
            watcher.start()
            try:
                command = [*processor_command(directory), str(source), str(output)]
                processor.run(command, timeout=3600, cwd=directory, cancelled=cancelled)
            except TimeoutError:
                return "timeout"
            finally:
                stop.set()
                watcher.join()
        with source.open("rb") as original, output.open("rb") as stream:
            document, report, _ = read_artifact(stream, original, lambda _: None)
        if document.filename != source.name or document.actual_format != actual_format:
            return "mismatch"
        for stage in report.stages:
            if stage.status == "completed":
                notify(stage.name)
        if _is_incomplete(document, report):
            return "incomplete"
        return None
