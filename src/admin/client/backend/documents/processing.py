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
_QUEUE_STAGES = frozenset({"validation", "paddle", "deepseek", "qwen"})


def _is_incomplete(document: object, report: object) -> bool:
    """Определяет, требует ли локальный артефакт отката к отправке оригинала."""
    warnings = set(getattr(document, "warnings", ())) | set(getattr(report, "warnings", ()))
    for stage in report.stages:
        warnings.update(stage.warnings)
    if warnings & _CRITICAL_WARNINGS:
        return True
    if any(stage.status == "failed" for stage in report.stages):
        return True
    return any(stage.status not in ("completed", "skipped") for stage in report.stages)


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
            delivered = 0
            shown: set[str] = set()

            def notify(stage: str, *, repeat: bool = True) -> None:
                """Передаёт validation один раз и код каскада с каждой новой строки progress-файла."""
                if stage not in _QUEUE_STAGES:
                    return
                if (stage == "validation" or not repeat) and stage in shown:
                    return
                progress(source.name, "processing", stage)
                shown.add(stage)

            def monitor() -> None:
                """Читает только новые строки progress-файла до завершения дочернего процесса.

                На Windows готовые строки приходят с CRLF. После выхода обработчика
                учитывается и последняя строка без завершающего LF.
                """
                nonlocal delivered
                log = output.with_suffix(".jsonl.progress")
                while True:
                    finished = stop.wait(0.3)
                    try:
                        parts = log.read_bytes().split(b"\n")
                    except OSError:
                        parts = [b""]
                    else:
                        # Хвост без LF ещё дописывается, его нельзя считать готовым этапом.
                        # На Windows print() пишет CRLF, поэтому у готовой строки снимается CR.
                        lines = [line.rstrip(b"\r") for line in parts[:-1]]
                        if finished and parts[-1]:
                            lines.append(parts[-1].rstrip(b"\r"))
                        for line in lines[delivered:]:
                            notify(line.decode("ascii", errors="replace"))
                        delivered = len(lines)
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
            # Завершённые стадии артефакта не подменяют текущий этап, если каскад уже показан.
            if stage.status == "completed" and stage.name not in shown:
                notify(stage.name, repeat=False)
        if _is_incomplete(document, report):
            return "incomplete"
        return None
