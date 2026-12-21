"""Получает и проверяет результат локального обработчика."""

from collections.abc import Callable
from pathlib import Path
from threading import Event, Thread

from src.admin.document_processing import read_artifact
from src.admin.document_processing.packages.manager import PackageManager, processor_command

from ..workstation import concurrency, processor, resources

Progress = Callable[[str, str, str], None]


def process(root: Path, source: Path, output: Path, actual_format: str, settings: dict, progress: Progress) -> bool:
    """Проверяет артефакт до отправки. Сетевые ошибки загрузки здесь не перехватываются."""
    with concurrency.slot(root):
        if not resources.resources_available(settings, source.stat().st_size):
            return False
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
                processor.run([*processor_command(directory), str(source), str(output)], timeout=3600, cwd=directory)
            finally:
                stop.set()
                watcher.join()
        with source.open("rb") as original, output.open("rb") as stream:
            document, report, _ = read_artifact(stream, original, lambda _: None)
        if document.filename != source.name or document.actual_format != actual_format:
            return False
        for stage in report.stages:
            if stage.status == "completed":
                notify(stage.name)
        return all(stage.status in ("completed", "skipped") for stage in report.stages)
