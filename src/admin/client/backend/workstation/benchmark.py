"""Проверяет устойчивость модели перед активацией."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory

from src.admin.document_processing.packages.manager import processor_command

from . import processor, settings


def benchmark(root: Path, model: str, directory: Path) -> None:
    """Выполняет контрольный прогон и сохраняет его результат."""
    with TemporaryDirectory() as temporary:
        output = Path(temporary) / "report.json"
        command = [*processor_command(directory), "--benchmark", str(output)]
        seconds, peak = processor.run(command, timeout=900, cwd=directory)
        stable = json.loads(output.read_text(encoding="utf-8")).get("stable") is True
        settings.save_benchmark(root, model, seconds, peak, stable)
        if not stable:
            raise ValueError("Не подтверждена устойчивость пакета")
