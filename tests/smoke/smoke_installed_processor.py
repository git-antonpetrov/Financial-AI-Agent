"""Проверяет установленный обработчик и отдельное поколение весов на обычном документе."""

import argparse
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.admin.client.backend.workstation.processor import run
from src.admin.document_processing import read_artifact


def check(processor: Path, weights: Path) -> None:
    """Запускает установленный Python без среды разработчика и проверяет результат по оригиналу."""
    with TemporaryDirectory() as temporary:
        root = Path(temporary)
        source = root / "Проверка.txt"
        output = root / "output.jsonl"
        text = "Банк получил докумеит. Сумма платежа не превышает 12500 рублей. Статья 7 Федерального закона № 115-ФЗ."
        source.write_text(text, encoding="utf8")
        command = [
            str(processor / "runtime/python.exe"), "-I", "-B", str(processor / "processor.py"),
            "--weights", str(weights), str(source), str(output),
        ]
        with patch.dict(os.environ, PATH=str(Path(os.environ["WINDIR"]) / "System32")):
            seconds, peak = run(command, timeout=600, cwd=weights)
        blocks = []
        with output.open("rb") as artifact, source.open("rb") as original:
            header, result, _ = read_artifact(artifact, original, blocks.append)
        assert source.read_text(encoding="utf8") == text and header.filename == source.name
        block, = blocks
        assert block.raw_text == text
        assert block.corrected_text == text
        statuses = {stage.name: stage.status for stage in result.stages}
        assert statuses["extraction"] == "completed"
        assert statuses["paddle"] == "skipped"
        assert statuses["deepseek"] == "skipped"
        assert statuses["qwen"] == "skipped"
        assert "sage" not in statuses
        assert "verify" not in statuses
        progress = output.with_suffix(".jsonl.progress").read_text(encoding="utf8").splitlines()
        assert "extraction" in progress and "quality" in progress
        print(f"Installed processor: TXT, cascade skipped, numbers, reference, progress OK ({seconds:.1f}s, {peak} bytes)")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("processor", type=Path)
    parser.add_argument("weights", type=Path)
    args = parser.parse_args()
    check(args.processor.resolve(), args.weights.resolve())
