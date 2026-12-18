"""Проверяет автономные модели коррекции с SAGE и без неё через публичный API."""

import argparse
from io import BytesIO
from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from src.admin.document_processing import extract_file, read_artifact


def check(models: Path, ocr: Path | None = None, font: Path | None = None) -> None:
    """Проверяет результат, неизменность источника и историю решений на реальных весах."""
    with TemporaryDirectory() as directory:
        root = Path(directory)
        source = root / "example.txt"
        text = "Банк получил докумеит. Сумма платежа не превышает 12500 рублей."
        source.write_text(text, encoding="utf-8")
        without = root / "without"
        without.mkdir()
        try:
            (without / "qwen.gguf").hardlink_to(models / "qwen.gguf")
        except OSError:
            copyfile(models / "qwen.gguf", without / "qwen.gguf")
        for folder in (models, without):
            output = BytesIO()
            extract_file(
                source, output, correction_dir=folder, checkpoint_dir=root / "state", document_id="sample", timeout=300
            )
            output.seek(0)
            blocks = []
            with source.open("rb") as original:
                header, result, _ = read_artifact(output, original, blocks.append)
            (block,) = blocks
            statuses = {stage.name: stage.status for stage in result.stages}
            print(statuses, [m.version for m in header.models], block.corrected_text, block.corrections)
            assert block.raw_text == text
            assert statuses["qwen"] == "completed"
            assert statuses["sage"] == ("completed" if folder == models else "skipped")
            fixed = text.replace("докумеит", "документ")
            assert block.corrected_text in {text, fixed}
            if folder == models:
                assert block.corrected_text == fixed
                assert any(c.method == "sage" and c.accepted for c in block.corrections)
            if block.corrected_text == text:
                assert statuses["verify"] == "pending" and "correction_uncertain" in block.quality_flags
            else:
                assert statuses["verify"] == "completed"
        if ocr and font:
            from tests.smoke.smoke_ocr import _scan

            scan = root / "scan.png"
            _scan(font, False).save(scan)
            output = BytesIO()
            extract_file(scan, output, model_dir=ocr, correction_dir=models, timeout=300)
            output.seek(0)
            blocks = []
            with scan.open("rb") as original:
                _, result, _ = read_artifact(output, original, blocks.append)
            print(result.stages)
            assert all(stage.status == "completed" for stage in result.stages)
            assert [b.corrected_text for b in blocks] == ["Банковский договор", "Сумма платежа 12500 рублей"]
            assert all(b.readings for b in blocks)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("models", type=Path)
    parser.add_argument("--ocr", type=Path)
    parser.add_argument("--font", type=Path)
    args = parser.parse_args()
    if bool(args.ocr) != bool(args.font):
        parser.error("Укажи --ocr и --font вместе")
    check(args.models.resolve(), args.ocr, args.font)
