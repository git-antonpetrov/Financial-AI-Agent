"""Проверяет постраничный каскад на реальных весах через публичный API."""

import argparse
from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

from src.admin.document_processing import extract_file, read_artifact
from src.admin.document_processing.correction.models import identify


def check(models: Path, ocr: Path | None = None, font: Path | None = None) -> None:
    """Проверяет пропуск каскада для TXT и итоговый текст скана выбранной моделью Qwen."""
    identify(models)
    with TemporaryDirectory() as directory:
        root = Path(directory)
        source = root / "example.txt"
        text = "Банк получил документ. Сумма платежа не превышает 12500 рублей."
        source.write_text(text, encoding="utf-8")
        output = BytesIO()
        extract_file(
            source, output, correction_dir=models, checkpoint_dir=root / "state", document_id="sample", timeout=300
        )
        output.seek(0)
        blocks = []
        with source.open("rb") as original:
            header, result, _ = read_artifact(output, original, blocks.append)
        (block,) = blocks
        statuses = {stage.name: stage.status for stage in result.stages}
        print(statuses, [m.version for m in header.models], block.corrected_text)
        assert block.raw_text == text
        assert block.corrected_text == text
        assert statuses["paddle"] == "skipped"
        assert statuses["deepseek"] == "skipped"
        assert statuses["qwen"] == "skipped"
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
            print(result.stages, [block.corrected_text for block in blocks])
            statuses = {stage.name: stage.status for stage in result.stages}
            assert statuses["paddle"] == "completed"
            assert statuses["deepseek"] == "completed"
            assert statuses["qwen"] == "completed"
            assert any((block.corrected_text or block.raw_text).strip() for block in blocks)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("models", type=Path)
    parser.add_argument("--ocr", type=Path)
    parser.add_argument("--font", type=Path)
    args = parser.parse_args()
    if bool(args.ocr) != bool(args.font):
        parser.error("Укажи --ocr и --font вместе")
    check(args.models.resolve(), args.ocr, args.font)
