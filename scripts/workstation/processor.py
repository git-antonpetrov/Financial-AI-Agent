"""Запускается из подписанного пакета переносимым Python через -I -B."""

from io import BytesIO
import json
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parent
WEIGHTS = ROOT
if sys.argv[1:2] == ["--weights"]:
    WEIGHTS = Path(sys.argv[2]).resolve()
    del sys.argv[1:3]
sys.path.insert(0, str(ROOT))
os.environ["DOCUMENT_POI_HOME"] = str(ROOT / "poi")


def benchmark() -> bool:
    """Проверяет скан, структуру таблицы и исправление, включая фактическую загрузку весов."""
    from src.admin.document_processing import extract_file, read_artifact

    with TemporaryDirectory() as temp:
        root = Path(temp)
        scan = root / "scan.png"
        scan.write_bytes((ROOT / "sample.png").read_bytes())
        table = root / "table.csv"
        table.write_text("Услуга,Цена\nлереработка,12500", encoding="utf8")
        for source in (scan, table):
            output = BytesIO()
            extract_file(source, output, model_dir=WEIGHTS / "ocr", correction_dir=WEIGHTS / "correction", timeout=300)
            output.seek(0)
            blocks = []
            with source.open("rb") as original:
                _, result, _ = read_artifact(output, original, blocks.append)
            if any(stage.status != "completed" for stage in result.stages):
                return False
            if source == scan:
                if [item.corrected_text for item in blocks] != ["Банковский договор", "Сумма платежа 12500 рублей"]:
                    return False
            else:
                if len(blocks) != 1 or not blocks[0].table or blocks[0].table.rows != 2 or blocks[0].table.columns != 2:
                    return False
                if "переработка" not in blocks[0].corrected_text or "12500" not in blocks[0].corrected_text:
                    return False
    return True


def main() -> None:
    """Результат пишется только в указанный файл рабочей станции."""
    from src.admin.document_processing import extract_file

    source, destination = sys.argv[1:]
    if source == "--benchmark":
        Path(destination).write_text(json.dumps({"stable": benchmark()}), encoding="utf8")
        return
    with Path(destination).open("wb") as output, Path(destination + ".progress").open("x", encoding="ascii") as log:
        extract_file(
            Path(source), output, model_dir=WEIGHTS / "ocr", correction_dir=WEIGHTS / "correction", timeout=1800,
            local_pdf_review=True,
            progress=lambda stage: print(stage, file=log, flush=True),
        )


if __name__ == "__main__":
    main()
