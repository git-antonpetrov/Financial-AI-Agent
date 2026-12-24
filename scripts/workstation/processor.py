"""Запускается из подписанного пакета переносимым Python через -I -B."""

from collections.abc import Iterable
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

_CASCADE_STAGES = frozenset({"paddle", "deepseek", "qwen"})
_FINISHED_STATUSES = frozenset({"completed", "skipped"})


def accepts_control_run(stages: Iterable[object], text: str, *, visual: bool) -> bool:
    """Проверяет стадии и текст одного файла контрольного прогона.

    Аргументы:
        stages: стадии артефакта с полями name и status.
        text: собранный текст блоков.
        visual: True для скана scan.png, False для TXT или CSV.

    Возвращает:
        True, если прогон этого файла можно считать устойчивым.
    """
    statuses = {}
    for stage in stages:
        if stage.status not in _FINISHED_STATUSES:
            return False
        statuses[stage.name] = stage.status
        if visual and stage.name in _CASCADE_STAGES and stage.status != "completed":
            return False
    if visual and any(statuses.get(name) != "completed" for name in _CASCADE_STAGES):
        return False
    if visual:
        return "Банковский договор" in text and "12500" in text
    return "12500" in text


def benchmark() -> bool:
    """Проверяет скан с завершённым каскадом и CSV со штатным пропуском каскада."""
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
            text = "\n".join(item.corrected_text or item.raw_text or "" for item in blocks)
            if not accepts_control_run(result.stages, text, visual=source == scan):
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
            progress=lambda stage: print(stage, file=log, flush=True),
        )


if __name__ == "__main__":
    main()
