"""Выбирает способ обработки и передаёт документ ровно один раз."""

from pathlib import Path
from tempfile import TemporaryDirectory

from src.admin.document_processing.contracts.upload import PIPELINE_VERSION
from src.admin.document_processing.pipeline.formats import detect_format

from ..workstation.settings import load, root_path
from .processing import Progress, process
from .upload import UploadClient


def upload(client: UploadClient, source: Path, job: str, progress: Progress) -> dict:
    """Отправляет оригинал один раз, явно выбирая RAW или PROCESSED для каждого запроса."""
    with TemporaryDirectory() as temporary:
        artifact = Path(temporary) / "output.jsonl"
        progress(source.name, "processing", "validation")
        actual_format = detect_format(source)
        requested = False
        try:
            root = root_path()
            settings = load(root)
            requested = settings["location"] == "local"
            local = requested and process(root, source, artifact, actual_format, settings, progress)
        except Exception:
            local = False
        mode = "PROCESSED" if local else "RAW"
        progress(source.name, "processing", "Передача результата" if local else "Передача оригинала на сервер")
        receipt = client.upload(
            source,
            upload_id=job,
            actual_format=actual_format,
            artifact=artifact if local else None,
            pipeline_version=PIPELINE_VERSION if local else None,
        )
        if receipt.status == "failed":
            raise ValueError("Сервер отклонил обработку документа")
        return {
            "upload_id": receipt.upload_id,
            "revision_id": receipt.revision_id,
            "processing_state": mode,
            "route": receipt.route,
            "fallback": requested and not local,
        }
