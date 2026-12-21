"""Выбирает способ обработки и передаёт документ ровно один раз."""

from collections.abc import Callable
from concurrent.futures import CancelledError
from contextlib import AbstractContextManager, nullcontext
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event

from src.admin.document_processing.contracts.upload import PIPELINE_VERSION, Receipt, UploadOrigin
from src.admin.document_processing.pipeline.formats import detect_format

from ..workstation.settings import load, root_path
from .processing import Progress, process
from .upload import UploadClient


def upload(
    client: UploadClient,
    source: Path,
    job: str,
    progress: Progress,
    *,
    transfer: Callable[[], AbstractContextManager] = nullcontext,
    retry_id: str | None = None,
    new_upload: bool = False,
    cancelled: Event | None = None,
    origin: UploadOrigin | None = None,
) -> dict:
    """Выбирает RAW только по явному решению обработчика либо настройке станции."""
    if cancelled is not None and cancelled.is_set():
        raise CancelledError
    progress(source.name, "processing", "validation")
    actual_format = detect_format(source)
    root = root_path()
    settings = load(root)
    requested = settings["location"] == "local"
    with TemporaryDirectory() as temporary:
        artifact = Path(temporary) / "output.jsonl"
        reason = process(root, source, artifact, actual_format, settings, progress, cancelled) if requested else None
        if cancelled is not None and cancelled.is_set():
            raise CancelledError
        local = requested and reason is None

        def waiting() -> None:
            progress(source.name, "receipt", "Ожидание квитанции")

        with transfer():
            progress(source.name, "transferring", "Передача результата" if local else "Передача оригинала на сервер")
            extra = {"origin": origin} if origin is not None else {}
            receipt = client.upload(
                source,
                upload_id=job,
                actual_format=actual_format,
                artifact=artifact if local else None,
                pipeline_version=PIPELINE_VERSION if local else None,
                retry_id=retry_id,
                new_upload=new_upload,
                on_receipt=waiting,
                **extra,
            )
        if receipt.status == "failed":
            raise ValueError("Сервер отклонил обработку документа")
        # Восстановленная квитанция описывает исходную передачу независимо от новых настроек станции.
        if isinstance(receipt, Receipt):
            local = receipt.artifact_offset > 0
            if receipt.upload_id != job:
                reason = None
        fallback = "obsolete_pipeline" if getattr(receipt, "reason", None) == "obsolete_pipeline" else reason
        return {
            "upload_id": receipt.upload_id,
            "revision_id": receipt.revision_id,
            "processing_state": "PROCESSED" if local else "RAW",
            "route": receipt.route,
            "fallback": fallback is not None,
            "fallback_reason": fallback,
        }
