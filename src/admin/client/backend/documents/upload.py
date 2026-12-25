"""Передаёт документы частями через подписанный API загрузки v2."""

import base64
from collections.abc import Callable
from pathlib import Path
from typing import BinaryIO

import requests

from src.admin.document_processing import read_artifact, source_sha256
from src.admin.document_processing.contracts.upload import (
    CHUNK_SIZE,
    PIPELINE_VERSION,
    Manifest,
    Receipt,
    Request,
    UploadOrigin,
)

from .provenance import origin_digest, requires_origin_capability
from .recovery import _Pending, reserve_marker
from .transport import UploadTransport


class UploadClient(UploadTransport):
    """Проверяет комплект файлов и возобновляет загрузку с подтверждённого смещения."""

    active_upload_id: str | None = None

    def _finish(self, manifest: Manifest | _Pending, marker: Path | None) -> Receipt:
        """Оставляет контрольные данные при неизвестном результате передачи."""
        try:
            result = self._exchange(manifest, Request(operation="finish", upload_id=manifest.upload_id))
        except requests.HTTPError as error:
            if error.response is None or error.response.status_code != 409:
                if marker and error.response is not None and error.response.status_code == 422:
                    marker.unlink(missing_ok=True)
                raise
            # При конфликте nonce сервер ещё не разбирал тело запроса.
            result = self._status(manifest)
            if result.status == "uploading":
                try:
                    result = self._send(manifest, Request(operation="finish", upload_id=manifest.upload_id))
                except requests.HTTPError as retry:
                    if marker and retry.response is not None and retry.response.status_code in {409, 422}:
                        marker.unlink(missing_ok=True)
                    raise
        if result.status == "uploading":
            raise ValueError("Сервер не подтвердил завершение загрузки.")
        if marker:
            marker.unlink(missing_ok=True)
        return result

    def _transfer(
        self,
        manifest: Manifest,
        original: BinaryIO,
        artifact: BinaryIO | None,
        retry_id: str | None,
        new_upload: bool,
        on_receipt: Callable[[], None] | None,
    ) -> Receipt:
        """Сначала узнаёт состояние предыдущей операции, затем досылает недостающие части."""
        self.ensure_origin_supported(manifest.origin)
        if manifest.origin is not None and not requires_origin_capability(manifest.origin):
            if not self.supports_origins():
                manifest = manifest.model_copy(update={"origin": None})
        certificate = self.signer.get_certificate_pem() if self.pending_dir else ""
        with reserve_marker(self.pending_dir, self.origin, certificate, manifest, retry_id, new_upload) as record:
            return self._resume(manifest, original, artifact, *record, on_receipt)

    def _resume(
        self,
        manifest: Manifest,
        original: BinaryIO,
        artifact: BinaryIO | None,
        marker: Path | None,
        pending: _Pending | None,
        on_receipt: Callable[[], None] | None,
    ) -> Receipt:
        receipt = None
        if pending is not None and marker is not None:
            self.active_upload_id = pending.upload_id
            manifest = manifest.model_copy(update={"upload_id": pending.upload_id})
            try:
                receipt = self._status(pending)
            except requests.HTTPError as error:
                if error.response is None or error.response.status_code != 404:
                    raise
            if receipt is not None:
                if receipt.status != "uploading":
                    marker.unlink(missing_ok=True)
                    return receipt
                if (receipt.original_offset, receipt.artifact_offset) == (
                    pending.original_size, pending.artifact_size or 0
                ):
                    if on_receipt:
                        on_receipt()
                    return self._finish(pending, marker)
            if manifest.digest() != pending.digest() or origin_digest(manifest.origin) != pending.origin_checksum:
                raise ValueError("Для продолжения нужен исходный комплект файлов.")
        elif marker:
            _Pending(
                manifest.upload_id,
                manifest.document_id,
                manifest.original_size,
                manifest.artifact_size,
                manifest.digest(),
                origin_digest(manifest.origin),
            ).save(marker)
        self.active_upload_id = manifest.upload_id
        if receipt is None:
            request = Request(operation="begin", upload_id=manifest.upload_id, manifest=manifest)
            receipt = self._exchange(manifest, request)
        for kind, stream, size in (
            ("original", original, manifest.original_size),
            ("artifact", artifact, manifest.artifact_size or 0),
        ):
            while receipt.status == "uploading":
                offset = receipt.original_offset if kind == "original" else receipt.artifact_offset
                if offset == size:
                    break
                if stream is None or not 0 <= offset < size:
                    raise ValueError("Недопустимое смещение загрузки.")
                stream.seek(offset)
                data = stream.read(min(CHUNK_SIZE, size - offset))
                if not data:
                    raise ValueError("Файл изменился во время загрузки.")
                request = Request(
                    operation="chunk",
                    upload_id=manifest.upload_id,
                    kind=kind,
                    offset=offset,
                    data=base64.b64encode(data).decode("ascii"),
                )
                receipt = self._exchange(manifest, request)
                if receipt.status != "uploading":
                    break
                updated = receipt.original_offset if kind == "original" else receipt.artifact_offset
                if updated < offset + len(data):
                    raise ValueError("Сервер не подтвердил передачу части файла.")
        if receipt.status == "uploading":
            if on_receipt:
                on_receipt()
            return self._finish(manifest, marker)
        if marker:
            marker.unlink(missing_ok=True)
        return receipt

    def upload(
        self,
        original: Path,
        upload_id: str,
        actual_format: str,
        artifact: Path | None = None,
        pipeline_version: str | None = None,
        document_id: str | None = None,
        *,
        retry_id: str | None = None,
        new_upload: bool = False,
        on_receipt: Callable[[], None] | None = None,
        origin: UploadOrigin | None = None,
    ) -> Receipt:
        """Связывает манифест с открытыми файлами и проверяет артефакт перед первым запросом."""
        self.active_upload_id = None
        with original.open("rb") as source:
            common = dict(
                schema_version=2,
                upload_id=upload_id,
                filename=original.name,
                actual_format=actual_format,
                origin=origin,
            )
            if artifact is None:
                if pipeline_version is not None:
                    raise ValueError("Версия обработки требует файл результата.")
                digest = source_sha256(source)
                manifest = Manifest(
                    **common,
                    processing_state="RAW",
                    document_id=document_id,
                    original_sha256=digest,
                    original_size=source.tell(),
                )
                return self._transfer(manifest, source, None, retry_id, new_upload, on_receipt)
            with artifact.open("rb") as processed:
                document, result, _ = read_artifact(processed, source, lambda _: None)
                if (
                    document.filename != original.name
                    or document.actual_format != actual_format
                    or (document_id is not None and document_id != document.document_id)
                ):
                    raise ValueError("Реквизиты результата не соответствуют оригиналу.")
                processed.seek(0)
                digest = source_sha256(processed)
                manifest = Manifest(
                    **common,
                    processing_state="PROCESSED",
                    document_id=document.document_id,
                    original_sha256=document.original_sha256,
                    original_size=source.tell(),
                    artifact_sha256=digest,
                    artifact_size=processed.tell(),
                    pipeline_version=PIPELINE_VERSION if pipeline_version is None else pipeline_version,
                    quality_report=result,
                )
                return self._transfer(manifest, source, processed, retry_id, new_upload, on_receipt)
