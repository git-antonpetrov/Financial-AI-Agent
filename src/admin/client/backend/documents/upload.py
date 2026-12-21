"""Передаёт документы частями через подписанный API загрузки v2."""

import base64
import hashlib
import json
import os
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import TYPE_CHECKING, BinaryIO
from urllib.parse import urlsplit

import requests

from src.admin.document_processing import read_artifact, source_sha256
from src.admin.document_processing.contracts.upload import (
    CHUNK_SIZE,
    PIPELINE_VERSION,
    SIGNATURE_PREFIX,
    UPLOAD_PATH,
    Envelope,
    Manifest,
    Receipt,
    Request,
)

if TYPE_CHECKING:
    from ..security.signing.signer import ZeroTrustClientSigner


@dataclass(frozen=True)
class _Pending:
    """Хранит только идентификаторы и данные для проверки квитанции после сбоя."""

    upload_id: str
    document_id: str | None
    original_size: int
    artifact_size: int | None
    checksum: str

    def digest(self) -> str:
        """Возвращает контрольную сумму исходного манифеста."""
        return self.checksum

    def save(self, path: Path) -> None:
        """Атомарно создаёт запись, исключая перезапись параллельной передачи."""
        with NamedTemporaryFile(dir=path.parent, delete=False) as file:
            file.write(json.dumps(asdict(self)).encode())
        try:
            os.link(file.name, path)
        finally:
            Path(file.name).unlink(missing_ok=True)


class UploadClient:
    """Использует существующий транспорт sidecar для одной возобновляемой загрузки."""

    def __init__(
        self, origin: str, session: requests.Session, headers: dict[str, str], signer: "ZeroTrustClientSigner"
    ) -> None:
        """Принимает только HTTPS с проверкой доверия сервера."""
        url = urlsplit(origin)
        if (
            url.scheme != "https"
            or not url.hostname
            or url.username is not None
            or url.query
            or url.fragment
            or not session.verify
        ):
            raise ValueError("Для загрузки требуется проверенное HTTPS-соединение.")
        self.origin = origin
        self.session = session
        self.headers = headers
        self.signer = signer
        self._server_key: str | None = None
        self.pending_dir: Path | None = None

    def _key(self) -> str:
        """Получает ключ через доверенный маршрут отдельно от подписанного сообщения."""
        if not self._server_key:
            response = self.session.get(
                self.origin + "/api/auth/public-key", headers=self.headers, timeout=(5, 10), allow_redirects=False
            )
            response.raise_for_status()
            if response.status_code != 200:
                raise ValueError("Не удалось получить ключ сервера.")
            keys = response.json()
            key = keys.get("public_key") or keys.get("certificate")
            if not isinstance(key, str) or not key.strip():
                raise ValueError("Пустой ключ сервера.")
            self._server_key = key
        return self._server_key

    def _send(self, manifest: Manifest | _Pending, request: Request) -> Receipt:
        """Проверяет подпись ответа и привязку к текущему запросу до чтения смещений."""
        body = request.model_dump_json().encode()
        auth = self.signer.create_rag_request_headers(SIGNATURE_PREFIX + body)
        response = self.session.post(
            self.origin + UPLOAD_PATH,
            data=body,
            headers={**self.headers, **auth, "Content-Type": "application/json"},
            timeout=(5, 120),
            allow_redirects=False,
        )
        response.raise_for_status()
        if not 200 <= response.status_code < 300:
            raise ValueError("Переадресация загрузки запрещена.")
        envelope = Envelope.model_validate_json(response.content)
        signed = envelope.receipt
        receipt = signed.receipt
        if (
            signed.nonce != auth["X-Nonce"]
            or signed.request_sha256 != hashlib.sha256(body).hexdigest()
            or abs(time.time() - signed.timestamp) > 300
            or receipt.upload_id != manifest.upload_id
            or receipt.manifest_sha256 != manifest.digest()
            or (manifest.document_id is not None and receipt.document_id != manifest.document_id)
            or not self.signer.verify_server_receipt(
                signed.model_dump(mode="json"), envelope.signature, trusted_server_cert_or_pubkey=self._key()
            )
        ):
            raise ValueError("Неверная подпись или привязка квитанции загрузки.")
        if receipt.status != "uploading" and (
            receipt.original_offset != manifest.original_size
            or receipt.artifact_offset != (manifest.artifact_size or 0)
        ):
            raise ValueError("Квитанция не подтверждает полный объём загрузки.")
        return receipt

    def _status(self, manifest: Manifest | _Pending) -> Receipt:
        """Повторяет только запрос состояния при временной недоступности API."""
        status = Request(operation="status", upload_id=manifest.upload_id)
        for delay in (0, 0.25, 1):
            if delay:
                time.sleep(delay)
            try:
                return self._send(manifest, status)
            except requests.exceptions.SSLError:
                raise
            except (requests.Timeout, requests.ConnectionError, requests.exceptions.ChunkedEncodingError):
                if delay == 1:
                    raise
            except requests.HTTPError as exc:
                if delay == 1 or exc.response is None or exc.response.status_code not in {408, 500, 502, 503, 504}:
                    raise
        raise RuntimeError("Нет ответа о состоянии загрузки")

    def _exchange(self, manifest: Manifest | _Pending, request: Request) -> Receipt:
        """Сверяет состояние после потери ответа и разрешает один идемпотентный повтор."""
        try:
            return self._send(manifest, request)
        except requests.exceptions.SSLError:
            raise
        except (
            requests.Timeout,
            requests.ConnectionError,
            requests.exceptions.ChunkedEncodingError,
            requests.HTTPError,
        ) as error:
            if isinstance(error, requests.HTTPError) and (
                error.response is None or error.response.status_code not in {408, 500, 502, 503, 504}
            ):
                raise
            try:
                current = self._status(manifest)
            except requests.HTTPError as exc:
                if request.operation != "begin" or exc.response is None or exc.response.status_code != 404:
                    raise
            else:
                if request.operation == "begin" or current.status != "uploading":
                    return current
                offset = current.original_offset if request.kind == "original" else current.artifact_offset
                if request.operation == "chunk" and offset != request.offset:
                    return current
            return self._send(manifest, request)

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

    def _transfer(self, manifest: Manifest, original: BinaryIO, artifact: BinaryIO | None) -> Receipt:
        """Читает части с подтверждённых позиций и завершает только полностью переданный комплект."""
        marker = None
        if self.pending_dir is not None:
            self.pending_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
            pem = self.signer.get_certificate_pem()
            leaf = pem.split("-----BEGIN CERTIFICATE-----", 1)[1].split("-----END CERTIFICATE-----", 1)[0]
            fingerprint = hashlib.sha256(base64.b64decode("".join(leaf.split()), validate=True)).hexdigest()
            identity = [self.origin, fingerprint, manifest.filename, manifest.original_sha256]
            marker = self.pending_dir / hashlib.sha256(json.dumps(identity).encode()).hexdigest()
            if marker.exists():
                pending = _Pending(**json.loads(marker.read_bytes()))
                previous = self._status(pending)
                if previous.status == "uploading":
                    return self._finish(pending, marker)
                marker.unlink(missing_ok=True)
                return previous
        receipt = self._exchange(manifest, Request(operation="begin", upload_id=manifest.upload_id, manifest=manifest))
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
                updated = receipt.original_offset if kind == "original" else receipt.artifact_offset
                if updated < offset + len(data):
                    raise ValueError("Сервер не подтвердил передачу части файла.")
        if receipt.status == "uploading":
            if marker:
                _Pending(
                    manifest.upload_id,
                    manifest.document_id,
                    manifest.original_size,
                    manifest.artifact_size,
                    manifest.digest(),
                ).save(marker)
            return self._finish(manifest, marker)
        return receipt

    def upload(
        self,
        original: Path,
        upload_id: str,
        actual_format: str,
        artifact: Path | None = None,
        pipeline_version: str | None = None,
        document_id: str | None = None,
    ) -> Receipt:
        """Связывает манифест с открытыми файлами и проверяет артефакт перед первым запросом."""
        with original.open("rb") as source:
            common = dict(
                schema_version=2,
                upload_id=upload_id,
                filename=original.name,
                actual_format=actual_format,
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
                return self._transfer(manifest, source, None)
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
                return self._transfer(manifest, source, processed)
