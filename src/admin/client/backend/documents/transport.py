"""Передаёт запросы подписанного протокола загрузки v2."""

import hashlib
import time
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

import requests

from src.admin.document_processing.contracts.upload import (
    SIGNATURE_PREFIX,
    UPLOAD_PATH,
    Envelope,
    Manifest,
    Receipt,
    Request,
)

from .recovery import _Pending

if TYPE_CHECKING:
    from ..security.signing.signer import ZeroTrustClientSigner


class UploadTransport:
    """Отправляет подписанные операции и сверяет квитанции с исходным манифестом."""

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
