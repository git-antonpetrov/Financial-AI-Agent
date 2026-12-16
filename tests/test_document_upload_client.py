"""Проверяет границы доверия и возобновление загрузки через клиентский конвейер."""

from hashlib import sha256
from pathlib import Path
import time
from unittest.mock import Mock
from uuid import uuid4

import pytest
import requests

from src.admin_client.backend.document_upload import UploadClient
from src.admin_client.backend.pipeline import DocumentPipeline
from src.document_processing.upload import Envelope, Receipt, Request, SIGNATURE_PREFIX, SignedReceipt


@pytest.mark.parametrize("origin, verify", [("http://host", True), ("https://host", False), ("https://u@host", True)])
def test_transport_requires_tls(origin: str, verify: bool) -> None:
    """Отклоняет небезопасные адреса и отключённую проверку до открытия файлов."""
    session = requests.Session()
    session.verify = verify
    with pytest.raises(ValueError, match="HTTPS"):
        UploadClient(origin, session, {}, Mock())


@pytest.mark.parametrize("fault", ["nonce", "request", "manifest", "signature", "partial", None])
def test_signed_retry(tmp_path: Path, fault: str | None) -> None:
    """Проверяет квитанцию завершённой загрузки до возврата из повторного запроса."""
    original = tmp_path / "input.txt"
    original.write_bytes(b"body")
    pipeline = DocumentPipeline.__new__(DocumentPipeline)
    pipeline.server_url = "https://test.invalid"
    pipeline.headers = {}
    pipeline.session = Mock(verify=True)
    pipeline.session.get.return_value.status_code = 200
    pipeline.session.get.return_value.json.return_value = {"public_key": "trusted"}
    pipeline.signer = Mock()
    pipeline.signer.create_rag_request_headers.return_value = {"X-Nonce": "current"}
    pipeline.signer.verify_server_receipt.return_value = fault != "signature"
    upload_id, receipt_id = str(uuid4()), str(uuid4())

    def acknowledge(url, *, data, headers, timeout, allow_redirects):
        assert not allow_redirects and headers["X-Nonce"] == "current"
        pipeline.signer.create_rag_request_headers.assert_called_once_with(SIGNATURE_PREFIX + data)
        request = Request.model_validate_json(data)
        assert request.operation == "begin" and request.manifest.processing_state == "RAW"
        receipt = Receipt(
            upload_id=upload_id,
            receipt_id=receipt_id,
            status="queued",
            route="extraction",
            document_id=str(uuid4()),
            revision_id=str(uuid4()),
            artifact_offset=0,
            original_offset=0 if fault == "partial" else 4,
            manifest_sha256="0" * 64 if fault == "manifest" else request.manifest.digest(),
        )
        signed = SignedReceipt(
            receipt=receipt,
            timestamp=int(time.time()),
            nonce="old" if fault == "nonce" else "current",
            request_sha256="0" * 64 if fault == "request" else sha256(data).hexdigest(),
        )
        envelope = Envelope(receipt=signed, signature="signature", server_cert="untrusted", server_key_fingerprint="fp")
        return Mock(status_code=200, content=envelope.model_dump_json().encode())

    pipeline.session.post.side_effect = acknowledge
    if fault is None:
        result = pipeline.upload_document_v2(original, upload_id=upload_id, actual_format="txt")
        assert result.receipt_id == receipt_id
        assert pipeline.signer.verify_server_receipt.call_args.kwargs["trusted_server_cert_or_pubkey"] == "trusted"
    else:
        with pytest.raises(ValueError, match="квитанции|Квитанция"):
            pipeline.upload_document_v2(original, upload_id=upload_id, actual_format="txt")
    assert pipeline.session.post.call_count == 1


def test_tls_error_is_not_retried(tmp_path: Path) -> None:
    """Не продолжает сеанс при ошибке TLS."""
    original = tmp_path / "input.txt"
    original.write_bytes(b"data")
    signer = Mock()
    signer.create_rag_request_headers.return_value = {"X-Nonce": "nonce"}
    session = Mock(verify=True)
    session.post.side_effect = requests.exceptions.SSLError()
    uploader = UploadClient("https://test.invalid", session, {}, signer)
    with pytest.raises(requests.exceptions.SSLError):
        uploader.upload(original, str(uuid4()), "txt", None, None, None)
    session.post.assert_called_once()
