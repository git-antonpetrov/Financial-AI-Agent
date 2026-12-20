"""Проверяет границы доверия и возобновление загрузки через клиентский конвейер."""

from hashlib import sha256
from pathlib import Path
import time
from unittest.mock import Mock
from uuid import uuid4

import pytest
import requests

from src.admin.client.backend.document_upload import UploadClient
from src.admin.client.backend.pipeline import DocumentPipeline
from src.admin.document_processing.contracts.upload import Envelope, Receipt, Request, SIGNATURE_PREFIX, SignedReceipt


@pytest.mark.parametrize("origin, verify", [("http://host", True), ("https://host", False), ("https://u@host", True)])
def test_transport_requires_tls(origin: str, verify: bool) -> None:
    """Отклоняет небезопасные адреса и отключённую проверку до открытия файлов."""
    session = requests.Session()
    session.verify = verify
    with pytest.raises(ValueError, match="HTTPS"):
        UploadClient(origin, session, {}, Mock())


@pytest.mark.parametrize("fault", ["nonce", "request", "manifest", "signature", "partial", None])
def test_signed_retry(tmp_path: Path, fault: str | None, monkeypatch) -> None:
    """Проверяет квитанцию завершённой загрузки до возврата из повторного запроса."""
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    original = tmp_path / "input.txt"
    original.write_bytes(b"body")
    pipeline = DocumentPipeline.__new__(DocumentPipeline)
    pipeline.server_url = "https://test.invalid"
    pipeline.headers = {}
    pipeline.session = Mock(verify=True)
    pipeline.session.get.return_value.status_code = 200
    pipeline.session.get.return_value.json.return_value = {"public_key": "trusted"}
    pipeline.signer = Mock()
    pipeline.signer.get_certificate_pem.return_value = "-----BEGIN CERTIFICATE-----YWJj-----END CERTIFICATE-----"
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


@pytest.mark.parametrize("code", [None, 502, 504, 403, 500, 409])
def test_lost_finish_response(tmp_path: Path, code: int | None) -> None:
    """После потери ответа finish сверяет статус по исходному ID без второй отправки."""
    original = tmp_path / "input.txt"
    original.write_bytes(b"data")
    job = str(uuid4())
    uploader = UploadClient("https://test.invalid", requests.Session(), {}, Mock())
    calls = []

    def send(manifest, request):
        assert request.upload_id == job == manifest.upload_id
        calls.append(request.operation)
        if code == 500 and calls == ["begin", "finish", "status"]:
            raise requests.Timeout()
        if code == 409 and request.operation == "status":
            return Mock(status="uploading")
        if code == 409 and calls == ["begin", "finish", "status", "finish"]:
            return Mock(status="queued")
        if request.operation == "finish":
            if code is None:
                raise requests.Timeout()
            raise requests.HTTPError(response=Mock(status_code=code))
        return Mock(
            status="queued" if request.operation == "status" else "uploading", original_offset=4, artifact_offset=0
        )

    uploader._send = send
    if code == 403:
        with pytest.raises(requests.HTTPError):
            uploader.upload(original, job, "txt", None, None, None)
        assert calls == ["begin", "finish"]
    else:
        assert uploader.upload(original, job, "txt", None, None, None).status == "queued"
        assert calls == ["begin", "finish", "status"] + {500: ["status"], 409: ["finish"]}.get(code, [])


def test_resume_after_unconfirmed_finish(tmp_path: Path, monkeypatch) -> None:
    """После потери связи и перезапуска сверяет старый UUID без второго begin."""
    monkeypatch.setattr(time, "sleep", lambda _: None)
    original = tmp_path / "sample.txt"
    original.write_bytes(b"data")
    first = str(uuid4())
    calls = []

    def send(manifest, request):
        """Имитирует потерю подтверждения и недоступность всех запросов состояния."""
        calls.append(request.operation)
        if request.operation == "begin":
            return Mock(status="uploading", original_offset=4, artifact_offset=0)
        raise requests.Timeout()

    client = UploadClient("https://test.invalid", requests.Session(), {}, Mock())
    client.pending_dir = tmp_path / "state"
    client.signer.get_certificate_pem.return_value = "-----BEGIN CERTIFICATE-----YWJj-----END CERTIFICATE-----"
    client._send = send
    with pytest.raises(requests.Timeout):
        client.upload(original, first, "txt", None, None, None)
    assert calls == ["begin", "finish", "status", "status", "status"]
    restarted = UploadClient(client.origin, requests.Session(), {}, Mock())
    restarted.pending_dir = client.pending_dir
    restarted.signer.get_certificate_pem.return_value = "-----BEGIN CERTIFICATE-----ZGVm-----END CERTIFICATE-----"
    restarted._send = Mock(return_value=Mock(status="completed"))
    restarted.upload(original, str(uuid4()), "txt", None, None, None)
    assert restarted._send.call_args.args[1].operation == "begin"
    assert len(list(client.pending_dir.iterdir())) == 1
    restarted.signer.get_certificate_pem.return_value = client.signer.get_certificate_pem.return_value
    restarted._send = Mock(return_value=Mock(status="completed", upload_id=first))
    assert restarted.upload(original, str(uuid4()), "txt", None, None, None).upload_id == first
    restarted._send.assert_called_once()
    assert restarted._send.call_args.args[1] == Request(operation="status", upload_id=first)
    assert not list(client.pending_dir.iterdir())
