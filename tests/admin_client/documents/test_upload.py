"""Проверяет границы доверия и возобновление загрузки через клиентский конвейер."""

import subprocess
import sys
import time
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import pytest
import requests

from src.admin.client.backend.documents.upload import UploadClient
from src.admin.document_processing import Block, Document, Result, Stage, write_artifact
from src.admin.document_processing.contracts.upload import SIGNATURE_PREFIX, Envelope, Receipt, Request, SignedReceipt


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
    pipeline = UploadClient("https://test.invalid", Mock(verify=True), {}, Mock())
    pipeline.session.get.return_value.status_code = 200
    pipeline.session.get.return_value.json.return_value = {"public_key": "trusted"}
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
        result = pipeline.upload(original, upload_id=upload_id, actual_format="txt")
        assert result.receipt_id == receipt_id
        assert pipeline.signer.verify_server_receipt.call_args.kwargs["trusted_server_cert_or_pubkey"] == "trusted"
    else:
        with pytest.raises(ValueError, match="квитанции|Квитанция"):
            pipeline.upload(original, upload_id=upload_id, actual_format="txt")
    assert pipeline.session.post.call_count == 1


def test_finish_receipt_accepts_rebound_document_id(tmp_path: Path, monkeypatch) -> None:
    """Принимает квитанцию finish, если сервер вернул document_id уже лежащей редакции."""
    monkeypatch.setattr(Path, "home", lambda: tmp_path)
    original = tmp_path / "input.txt"
    original.write_bytes(b"body")
    artifact = tmp_path / "input.jsonl"
    local_id, bound_id = str(uuid4()), str(uuid4())
    document = Document(
        document_id=local_id, filename=original.name, actual_format="txt", original_sha256=sha256(b"body").hexdigest()
    )
    result = Result(stages=(Stage(name="extract", status="completed"),))
    with artifact.open("xb") as output, original.open("rb") as source:
        write_artifact(
            output,
            source,
            document,
            [Block(block_id="b", source_address="/0", reading_order=0, raw_text="текст")],
            result,
        )
    pipeline = UploadClient("https://test.invalid", Mock(verify=True), {}, Mock())
    pipeline.session.get.return_value.status_code = 200
    pipeline.session.get.return_value.json.return_value = {"public_key": "trusted"}
    pipeline.signer.get_certificate_pem.return_value = "-----BEGIN CERTIFICATE-----YWJj-----END CERTIFICATE-----"
    pipeline.signer.create_rag_request_headers.return_value = {"X-Nonce": "current"}
    pipeline.signer.verify_server_receipt.return_value = True
    upload_id, receipt_id = str(uuid4()), str(uuid4())
    digest = {"value": ""}
    offsets = {"original": 0, "artifact": 0}

    def acknowledge(url, *, data, headers, timeout, allow_redirects):
        """Подтверждает передачу и на finish возвращает идентификатор существующей редакции."""
        request = Request.model_validate_json(data)
        if request.manifest is not None:
            digest["value"] = request.manifest.digest()
        if request.operation == "chunk":
            offsets[request.kind] += len(request.chunk_bytes())
        finished = request.operation == "finish"
        receipt = Receipt(
            upload_id=upload_id,
            receipt_id=receipt_id,
            status="queued" if finished else "uploading",
            route="metadata",
            document_id=bound_id if finished else local_id,
            revision_id=str(uuid4()),
            result_id=str(uuid4()) if finished else None,
            artifact_offset=offsets["artifact"],
            original_offset=offsets["original"],
            manifest_sha256=digest["value"],
        )
        signed = SignedReceipt(
            receipt=receipt,
            timestamp=int(time.time()),
            nonce="current",
            request_sha256=sha256(data).hexdigest(),
        )
        envelope = Envelope(receipt=signed, signature="signature", server_cert="untrusted", server_key_fingerprint="fp")
        return Mock(status_code=200, content=envelope.model_dump_json().encode())

    pipeline.session.post.side_effect = acknowledge
    receipt = pipeline.upload(original, upload_id=upload_id, actual_format="txt", artifact=artifact)
    assert receipt.status == "queued" and receipt.document_id == bound_id
    assert receipt.document_id != local_id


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


def test_partial_resume_and_explicit_new_upload(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """После потери ответа на часть досылает остаток, а новая операция получает свой UUID."""
    monkeypatch.setattr(time, "sleep", lambda _: None)
    source = tmp_path / "test.txt"
    source.write_bytes(b"abcd")
    client = UploadClient("https://test.invalid", requests.Session(), {}, Mock())
    client.signer.get_certificate_pem.return_value = "-----BEGIN CERTIFICATE-----YWJj-----END CERTIFICATE-----"
    client.pending_dir = tmp_path / "pending"
    first = str(uuid4())
    second = str(uuid4())
    client._send = Mock(side_effect=[Mock(status="uploading", original_offset=0)] + [requests.Timeout()] * 4)
    with pytest.raises(requests.Timeout):
        client.upload(source, first, "txt")

    client._send = Mock(return_value=Mock(status="queued", upload_id=second))
    source.write_bytes(b"abce")
    with pytest.raises(ValueError):
        client.upload(source, second, "txt", retry_id=first)
    source.write_bytes(b"abcd")
    with pytest.raises(ValueError):
        client.upload(source, second, "txt", retry_id=str(uuid4()))
    client._send.assert_not_called()
    assert client.upload(source, second, "txt", new_upload=True).upload_id == second
    assert client._send.call_args.args[1].operation == "begin"

    client._send = Mock(side_effect=[
        Mock(status="uploading", original_offset=2, artifact_offset=0),
        Mock(status="uploading", original_offset=4, artifact_offset=0),
        Mock(status="queued", upload_id=first),
    ])
    waiting = Mock()
    assert client.upload(source, second, "txt", retry_id=first, on_receipt=waiting).upload_id == first
    requests_sent = [call.args[1] for call in client._send.call_args_list]
    assert [request.operation for request in requests_sent] == ["status", "chunk", "finish"]
    assert all(request.upload_id == first for request in requests_sent)
    assert requests_sent[1].offset == 2 and requests_sent[1].chunk_bytes() == b"cd"
    waiting.assert_called_once()
    assert not list(client.pending_dir.iterdir())


def test_concurrent_resume_is_exclusive(tmp_path: Path) -> None:
    """Пока первый процесс отправляет begin, второй не может использовать его активный маркер."""
    source = tmp_path / "same.txt"
    source.write_bytes(b"same")
    client = UploadClient("https://test.invalid", requests.Session(), {}, Mock())
    client.pending_dir = tmp_path / "pending"
    client.signer.get_certificate_pem.return_value = "-----BEGIN CERTIFICATE-----YWJj-----END CERTIFICATE-----"
    first = str(uuid4())
    probe = """
import sys
from pathlib import Path
from unittest.mock import Mock
import requests
from src.admin.client.backend.documents.upload import UploadClient

source = Path(sys.argv[1])
client = UploadClient("https://test.invalid", requests.Session(), {}, Mock())
client.pending_dir = source.parent / "pending"
client.signer.get_certificate_pem.return_value = "-----BEGIN CERTIFICATE-----YWJj-----END CERTIFICATE-----"
client._send = Mock(side_effect=AssertionError("Concurrent upload"))
try:
    client.upload(source, sys.argv[2], "txt", retry_id=sys.argv[3])
except BlockingIOError:
    assert client.active_upload_id is None
else:
    raise AssertionError("Missing reservation")
"""

    def send(manifest, request):
        assert request.operation == "begin" and client.active_upload_id == first
        subprocess.run([sys.executable, "-c", probe, str(source), str(uuid4()), first], check=True, timeout=30)
        return Mock(status="queued")

    client._send = send
    assert client.upload(source, first, "txt").status == "queued"
    assert not list(client.pending_dir.iterdir())


def test_bearer_header_sent_on_all_upload_operations(tmp_path: Path) -> None:
    """Передаёт Authorization: Bearer на всех операциях begin, chunk, finish и status."""
    original = tmp_path / "doc.txt"
    original.write_bytes(b"hello")
    upload_id, receipt_id = str(uuid4()), str(uuid4())
    seen_ops: list[tuple[str, str | None]] = []

    pipeline = UploadClient("https://test.invalid", Mock(verify=True), {"Authorization": "Bearer jwt-token"}, Mock())
    pipeline.session.get.return_value.status_code = 200
    pipeline.session.get.return_value.json.return_value = {"public_key": "trusted"}
    pipeline.signer.create_rag_request_headers.return_value = {"X-Nonce": "current"}
    pipeline.signer.verify_server_receipt.return_value = True
    digest = {"value": ""}
    offset = {"original": 0}

    def handle(url, *, data, headers, timeout, allow_redirects):
        request = Request.model_validate_json(data)
        seen_ops.append((request.operation, headers.get("Authorization")))
        if request.manifest is not None:
            digest["value"] = request.manifest.digest()
        if request.operation == "chunk":
            offset["original"] += len(request.chunk_bytes())
        status = "queued" if request.operation == "finish" else "uploading"
        receipt = Receipt(
            upload_id=upload_id,
            receipt_id=receipt_id,
            status=status,
            route="extraction",
            document_id=str(uuid4()),
            revision_id=str(uuid4()),
            artifact_offset=0,
            original_offset=offset["original"],
            manifest_sha256=digest["value"],
        )
        signed = SignedReceipt(
            receipt=receipt,
            timestamp=int(time.time()),
            nonce="current",
            request_sha256=sha256(data).hexdigest(),
        )
        envelope = Envelope(receipt=signed, signature="signature", server_cert="untrusted", server_key_fingerprint="fp")
        return Mock(status_code=200, content=envelope.model_dump_json().encode())

    pipeline.session.post.side_effect = handle
    result = pipeline.upload(original, upload_id=upload_id, actual_format="txt")
    assert result.status == "queued"
    assert [op for op, _ in seen_ops] == ["begin", "chunk", "finish"]
    assert all(auth == "Bearer jwt-token" for _, auth in seen_ops)


@pytest.mark.parametrize("terminal_status", ["cancelled", "needs_review"])
def test_resume_stops_on_cancelled_and_needs_review(tmp_path: Path, terminal_status: str) -> None:
    """Прекращает догрузку и удаляет маркер при получении cancelled или needs_review."""
    source = tmp_path / "doc.txt"
    source.write_bytes(b"abcd")
    client = UploadClient("https://test.invalid", requests.Session(), {}, Mock())
    client.pending_dir = tmp_path / "pending"
    client.signer.get_certificate_pem.return_value = "-----BEGIN CERTIFICATE-----YWJj-----END CERTIFICATE-----"
    upload_id = str(uuid4())
    client._send = Mock(
        side_effect=[
            Mock(status="uploading", original_offset=0, artifact_offset=0),
            Mock(status=terminal_status, original_offset=0, artifact_offset=0, upload_id=upload_id),
        ]
    )

    result = client.upload(source, upload_id, "txt")
    assert result.status == terminal_status
    assert [call.args[1].operation for call in client._send.call_args_list] == ["begin", "chunk"]
    assert not list(client.pending_dir.iterdir())


def test_key_prefers_server_certificate_over_public_key() -> None:
    """Выбирает X.509-сертификат сервера приоритетнее сырого public_key и поддерживает fallback."""
    session_both = Mock(verify=True)
    session_both.get.return_value.status_code = 200
    session_both.get.return_value.json.return_value = {
        "certificate": "server-cert-pem",
        "public_key": "raw-public-key",
    }
    client_both = UploadClient("https://test.invalid", session_both, {}, Mock())
    assert client_both._key() == "server-cert-pem"

    session_fallback = Mock(verify=True)
    session_fallback.get.return_value.status_code = 200
    session_fallback.get.return_value.json.return_value = {"public_key": "raw-public-key"}
    client_fallback = UploadClient("https://test.invalid", session_fallback, {}, Mock())
    assert client_fallback._key() == "raw-public-key"


def test_upload_refreshes_expired_bearer_token_on_401(tmp_path: Path) -> None:
    """При 401 обновляет Bearer-токен, переподписывает запрос с новым nonce и завершает загрузку."""
    original = tmp_path / "doc.txt"
    original.write_bytes(b"hello")
    upload_id, receipt_id = str(uuid4()), str(uuid4())
    refresh_calls = 0

    def refresh_auth() -> str:
        """Возвращает обновлённый access-токен после истечения предыдущего."""
        nonlocal refresh_calls
        refresh_calls += 1
        return "fresh-token"

    pipeline = UploadClient(
        "https://test.invalid",
        Mock(verify=True),
        {"Authorization": "Bearer expired-token"},
        Mock(),
        refresh_auth=refresh_auth,
    )
    pipeline.session.get.return_value.status_code = 200
    pipeline.session.get.return_value.json.return_value = {"certificate": "server-cert-pem"}
    nonce_counter = {"value": 0}

    def create_headers(_payload: bytes) -> dict[str, str]:
        """Генерирует уникальный nonce на каждую попытку отправки."""
        nonce_counter["value"] += 1
        return {"X-Nonce": f"nonce-{nonce_counter['value']}"}

    pipeline.signer.create_rag_request_headers.side_effect = create_headers
    pipeline.signer.verify_server_receipt.return_value = True

    digest = {"value": ""}
    offset = {"original": 0}
    attempts: list[tuple[str, str | None, str | None]] = []

    def handle(url, *, data, headers, timeout, allow_redirects):
        """Отклоняет первый запрос с истекшим токеном и принимает повтор с обновлённым Bearer."""
        request = Request.model_validate_json(data)
        attempts.append((request.operation, headers.get("Authorization"), headers.get("X-Nonce")))
        if headers.get("Authorization") == "Bearer expired-token":
            response = requests.Response()
            response.status_code = 401
            return response
        if request.manifest is not None:
            digest["value"] = request.manifest.digest()
        if request.operation == "chunk":
            offset["original"] += len(request.chunk_bytes())
        status = "queued" if request.operation == "finish" else "uploading"
        receipt = Receipt(
            upload_id=upload_id,
            receipt_id=receipt_id,
            status=status,
            route="extraction",
            document_id=str(uuid4()),
            revision_id=str(uuid4()),
            artifact_offset=0,
            original_offset=offset["original"],
            manifest_sha256=digest["value"],
        )
        signed = SignedReceipt(
            receipt=receipt,
            timestamp=int(time.time()),
            nonce=headers["X-Nonce"],
            request_sha256=sha256(data).hexdigest(),
        )
        envelope = Envelope(receipt=signed, signature="signature", server_cert="untrusted", server_key_fingerprint="fp")
        return Mock(status_code=200, content=envelope.model_dump_json().encode())

    pipeline.session.post.side_effect = handle
    result = pipeline.upload(original, upload_id=upload_id, actual_format="txt")
    assert result.status == "queued"
    assert refresh_calls == 1
    assert attempts[0] == ("begin", "Bearer expired-token", "nonce-1")
    assert attempts[1] == ("begin", "Bearer fresh-token", "nonce-2")
    assert [op for op, _, _ in attempts[2:]] == ["chunk", "finish"]
    assert all(auth == "Bearer fresh-token" for _, auth, _ in attempts[1:])
