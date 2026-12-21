"""Проверяет нормализацию оснований, проверку возможностей сервера и восстановление."""

import time
from hashlib import sha256
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

import pytest

from src.admin.client.backend.documents.provenance import (
    build_upload_origin,
    origin_digest,
    parse_request_ids,
    requires_origin_capability,
)
from src.admin.client.backend.documents.upload import UploadClient
from src.admin.document_processing import Block, Document, Result, Stage, write_artifact
from src.admin.document_processing.contracts.upload import (
    MAX_MANUAL_REASON_LENGTH,
    ORIGIN_CAPABILITY_HEADER,
    ORIGIN_CAPABILITY_VERSION,
    Envelope,
    Receipt,
    Request,
    SignedReceipt,
)


def test_provenance_normalization_and_validation() -> None:
    """Проверяет разбор заявок, обрезку пробелов, лимит 500 и флаг необходимости поддержки."""
    assert parse_request_ids(None) == ()
    assert parse_request_ids("  ") == ()
    assert parse_request_ids("1, 2, 3") == (1, 2, 3)
    assert parse_request_ids("[10, 20]") == (10, 20)
    assert parse_request_ids(["5", "6"]) == (5, 6)

    for bad_ids in ("0", "-1", "1,1", "[true]", "abc", "{}"):
        with pytest.raises(ValueError):
            parse_request_ids(bad_ids)

    manual_empty = build_upload_origin(source_type="manual", reason="   ", operator_comment="")
    assert manual_empty.reason is None
    assert manual_empty.reason_language is None
    assert not requires_origin_capability(manual_empty)

    manual_ru = build_upload_origin(
        source_type="manual",
        reason="  " + "x" * MAX_MANUAL_REASON_LENGTH + "  ",
        reason_language="RU",
        operator_comment="  Комментарий  ",
    )
    assert manual_ru.reason == "x" * MAX_MANUAL_REASON_LENGTH
    assert manual_ru.reason_language == "ru"
    assert manual_ru.operator_comment == "Комментарий"
    assert requires_origin_capability(manual_ru)

    agent = build_upload_origin(
        source_type="agent_request",
        request_ids="[4, 9]",
        operator_comment="Согласовано",
    )
    assert agent.request_ids == (4, 9)
    assert agent.reason is None
    assert requires_origin_capability(agent)
    assert origin_digest(agent) != origin_digest(manual_ru)
    assert origin_digest(None) == ""

    with pytest.raises(ValueError):
        build_upload_origin(source_type="manual", reason="x" * (MAX_MANUAL_REASON_LENGTH + 1))
    with pytest.raises(ValueError):
        build_upload_origin(source_type="manual", reason="Текст", reason_language="de")
    with pytest.raises(ValueError):
        build_upload_origin(source_type="agent_request", request_ids="")
    with pytest.raises(ValueError):
        build_upload_origin(source_type="agent_request", request_ids="5", reason="Запрещённый текст")


def _make_client(headers: dict[str, str]) -> UploadClient:
    """Создаёт UploadClient с имитацией /api/auth/public-key."""
    session = Mock(verify=True)
    pub_resp = Mock(status_code=200, headers=headers)
    pub_resp.json.return_value = {"public_key": "trusted"}
    session.get.return_value = pub_resp
    signer = Mock()
    signer.get_certificate_pem.return_value = "-----BEGIN CERTIFICATE-----YWJj-----END CERTIFICATE-----"
    signer.create_rag_request_headers.return_value = {"X-Nonce": "n1"}
    signer.verify_server_receipt.return_value = True
    return UploadClient("https://test.invalid", session, {}, signer)


def test_incompatible_server_rejects_origin_before_upload(tmp_path: Path) -> None:
    """Отказывает до первого POST, если сервер не объявил X-Document-Origins-Version."""
    original = tmp_path / "doc.txt"
    original.write_bytes(b"hello")
    client = _make_client(headers={})
    origin = build_upload_origin(source_type="manual", reason="Новая редакция", reason_language="ru")

    with pytest.raises(ValueError, match="Сервер не поддерживает сохранение основания загрузки"):
        client.upload(original, upload_id=str(uuid4()), actual_format="txt", origin=origin)
    client.session.post.assert_not_called()


@pytest.mark.parametrize("processed", [False, True])
def test_upload_raw_and_processed_with_origin(tmp_path: Path, processed: bool) -> None:
    """Передаёт UploadOrigin в манифесте для обоих путей (RAW и PROCESSED)."""
    original = tmp_path / "doc.txt"
    original.write_bytes(b"hello")
    artifact_path = None
    if processed:
        artifact_path = tmp_path / "doc.jsonl"
        doc = Document(
            document_id=str(uuid4()),
            filename=original.name,
            actual_format="txt",
            original_sha256=sha256(b"hello").hexdigest(),
        )
        block = Block(block_id="b1", reading_order=0, raw_text="hello", source_address="line:1")
        result = Result(stages=(Stage(name="extract", status="completed"),))
        with original.open("rb") as src, artifact_path.open("wb") as dst:
            write_artifact(dst, src, doc, [block], result)

    client = _make_client(headers={ORIGIN_CAPABILITY_HEADER: ORIGIN_CAPABILITY_VERSION})
    client.pending_dir = tmp_path / "pending"
    origin = build_upload_origin(source_type="agent_request", request_ids="[7]", operator_comment="Ок")
    upload_id = str(uuid4())
    captured_origins = []

    def post(url, *, data, headers, timeout, allow_redirects):
        req = Request.model_validate_json(data)
        if req.operation == "begin":
            captured_origins.append(req.manifest.origin)
        receipt = Receipt(
            upload_id=upload_id,
            receipt_id=str(uuid4()),
            manifest_sha256=req.manifest.digest(),
            status="queued",
            original_offset=5,
            artifact_offset=artifact_path.stat().st_size if artifact_path else 0,
            route="metadata" if processed else "extraction",
            document_id=req.manifest.document_id or str(uuid4()),
            revision_id=str(uuid4()),
            origin_ids=(str(uuid4()),),
        )
        signed = SignedReceipt(
            receipt=receipt,
            timestamp=int(time.time()),
            nonce="n1",
            request_sha256=sha256(data).hexdigest(),
        )
        envelope = Envelope(receipt=signed, signature="sig", server_key_fingerprint="fp")
        return Mock(status_code=200, content=envelope.model_dump_json().encode())

    client.session.post.side_effect = post
    receipt = client.upload(
        original,
        upload_id=upload_id,
        actual_format="txt",
        artifact=artifact_path,
        origin=origin,
    )
    assert captured_origins == [origin]
    assert receipt.origin_ids is not None and len(receipt.origin_ids) == 1
    assert list(client.pending_dir.iterdir()) == []


def test_recovery_separates_different_origins(tmp_path: Path) -> None:
    """Различает маркеры одного файла с разными основаниями загрузки."""
    original = tmp_path / "doc.txt"
    original.write_bytes(b"same-bytes")
    client = _make_client(headers={ORIGIN_CAPABILITY_HEADER: ORIGIN_CAPABILITY_VERSION})
    client.pending_dir = tmp_path / "pending"
    first_origin = build_upload_origin(source_type="manual", reason="Первая причина", reason_language="ru")
    second_origin = build_upload_origin(source_type="manual", reason="Вторая причина", reason_language="ru")

    client.session.post.side_effect = RuntimeError("network down")
    with pytest.raises(RuntimeError):
        client.upload(original, upload_id=str(uuid4()), actual_format="txt", origin=first_origin)
    with pytest.raises(RuntimeError):
        client.upload(original, upload_id=str(uuid4()), actual_format="txt", origin=second_origin)

    markers = [p for p in client.pending_dir.iterdir() if not p.name.startswith(".")]
    assert len(markers) == 2


def test_manual_without_reason_omits_origin_on_legacy_server(tmp_path: Path) -> None:
    """На старом сервере без X-Document-Origins-Version ручная загрузка без текста не шлёт ключ origin."""
    import json

    original = tmp_path / "doc.txt"
    original.write_bytes(b"legacy-ok")
    client = _make_client(headers={})
    empty_manual = build_upload_origin(source_type="manual")
    upload_id = str(uuid4())
    captured_bodies: list[dict] = []

    def post(url, *, data, headers, timeout, allow_redirects):
        raw_json = json.loads(data.decode("utf-8"))
        captured_bodies.append(raw_json)
        req = Request.model_validate_json(data)
        receipt = Receipt(
            upload_id=upload_id,
            receipt_id=str(uuid4()),
            manifest_sha256=req.manifest.digest(),
            status="queued",
            original_offset=len(b"legacy-ok"),
            artifact_offset=0,
            route="extraction",
            document_id=str(uuid4()),
            revision_id=str(uuid4()),
        )
        signed = SignedReceipt(
            receipt=receipt,
            timestamp=int(time.time()),
            nonce="n1",
            request_sha256=sha256(data).hexdigest(),
        )
        envelope = Envelope(receipt=signed, signature="sig", server_key_fingerprint="fp")
        return Mock(status_code=200, content=envelope.model_dump_json().encode())

    client.session.post.side_effect = post
    receipt = client.upload(original, upload_id=upload_id, actual_format="txt", origin=empty_manual)
    assert receipt.status == "queued"
    assert len(captured_bodies) == 1
    assert "origin" not in captured_bodies[0]["manifest"]
