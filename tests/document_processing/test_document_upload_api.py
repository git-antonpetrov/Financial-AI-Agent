"""Проверяет подпись операций, размер пакета и полномочия загрузки v2."""

import base64
import errno
import json
import os
import time
from pathlib import Path
from unittest.mock import Mock
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID
from fastapi.testclient import TestClient
import pytest

from src.admin.client.backend.security.signing.signer import ZeroTrustClientSigner
from src.admin.document_processing.contracts.upload import MAX_BODY, SIGNATURE_PREFIX, UPLOAD_PATH
from tests.admin_server.test_admin_mtls_and_rag import (  # noqa: F401
    app,
    clean_test_state,
    client_keypair,
    client_x509_cert,
    root_ca_fixture,
)


@pytest.fixture
def signed_upload(client_keypair, client_x509_cert, root_ca_fixture, monkeypatch):  # noqa: F811
    """Использует тестовую цепочку сертификатов и запрещает побочные эффекты отклонённых запросов."""
    from src.admin.servers.app.routers import document_upload

    from tests.helpers.crypto_material import bind_windows_certificate

    identity = bind_windows_certificate(monkeypatch, client_x509_cert[1], root_ca_fixture[2], client_keypair[0])
    signer = ZeroTrustClientSigner(mode="windows_store", windows_identity=identity)
    client = TestClient(app)
    dispatch = Mock()
    monkeypatch.setattr(document_upload, "dispatch", dispatch)

    def post(body: bytes, *, prefix=SIGNATURE_PREFIX, timestamp=None, nonce=None, serial="100500", signed=None,
             certificate=None):
        """Подписывает запрос и передаёт идентификаторы mTLS от тестового прокси."""
        headers = signer.create_rag_request_headers(
            prefix + (body if signed is None else signed), nonce=nonce, timestamp=timestamp
        )
        if certificate is not None:
            headers["X-Cert"] = certificate
        headers.update(
            {
                "X-Proxy-Secret": os.environ["PROXY_APP_SECRET"],
                "X-Client-Cert-Verify": "SUCCESS",
                "X-Client-Cert-Subject": "CN=superadmin-workstation,O=FinancialAI",
                "X-Client-Cert-Serial": serial,
            }
        )
        return client.post(UPLOAD_PATH, content=body, headers=headers)

    yield post
    dispatch.assert_not_called()


def test_v2_requires_write_role(signed_upload, root_ca_fixture, client_x509_cert, monkeypatch):  # noqa: F811
    """Отклоняет подпись доверенного клиента без роли записи до вызова очереди."""
    ca_key, ca_cert, _ = root_ca_fixture
    client = client_x509_cert[0]
    certificate = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "observer")]))
        .issuer_name(ca_cert.subject)
        .public_key(client.public_key())
        .serial_number(100501)
        .not_valid_before(client.not_valid_before_utc)
        .not_valid_after(client.not_valid_after_utc)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    encoded = base64.b64encode(certificate.public_bytes(serialization.Encoding.DER)).decode("ascii")
    cert_as_path = Path(encoded)
    original_exists = Path.exists

    def exists(path):
        """Воспроизводит отказ Linux при попытке принять заголовок X-Cert за имя файла."""
        if path == cert_as_path:
            raise OSError(errno.ENAMETOOLONG, "File name too long")
        return original_exists(path)

    monkeypatch.setattr(Path, "exists", exists)
    body = json.dumps({"operation": "status", "upload_id": str(uuid4())}).encode()
    response = signed_upload(body, certificate=encoded, serial="100501")
    assert response.status_code == 403
    assert "Недостаточно прав" in response.json()["detail"]


def test_v2_authentication(signed_upload):
    """Блокирует подписи другого маршрута, подмену тела, просроченное время и несовпадение mTLS."""
    body = json.dumps({"operation": "status", "upload_id": str(uuid4())}).encode()
    assert signed_upload(body, prefix=b"").status_code == 401
    assert signed_upload(body, signed=body + b" ").status_code == 401
    assert signed_upload(body, timestamp=int(time.time()) - 900).status_code == 401
    assert signed_upload(body, serial="321").status_code == 403


def test_v2_limits_and_replay(signed_upload):
    """Проверяет предел запроса, обязательный состав манифеста, версию и защиту от повтора."""
    assert signed_upload(b"x" * (MAX_BODY + 1)).status_code == 413
    identifier = str(uuid4())
    manifest = dict(
        schema_version=1,
        upload_id=identifier,
        original_size=12,
        original_sha256="a" * 64,
        filename="a.pdf",
        actual_format="pdf",
    )
    request = dict(operation="begin", upload_id=identifier, manifest=manifest)
    old = json.dumps(request).encode()
    nonce = uuid4().hex
    response = signed_upload(old, nonce=nonce)
    assert response.status_code == 422 and "Обнови" in response.json()["detail"]
    assert signed_upload(old, nonce=nonce).status_code == 409
    manifest.update(schema_version=2)
    assert signed_upload(json.dumps(request).encode()).status_code == 422
    manifest.update(processing_state="PROCESSED")
    assert signed_upload(json.dumps(request).encode()).status_code == 422
