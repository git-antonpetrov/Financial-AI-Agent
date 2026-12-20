"""Проверяет подпись операций, размер пакета и полномочия загрузки v2."""

import json
import os
import time
from unittest.mock import Mock
from uuid import uuid4

from fastapi.testclient import TestClient
import pytest

from src.admin.client.backend.core.crypto.signer import ZeroTrustClientSigner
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

    signer = ZeroTrustClientSigner(
        mode="software", key_pem=client_keypair[1], cert_pem=client_x509_cert[1], ca_cert_pem=root_ca_fixture[2]
    )
    client = TestClient(app)
    dispatch = Mock()
    monkeypatch.setattr(document_upload, "dispatch", dispatch)

    def post(body: bytes, *, prefix=SIGNATURE_PREFIX, timestamp=None, nonce=None, serial="100500", signed=None):
        headers = signer.create_rag_request_headers(
            prefix + (body if signed is None else signed), nonce=nonce, timestamp=timestamp
        )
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
