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
from src.admin.document_processing.contracts.upload import (
    MAX_BODY,
    ORIGIN_CAPABILITY_HEADER,
    ORIGIN_CAPABILITY_VERSION,
    SIGNATURE_PREFIX,
    UPLOAD_PATH,
    Receipt,
)
from src.admin.servers.app.security import Permission, Role, create_access_token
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
             certificate=None, auth_token="default"):
        """Подписывает запрос и передаёт идентификаторы mTLS от тестового прокси."""
        headers = signer.create_rag_request_headers(
            prefix + (body if signed is None else signed), nonce=nonce, timestamp=timestamp
        )
        if certificate is not None:
            headers["X-Cert"] = certificate
        if auth_token == "default":
            auth_token = create_access_token({"sub": "operator"}, role=Role.OPERATOR)
        if auth_token is not None:
            headers["Authorization"] = f"Bearer {auth_token}"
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


def test_v2_requires_bearer_jwt_and_documents_write_permission(signed_upload):
    """Отклоняет запросы POST /api/v2/rag/uploads без Bearer JWT (401) и без DOCUMENTS_WRITE (403)."""
    body = json.dumps({"operation": "status", "upload_id": str(uuid4())}).encode()

    # Без Bearer-токена любая операция отклоняется с 401.
    no_auth = signed_upload(body, auth_token=None)
    assert no_auth.status_code == 401

    # С ролью auditor (нет DOCUMENTS_WRITE) любая операция отклоняется с 403.
    auditor_token = create_access_token({"sub": "auditor"}, role=Role.AUDITOR)
    auditor_resp = signed_upload(body, auth_token=auditor_token)
    assert auditor_resp.status_code == 403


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


def test_v2_origins_capability_header_and_rbac(
    client_keypair, client_x509_cert, root_ca_fixture, monkeypatch  # noqa: F811
):
    """Проверяет заголовок X-Document-Origins-Version и RBAC для загрузок с основаниями."""
    from src.admin.servers.app.routers import document_upload
    from tests.helpers.crypto_material import bind_windows_certificate

    identity = bind_windows_certificate(monkeypatch, client_x509_cert[1], root_ca_fixture[2], client_keypair[0])
    signer = ZeroTrustClientSigner(mode="windows_store", windows_identity=identity)
    client = TestClient(app)

    pub = client.get("/api/auth/public-key")
    assert pub.status_code == 200
    assert pub.headers.get(ORIGIN_CAPABILITY_HEADER) == ORIGIN_CAPABILITY_VERSION

    uid = str(uuid4())
    doc_id = str(uuid4())
    rev_id = str(uuid4())
    manifest = {
        "schema_version": 2,
        "upload_id": uid,
        "processing_state": "RAW",
        "original_size": 12,
        "original_sha256": "a" * 64,
        "filename": "norm.pdf",
        "actual_format": "pdf",
        "origin": {"source_type": "agent_request", "request_ids": [5]},
    }
    body = json.dumps({"operation": "begin", "upload_id": uid, "manifest": manifest}).encode()

    def post(payload: bytes, *, auth_token: str | None = None):
        headers = signer.create_rag_request_headers(SIGNATURE_PREFIX + payload)
        headers.update(
            {
                "X-Proxy-Secret": os.environ["PROXY_APP_SECRET"],
                "X-Client-Cert-Verify": "SUCCESS",
                "X-Client-Cert-Subject": "CN=superadmin-workstation,O=FinancialAI",
                "X-Client-Cert-Serial": "100500",
            }
        )
        if auth_token is not None:
            headers["Authorization"] = f"Bearer {auth_token}"
        return client.post(UPLOAD_PATH, content=payload, headers=headers)

    dispatch_mock = Mock(
        return_value=Receipt(
            upload_id=uid,
            receipt_id=str(uuid4()),
            manifest_sha256="a" * 64,
            status="uploading",
            original_offset=0,
            artifact_offset=0,
            route="extraction",
            document_id=doc_id,
            revision_id=rev_id,
        )
    )
    monkeypatch.setattr(document_upload, "dispatch", dispatch_mock)

    # Без JWT загрузка по agent_request отклоняется (401).
    no_jwt = post(body)
    assert no_jwt.status_code == 401

    # С ролью auditor (нет DOCUMENTS_WRITE) -> 403.
    auditor_token = create_access_token({"sub": "auditor"}, role=Role.AUDITOR)
    assert post(body, auth_token=auditor_token).status_code == 403

    # С токеном без REQUESTS_READ -> 403.
    import jwt as pyjwt
    from src.admin.servers.app.security import settings as auth_settings

    write_only_token = pyjwt.encode(
        {
            "sub": "operator",
            "role": Role.OPERATOR.value,
            "permissions": [Permission.DOCUMENTS_WRITE.value],
            "type": "access",
            "exp": int(time.time()) + 300,
        },
        auth_settings.PRIVATE_KEY,
        algorithm=auth_settings.ALGORITHM,
    )
    assert post(body, auth_token=write_only_token).status_code == 403
    dispatch_mock.assert_not_called()

    # С ролью operator (есть DOCUMENTS_WRITE и REQUESTS_READ) -> 200 и передан uploaded_by="operator".
    operator_token = create_access_token({"sub": "operator"}, role=Role.OPERATOR)
    ok = post(body, auth_token=operator_token)
    assert ok.status_code == 200
    assert ok.headers.get(ORIGIN_CAPABILITY_HEADER) == ORIGIN_CAPABILITY_VERSION
    assert dispatch_mock.call_args.kwargs["uploaded_by"] == "operator"


def test_v2_finish_rbac_and_audit_dedup(
    client_keypair, client_x509_cert, root_ca_fixture, monkeypatch  # noqa: F811
):
    """Проверяет RBAC на finish, корректного actor в аудите и отсутствие дублей при повторе."""
    import jwt as pyjwt

    from src.admin.servers.app.routers import document_upload
    from src.admin.servers.app.security import settings as auth_settings
    from src.admin.servers.shared.documents.uploads import UploadForbidden, UploadUnauthorized
    from tests.helpers.crypto_material import bind_windows_certificate

    identity = bind_windows_certificate(monkeypatch, client_x509_cert[1], root_ca_fixture[2], client_keypair[0])
    signer = ZeroTrustClientSigner(mode="windows_store", windows_identity=identity)
    client = TestClient(app)

    uid = str(uuid4())
    doc_id = str(uuid4())
    rev_id = str(uuid4())
    oid = str(uuid4())
    finish_body = json.dumps({"operation": "finish", "upload_id": uid}).encode()
    finished_once = {"done": False}

    def fake_dispatch(owner, operation, *, uploaded_by=None, actor=None, meta=None):
        assert operation.operation == "finish"
        if actor is None or not actor.is_authenticated:
            raise UploadUnauthorized("Для загрузки по заявке агента требуется авторизация пользователя")
        if not actor.can_read_requests:
            raise UploadForbidden("Недостаточно прав для привязки заявок агента")
        created = not finished_once["done"]
        finished_once["done"] = True
        if meta is not None:
            meta["origins_created"] = created
            meta["uploaded_by"] = "operator"
        return Receipt(
            upload_id=uid,
            receipt_id=str(uuid4()),
            manifest_sha256="a" * 64,
            status="queued",
            original_offset=12,
            artifact_offset=0,
            route="extraction",
            document_id=doc_id,
            revision_id=rev_id,
            origin_ids=(oid,),
        )

    audit_calls: list[tuple[str, Receipt]] = []

    async def fake_audit(actor: str, receipt: Receipt) -> None:
        audit_calls.append((actor, receipt))

    monkeypatch.setattr(document_upload, "dispatch", fake_dispatch)
    monkeypatch.setattr(document_upload, "_audit_finish_origins", fake_audit)

    def post(auth_token: str | None = None):
        headers = signer.create_rag_request_headers(SIGNATURE_PREFIX + finish_body)
        headers.update(
            {
                "X-Proxy-Secret": os.environ["PROXY_APP_SECRET"],
                "X-Client-Cert-Verify": "SUCCESS",
                "X-Client-Cert-Subject": "CN=superadmin-workstation,O=FinancialAI",
                "X-Client-Cert-Serial": "100500",
            }
        )
        if auth_token is not None:
            headers["Authorization"] = f"Bearer {auth_token}"
        return client.post(UPLOAD_PATH, content=finish_body, headers=headers)

    # Без JWT -> 401
    assert post().status_code == 401
    # Без REQUESTS_READ -> 403
    write_only = pyjwt.encode(
        {
            "sub": "operator",
            "role": Role.OPERATOR.value,
            "permissions": [Permission.DOCUMENTS_WRITE.value],
            "type": "access",
            "exp": int(time.time()) + 300,
        },
        auth_settings.PRIVATE_KEY,
        algorithm=auth_settings.ALGORITHM,
    )
    assert post(write_only).status_code == 403
    assert audit_calls == []

    # Валидный JWT -> 200, аудит записан 1 раз с actor="operator" (не CN сертификата).
    operator_token = create_access_token({"sub": "operator"}, role=Role.OPERATOR)
    assert post(operator_token).status_code == 200
    assert len(audit_calls) == 1
    assert audit_calls[0][0] == "operator"

    # Повторный finish идемпотентен и не создаёт дубль события в AuditLog.
    assert post(operator_token).status_code == 200
    assert len(audit_calls) == 1
