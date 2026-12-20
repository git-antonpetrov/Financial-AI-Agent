"""Проверяет защищённый поиск и повторную проверку источника RAG."""

import base64
import hashlib
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from importlib import import_module
from unittest.mock import AsyncMock

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool

from src.common.wire.rag import REPORT_PATH, REQUEST_PATH, receipt_payload, request_payload, response_receipt
from tests.helpers.crypto_material import create_test_ca_and_client_cert
from tests.helpers.memory_redis import MemoryRedis

_MIN_DOCUMENT = datetime(2025, 1, 1, tzinfo=UTC)
_SEARCH = "/api/v1/rag/search"
_BODY = b'{"query":"deposit"}'


class _Database:
    """Выполняет запросы сервиса к учебной SQLite базе через тот же SQLAlchemy."""

    def __init__(self, engine):
        """Хранит соединение, общее для тестового приложения и подготовки данных."""
        self.engine = engine

    @asynccontextmanager
    async def begin(self):
        """Повторяет транзакцию сохранения заявки."""
        with Session(self.engine) as session, session.begin():
            self.session = session
            yield

    def get_bind(self):
        """Возвращает диалект тестовой базы."""
        return self.engine

    def add(self, row):
        """Регистрирует заявку в текущей транзакции."""
        self.session.add(row)

    async def execute(self, statement):
        """Читает снимок строк до освобождения соединения."""
        if hasattr(self, "session"):
            return self.session.execute(statement)
        with Session(self.engine) as session:
            frozen = session.execute(statement).freeze()
        return frozen()


def _document(doc_id: int, date: str, status: str, content: str, name: str = "law", corpus: str = "main") -> dict:
    """Формирует строку версии с историческим коротким именем, которое включает дату."""
    return {
        "id": doc_id,
        "filename": f"{name}.md",
        "system_name": f"{name}_{date}",
        "short_name": f"{name}_{date}",
        "file_hash": hashlib.sha256(content.encode()).hexdigest(),
        "agent_name": corpus,
        "status": status,
        "raw_content": content,
        "created_at": _MIN_DOCUMENT + timedelta(days=doc_id),
    }


def _authorized_headers(certificate: x509.Certificate, key: rsa.RSAPrivateKey, method: str, path: str, body: bytes):
    """Подписывает учебный запрос и имитирует проверенные заголовки Caddy."""
    timestamp = str(int(time.time()))
    nonce = secrets.token_urlsafe(32)
    canonical = request_payload(method, path, timestamp, nonce, body)
    signature = key.sign(
        canonical, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH), hashes.SHA256()
    )
    return {
        "X-Proxy-Secret": "synthetic-test-proxy",
        "X-Client-Cert-Verify": "SUCCESS",
        "X-Client-Cert-Serial": str(certificate.serial_number),
        "X-Client-Cert-Fingerprint": certificate.fingerprint(hashes.SHA256()).hex(),
        "X-Client-Cert-Der": base64.b64encode(certificate.public_bytes(serialization.Encoding.DER)).decode(),
        "X-Nonce": nonce,
        "X-Timestamp": timestamp,
        "X-Signature": base64.b64encode(signature).decode(),
    }, canonical


@pytest.fixture
def rag_system(monkeypatch, tmp_path):
    """Подключает самостоятельный сервис rag-api к учебной базе и тестовым сертификатам."""
    rag_server = import_module("src.admin.servers.rag.api.app")
    shared_db = import_module("src.admin.servers.shared.db.database")
    security = import_module("src.admin.servers.app.security")
    models = import_module("src.admin.servers.shared.db.models")
    ca_pem, client_pem, client_key = create_test_ca_and_client_cert(cn="rag-runtime")
    certificate = x509.load_pem_x509_certificate(client_pem.encode())
    signer = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    signer_pem = signer.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ).decode()
    monkeypatch.setattr(security, "_trusted_root_ca_cache", x509.load_pem_x509_certificate(ca_pem.encode()))
    monkeypatch.setattr(security, "redis_blacklist", MemoryRedis())
    monkeypatch.setitem(rag_server.app.state._state, "redis", security.redis_blacklist)
    key_path = tmp_path / "rag_api.key"
    key_path.write_text(signer_pem, encoding="utf-8")
    monkeypatch.setenv("RAG_API_KEY_PATH", str(key_path))
    monkeypatch.setattr(security.settings, "PRIVATE_KEY", signer_pem)
    public_pem = signer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode()
    monkeypatch.setattr(security.settings, "PUBLIC_KEY", public_pem)
    monkeypatch.setenv("PROXY_RAG_SECRET", "synthetic-test-proxy")
    monkeypatch.setenv("RAG_DRIVER_CERT_SHA256", certificate.fingerprint(hashes.SHA256()).hex())
    monkeypatch.setenv("RAG_CLIENT_CERT_SHA256", "1" * 64)
    monkeypatch.setattr("src.common.security.crl.client_serial_is_revoked", lambda serial: False)
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    models.AgentRequest.__table__.create(engine)
    models.Document.__table__.create(engine)
    models.AuditLog.__table__.create(engine)
    monkeypatch.setitem(rag_server.app.dependency_overrides, shared_db.get_db, lambda: _Database(engine))
    yield TestClient(rag_server.app), engine, models, certificate, client_key, signer.public_key(), security
    engine.dispose()


def _verify_receipt(public_key: rsa.RSAPublicKey, response, headers: dict, canonical: bytes) -> None:
    """Проверяет серверную подпись над полученными байтами и исходным запросом."""
    receipt = response_receipt(headers["X-Nonce"], canonical, response.status_code, response.content)
    public_key.verify(
        base64.b64decode(response.headers["X-Server-Signature"], validate=True),
        receipt_payload(receipt),
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )
    assert response.headers["Cache-Control"] == "no-store"


def test_signed_search_and_source_select_latest_approved_version(rag_system):
    """Выдаёт только текущую завершённую версию и закрывает ссылку после отзыва."""
    client, engine, models, cert, key, signer, _ = rag_system
    with engine.begin() as conn:
        conn.execute(
            models.Document.__table__.insert(),
            [
                _document(4, "31012026", "completed", "deposit obsolete"),
                _document(2, "02022026", "completed", "deposit current"),
                _document(3, "02012026", "completed", "deposit investment", name="invest_law", corpus="invest"),
                _document(5, "03012026", "completed", "deposit blocked", name="pending"),
                _document(6, "03022026", "processing", "deposit unpublished", name="pending"),
                _document(7, "03012026", "completed", "deposit withdrawn", name="revoked"),
            ],
        )
        conn.execute(
            models.AuditLog.__table__.insert(),
            {
                "timestamp": _MIN_DOCUMENT + timedelta(days=8),
                "actor": "test",
                "status": "SUCCESS",
                "action": "RAG_DOCUMENTS_DELETE_SUBMITTED",
                "details": json.dumps({"agent": "main", "short_names": ["revoked"]}),
                "prev_hash": "test",
                "record_hash": "test",
            },
        )
    headers, canonical = _authorized_headers(cert, key, "POST", _SEARCH, _BODY)
    response = client.post(_SEARCH, content=_BODY, headers=headers)
    assert response.status_code == 200, response.json()
    _verify_receipt(signer, response, headers, canonical)
    hits = response.json()["hits"]
    assert [(hit["document_id"], hit["snippet"]) for hit in hits] == [("2", "deposit current")]
    source = hits[0]["source_url"]
    headers, canonical = _authorized_headers(cert, key, "GET", source, b"")
    response = client.get(source, headers=headers)
    assert response.status_code == 200
    assert response.text == "deposit current"
    _verify_receipt(signer, response, headers, canonical)
    with engine.begin() as conn:
        conn.execute(models.Document.__table__.update().where(models.Document.id == 2).values(status="repealed"))
    headers, _ = _authorized_headers(cert, key, "GET", source, b"")
    assert client.get(source, headers=headers).status_code == 404


def test_rag_observation_is_only_updated_by_verified_requests(rag_system, monkeypatch) -> None:
    """Проверяет время входящего запроса на реальном маршруте и исключает утечку данных."""
    from src.admin.servers.app import app as admin_server
    from src.admin.servers.app.routers import dashboard

    client, _, _, cert, key, signer, security = rag_system
    admin_client = TestClient(admin_server.app)
    from src.admin.servers.shared.db.rag_schemas import REPORT_KEY, Core
    reports = ([], [])
    monkeypatch.setattr(dashboard, "diagnostics", AsyncMock(return_value=reports))
    monkeypatch.setattr(dashboard, "read_snapshot", lambda: ("unavailable", None))
    token = security.create_access_token({"sub": "auditor"}, role="auditor")

    def observe() -> dict:
        """Читает единственный независимый от активных проб индикатор."""
        response = admin_client.get("/api/monitoring", headers={"Authorization": "Bearer " + token})
        assert response.status_code == 200
        check, = response.json()["checks"]
        return check

    absent = {"name": "RAG", "checked_at": None, "latency_ms": None, "status": "unavailable"}
    headers, _ = _authorized_headers(cert, key, "POST", _SEARCH, _BODY)
    assert client.post(_SEARCH, content=b'{"query":"changed"}', headers=headers).status_code == 403
    assert observe() == absent
    before = datetime.now(UTC)
    assert client.post(_SEARCH, content=_BODY, headers=headers).status_code == 200
    assert observe() == absent
    body = json.dumps(dict(
        started_at=before.isoformat(), healthy=True, authorized_api=False, active_dialogs=0, queued=0,
        running=0, processed=0, errors=0, average_ms=None, subgraphs=[],
    )).encode()
    headers, canonical = _authorized_headers(cert, key, "POST", REPORT_PATH, body)
    assert client.post(REPORT_PATH, content=body, headers=headers).status_code == 403
    monkeypatch.setenv("RAG_DRIVER_CERT_SHA256", "2" * 64)
    monkeypatch.setenv("RAG_CLIENT_CERT_SHA256", cert.fingerprint(hashes.SHA256()).hex())
    rejected, _ = _authorized_headers(cert, key, "POST", _SEARCH, _BODY)
    assert client.post(_SEARCH, content=_BODY, headers=rejected).status_code == 403
    assert client.post(REPORT_PATH, content=body+b" ", headers=headers).status_code == 403
    assert observe() == absent
    response = client.post(REPORT_PATH, content=body, headers=headers)
    assert response.status_code == 200
    _verify_receipt(signer, response, headers, canonical)
    accepted = observe()
    stamp = datetime.fromisoformat(accepted["checked_at"])
    assert before <= stamp <= datetime.now(UTC)
    assert accepted == absent | {"status": "ok", "checked_at": accepted["checked_at"]}
    assert client.post(REPORT_PATH, content=body, headers=headers).status_code == 409
    assert observe() == accepted
    assert reports == ([], [])
    cache = security.redis_blacklist
    core = Core.model_validate_json(cache.get(REPORT_KEY))
    assert core.authorized_api is False
    cache.set(REPORT_KEY, "invalid")
    assert observe() == absent
    stale = core.model_copy(update={"checked_at": stamp - timedelta(seconds=91)})
    cache.set(REPORT_KEY, stale.model_dump_json())
    assert observe() == absent


def test_signed_topic_only_deduplicates_pending(rag_system, monkeypatch):
    """Проверяет ограничение тем, подписанную квитанцию и повтор при потере ответа."""
    client, engine, models, cert, key, signer, _ = rag_system
    monkeypatch.setenv("RAG_DRIVER_CERT_SHA256", "2" * 64)
    monkeypatch.setenv("RAG_CLIENT_CERT_SHA256", cert.fingerprint(hashes.SHA256()).hex())
    for topic, status in (("private", 422), ("115-ФЗ", 200), ("115-ФЗ", 200)):
        body = json.dumps({"topic": topic}).encode()
        headers, canonical = _authorized_headers(cert, key, "POST", REQUEST_PATH, body)
        response = client.post(REQUEST_PATH, content=body, headers=headers)
        assert response.status_code == status
        if status == 200:
            _verify_receipt(signer, response, headers, canonical)
            assert client.post(REQUEST_PATH, content=body, headers=headers).status_code == 409
    with Session(engine) as session:
        record = session.query(models.AgentRequest).one()
        assert (record.agent_name, record.status, record.document_name_ru) == ("main", "pending", "115-ФЗ")


def test_search_checks_signature_before_consuming_nonce_and_scopes_certificate(rag_system):
    """Отклоняет изменённое тело и повтор, а выделенный сертификат ограничивает чтением корпуса."""
    client, _, _, cert, key, _, _ = rag_system
    headers, _ = _authorized_headers(cert, key, "POST", _SEARCH, _BODY)
    malformed = headers | {"X-Client-Cert-Der": "!invalid base64!"}
    assert client.post(_SEARCH, content=_BODY, headers=malformed).status_code == 403
    assert client.post(_SEARCH, content=b'{"query":"changed"}', headers=headers).status_code == 403
    assert client.post(_SEARCH, content=_BODY, headers=headers).status_code == 200
    assert client.post(_SEARCH, content=_BODY, headers=headers).status_code == 409
    admin_server = import_module("src.admin.servers.app.app")
    forwarded = headers | {"X-Proxy-Secret": os.environ["PROXY_APP_SECRET"]}
    assert TestClient(admin_server.app).get("/health", headers=forwarded).status_code == 403
    forged = headers | {"X-Proxy-Secret": "wrong"}
    assert client.post(_SEARCH, content=_BODY, headers=forged).status_code == 403


@pytest.mark.parametrize("malformed", [False, True])
def test_search_fails_closed_when_revocation_redis_fails(rag_system, monkeypatch, malformed):
    """Отклоняет поиск при отказе Redis даже при отключённом общем строгом режиме."""
    client, _, _, cert, key, _, security = rag_system
    monkeypatch.setenv("STRICT_SECURITY", "false")
    monkeypatch.setattr(security.redis_blacklist, "exists", _empty_redis_reply if malformed else _raise_replay_error)
    headers, _ = _authorized_headers(cert, key, "POST", _SEARCH, _BODY)
    assert client.post(_SEARCH, content=_BODY, headers=headers).status_code == 503


def _raise_replay_error(*args, **kwargs):
    """Имитирует недоступность Redis без чтения пользовательских данных."""
    raise RuntimeError("Тестовый отказ Redis")


def _empty_redis_reply(*args, **kwargs) -> None:
    """Имитирует неоднозначный пустой ответ Redis о статусе отзыва."""
    return None


def test_search_allows_real_encrypted_text_850kb_and_rejects_over_1mib(rag_system) -> None:
    """Разрешает чтение зашифрованного ENC1/ENC2 документа ~850 КБ UTF-8 и отклоняет > 1 MiB."""
    client, engine, models, cert, key, signer, _ = rag_system
    ok_payload = "deposit правило " + ("Б" * 440_000)
    assert len(ok_payload.encode("utf-8")) < 1024 * 1024
    assert len(ok_payload.encode("utf-8")) > 850_000

    with engine.begin() as conn:
        conn.execute(models.Document.__table__.insert(), [_document(10, "05022026", "completed", ok_payload)])

    # Проверяем, что в БД действительно лежит расширенный шифротекст (> 1 MiB символов)
    with Session(engine) as session:
        raw_stored = session.execute(models.Document.__table__.select().where(models.Document.id == 10)).first()
        # TypeDecorator расшифровывает при select(table), поэтому читаем сырой text()
        from sqlalchemy import text

        stored_ciphertext = session.execute(text("SELECT raw_content FROM documents WHERE id = 10")).scalar_one()
        padded = stored_ciphertext + "=" * (-len(stored_ciphertext) % 4)
        assert stored_ciphertext.startswith(("ENC1:", "ENC2:")) or base64.urlsafe_b64decode(
            padded[:8].encode("ascii")
        ).startswith((b"ENC1", b"ENC2"))
        assert len(stored_ciphertext) > 1024 * 1024
        assert raw_stored is not None

    headers, canonical = _authorized_headers(cert, key, "POST", _SEARCH, _BODY)
    ok_resp = client.post(_SEARCH, content=_BODY, headers=headers)
    assert ok_resp.status_code == 200, ok_resp.text
    _verify_receipt(signer, ok_resp, headers, canonical)
    assert [hit["document_id"] for hit in ok_resp.json()["hits"]] == ["10"]

    too_big = "deposit " + ("Я" * ((1024 * 1024) // 2 + 100))
    assert len(too_big.encode("utf-8")) > 1024 * 1024
    with engine.begin() as conn:
        conn.execute(
            models.Document.__table__.insert(),
            [_document(11, "06022026", "completed", too_big, name="oversize")],
        )

    headers2, _ = _authorized_headers(cert, key, "POST", _SEARCH, _BODY)
    fail_resp = client.post(_SEARCH, content=_BODY, headers=headers2)
    assert fail_resp.status_code == 503
