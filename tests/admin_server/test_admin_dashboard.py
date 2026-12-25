"""Проверяет чтение панели через FastAPI с подписанными JWT и тестовой БД."""

import asyncio
import json
import ssl
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from sqlalchemy.pool import StaticPool


def _headers(role: str) -> dict[str, str]:
    """Подписывает тестовый токен штатным конструктором RBAC."""
    from src.admin.servers.app.security import create_access_token

    username = "admin" if role == "superadmin" else role
    return {"Authorization": "Bearer " + create_access_token({"sub": username}, role=role)}


def _sample() -> dict:
    """Создаёт снимок с синтетической сетью и показателями."""
    now = datetime.now(UTC).isoformat()
    sample = dict(rx_bps=100, tx_bps=None, cpu_percent=50.25, memory_used=512)
    return {
        "version": 2,
        "captured_at": now,
        "host": dict(
            **sample, cpu_count=2, memory_total=1024, disk_used=10, disk_total=20,
            rx_bytes=100, tx_bytes=0, uptime_seconds=45,
        ),
        "history": [dict(**sample, at=now)],
        "services": [
            dict(
                service="agent-runtime", container="agent-runtime", state="running", health="healthy",
                restarts=1, networks=["agent_runtime_net"], logs_available=True,
            ),
            dict(
                service="new-service", container="test-new-1", state="running", health="none",
                restarts=0, networks=["agent_runtime_net", "extra_net"], logs_available=False,
            ),
        ],
        "tcp_status": "partial",
        "unattributed_tcp": 3,
        "links": [dict(source="agent-runtime", target="new-service", port=8443, connections=2, expected=False)],
        "networks": [
            dict(name="agent_runtime_net", internal=True, subnets=["10.0.0.0/24"]),
            dict(name="extra_net", internal=False, subnets=["10.0.2.0/24"]),
        ],
        "events": [dict(at=now, service="agent-runtime", level="warning", category="timeout")],
        "enclave": dict(
            mode="gramine-direct", read_only=True, privileged=False,
            no_new_privileges=True, cap_drop_all=True, seccomp=True,
        ),
    }


def test_monitoring_permissions_and_snapshot(monkeypatch, tmp_path: Path) -> None:
    """Проверяет отказ до чтения данных и обработку устаревших, чужих и повреждённых полей."""
    from src.admin.servers.app.app import app, settings
    from src.admin.servers.app.routers import dashboard
    from src.admin.servers.app.services.monitoring import snapshot

    client = TestClient(app)
    path = tmp_path / "snapshot.json"
    monkeypatch.setattr(snapshot, "_SNAPSHOT_PATH", path)
    probe = AsyncMock(return_value=([], []))
    monkeypatch.setattr(dashboard, "diagnostics", probe)
    url = "/api/monitoring"
    headers = _headers("auditor")
    assert client.get(url).status_code == 401
    assert client.get(url, headers=_headers("operator")).status_code == 403
    with monkeypatch.context() as mtls:
        mtls.setattr(settings, "REQUIRE_MTLS", True)
        assert client.get(url, headers=headers).status_code in {401, 403}
    probe.assert_not_awaited()
    assert client.get(url, headers=headers).json()["status"] == "unavailable"
    data = _sample()
    path.write_text(json.dumps(data))
    result = client.get(url, headers=headers)
    assert result.headers["cache-control"] == "no-store"
    assert result.json()["status"] == "ok"
    assert result.json()["snapshot"]["events"][0]["category"] == "timeout"
    assert result.json()["snapshot"]["tcp_status"] == "partial"
    assert result.json()["snapshot"]["unattributed_tcp"] == 3
    assert result.json()["snapshot"]["links"] == [data["links"][0] | {
        "source_container": None, "target_container": None, "source_network": None, "target_network": None,
    }]
    detail = "POST /api/monitoring · HTTP 401 Unauthorized"
    for public_message, event_detail, expected_by_role in [
        ("Connection timed out", detail, {"superadmin": detail, "auditor": "Connection timed out"}),
        (None, detail, {"superadmin": detail, "auditor": None}),
        ("Connection timed out", None, {"superadmin": "Connection timed out", "auditor": "Connection timed out"}),
    ]:
        data["events"][0].update(message=public_message, detail=event_detail)
        path.write_text(json.dumps(data))
        for role, expected in expected_by_role.items():
            response = client.get(url, headers=_headers(role))
            event = response.json()["snapshot"]["events"][0]
            assert event["message"] == expected and "detail" not in event
            assert response.headers["cache-control"] == "no-store"
            if role == "auditor" and event_detail is not None:
                assert event_detail not in response.text

    data["captured_at"] = data["history"][0]["at"] = (datetime.now(UTC) - timedelta(minutes=3)).isoformat()
    path.write_text(json.dumps(data))
    stale = client.get(url, headers=_headers("superadmin")).json()
    assert stale["status"] == "stale" and stale["snapshot"] is None
    data["events"][0]["text"] = "hidden-message"
    for invalid in [json.dumps(data), "x" * (512 * 1024 + 1), "{", json.dumps(_sample()).replace("50.25", "NaN")]:
        path.write_text(invalid)
        assert client.get(url, headers=headers).json() == {
            "network_catalog": None,
            "status": "unavailable", "snapshot": None, "certificates": [],
            "core": None, "checks": [{"name": "RAG", "status": "unavailable", "checked_at": None,
                        "latency_ms": None}],
        }


def test_network_catalog_is_read_only_and_reloaded(monkeypatch, tmp_path: Path) -> None:
    """Перечитывает правку оператора без рестарта и сохраняет TCP при сбое справочника."""
    from src.admin.servers.app.app import app
    from src.admin.servers.app.routers import dashboard
    from src.admin.servers.app.services.monitoring import network_catalog, snapshot

    live = tmp_path / "network-links.json"
    seed = tmp_path / "seed.json"
    sample = tmp_path / "snapshot.json"
    monkeypatch.setattr(network_catalog, "LIVE_CATALOG", live)
    monkeypatch.setattr(network_catalog, "SEED_CATALOG", seed)
    monkeypatch.setattr(snapshot, "_SNAPSHOT_PATH", sample)
    monkeypatch.setattr(dashboard, "diagnostics", AsyncMock(return_value=([], [])))
    route = {"from": "agent-runtime", "to": "new-service", "network": "agent_runtime_net", "port": 8443,
             "protocol": "HTTPS", "ru": "TLS по настройке", "en": "Configured TLS"}
    recorded = _sample()
    recorded["links"][0].update(source_container="agent-runtime", target_container="test-new-1",
                               source_network="agent_runtime_net", target_network="agent_runtime_net")
    sample.write_text(json.dumps(recorded), encoding="utf-8")
    seed.write_text("[]", encoding="utf-8")
    client = TestClient(app)
    url = "/api/monitoring"
    headers = _headers("auditor")
    assert client.get(url).status_code == 401
    assert client.get(url, headers=_headers("operator")).status_code == 403
    assert client.get(url, headers=headers).json()["network_catalog"] == []
    live.write_text(json.dumps([route]), encoding="utf-8")
    report = client.get(url, headers=headers).json()
    assert report["network_catalog"][0]["from"] == "agent-runtime"
    assert report["snapshot"]["links"][0]["expected"] is True
    for invalid in ["?", json.dumps([route, route]), json.dumps([route | {"unknown": "hidden"}]),
                    json.dumps([route | {"port": "8443"}]), " " * (48 * 1024 + 1)]:
        live.write_text(invalid, encoding="utf-8")
        report = client.get(url, headers=headers).json()
        assert report["status"] == "ok" and report["network_catalog"] is None
        assert report["snapshot"]["links"][0]["port"] == 8443

@pytest.mark.parametrize("fields,expected", [
    ({}, None), ({"memory_total": None}, None), ({"memory_total": 2048}, None),
    ({"memory_total": 1024, "memory_used": 1025}, None), ({"memory_total": 1024}, 512),
])
def test_history_memory_requires_matching_capacity(fields: dict, expected: int | None) -> None:
    """Сохраняет график CPU и трафика при отсутствии сопоставимого объёма памяти в старом снимке."""
    from src.admin.servers.app.services.monitoring.snapshot import Snapshot

    data = _sample()
    data["history"][0].update(fields)
    point = Snapshot.model_validate_json(json.dumps(data)).model_dump()["history"][0]
    assert point["memory_used"] == expected
    assert point["cpu_percent"] == 50.25 and point["rx_bps"] == 100
    assert "memory_total" not in point


@pytest.mark.parametrize("field,value", [
    ("events.0.detail", "POST /api/monitoring · HTTP 401 Unauthorized\nprivate query"),
    ("events.0.detail", "POST /api/monitoring HTTP 401 Unauthorized"),
    ("events.0.detail", "private query"), ("events.0.detail", "x" * 513),
    ("events.0.detail", " · ".join(["OSError"] * 9)),
    ("events.0.message", "POST /api/monitoring · HTTP 401 Unauthorized"),
    ("version", 1), ("services.1.state", "exited"), ("services.0.state", "paused"),
    ("links.0.source", "nonexistent"), ("links.0.port", 0), ("links.0.connections", 0),
    ("links.0.protection", "TLS"), ("links.0.expected", 1), ("tcp_status", "unavailable"),
    ("unattributed_tcp", None), ("unattributed_tcp", -1), ("unattributed_tcp", True),
    ("services.0.service", "not a service"), ("networks.1.name", "../logs"),
    ("host.memory_used", 1025), ("host.disk_used", 21), ("host.rx_bytes", None),
    ("history.0.at", "2099-01-01T00:00:00Z"), ("events.0.service", "new-service"),
])
def test_inconsistent_snapshot_rejected(monkeypatch, tmp_path: Path, field: str, value: object) -> None:
    """Отбрасывает старые, противоречивые снимки и заявленную без доказательств защиту."""
    from src.admin.servers.app.services.monitoring import snapshot

    path = tmp_path / "snapshot.json"
    monkeypatch.setattr(snapshot, "_SNAPSHOT_PATH", path)
    data = _sample()
    parent = data
    *parts, name = field.split(".")
    for part in parts:
        parent = parent[int(part)] if isinstance(parent, list) else parent[part]
    parent[name] = value
    path.write_text(json.dumps(data))
    assert snapshot.read_snapshot() == ("unavailable", None)


@pytest.mark.parametrize("visibility", ["ok", "unavailable"])
def test_no_tcp_links(monkeypatch, tmp_path: Path, visibility: str) -> None:
    """Различает пустой список установленных соединений и недоступный источник."""
    from src.admin.servers.app.services.monitoring import snapshot

    path = tmp_path / "snapshot.json"
    monkeypatch.setattr(snapshot, "_SNAPSHOT_PATH", path)
    data = _sample()
    counter = 0 if visibility == "ok" else None
    data.update(links=[], tcp_status=visibility, unattributed_tcp=counter)
    data["host"]["cpu_count"] = None
    path.write_text(json.dumps(data))
    status, report = snapshot.read_snapshot()
    assert status == "ok" and report.tcp_status == visibility
    assert not report.links and report.host.cpu_count is None
    assert report.unattributed_tcp == counter
    if visibility == "unavailable":
        data["unattributed_tcp"] = 0
        path.write_text(json.dumps(data))
        assert snapshot.read_snapshot() == ("unavailable", None)


@pytest.mark.anyio
async def test_tls_probe_requires_matching_name(monkeypatch, pki_test_dir: Path) -> None:
    """Проверяет доверие к тестовому CA и отказ при несовпадении имени TLS-сервера."""
    from src.admin.servers.app.services.monitoring import diagnostics

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pki_test_dir / "admin_server.crt", pki_test_dir / "admin_server.key")
    monkeypatch.setattr(diagnostics, "_ROOT_CA", pki_test_dir / "ca.crt")
    connect = asyncio.open_connection

    async def loopback(host, port, **options):
        """Подменяет только DNS-адрес, сохраняя SNI и проверку имени."""
        return await connect("127.0.0.1", port, **options)

    monkeypatch.setattr(asyncio, "open_connection", loopback)
    server = await asyncio.start_server(lambda reader, writer: writer.close(), "127.0.0.1", 0, ssl=context)
    async with server:
        port = server.sockets[0].getsockname()[1]
        cert = await diagnostics._peer("admin-server.test", port)
        assert diagnostics._validity("test", cert).status == "valid"
        result, peer = await diagnostics._measure("TLS", lambda: diagnostics._peer("other.test", port))
        assert result.status == "violation" and peer is None
        assert result.checked_at.tzinfo == UTC and result.latency_ms is None


@pytest.mark.anyio
@pytest.mark.parametrize("ssl_flag,status", [(True, "ok"), (False, "violation"), (None, "unavailable")])
async def test_postgres_checks_current_session(monkeypatch, ssl_flag: bool | None, status: str) -> None:
    """Требует TLS на текущей сессии и отличает отсутствие доказательств от открытого канала."""
    from src.admin.servers.app.services.monitoring import diagnostics

    engine = MagicMock()
    connection = engine.connect.return_value.__aenter__.return_value
    connection.scalar = AsyncMock(return_value=ssl_flag)
    monkeypatch.setattr(diagnostics, "engine", engine)
    check, _ = await diagnostics._measure("PostgreSQL", diagnostics._database)
    assert check.status == status
    assert (check.latency_ms is not None) == (status == "ok")
    query = str(connection.scalar.await_args.args[0])
    assert "pg_stat_ssl" in query and "pid = pg_catalog.pg_backend_pid()" in query


@pytest.mark.anyio
async def test_probe_failure_and_cache(monkeypatch, tmp_path: Path) -> None:
    """Проверяет изоляцию отказов TLS и ограничение частоты проверок."""
    from src.admin.servers.app.services.monitoring import diagnostics

    peer = AsyncMock(side_effect=OSError("hidden-host"))
    database = AsyncMock(return_value=None)
    monkeypatch.setattr(diagnostics, "_peer", peer)
    monkeypatch.setattr(diagnostics, "_database", database)
    monkeypatch.setattr(diagnostics, "_LOCAL_CERTS", {"fake": tmp_path / "absent.crt"})
    monkeypatch.setattr(diagnostics, "_cached", None)
    monkeypatch.setattr(diagnostics, "_expires_at", 0)
    certificates, checks = await diagnostics.diagnostics()
    assert [check.status for check in checks] == ["ok", "unavailable", "unavailable"]
    assert all(item.status == "unavailable" for item in certificates)
    assert "hidden-host" not in repr(checks)
    assert await diagnostics.diagnostics() == (certificates, checks)
    assert peer.await_count == 2
    database.assert_awaited_once()


@pytest.fixture
def catalog(monkeypatch):
    """Выполняет запросы каталога в общей для теста SQLite без обращения к PostgreSQL."""
    from src.admin.servers.app.app import app
    from src.admin.servers.app.db.database import Base, get_db
    from src.admin.servers.shared.db.models import AuditLog, Document

    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})

    class Adapter:
        """Предоставляет два асинхронных метода чтения SQLAlchemy."""

        async def execute(self, statement):
            """Материализует результат до закрытия сессии."""
            with Session(engine) as session:
                return session.execute(statement).freeze()()

        async def scalar(self, statement):
            """Читает размер страницы."""
            return (await self.execute(statement)).scalar()

    try:
        Base.metadata.create_all(engine)
        with Session(engine) as session:
            for index, filename in enumerate(("law_a.md", "lawBa.md", "law_b.md")):
                session.add(Document(
                    filename=filename, status="completed" if index else "repealed", agent_name="main",
                    file_hash=str(index) * 64, raw_content="private-content", message="private-message",
                ))
            for index, (action, details) in enumerate((
                ("USER_LOGIN", {}),
                ("RAG_DOCUMENT_SUBMITTED", {"document_title": "law_a", "nonce": "private-nonce"}),
                ("RAG_DOCUMENTS_DELETE_SUBMITTED", {"short_names": ["law_a"], "reason": "Отмена"}),
            )):
                session.add(AuditLog(
                    actor="admin", action=action, status="SUCCESS", details=json.dumps(details),
                    prev_hash=str(index), record_hash=str(index + 1),
                ))
            session.commit()
        monkeypatch.setitem(app.dependency_overrides, get_db, Adapter)
        yield TestClient(app)
    finally:
        engine.dispose()


def test_catalog_and_history(catalog) -> None:
    """Проверяет фильтры, пагинацию, разделение ролей и исключение внутренних данных."""
    operator = _headers("operator")
    assert catalog.get("/api/documents?limit=101", headers=operator).status_code == 422
    assert catalog.get("/api/documents/legal-issues?limit=101", headers=operator).status_code == 422
    page = catalog.get("/api/documents?limit=1&offset=1", headers=operator)
    assert page.json()["total"] == 3 and page.json()["items"][0]["filename"] == "lawBa.md"
    assert "private-" not in page.text and "raw_content" not in page.text
    search = "/api/documents/search?status=completed"
    assert catalog.post(search, json={"q": "law_"}).status_code == 401
    assert catalog.post(search, headers=operator, json={"q": "a" * 129}).status_code == 422
    assert catalog.post(search + "&q=law_", headers=operator).status_code == 422
    assert catalog.get("/api/documents?status=completed", headers=operator).json()["total"] == 2
    result = catalog.post(search, headers=operator, json={"q": "law_"}).json()
    assert result["total"] == 1 and result["items"][0]["filename"] == "law_b.md"
    url = "/api/documents/history"
    assert catalog.get(url, headers=operator).status_code == 403
    history = catalog.get(url, headers=_headers("auditor"))
    assert history.json()["total"] == 2
    delete, upload = history.json()["items"]
    assert delete["action"] == "delete" and delete["reason"] == "Отмена"
    assert upload["targets"] == ["law_a"] and upload["reason"] is None
    assert "private-" not in history.text


@pytest.mark.parametrize("failed", ["scalar", "execute"])
def test_database_errors_hide_dashboard_parameters(monkeypatch, failed: str) -> None:
    """Проверяет нейтральный ответ при отказе подсчёта или чтения страницы."""
    from src.admin.servers.app.app import app
    from src.admin.servers.app.db.database import engine, get_db
    from sqlalchemy.exc import SQLAlchemyError

    assert engine.sync_engine.hide_parameters
    db = AsyncMock()
    getattr(db, failed).side_effect = SQLAlchemyError("private-query")
    monkeypatch.setitem(app.dependency_overrides, get_db, lambda: db)
    client = TestClient(app, headers=_headers("auditor"))
    for response in (
        client.get("/api/documents"),
        client.post("/api/documents/search", json={"q": "private-query"}),
        client.get("/api/documents/history"),
    ):
        assert response.status_code == 503
        assert response.json() == {"detail": "Данные каталога временно недоступны"}
    if failed == "execute":
        response = client.get("/api/documents/legal-issues")
        assert response.status_code == 503
        assert response.json() == {"detail": "Данные проверок временно недоступны"}


@pytest.mark.anyio
async def test_audit_error_hides_reason(monkeypatch) -> None:
    """Проверяет, что ошибка фиксации не раскрывает причину в журнале и исключении."""
    from src.admin.servers.shared.db import audit
    from sqlalchemy.exc import SQLAlchemyError

    logger = MagicMock()
    monkeypatch.setattr(audit, "log_error", logger)
    db = MagicMock()
    db.get_bind.return_value = None
    db.commit.side_effect = SQLAlchemyError("private-reason")
    with pytest.raises(RuntimeError) as failure:
        await audit.log_audit_event(db, "admin", "RAG_DOCUMENT_SUBMITTED", details={"reason": "private-reason"})
    db.rollback.assert_called_once()
    logger.assert_called_once()
    assert "private-reason" not in repr(logger.call_args)
    assert "private-reason" not in str(failure.value)
    assert failure.value.__suppress_context__


def test_log_details_contract_and_boundaries(monkeypatch) -> None:
    """Проверяет извлечение безопасных признаков, границы валидации и совместимость HTTPStatus."""
    from src.common.logging import log_details

    assert log_details.validate_detail("POST /api/monitoring · HTTP 401 Unauthorized")
    assert log_details.validate_detail("POST /api/v2/rag/uploads · HTTP 413 Request Entity Too Large")
    assert log_details.validate_detail("POST /api/v2/rag/uploads · HTTP 413 Content Too Large")
    assert log_details.validate_detail("POST /api/documents/search · HTTP 422 Unprocessable Entity")
    assert log_details.validate_detail("POST /api/documents/search · HTTP 422 Unprocessable Content")
    assert log_details.validate_detail("File snapshot.py, line 258")
    assert log_details.validate_detail(" · ".join(["OSError"] * 8))
    assert not log_details.validate_detail("")
    assert not log_details.validate_detail("OSError · ")
    assert not log_details.validate_detail(" · ".join(["OSError"] * 9))
    assert not log_details.validate_detail("File unknown_module.py, line 10")

    caddy_json = json.dumps({
        "request": {
            "method": "POST",
            "uri": "/api/documents/search?q=secret#frag",
            "headers": {"Authorization": ["Bearer top-secret"]},
        },
        "status": 422,
        "msg": "upstream roundtrip",
        "error": "tls: certificate required",
    }).encode("utf-8")
    caddy_detail = log_details.parse_log("caddy-app", caddy_json).detail
    assert caddy_detail == (
        f"POST /api/documents/search · {log_details._STATUS[422]}"
        " · certificate required · upstream roundtrip"
    )
    assert "top-secret" not in caddy_detail and "frag" not in caddy_detail

    param_json = json.dumps({
        "request": {"method": "GET", "uri": "/api/v1/rag/sources/12/deadbeef?token=abc"},
        "status": 404,
    }).encode("utf-8")
    assert log_details.parse_log("caddy-rag", param_json).detail == "GET [path omitted] · HTTP 404 Not Found"

    assert log_details.parse_log(
        "caddy",
        b"2026/12/14 10:00:00 http: TLS handshake error from 10.90.10.1:54321: remote error: tls: unknown certificate authority",
    ).detail == "TLS handshake error · unknown certificate authority"
    assert log_details.parse_log(
        "caddy",
        b"2026/12/14 10:00:00 http: TLS handshake error from 10.90.10.1:54321: remote error: tls: certificate required",
    ).detail == "TLS handshake error · certificate required"

    assert log_details.parse_log(
        "app-server",
        rb'  File "C:\Users\dev\app\routers\snapshot.py", line 42, in handle_syntax_error',
    ).detail == "File snapshot.py, line 42"
    assert log_details.parse_log(
        "app-server",
        b'  File "/app/src/admin/servers/app/routers/document_upload.py", line 512, in submit',
    ).detail == "File document_upload.py, line 512"
    assert log_details.parse_log(
        "app-server",
        b'  File "/tmp/postgres-db:5432/unknown_secret.py", line 17, in raise_syntax_error',
    ).detail is None

    assert log_details.parse_log(
        "app-server", b"sqlalchemy.exc.OperationalError: secret detail"
    ).detail == "OperationalError"
    assert log_details.parse_log("agent-runtime", b"httpx.ReadTimeout").detail == "ReadTimeout"
    assert log_details.parse_log("agent-runtime", b"TimeoutError").detail == "TimeoutError"
    assert log_details.parse_log("agent-runtime", b"MyValueError: custom").detail is None

    assert log_details.parse_log(
        "vertex-egress",
        b"[WARNING] (1) : vertex/global IP changed from 1.2.3.4 to 5.6.7.8 by docker/dns.",
    ).detail == "vertex/global · IP changed by docker/dns"
    assert log_details.parse_log(
        "vertex-egress",
        b"[WARNING] (1) : oauth/token changed its IP from (none) to 142.250.74.106 by resolver/dns.",
    ).detail == "oauth/token · IP changed via DNS"

    # Проверяет усечение по длине 512 с сохранением префикса и дедупликацией вместо возврата None.
    assert all(
        item and log_details._SEPARATOR not in item and "\n" not in item and "\r" not in item
        for item in log_details._FIXED
    )
    long_reasons = ("a" * 70, "b" * 70, "c" * 70, "d" * 70, "e" * 70, "f" * 70, "g" * 70, "h" * 70)
    monkeypatch.setattr(log_details, "_REASONS", long_reasons)
    monkeypatch.setattr(log_details, "_FIXED", frozenset((*log_details._FIXED, *long_reasons)))
    packed = log_details.parse_log(
        "app-server", (" ".join((long_reasons[0], long_reasons[0], *long_reasons[1:]))).encode("ascii")
    ).detail
    assert packed is not None
    assert len(packed) <= 512
    assert packed.split(log_details._SEPARATOR) == list(long_reasons[:7])
    assert log_details.validate_detail(packed)


def test_two_operators_conflicting_agent_request_actions(monkeypatch) -> None:
    """Проверяет детерминированный итог и понятный конфликт, когда два оператора меняют одну заявку."""
    from src.admin.servers.app.app import app
    from src.admin.servers.app.db.database import Base, get_db
    from src.admin.servers.shared.db.models import AgentRequest

    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})

    class AsyncSessionAdapter:
        """Адаптирует синхронную сессию SQLite к асинхронному интерфейсу маршрутов заявок."""

        def __init__(self) -> None:
            self._session = Session(engine)

        def get_bind(self):
            """Возвращает движок SQLite для определения диалекта."""
            return self._session.get_bind()

        async def execute(self, statement, params=None):
            """Выполняет запрос SQLAlchemy в текущей тестовой сессии."""
            return self._session.execute(statement, params) if params is not None else self._session.execute(statement)

        def add(self, instance) -> None:
            """Добавляет запись (например, событие аудита) в текущую транзакцию."""
            self._session.add(instance)

        async def commit(self) -> None:
            """Фиксирует изменения в тестовой SQLite."""
            self._session.commit()

        async def refresh(self, instance) -> None:
            """Перечитывает сохранённую запись после фиксации."""
            self._session.refresh(instance)

        async def rollback(self) -> None:
            """Откатывает незавершённую транзакцию."""
            self._session.rollback()

        async def close(self) -> None:
            """Закрывает синхронную сессию после обработки запроса."""
            self._session.close()

    async def override_get_db():
        adapter = AsyncSessionAdapter()
        try:
            yield adapter
        finally:
            await adapter.close()

    try:
        Base.metadata.create_all(engine)
        with Session(engine) as session:
            session.add_all(
                [
                    AgentRequest(
                        id=1,
                        agent_name="bank",
                        document_name_ru="Положение 115-ФЗ",
                        document_name_en="AML Policy",
                        justification_ru="Нужна актуальная редакция",
                        justification_en="Current edition required",
                        status="pending",
                        version=1,
                    ),
                    AgentRequest(
                        id=2,
                        agent_name="invest",
                        document_name_ru="Регламент рисков",
                        document_name_en="Risk Regulation",
                        justification_ru="Нужна для проверки лимитов",
                        justification_en="Required for limit checks",
                        status="pending",
                        version=1,
                    ),
                ]
            )
            session.commit()

        monkeypatch.setitem(app.dependency_overrides, get_db, override_get_db)
        client = TestClient(app)
        op_a = _headers("operator")
        op_b = _headers("superadmin")

        # 1. Первый оператор одобряет заявку 1.
        first = client.post("/api/agent-requests/approve", json={"request_ids": [1]}, headers=op_a)
        assert first.status_code == 200
        assert first.json() == {
            "status": "ok",
            "results": [
                {
                    "request_id": 1,
                    "status": "approved",
                    "changed": True,
                    "version": 2,
                    "error": None,
                    "error_code": None,
                }
            ],
        }

        # 2. Второй оператор пытается отклонить ту же заявку и получает понятный конфликт без перезаписи.
        conflict = client.post("/api/agent-requests/reject", json={"request_ids": [1]}, headers=op_b)
        assert conflict.status_code == 200
        assert conflict.json() == {
            "status": "error",
            "results": [
                {
                    "request_id": 1,
                    "status": "approved",
                    "changed": False,
                    "version": 2,
                    "error": "Заявка уже находится в статусе 'approved'",
                    "error_code": "already_processed",
                }
            ],
        }

        # 3. Повтор того же статуса вторым оператором идемпотентен и не увеличивает версию.
        repeat = client.post("/api/agent-requests/approve", json={"request_ids": [1]}, headers=op_b)
        assert repeat.status_code == 200
        assert repeat.json() == {
            "status": "ok",
            "results": [
                {
                    "request_id": 1,
                    "status": "approved",
                    "changed": False,
                    "version": 2,
                    "error": None,
                    "error_code": None,
                }
            ],
        }

        # 4. В пакетном действии конфликт по заявке 1 не мешает отклонить свободную заявку 2 (status=partial).
        partial = client.post("/api/agent-requests/reject", json={"request_ids": [1, 2, 999]}, headers=op_b)
        assert partial.status_code == 200
        assert partial.json() == {
            "status": "partial",
            "results": [
                {
                    "request_id": 1,
                    "status": "approved",
                    "changed": False,
                    "version": 2,
                    "error": "Заявка уже находится в статусе 'approved'",
                    "error_code": "already_processed",
                },
                {
                    "request_id": 2,
                    "status": "rejected",
                    "changed": True,
                    "version": 2,
                    "error": None,
                    "error_code": None,
                },
                {
                    "request_id": 999,
                    "status": "not_found",
                    "changed": False,
                    "version": None,
                    "error": "Заявка не найдена",
                    "error_code": "not_found",
                },
            ],
        }

        # 5. Итоговое состояние детерминировано и сохраняет исходного автора решения.
        listing = client.get("/api/agent-requests", headers=op_a)
        assert listing.status_code == 200
        by_id = {item["id"]: item for item in listing.json()}
        assert by_id[1]["status"] == "approved"
        assert by_id[1]["version"] == 2
        assert by_id[1]["approved_by"] == "operator"
        assert by_id[1]["rejected_by"] is None
        assert by_id[2]["status"] == "rejected"
        assert by_id[2]["version"] == 2
        assert by_id[2]["rejected_by"] == "admin"
        assert by_id[2]["approved_by"] is None
    finally:
        engine.dispose()
