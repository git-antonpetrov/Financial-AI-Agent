"""Проверяет путь от обезличивания Docker до валидации снимка административным API."""

import json
import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path

import pytest
import yaml

from scripts.monitoring import collect_metrics as collector
from src.admin.servers.app.services.monitoring import snapshot


def test_compose_observation_boundary() -> None:
    """Сверяет разрешённые ресурсы с Compose и единственным читателем снимков."""
    compose = yaml.safe_load((collector.ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    for source, target, port in collector._EXPECTED_TCP:
        assert source in compose["services"] and target in compose["services"] and port > 0
    assert not any("docker.sock" in str(service) for service in compose["services"].values())
    mounts = [(name, mount) for name, service in compose["services"].items()
              for mount in service.get("volumes", []) if ".monitoring" in mount]
    assert mounts == [("app-server", "./.monitoring:/monitoring:ro")]
    assert ".monitoring/" in (collector.ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()


def test_documented_map_channels_match_compose() -> None:
    """Сверяет справочные стрелки с сетями проекта и томами сокетов."""
    compose = yaml.safe_load((collector.ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    links = json.loads((collector.ROOT / "docs/security/docker-links.json").read_text(encoding="utf-8"))
    observed_reference = set()
    root = collector.ROOT
    for edge in links:
        assert edge["ru"] and edge["en"] and edge["protocol"]
        if edge.get("boundary") == "ingress":
            assert edge["from"] == "outside" and edge["to"] == "caddy-app"
            assert edge["network"] == "edge_net" and edge["port"] == 443
            assert any(port.endswith(":443") for port in compose["services"]["caddy-app"]["ports"])
            assert "bind 10.90.10.10" in (root / "src/infra/caddy/Caddyfile.app").read_text(encoding="utf-8")
            assert "bind 10.90.40.10 10.90.60.10" in (root / "src/infra/caddy/Caddyfile.rag").read_text(encoding="utf-8")
            continue
        if edge.get("boundary") == "egress":
            assert edge["from"] in {"app-server", "rag-api", "vector-worker", "vertex-egress"}
            assert edge["network"] == "vertex_net"
            assert edge["port"] == 443 and "vertex_net" in compose["services"][edge["from"]]["networks"]
            host = {"google-oauth": "oauth2.googleapis.com", "google-vertex": "aiplatform.googleapis.com"}[edge["to"]]
            assert f"{host}:443" in (root / "src/infra/vertex_egress/haproxy.cfg").read_text(encoding="utf-8")
            continue
        source = compose["services"][edge["from"]]
        target = compose["services"][edge["to"]]
        if edge["port"] is not None:
            assert edge["network"] in source["networks"] and edge["network"] in target["networks"]
            key = edge["from"], edge["to"], edge["port"]
            assert key not in observed_reference
            observed_reference.add(key)
        else:
            assert edge["network"] is None and target["network_mode"] == "none"
            source_volumes = {mount.split(":")[0] for mount in source["volumes"]}
            target_volumes = {mount.split(":")[0] for mount in target["volumes"]}
            assert any(volume.endswith("_socket") for volume in source_volumes & target_volumes)
    assert {
        ("document-worker", "postgres-db", 5432),
        ("document-worker", "redis", 6379),
        ("document-worker", "minio", 9000),
    }.issubset(observed_reference)
    assert ("vector-worker", "redis", 6379) not in observed_reference
    assert observed_reference == collector._EXPECTED_TCP


def test_systemd_socket_check() -> None:
    """Проверяет наличие сокета до обращения к Docker через CLI."""
    unit = collector.ROOT / "scripts/monitoring/systemd/financial-monitoring@.service"
    lines = unit.read_text(encoding="utf-8").splitlines()
    assert "ConditionPathExists=/run/docker.sock" in lines
    assert "ExecCondition=/usr/bin/test -S /run/docker.sock" in lines
    assert not any(line.startswith("ConditionPathIsSocket=") for line in lines)


def _docker(*args: str, logs: bool = False) -> bytes:
    """Воспроизводит ресурсы одного проекта и диагностические строки с фиктивными секретами."""
    if logs:
        assert args[:4] == ("logs", "--timestamps", "--tail", "20")
        if args[4] == "f" * 64:
            raise TimeoutError()
        return (b"2026-12-14T08:00:00.111111111Z ERROR TLS failure token=private-test\n"
                b"arbitrary multiline input with private-test\n")
    resource, action = args[:2]
    if resource == "top":
        assert args[2:] == ("-eo", "pid,ppid,comm,exe")
        return (b"PID PPID COMMAND EXE\n15 1 docker-init /usr/sbin/docker-init\n"
                b"16 15 python /usr/local/bin/python3.11\n"
                b"17 16 exe /usr/lib/x86_64-linux-gnu/gramine/direct/libpal.so\n")
    if action == "ls":
        assert args[-1] == "label=com.docker.compose.project=example"
        return b"a" * 64 if resource == "network" else b"e" * 64 + b"\n" + b"f" * 64
    assert action == "inspect"
    assert ".Config.Env" not in args[3]
    if resource == "network":
        return json.dumps({
            "project": "example", "name": "agent_runtime_net", "docker_name": "example_net",
            "internal": True, "subnets": ["10.90.40.0/24", None],
        }).encode()
    return b"\n".join(json.dumps({
        "id": letter * 64, "service": name, "project": "example", "container": f"/example-{name}-1",
        "state": "running", "health": "healthy", "restarts": 1, "pid": 15, "started": "start",
        "networks": [["example_net", "", "", "live-endpoint"], None],
        "read_only": True, "privileged": False, "bridge": True,
        "drops": ["ALL"], "security": ["no-new-privileges:true", "seccomp={private-test}"],
    }).encode() for name, letter in (("agent-runtime", "e"), ("caddy-app", "f")))


def test_host_to_api(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Проверяет изоляцию полей, частичный отказ, привязку сетей, накопление и сохранение снимка."""
    target = tmp_path / "private" / "snapshot.json"
    monkeypatch.setattr(collector, "_docker", _docker)
    monkeypatch.setattr(snapshot, "_SNAPSHOT_PATH", target)
    monkeypatch.setattr(collector.os, "chown", lambda *args: None, raising=False)
    collector.collect("example", target)
    assert "private-test" not in target.read_text()
    assert "/usr/" not in target.read_text()
    data = json.loads(target.read_bytes())
    data["history"][0]["at"] = (datetime.now(UTC) - timedelta(minutes=1)).isoformat()
    target.write_text(json.dumps(data))
    collector.collect("example", target)
    status, result = snapshot.read_snapshot()
    assert status == "ok"
    assert len(result.history) == 2
    assert result.events[0].category == "tls" and len(result.events) == 1
    assert result.enclave.seccomp and result.enclave.mode == "gramine-direct"
    assert result.services[0].networks == [result.networks[0].name]
    assert result.services[1].logs_available is False
    assert result.version == 2 and result.tcp_status == "unavailable"
    assert not result.links and result.unattributed_tcp is None
    before = target.read_bytes()
    monkeypatch.setattr(collector, "_docker", lambda *args: b"")
    with pytest.raises(ValueError):
        collector.collect("example", target)
    assert before == target.read_bytes()


def test_wrong_project(monkeypatch: pytest.MonkeyPatch) -> None:
    """Отклоняет чужую метку проекта до чтения логов контейнеров."""
    def wrong_label(*args: str) -> bytes:
        """Подменяет метку только в ответе Docker inspect."""
        return _docker(*args).replace(b'"example"', b'"another"')

    monkeypatch.setattr(collector, "_docker", wrong_label)
    with pytest.raises(ValueError, match="другого проекта"):
        collector._topology("example")


def _endpoint(address: str, port: int) -> str:
    """Кодирует адрес с портом в виде машинных слов Linux."""
    raw = ip_address(address).packed
    words = [int.from_bytes(raw[i:i + 4], sys.byteorder) for i in range(0, len(raw), 4)]
    return "".join(f"{word:08X}" for word in words) + f":{port:04X}"


def _table(root: Path, pid: int, lines: list[str], protocol: str = "tcp") -> None:
    """Имитирует только поля состояния процесса и таблиц TCP, с которыми работает сборщик."""
    folder = root / str(pid)
    (folder / "net").mkdir(parents=True, exist_ok=True)
    (folder / "stat").write_text(f"{pid} (test) S " + "0 " * 18 + "123")
    for name in ("tcp", "tcp6"):
        content = "\n".join(lines) if name == protocol else ""
        (folder / "net" / name).write_text("sl local_address rem_address st\n" + content)


@pytest.mark.parametrize("version", [4, 6])
def test_observed_tcp(monkeypatch: pytest.MonkeyPatch, tmp_path: Path, version: int) -> None:
    """Отличает наблюдаемые связи от соседства в сети и определяет отклонение по фактическому порту."""
    monkeypatch.setattr(collector.sys, "platform", "linux")
    monkeypatch.setattr(collector, "_PROC", tmp_path)
    first, second, other = ("10.1.0.1", "10.1.0.2", "192.0.2.1") if version == 4 else ("fd00::1", "fd00::2", "2001:db8::1")
    rows = [
        dict(service="agent-runtime", id="a", container="/core", pid=10, state="running", networks=[["x", first, "", "id-1"]]),
        dict(service="caddy-rag", id="b", container="/edge", pid=20, state="running", networks=[["x", second, "", "id-2"]]),
    ]
    protocol = "tcp" if version == 4 else "tcp6"
    a = _endpoint(first, 51920)
    b = _endpoint(second, 443)
    zero = _endpoint("::", 0)
    listen = f"0: {_endpoint('::', 443)} {zero} 0A"
    _table(tmp_path, 10, [], protocol)
    _table(tmp_path, 20, [listen], "tcp6")
    assert collector._tcp(rows) == ("ok", [], 0)
    _table(tmp_path, 10, [f"0: {a} {b} 01", f"1: {_endpoint(first, 51921)} {_endpoint(other, 9080)} 01"], protocol)
    assert collector._tcp(rows) == ("partial", [], 1)
    peer = _endpoint(f"::ffff:{first}", 51920) if version == 4 else a
    own = _endpoint(f"::ffff:{second}", 443) if version == 4 else b
    _table(tmp_path, 20, [listen, f"1: {own} {peer} 01"], "tcp6")
    expected = dict(
        source="agent-runtime", target="caddy-rag", port=443, connections=1, expected=True,
        source_container="core", target_container="edge", source_network="x", target_network="x",
    )
    assert collector._tcp(rows) == ("ok", [expected], 1)
    rows[0]["service"] = "novel"
    assert collector._tcp(rows) == ("ok", [dict(expected, source="novel", expected=False)], 1)
    rows[1]["state"] = "exited"
    assert collector._tcp(rows) == ("ok", [], 2)
    rows[1]["state"] = "running"
    rows[1]["networks"] = rows[0]["networks"]
    assert collector._tcp(rows) == ("unavailable", [], None)


def test_restarted_container(monkeypatch: pytest.MonkeyPatch) -> None:
    """Отклоняет смену PID во время опроса даже при прежних именах Docker."""
    calls = 0

    def restarted(*args: str, logs: bool = False) -> bytes:
        """Подменяет PID во втором ответе Docker."""
        nonlocal calls
        raw = _docker(*args, logs=logs)
        if args[:2] == ("container", "inspect"):
            calls += 1
            if calls == 2:
                return raw.replace(b'"pid": 15', b'"pid": 16')
        return raw

    monkeypatch.setattr(collector, "_docker", restarted)
    with pytest.raises(ValueError, match="изменились"):
        collector._topology("example")


@pytest.mark.parametrize("original,replacement", [
    (b"17 16 exe", b"17 15 exe"),
    (b"16 15 python", b"16 99 python"),
    (b"/direct/", b"/sgx/"),
    (b"libpal.so", b"libpal.so (deleted)"),
    (b"libpal.so", b"other\n18 17 libpal.so /tmp/libpal.so"),
])
def test_missing_loader(monkeypatch: pytest.MonkeyPatch, original: bytes, replacement: bytes) -> None:
    """Не подтверждает Gramine по чужому процессу, совпадению имени или другому пути."""
    table = _docker("top", "id", "-eo", "pid,ppid,comm,exe").replace(original, replacement)
    monkeypatch.setattr(collector, "_docker", lambda *args: table)
    assert not collector._direct_loader(dict(id="id", bridge=True, state="running", pid=15))


def test_missing_bridge(monkeypatch: pytest.MonkeyPatch) -> None:
    """Не подтверждает Gramine без команды штатного моста."""
    monkeypatch.setattr(collector, "_docker", _docker)
    assert not collector._direct_loader(dict(id="id", bridge=False, state="running", pid=15))


@pytest.mark.parametrize("capacity,expected", [(512, None), (2048, None), (1024, 400), (None, None)])
def test_history_memory_capacity(tmp_path: Path, capacity: int | None, expected: int | None) -> None:
    """Исключает память старой ёмкости и точек без ёмкости, сохраняя другие замеры v2."""
    now = datetime.now(UTC)
    file = tmp_path / "snapshot.json"
    host = dict(cpu_percent=10, rx_bps=15, tx_bps=30, memory_used=400, memory_total=1024)
    point = dict(host, at=(now - timedelta(seconds=30)).isoformat())
    if capacity is None:
        del point["memory_total"]
    else:
        point["memory_total"] = capacity
    file.write_text(json.dumps({"version": 2, "history": [point]}))
    old, current = collector._history(file, now, host)
    assert old["memory_used"] == expected
    assert old["cpu_percent"] == 10 and old["tx_bps"] == 30
    assert current["memory_used"] == 400 and current["memory_total"] == 1024
    file.write_text(json.dumps({"version": 1, "history": [point]}))
    assert collector._history(file, now, host) == [current]


def test_host_samples(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет единицы измерения, выбор внешнего интерфейса и сброс накопительного счётчика."""
    inputs = {
        "/proc/meminfo": "MemTotal: 1000 kB\nMemAvailable: 750 kB",
        "/proc/stat": "cpu 200 0 100 180 20 0 0 0 10 0",
        "/proc/net/route": "Iface Destination\neth0 00000000\neth0 010000AC\ndocker0 000011AC",
        "/proc/net/dev": "header\ncolumns\neth0: 200 0 0 0 0 0 0 0 300\ndocker0: 999 0 0 0 0 0 0 0 999",
        "/proc/uptime": "150.25 12.00",
    }
    monkeypatch.setattr(Path, "read_text", lambda path: inputs[path.as_posix()])
    monkeypatch.setattr(collector.time, "monotonic", lambda: 10)
    host = collector._host(8, (400, 175), (100, 250))
    assert host["memory_used"] == 250 * 1024
    assert host["cpu_percent"] == 75
    assert host["rx_bps"] == 50 and host["tx_bps"] == 25
    assert host["uptime_seconds"] == 150
    assert collector._host(8, None, (500, 350))["rx_bps"] is None


def test_log_message_allowlist(monkeypatch: pytest.MonkeyPatch) -> None:
    """Отбрасывает параметры и неизвестные строки на хосте и повторно проверяет текст в API."""
    prefix = b"2026-12-14T08:00:00.111111111Z "
    logs = (
        prefix + b"[WARNING] IP changed from 10.0.0.1 to 10.0.0.2 by private-test/dns\n"
        + prefix + b"custom warning token=private-test"
    )
    monkeypatch.setattr(collector, "_docker", lambda *args, **kwargs: logs)
    events = collector._events("vertex-egress", "a" * 64)
    assert events[0]["message"] == "IP changed from [redacted] to [redacted] by [redacted]/dns"
    assert events[0]["detail"] == "IP changed via DNS"
    assert events[1]["message"] is None
    assert events[1]["detail"] is None
    assert "private-test" not in str(events) and "10.0.0." not in str(events)
    for _, message in collector._MESSAGES:
        snapshot._Event.model_validate_json(json.dumps(dict(events[0], message=message)))
    with pytest.raises(ValueError):
        snapshot._Event.model_validate_json(json.dumps(dict(events[0], message="private-test")))
    with pytest.raises(ValueError):
        snapshot._Event.model_validate_json(json.dumps(dict(events[0], detail="private-test")))


def test_caddy_json_events(monkeypatch: pytest.MonkeyPatch) -> None:
    """Разбирает JSON-журнал Caddy со статусами, маршрутами, ошибками и отбрасыванием параметров."""
    prefix = b"2026-12-14T08:00:00.111111111Z "
    logs = b"\n".join([
        prefix + json.dumps({
            "level": "info",
            "msg": "handled request",
            "request": {"method": "GET", "uri": "/api/monitoring?token=private-secret"},
            "status": 502,
            "upstream": "app-server:8000",
        }).encode(),
        prefix + json.dumps({
            "level": "error",
            "msg": "handled request",
            "request": {"method": "POST", "uri": "/api/v1/rag/sources/123/deadbeef?secret=private-secret"},
            "status": 502,
            "error": "dial tcp 10.90.40.10:8000: connection refused",
            "upstream": "app-server:8000",
        }).encode(),
        prefix + json.dumps({
            "level": "info",
            "msg": "handled request",
            "request": {"method": "POST", "uri": "/api/auth/login?next=private-secret"},
            "status": 401,
        }).encode(),
        prefix + b'{"level":"warn","msg":"handled request","request":{"method":"GET",'
                 b'"uri":"/api/v1/rag/sources/123/deadbeef?q=private-secret"},"status": 401}',
    ])
    monkeypatch.setattr(collector, "_docker", lambda *args, **kwargs: logs)
    events = collector._events("caddy-app", "a" * 64)
    assert len(events) == 4
    assert (events[0]["level"], events[0]["category"], events[0]["message"]) == ("error", "failure", None)
    assert events[0]["detail"] == "GET /api/monitoring · HTTP 502 Bad Gateway · app-server:8000"
    assert (events[1]["level"], events[1]["category"], events[1]["message"]) == (
        "error", "connection", "Connection refused",
    )
    assert events[1]["detail"] == (
        "POST [path omitted] · HTTP 502 Bad Gateway · app-server:8000 · connection refused · dial tcp"
    )
    assert (events[2]["level"], events[2]["category"], events[2]["message"]) == ("warning", "auth", None)
    assert events[2]["detail"] == "POST /api/auth/login · HTTP 401 Unauthorized"
    assert (events[3]["level"], events[3]["category"], events[3]["message"]) == ("warning", "auth", None)
    assert events[3]["detail"] == "GET [path omitted] · HTTP 401 Unauthorized"
    serialized = json.dumps(events)
    for forbidden in ("private-secret", "10.90.40.10", "sources/123", "deadbeef"):
        assert forbidden not in serialized
    for event in events:
        snapshot._Event.model_validate_json(json.dumps(event))


def test_uvicorn_access_events_and_port_boundaries(monkeypatch: pytest.MonkeyPatch) -> None:
    """Учитывает статус в конце строки uvicorn и не путает его с номерами портов и длинными числами."""
    prefix = b"2026-12-14T08:00:00.111111111Z "
    logs = b"\n".join([
        prefix + b'INFO:     10.90.40.5:54321 - "POST /api/auth/login?secret=private-test HTTP/1.1" 401',
        prefix + b'INFO:     10.90.40.5:54321 - "GET /api/monitoring?secret=private-test HTTP/1.1" 500',
        prefix + b'INFO:     10.90.40.5:54321 - "DELETE /api/v1/rag/sources/123/deadbeef?token=private-test HTTP/1.1" 403',
        prefix + b'INFO:     Serving on http://127.0.0.1:5000 (port 4010, client 10.0.0.2:401, ref 5020, "remote_port": 502, "local_port":403)',
    ])
    monkeypatch.setattr(collector, "_docker", lambda *args, **kwargs: logs)
    events = collector._events("app-server", "a" * 64)
    assert len(events) == 4
    assert (events[0]["level"], events[0]["category"]) == ("warning", "auth")
    assert events[0]["detail"] == "POST /api/auth/login · HTTP 401 Unauthorized"
    assert (events[1]["level"], events[1]["category"]) == ("error", "failure")
    assert events[1]["detail"] == "GET /api/monitoring · HTTP 500 Internal Server Error"
    assert (events[2]["level"], events[2]["category"]) == ("warning", "auth")
    assert events[2]["detail"] == "DELETE [path omitted] · HTTP 403 Forbidden"
    assert (events[3]["level"], events[3]["category"], events[3]["message"], events[3]["detail"]) == (
        "info", "activity", None, None,
    )
    serialized = json.dumps(events)
    for forbidden in ("private-test", "10.90.40.5", "sources/123", "deadbeef"):
        assert forbidden not in serialized
    for event in events:
        snapshot._Event.model_validate_json(json.dumps(event))


def test_severity_uses_http_status_not_incidental_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    """Отделяет фактические коды HTTP от чисел и слов в остальных полях журнала."""
    prefix = b"2026-12-14T08:00:00.111111111Z "
    entries = [
        ("app-server", b"duration 503 ms"),
        ("app-server", b'INFO: "GET /health?filter=error HTTP/1.1" 200 OK'),
        ("app-server", b'INFO: "GET /health HTTP/1.1" 499'),
        ("caddy-app", json.dumps({
            "level": "info",
            "status": 200,
            "request": {"method": "GET", "uri": "/health?filter=error", "status": 502},
        }).encode()),
        ("caddy-app", b'{"level":"warn","msg":"server running"}'),
    ]
    expected = [
        ("info", "activity", None),
        ("info", "activity", "GET /health · HTTP 200 OK"),
        ("warning", "warning", "GET /health · HTTP 499"),
        ("info", "activity", "GET /health · HTTP 200 OK"),
        ("warning", "warning", "server running"),
    ]
    actual = []
    for service, line in entries:
        monkeypatch.setattr(collector, "_docker", lambda *args, record=line, **kwargs: prefix + record)
        event, = collector._events(service, "a" * 64)
        actual.append((event["level"], event["category"], event["detail"]))
    assert actual == expected


def test_postgres_log_events(monkeypatch: pytest.MonkeyPatch) -> None:
    """Извлекает код уровня PostgreSQL и известную причину без утечки имён пользователей, БД и адресов."""
    prefix = b"2026-12-14T08:00:00.111111111Z "
    logs = b"\n".join([
        prefix + b'2026-12-14 08:00:00.111 UTC [42] FATAL:  password authentication failed for user "private_user"',
        prefix + b'2026-12-14 08:00:00.111 UTC [42] ERROR:  duplicate key value violates unique constraint "private_idx"',
        prefix + b'2026-12-14 08:00:00.111 UTC [42] FATAL:  no pg_hba.conf entry for host "10.90.40.9", user "private_user", database "private_db"',
    ])
    monkeypatch.setattr(collector, "_docker", lambda *args, **kwargs: logs)
    events = collector._events("postgres-db", "a" * 64)
    assert len(events) == 3
    assert (events[0]["level"], events[0]["category"], events[0]["message"]) == (
        "error", "auth", "Authentication failed",
    )
    assert events[0]["detail"] == "PostgreSQL FATAL · password authentication failed"
    assert (events[1]["level"], events[1]["category"], events[1]["message"]) == ("error", "failure", None)
    assert events[1]["detail"] == "PostgreSQL ERROR · duplicate key value violates unique constraint"
    assert (events[2]["level"], events[2]["category"], events[2]["message"]) == ("error", "failure", None)
    assert events[2]["detail"] == "PostgreSQL FATAL · no pg_hba.conf entry"
    serialized = json.dumps(events)
    for forbidden in ("private_user", "private_idx", "private_db", "10.90.40.9"):
        assert forbidden not in serialized
    for event in events:
        snapshot._Event.model_validate_json(json.dumps(event))


def test_haproxy_vertex_egress_events(monkeypatch: pytest.MonkeyPatch) -> None:
    """Обрабатывает оба шаблона смены IP HAProxy и смену состояния сервера без утечки адресов."""
    prefix = b"2026-12-14T08:00:00.111111111Z "
    logs = b"\n".join([
        prefix + b"[WARNING]  (1) : Server vertex/global changed its IP from 10.0.0.1 to 142.250.74.10 by docker/dns.",
        prefix + b"[WARNING] IP changed from 10.0.0.1 to 10.0.0.2 by private-resolver/dns",
        prefix + b"[WARNING]  (1) : Server oauth/token is DOWN, reason: Layer4 timeout, check duration: 2000ms.",
        prefix + b"[NOTICE]   (1) : Server regional/location is UP, reason: Layer4 check passed, check duration: 12ms.",
    ])
    monkeypatch.setattr(collector, "_docker", lambda *args, **kwargs: logs)
    events = collector._events("vertex-egress", "a" * 64)
    assert len(events) == 4
    assert (events[0]["level"], events[0]["category"]) == ("warning", "warning")
    assert events[0]["message"] == "IP changed from [redacted] to [redacted] by [redacted]/dns"
    assert events[0]["detail"] == "vertex/global · IP changed by docker/dns"
    assert (events[1]["level"], events[1]["category"]) == ("warning", "warning")
    assert events[1]["message"] == "IP changed from [redacted] to [redacted] by [redacted]/dns"
    assert events[1]["detail"] == "IP changed via DNS"
    assert (events[2]["level"], events[2]["category"]) == ("warning", "timeout")
    assert events[2]["message"] == "Server [redacted] is DOWN"
    assert events[2]["detail"] == "oauth/token · Server DOWN · Layer4 timeout"
    assert (events[3]["level"], events[3]["category"]) == ("info", "activity")
    assert events[3]["message"] == "Server [redacted] is UP"
    assert events[3]["detail"] == "regional/location · Server UP"
    serialized = json.dumps(events)
    for forbidden in ("10.0.0.", "142.250.", "private-resolver"):
        assert forbidden not in serialized
    for event in events:
        snapshot._Event.model_validate_json(json.dumps(event))


@pytest.mark.parametrize(
    "module", ["connector_wire.py", "rag_wire.py", "connector.py", "rag.py", "console_logger.py", "console.py"]
)
def test_snapshot_accepts_known_traceback_modules(module: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет чтение кадров с прежними и текущими именами модулей в снимке."""
    line = f'2026-12-14T08:00:00.111111111Z   File "/app/{module}", line 95, in handler'
    monkeypatch.setattr(collector, "_docker", lambda *args, **kwargs: line.encode())
    (event,) = collector._events("app-server", "a" * 64)
    saved = snapshot._Event.model_validate_json(json.dumps(event))
    assert saved.detail == f"File {module}, line 95"


def test_python_traceback_and_exception_events(monkeypatch: pytest.MonkeyPatch) -> None:
    """Извлекает только известные модули и типы исключений из трассировок с '/' и '\\'."""
    prefix = b"2026-12-14T08:00:00.111111111Z "
    logs = b"\n".join([
        prefix + b'  File "/app/src/admin/server/fastapi/routers/dashboard.py", line 95, in secret_helper',
        prefix + rb'  File "C:\repo\src\admin\server\fastapi\server.py", line 42, in secret_fn',
        prefix + b'  File "/app/private_secret_module.py", line 77, in secret_fn',
        prefix + rb'  File "C:\app\private_secret_module.py", line 78, in secret_fn',
        prefix + b"TimeoutError: timed out connecting to private-host:9999 token=private-secret",
        prefix + b"CustomSecretError: token=private-secret",
    ])
    monkeypatch.setattr(collector, "_docker", lambda *args, **kwargs: logs)
    events = collector._events("app-server", "a" * 64)
    assert len(events) == 6
    assert events[0]["detail"] == "File dashboard.py, line 95"
    assert events[1]["detail"] == "File server.py, line 42"
    assert events[2]["detail"] is None and events[2]["message"] is None
    assert events[3]["detail"] is None and events[3]["message"] is None
    assert (events[4]["level"], events[4]["category"], events[4]["detail"]) == ("error", "timeout", "TimeoutError")
    assert (events[5]["level"], events[5]["category"], events[5]["detail"], events[5]["message"]) == (
        "error", "failure", None, None,
    )
    serialized = json.dumps(events)
    for forbidden in ("secret_helper", "secret_fn", "private_secret_module", "private-host", "private-secret"):
        assert forbidden not in serialized
    for event in events:
        snapshot._Event.model_validate_json(json.dumps(event))


def test_collect_validates_details_and_blocks_leaks(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Проверяет сквозной путь collect -> snapshot.read_snapshot с валидацией detail и без утечек секретов."""
    target = tmp_path / "private" / "snapshot.json"
    containers = (
        ("caddy-app", "c"),
        ("app-server", "d"),
        ("postgres-db", "e"),
        ("vertex-egress", "f"),
    )
    prefix = b"2026-12-14T08:00:01.111111111Z "
    older_prefix = b"2026-12-14T08:00:00.111111111Z "
    container_logs = {
        "c" * 64: prefix + b'{"level":"info","msg":"handled request","request":{"method":"GET",'
                           b'"uri":"/api/v1/rag/sources/123/deadbeef?token=private-test"},"status":502,'
                           b'"upstream":"app-server:8000"}',
        "d" * 64: (
            prefix + b'INFO:     10.90.40.5:54321 - "POST /api/auth/login?secret=private-test HTTP/1.1" 401\n'
            + older_prefix + b"arbitrary output with private-test"
        ),
        "e" * 64: prefix + b'FATAL:  password authentication failed for user "private-test"',
        "f" * 64: prefix + b"[WARNING]  (1) : Server vertex/global changed its IP from 10.0.0.1 to 142.250.74.10 by docker/dns.",
    }

    def fake_docker(*args: str, logs: bool = False) -> bytes:
        """Возвращает синтетические ресурсы и журналы для нескольких сервисов."""
        if logs:
            return container_logs[args[4]]
        resource, action = args[:2]
        if action == "ls":
            return b"a" * 64 if resource == "network" else b"\n".join(letter.encode() * 64 for _, letter in containers)
        if resource == "network":
            return json.dumps({
                "project": "example", "name": "edge_net", "docker_name": "example_edge",
                "internal": False, "subnets": ["10.90.40.0/24"],
            }).encode()
        return b"\n".join(json.dumps({
            "id": letter * 64, "service": name, "project": "example", "container": f"/example-{name}-1",
            "state": "running", "health": "healthy", "restarts": 0, "pid": 20 + idx, "started": "start",
            "networks": [["example_edge", "", "", f"ep-{idx}"]],
            "read_only": True, "privileged": False, "bridge": False,
            "drops": ["ALL"], "security": ["no-new-privileges:true"],
        }).encode() for idx, (name, letter) in enumerate(containers))

    monkeypatch.setattr(collector, "_docker", fake_docker)
    monkeypatch.setattr(snapshot, "_SNAPSHOT_PATH", target)
    monkeypatch.setattr(collector.os, "chown", lambda *args: None, raising=False)
    collector.collect("example", target)
    raw_text = target.read_text(encoding="utf-8")
    for forbidden in ("private-test", "deadbeef", "sources/123", "10.90.40.5", "142.250."):
        assert forbidden not in raw_text
    status, result = snapshot.read_snapshot()
    assert status == "ok" and result is not None
    admin_events = [event for event in result.events if event.service == "app-server"]
    assert len(admin_events) == 2
    assert admin_events[0].detail == "POST /api/auth/login · HTTP 401 Unauthorized"
    assert admin_events[1].detail is None and admin_events[1].message is None
    by_service = {event.service: event for event in result.events if event.service != "app-server"}
    assert by_service["caddy-app"].detail == "GET [path omitted] · HTTP 502 Bad Gateway · app-server:8000"
    assert by_service["postgres-db"].detail == "PostgreSQL FATAL · password authentication failed"
    assert by_service["postgres-db"].message == "Authentication failed"
    assert by_service["vertex-egress"].detail == "vertex/global · IP changed by docker/dns"
    assert by_service["vertex-egress"].message == "IP changed from [redacted] to [redacted] by [redacted]/dns"


def test_isolated_python_import_and_cli(tmp_path: Path) -> None:
    """Проверяет импорт и запуск сборщика без PYTHONPATH и сторонних пакетов."""
    script = collector.ROOT / "scripts" / "monitoring" / "collect_metrics.py"
    env = {key: value for key, value in os.environ.items() if key != "PYTHONPATH"}
    cli = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-X", "utf8", str(script), "--help"],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
    )
    assert cli.returncode == 0
    assert "--project" in cli.stdout
    snippet = (
        "import importlib.util, json, sys;"
        "spec = importlib.util.spec_from_file_location('collect_monitoring', sys.argv[1]);"
        "mod = importlib.util.module_from_spec(spec);"
        "spec.loader.exec_module(mod);"
        "print(json.dumps(mod.parse_log('app-server', b'\"GET /api/monitoring HTTP/1.1\" 500').detail))"
    )
    imported = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", snippet, str(script)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert imported.returncode == 0
    assert json.loads(imported.stdout) == "GET /api/monitoring · HTTP 500 Internal Server Error"


def test_manifest_evidence() -> None:
    """Отклоняет устаревшую пробу, вывод другого запуска и неизвестный канал."""
    now = datetime.now(UTC)
    assert collector._docker_time("2026-12-14T12:30:00.123456001Z").microsecond == 123456
    report = {
        "verified": True,
        "sha256": "a" * 64,
        "connections": ["postgres-db:5432", "admin-server.internal:443", "rag-api.internal:443"],
    }
    row = {"started": (now - timedelta(minutes=2)).isoformat()}

    def inspect(stamp: datetime, payload: dict) -> dict:
        """Повторяет формат Go-шаблона Docker inspect."""
        row["probes"] = [[stamp.isoformat(), json.dumps(payload)], None]
        return collector._manifest(row)

    evidence = inspect(now, report)
    enclave = snapshot._Enclave(
        mode="gramine-direct", read_only=True, privileged=False, no_new_privileges=True,
        cap_drop_all=True, seccomp=True, **evidence,
    )
    assert enclave.allowed_connections == report["connections"]
    assert inspect(now, {"verified": False}) == {"manifest_verified": False}
    assert not inspect(now, dict(report, connections=["private-test:443"]))
    assert not inspect(now - timedelta(seconds=50), report)
    row["started"] = (now + timedelta(seconds=1)).isoformat()
    assert not inspect(now, report)
