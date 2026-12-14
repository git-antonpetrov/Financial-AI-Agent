"""Проверяет путь от обезличивания Docker до валидации снимка административным API."""

import json
import sys
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path

import pytest
import yaml

from scripts import collect_monitoring as collector
from src.admin_server.fastapi.routers import snapshot


def test_compose_observation_boundary() -> None:
    """Сверяет разрешённые ресурсы с Compose и единственным читателем снимков."""
    compose = yaml.safe_load((collector.ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    for source, target, port in collector._EXPECTED_TCP:
        assert source in compose["services"] and target in compose["services"] and port > 0
    assert not any("docker.sock" in str(service) for service in compose["services"].values())
    mounts = [(name, mount) for name, service in compose["services"].items()
              for mount in service.get("volumes", []) if ".monitoring" in mount]
    assert mounts == [("admin-server", "./.monitoring:/monitoring:ro")]
    assert ".monitoring/" in (collector.ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()


def test_systemd_socket_check() -> None:
    """Проверяет наличие сокета до обращения к Docker через CLI."""
    unit = collector.ROOT / "scripts/systemd/financial-monitoring@.service"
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
    }).encode() for name, letter in (("agent-runtime", "e"), ("caddy", "f")))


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
        dict(service="caddy", id="b", container="/edge", pid=20, state="running", networks=[["x", second, "", "id-2"]]),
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
        source="agent-runtime", target="caddy", port=443, connections=1, expected=True,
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
    assert events[1]["message"] is None
    assert "private-test" not in str(events) and "10.0.0." not in str(events)
    for _, message in collector._MESSAGES:
        snapshot._Event.model_validate_json(json.dumps(dict(events[0], message=message)))
    with pytest.raises(ValueError):
        snapshot._Event.model_validate_json(json.dumps(dict(events[0], message="private-test")))


def test_manifest_evidence() -> None:
    """Отклоняет устаревшую пробу, вывод другого запуска и неизвестный канал."""
    now = datetime.now(UTC)
    assert collector._docker_time("2026-12-14T12:30:00.123456001Z").microsecond == 123456
    report = {"verified": True, "sha256": "a" * 64, "connections": ["postgres-db:5432"]}
    row = {"started": (now - timedelta(minutes=2)).isoformat()}

    def inspect(stamp: datetime, payload: dict) -> dict:
        """Повторяет формат Go-шаблона Docker inspect."""
        row["probes"] = [[stamp.isoformat(), json.dumps(payload)], None]
        return collector._manifest(row)

    assert inspect(now, report)["allowed_connections"] == report["connections"]
    assert inspect(now, {"verified": False}) == {"manifest_verified": False}
    assert not inspect(now, dict(report, connections=["private-test:443"]))
    assert not inspect(now - timedelta(seconds=50), report)
    row["started"] = (now + timedelta(seconds=1)).isoformat()
    assert not inspect(now, report)
