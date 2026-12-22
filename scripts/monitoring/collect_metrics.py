"""Собирает обезличенную диагностику одного Compose-проекта на доверенном хосте."""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from ipaddress import IPv4Address, IPv6Address, ip_address, ip_network
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.common.logging.log_details import parse_log  # noqa: E402

OUTPUT = ROOT / ".monitoring" / "snapshot.json"
MAX_BYTES = 512 * 1024
_PROC = Path("/proc")
_NAME = re.compile("[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}")
# Эталон применяется только после обнаружения соединения. Порт не доказывает протокол защиты.
_EXPECTED_TCP = {
    ("caddy-app", "app-server", 8000),
    ("caddy-rag", "rag-api", 8000),
    ("agent-runtime", "caddy-rag", 443),
    ("rag-connector", "caddy-rag", 443),
    ("agent-runtime", "postgres-db", 5432),
    ("document-worker", "postgres-db", 5432),
    ("pgadmin", "postgres-db", 5432),
    ("agent-runtime", "vertex-egress", 443),
    *((client, peer, port) for client in ("app-server", "rag-api", "vector-worker") for peer, port in (
        ("postgres-db", 5432), ("chromadb", 8000),
    )),
    ("app-server", "redis", 6379),
    ("rag-api", "redis", 6379),
    ("document-worker", "redis", 6379),
    ("vector-worker", "redis", 6379),
    ("app-server", "minio", 9000),
    ("vector-worker", "minio", 9000),
    ("document-worker", "minio", 9000),
}

# Docker форматирует только нужные поля. Вывод проб нужен только для моста Gramine.
_CONTAINER = """{
    "id":{{json .Id}},
    "project":{{json (index .Config.Labels "com.docker.compose.project")}},
    "service":{{json (index .Config.Labels "com.docker.compose.service")}},
    "container":{{json .Name}},
    "state":{{json .State.Status}},
    "exit_code":{{.State.ExitCode}},
    "health":{{if index .State "Health"}}{{json .State.Health.Status}}{{else}}"none"{{end}},
    "probes":[{{if eq (index .Config.Labels "com.docker.compose.service") "agent-runtime"}}
        {{if index .State "Health"}}{{range .State.Health.Log}}
        [{{json .Start}},{{json .Output}}],{{end}}{{end}}{{end}}null],
    "restarts":{{.RestartCount}},
    "pid":{{.State.Pid}},
    "started":{{json .State.StartedAt}},
    "isolated":{{eq .HostConfig.NetworkMode "none"}},
    "networks":[{{range $n, $e := .NetworkSettings.Networks}}
        [{{json $n}},{{json (index $e "IPAddress")}},{{json (index $e "GlobalIPv6Address")}},
         {{json (index $e "EndpointID")}}],{{end}}null],
    "read_only":{{.HostConfig.ReadonlyRootfs}},
    "privileged":{{.HostConfig.Privileged}},
    "drops":{{json (index .HostConfig "CapDrop")}},
    "security":{{json (index .HostConfig "SecurityOpt")}},
    "bridge":{{eq (json .Config.Cmd) `["python","-I","-B","/app/src/agent_runtime/enclave/bridge.py"]`}}
}""".replace("\n", "")
_NETWORK = """{
    "project":{{json (index .Labels "com.docker.compose.project")}},
    "name":{{json (index .Labels "com.docker.compose.network")}},
    "docker_name":{{json .Name}},
    "internal":{{.Internal}},
    "subnets":[{{range .IPAM.Config}}{{json .Subnet}},{{end}}null]
}""".replace("\n", "")

_ERROR_EVENT = re.compile(rb"error|failed|failure|exception|fatal|panic|critical")
_WARNING_EVENT = re.compile(rb"warn|denied|timeout")
_CATEGORY = (
    (b"tls|certificate|x509|ssl", "tls"),
    (b"unauthorized|forbidden|authentication|permission denied", "auth"),
    (b"timeout|timed out", "timeout"),
    (b"connection|disconnected|unreachable", "connection"),
    (b"shutdown|shutting down|stopping", "shutdown"),
    (b"started|startup|listening|ready to accept", "startup"),
    (b"/health|healthcheck", "health"),
)


def _docker(*args: str, logs: bool = False) -> bytes:
    """Ограничивает время и объём ответа CLI, исключает передачу диагностического текста в исключения."""
    with subprocess.Popen(
        ["docker", *args], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT if logs else subprocess.DEVNULL,
    ) as process, ThreadPoolExecutor(max_workers=1) as reader:
        try:
            result = reader.submit(process.stdout.read, MAX_BYTES + 1).result(timeout=5)
            if len(result) > MAX_BYTES or process.wait(timeout=2) != 0:
                raise ValueError("Недоступен результат Docker")
            return result
        finally:
            if process.poll() is None:
                process.kill()


def _inspect(project: str, resource: str, template: str) -> list[dict]:
    """Выбирает ресурсы по метке проекта и повторно проверяет её по полным идентификаторам."""
    args = ("--all",) if resource == "container" else ()
    label = f"label=com.docker.compose.project={project}"
    raw = _docker(resource, "ls", *args, "--quiet", "--no-trunc", "--filter", label)
    ids = raw.decode("ascii").split()
    if not ids and resource == "network":
        return []
    if not 0 < len(ids) <= 32 or any(not re.fullmatch("[a-f0-9]{64}", item) for item in ids):
        raise ValueError("Неверный набор ресурсов")
    records = [json.loads(line) for line in _docker(resource, "inspect", "--format", template, *ids).splitlines()]
    if len(records) != len(ids) or any(row.pop("project") != project for row in records):
        raise ValueError("Ресурс другого проекта")
    return records


# Возвращаем только постоянный фрагмент совпавшей строки, без адресов, имён и параметров.
_MESSAGES = (
    (
        rb"(?:ip changed|changed its ip) from \S+ to \S+ by \S+/dns",
        "IP changed from [redacted] to [redacted] by [redacted]/dns",
    ),
    (rb"server \S+ is down", "Server [redacted] is DOWN"),
    (rb"server \S+ is up", "Server [redacted] is UP"),
    (rb"has no server available", "Backend [redacted] has no server available"),
    (rb"application startup complete", "Application startup complete"),
    (rb"application shutdown complete", "Application shutdown complete"),
    (rb"database system is ready to accept connections", "Database system is ready to accept connections"),
    (rb"ready to accept connections", "Ready to accept connections"),
    (rb"certificate verify failed", "Certificate verify failed"),
    (rb"tls handshake error", "TLS handshake error"),
    (rb"tls failure", "TLS failure"),
    (rb"authentication failed", "Authentication failed"),
    (rb"permission denied", "Permission denied"),
    (rb"connection refused", "Connection refused"),
    (rb"connection reset by peer", "Connection reset by peer"),
    (rb"connection timed out", "Connection timed out"),
    (rb"too many connections", "Too many connections"),
    (rb"no space left on device", "No space left on device"),
    (rb"out of memory", "Out of memory"),
    (rb"checkpoint complete", "Checkpoint complete"),
    (rb"checkpoint starting", "Checkpoint starting"),
    (rb"background saving terminated with success", "Background saving terminated with success"),
    (rb"db saved on disk", "DB saved on disk"),
    (rb"server started", "Server started"),
    (rb"shutting down", "Shutting down"),
)


def _events(service: str, identifier: str) -> list[dict]:
    """Выбирает метаданные события, безопасный шаблон и проверенные детали из журнала.

    Аргументы:
        service: Имя сервиса Compose, которому принадлежит контейнер.
        identifier: Полный шестнадцатеричный идентификатор контейнера Docker.

    Возвращает:
        Список до 20 событий с отметкой времени UTC, сервисом, уровнем,
        категорией, постоянным сообщением и проверенным полем detail.
    """
    events = []
    logs = _docker("logs", "--timestamps", "--tail", "20", identifier, logs=True)
    for line in logs.splitlines()[:20]:
        stamp, _, message = line.partition(b" ")
        if not re.fullmatch(rb"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{9}Z", stamp):
            continue
        at = datetime.strptime(stamp[:26].decode(), "%Y-%m-%dT%H:%M:%S.%f").replace(tzinfo=timezone.utc)
        parsed = parse_log(service, message)
        lowered = parsed.diagnostic_text.lower().encode("utf-8")
        status = parsed.status or 0
        level, category = "info", "activity"
        if status >= 500 or parsed.level == "error" or (
            parsed.level is None and _ERROR_EVENT.search(lowered)
        ):
            level, category = "error", "failure"
        elif status >= 400 or parsed.level == "warn" or (
            parsed.level is None and _WARNING_EVENT.search(lowered)
        ):
            level, category = "warning", "warning"
        if status in (401, 403):
            category = "auth"
        for pattern, code in _CATEGORY:
            if re.search(pattern, lowered):
                category = code
                break
        fragment = next((text for pattern, text in _MESSAGES if re.search(pattern, lowered)), None)
        events.append({
            "at": at.isoformat(), "service": service, "level": level, "category": category,
            "message": fragment, "detail": parsed.detail,
        })
    return events


_IP = IPv4Address | IPv6Address
_Address = tuple[_IP, int]
_Flow = tuple[_Address, _Address]


def _address(value: str) -> _Address:
    """Декодирует адрес ядра Linux по машинным словам, включая IPv4-mapped IPv6."""
    raw, port = value.split(":")
    packed = b"".join(int(raw[i:i + 8], 16).to_bytes(4, sys.byteorder) for i in range(0, len(raw), 8))
    address = ip_address(packed)
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address, int(port, 16)


def _start_time(root: Path) -> int:
    """Читает поле starttime процесса, учитывая пробелы и скобки в имени."""
    return int((root / "stat").read_bytes().rsplit(b")", 1)[1].split()[19])


def _sockets(pid: int, local: set[_IP]) -> tuple[set[_Flow], set[_Address], bool]:
    """Оставляет слушатели и установленные TCP-соединения на собственных адресах контейнера."""
    if not isinstance(pid, int) or pid <= 0:
        raise ValueError("Нет запущенного процесса")
    root = _PROC / str(pid)
    start = _start_time(root)
    flows: set[_Flow] = set()
    listeners: set[_Address] = set()
    complete = True
    for name in ("tcp", "tcp6"):
        try:
            with (root / "net" / name).open(encoding="ascii") as source:
                text = source.read(MAX_BYTES + 1)
        except FileNotFoundError:
            if name == "tcp6":
                complete = False
                continue
            raise
        if len(text) > MAX_BYTES or "local_address" not in text.partition("\n")[0]:
            raise ValueError("Неполная таблица TCP")
        for line in text.splitlines()[1:]:
            fields = line.split()
            if fields[3] not in {"01", "0A"}:
                continue
            own = _address(fields[1])
            if fields[3] == "0A":
                listeners.add(own)
            elif own[0] in local:
                flows.add((own, _address(fields[2])))
    if _start_time(root) != start:
        raise ValueError("Процесс сменился во время чтения TCP")
    return flows, listeners, complete


def _listening(endpoint: _Address, listeners: set[_Address]) -> bool:
    """Учитывает адресные и wildcard-слушатели, включая двухстековый IPv6."""
    ip, port = endpoint
    return endpoint in listeners or (IPv6Address(0), port) in listeners or (
        ip.version == 4 and (IPv4Address(0), port) in listeners
    )


def _tcp(rows: list[dict], names: dict[str, str] | None = None) -> tuple[str, list[dict], int | None]:
    """Сверяет обе стороны соединения и определяет направление только по слушателю."""
    if sys.platform != "linux":
        return "unavailable", [], None
    owners: dict[_IP, str] = {}
    peers: dict[str, str] = {}
    containers: dict[str, str] = {}
    networks: dict[_IP, str] = {}
    established: set[_Flow] = set()
    listening: dict[str, set[_Address]] = {}
    complete = True
    for row in rows:
        if row["state"] != "running":
            continue
        addresses = {ip_address(ip) for entry in row["networks"] if entry and entry[3] for ip in entry[1:3] if ip}
        if not addresses:
            complete &= row.get("isolated") is True
            continue
        identifier = row["id"]
        for address in addresses:
            if address in owners:
                return "unavailable", [], None
            owners[address] = identifier
        peers[identifier] = row["service"]
        containers[identifier] = row["container"].removeprefix("/")
        for entry in row["networks"]:
            if entry and entry[3]:
                for ip in entry[1:3]:
                    if ip:
                        networks[ip_address(ip)] = names.get(entry[0], "external") if names is not None else entry[0]
        try:
            flows, listeners, read_both = _sockets(row["pid"], addresses)
        except (IndexError, ValueError, OSError):
            complete = False
            continue
        complete &= read_both
        established.update(flows)
        listening[identifier] = listeners
    if not listening:
        return "unavailable", [], None

    counts: Counter[tuple[str, str, str, str, int]] = Counter()
    unattributed = 0
    for own, remote in established:
        source = owners[own[0]]
        target = owners.get(remote[0])
        if not target:
            unattributed += 1
            continue
        if source == target:
            continue
        if (remote, own) not in established:
            complete = False
            continue
        local_listener = _listening(own, listening[source])
        remote_listener = _listening(remote, listening[target])
        if local_listener == remote_listener:
            complete = False
        elif remote_listener:
            counts[source, target, networks[own[0]], networks[remote[0]], remote[1]] += 1
    links = [
        {
            "source": peers[source], "target": peers[target], "port": port, "connections": count,
            "source_container": containers[source], "target_container": containers[target],
            "source_network": source_net, "target_network": target_net,
            "expected": (peers[source], peers[target], port) in _EXPECTED_TCP,
        }
        for (source, target, source_net, target_net, port), count in sorted(counts.items())
    ]
    return ("ok" if complete and len(links) <= 1024 else "partial"), links[:1024], unattributed


def _identity(rows: list[dict]) -> dict:
    """Сравнивает ресурсы проекта по ID, процессу и привязкам до и после опроса."""
    return {
        row["id"]: (row["state"], row["pid"], row["started"], row["networks"])
        for row in rows
    }


def _direct_loader(row: dict) -> bool:
    """Проверяет наличие загрузчика у работающего моста, исключая аргументы и окружение."""
    if not row["bridge"] or row["state"] != "running":
        return False
    try:
        table = _docker("top", row["id"], "-eo", "pid,ppid,comm,exe")
    except (OSError, TimeoutError, ValueError, subprocess.TimeoutExpired):
        return False
    # Gramine запускает libpal.so через /proc/self/exe. Одного имени процесса недостаточно.
    processes = {}
    for line in table.splitlines()[1:]:
        fields = line.split(maxsplit=3)
        if len(fields) == 4 and fields[0].isdigit() and fields[1].isdigit():
            processes[fields[0]] = (fields[1], fields[2], fields[3])
    init = str(row["pid"]).encode("ascii")
    if init not in processes or processes[init][1] != b"docker-init":
        return False
    bridges = {pid for pid, (parent, name, _) in processes.items() if parent == init and name == b"python"}
    return any(
        parent in bridges and name == b"exe" and executable == b"/usr/lib/x86_64-linux-gnu/gramine/direct/libpal.so"
        for parent, name, executable in processes.values()
    )


_CHANNEL = re.compile(
    r"(?:postgres-db:5432|admin-server\.internal:443|rag-api\.internal:443|oauth2\.googleapis\.com:443|"
    r"(?:[a-z0-9-]{1,32}-)?aiplatform\.googleapis\.com:443|127\.0\.0\.1:1700[0-3])"
)


def _docker_time(value: str) -> datetime:
    """Сводит RFC3339Nano Docker к точности fromisoformat Python 3.10."""
    match = re.fullmatch(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)", value)
    if not match:
        raise ValueError("Неверная метка времени Docker")
    stamp, fraction, zone = match.groups()
    micros = (fraction or "")[:6].ljust(6, "0")
    return datetime.fromisoformat(f"{stamp}.{micros}{zone.replace('Z', '+00:00')}")


def _manifest(row: dict) -> dict:
    """Читает только последнюю проверку текущего запуска, не передаёт вывод Docker."""
    probes = row.get("probes", [])[:-1]
    if not probes:
        return {}
    stamp, output = probes[-1]
    try:
        when = _docker_time(stamp)
        if when < _docker_time(row["started"]) or not (
            timedelta() <= datetime.now(timezone.utc) - when <= timedelta(seconds=45)
        ):
            return {}
        report = json.loads(output)
    except (ValueError, TypeError, RecursionError):
        return {}
    if not isinstance(report, dict):
        return {}
    if report.get("verified") is False:
        return {"manifest_verified": False}
    digest, channels = report.get("sha256"), report.get("connections")
    if (
        report.get("verified") is not True or not isinstance(digest, str)
        or not re.fullmatch("[0-9a-f]{64}", digest)
        or not isinstance(channels, list) or not 1 <= len(channels) <= 12
        or any(not isinstance(item, str) or not _CHANNEL.fullmatch(item) for item in channels)
    ):
        return {}
    return {"manifest_verified": True, "manifest_sha256": digest, "allowed_connections": channels}


def _enclave(row: dict) -> dict:
    """Определяет настройки изоляции Docker, не делает выводов об аппаратной аттестации."""
    options = row["security"] or []
    direct = _direct_loader(row)
    return {
        **(_manifest(row) if direct else {}),
        "mode": "gramine-direct" if direct else "unknown",
        "read_only": row["read_only"],
        "privileged": row["privileged"],
        "cap_drop_all": "ALL" in (row["drops"] or []),
        "no_new_privileges": any(opt in {"no-new-privileges", "no-new-privileges:true"} for opt in options),
        "seccomp": any(opt.startswith(("seccomp={", "seccomp:{")) for opt in options),
    }


def _topology(project: str) -> dict:
    """Сопоставляет сети, сервисы и реально наблюдаемые соединения одного проекта."""
    networks = []
    names = {}
    for row in _inspect(project, "network", _NETWORK):
        if not _NAME.fullmatch(row["name"]):
            raise ValueError("Недопустимое имя сети")
        names[row["docker_name"]] = row["name"]
        networks.append({
            "name": row["name"], "internal": row["internal"],
            "subnets": [str(ip_network(cidr)) for cidr in row["subnets"] if cidr],
        })
    services, events = [], []
    rows = _inspect(project, "container", _CONTAINER)
    for row in rows:
        service = row["service"]
        if not _NAME.fullmatch(service):
            raise ValueError("Недопустимое имя службы")
        container = row["container"].removeprefix("/")
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", container) or not re.fullmatch("[a-f0-9]{64}", row["id"]):
            raise ValueError("Неверное имя или идентификатор контейнера")
        try:
            events.extend(_events(service, row["id"]))
            available = True
        except (ValueError, TimeoutError, subprocess.TimeoutExpired, OSError):
            available = False
        services.append({
            "container": container, "service": service, "state": row["state"], "health": row["health"],
            "exit_code": row["exit_code"] if row["state"] in {"exited", "dead"} else None,
            "restarts": row["restarts"], "logs_available": available,
            "networks": sorted({names.get(n[0], "external") for n in row["networks"] if n and n[3] and n[0] != "none"}),
        })
    runtimes = [row for row in rows if row["service"] == "agent-runtime" and row["state"] == "running"]
    enclave = _enclave(runtimes[0]) if len(runtimes) == 1 else None
    status, links, unattributed = _tcp(rows, names)
    if _identity(rows) != _identity(_inspect(project, "container", _CONTAINER)):
        raise ValueError("Контейнеры изменились во время сбора")
    return {
        "services": sorted(services, key=lambda row: row["service"]),
        "networks": sorted(networks, key=lambda row: row["name"]),
        "tcp_status": status, "links": links, "unattributed_tcp": unattributed,
        "events": sorted(events, key=lambda row: row["at"], reverse=True)[:300],
        "enclave": enclave,
    }


def _cpu() -> tuple[int, int] | None:
    """Считывает суммарные и простаивающие тики Linux без повторного учёта guest."""
    with contextlib.suppress(OSError, IndexError, ValueError):
        values = [int(v) for v in Path("/proc/stat").read_text().splitlines()[0].split()[1:9]]
        return sum(values), values[3] + values[4]
    return None


def _network() -> tuple[int, int] | None:
    """Суммирует байты интерфейсов с маршрутом IPv4 по умолчанию без двойного учёта мостов Docker."""
    with contextlib.suppress(OSError, IndexError, ValueError):
        routes = Path("/proc/net/route").read_text().splitlines()[1:]
        names = {line.split()[0] for line in routes if line.split()[1] == "00000000"}
        if names:
            rows = [line.split() for line in Path("/proc/net/dev").read_text().splitlines()[2:]]
            counters = {fields[0].rstrip(":"): (int(fields[1]), int(fields[9])) for fields in rows}
            if names <= counters.keys():
                return sum(counters[n][0] for n in names), sum(counters[n][1] for n in names)
    return None


def _host(started: float, first_cpu: tuple | None, first_net: tuple | None) -> dict:
    """Измеряет среднюю нагрузку за интервал сбора и заполнение тома проекта."""
    disk = shutil.disk_usage(ROOT)
    host = {
        "cpu_count": os.cpu_count(), "cpu_percent": None, "memory_used": None, "memory_total": None,
        "disk_used": disk.used, "disk_total": disk.total, "uptime_seconds": None,
        "rx_bytes": None, "tx_bytes": None, "rx_bps": None, "tx_bps": None,
    }
    with contextlib.suppress(OSError, IndexError, ValueError, KeyError):
        info = {line.split(":")[0]: int(line.split()[1]) * 1024
                for line in Path("/proc/meminfo").read_text().splitlines()}
        host["memory_used"] = info["MemTotal"] - info["MemAvailable"]
        host["memory_total"] = info["MemTotal"]
    with contextlib.suppress(OSError, IndexError, ValueError):
        host["uptime_seconds"] = int(float(Path("/proc/uptime").read_text().split()[0]))
    cpu = _cpu()
    net = _network()
    elapsed = time.monotonic() - started
    if first_cpu and cpu:
        total = cpu[0] - first_cpu[0]
        idle = cpu[1] - first_cpu[1]
        if total > 0 and 0 <= idle <= total:
            host["cpu_percent"] = round(100 * (total - idle) / total, 2)
    if net:
        host["rx_bytes"], host["tx_bytes"] = net
        if first_net and elapsed > 0 and all(n >= old for n, old in zip(net, first_net)):
            host["rx_bps"] = round((net[0] - first_net[0]) / elapsed, 2)
            host["tx_bps"] = round((net[1] - first_net[1]) / elapsed, 2)
    return host


def _history(path: Path, now: datetime, host: dict) -> list[dict]:
    """Переносит только численные показатели за последний час из предыдущего снимка."""
    keys = ("rx_bps", "tx_bps", "cpu_percent", "memory_used")
    points = []
    with contextlib.suppress(OSError, KeyError, TypeError, ValueError, RecursionError, OverflowError):
        with path.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
        if len(data) <= MAX_BYTES:
            old = json.loads(data)
            for item in old["history"][-119:] if old["version"] == 2 else []:
                at = datetime.fromisoformat(item["at"])
                values = {k: item[k] for k in keys}
                # Старые снимки v2 не связывали объём памяти с отдельной точкой графика.
                total = item.get("memory_total")
                used = values["memory_used"]
                if (type(total) is not int or total <= 0 or total != host["memory_total"]
                        or type(used) is not int or not 0 <= used <= total):
                    total = values["memory_used"] = None
                if points and at <= datetime.fromisoformat(points[-1]["at"]):
                    continue
                if values["cpu_percent"] is not None and values["cpu_percent"] > 100:
                    continue
                if now - timedelta(hours=1) < at < now and all(
                    v is None or (type(v) in (float, int) and 0 <= v < 2**63) for v in values.values()
                ):
                    points.append({"at": at.astimezone(timezone.utc).isoformat(), "memory_total": total, **values})
    return [*points, {"at": now.isoformat(), "memory_total": host["memory_total"], **{k: host[k] for k in keys}}]


def collect(project: str, path: Path = OUTPUT) -> None:
    """Атомарно заменяет снимок после успешного чтения Docker. Ошибка сохраняет прежнюю отметку времени."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,99}", project):
        raise ValueError("Неверное имя Compose-проекта")
    path.parent.mkdir(exist_ok=True, mode=0o750)
    if path.parent.is_symlink() or path.is_symlink():
        raise ValueError("Ссылки в каталоге мониторинга запрещены")
    if os.name == "posix":
        if path.parent.stat().st_uid != os.geteuid() or path.parent.stat().st_mode & 0o022:
            raise ValueError("Недоверенный каталог мониторинга")
        os.chown(path.parent, -1, 10001)
        path.parent.chmod(0o750)
    started, cpu, net = time.monotonic(), _cpu(), _network()
    snapshot = _topology(project)
    host = _host(started, cpu, net)
    now = datetime.now(timezone.utc)
    snapshot.update(version=2, captured_at=now.isoformat(), host=host, history=_history(path, now, host))
    payload = json.dumps(snapshot, allow_nan=False, separators=(",", ":")).encode()
    if len(payload) > MAX_BYTES:
        raise ValueError("Снимок слишком велик")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            stream.write(payload)
            stream.close()
            if os.name == "posix":
                os.chown(temporary, -1, 10001)
                temporary.chmod(0o640)
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


def main() -> int:
    """Запускает один сбор без вывода сведений Docker в журнал службы."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project", required=True, help="Точное имя проекта Compose")
    args = parser.parse_args()
    try:
        endpoint = _docker("context", "inspect", "--format", "{{.Endpoints.docker.Host}}").strip()
        if not endpoint.startswith((b"unix:///", b"npipe:////./pipe/")):
            raise ValueError("Требуется локальный Docker Engine")
        collect(args.project)
    except (OSError, ValueError, KeyError, TypeError, TimeoutError, subprocess.TimeoutExpired):
        print("Сбор не завершён. Проверь проект, доступ к Docker и каталог .monitoring.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
