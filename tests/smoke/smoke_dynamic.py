"""Проверяет смену каталога на одном запущенном процессе API в изолированном Docker."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
from typing import Any
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import jwt

if __package__:
    from .smoke_storage import Cluster, certificates
else:
    from smoke_storage import Cluster, certificates

_ROOT = Path(__file__).resolve().parents[2]
_GRAMINE_OPTIONS = (
    "--init",
    "--security-opt",
    "seccomp=./src/agent_runtime/enclave/seccomp.json",
    "--memory",
    "2048m",
    "--cpus",
    "2",
    "--pids-limit",
    "100",
)
# Клиент обращается через UDS. JWT и тело передаются по stdin, а не в командной строке.
_REQUEST = """
import httpx, json, sys
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

calls = json.load(sys.stdin)
barrier = Barrier(len(calls), timeout=10)

def send(call):
    method, path, token, body, expected = call
    with httpx.Client(transport=httpx.HTTPTransport(uds='/app/run/runtime.sock'), base_url='http://runtime', timeout=20) as client:
        barrier.wait()
        response = client.request(method, path, content=body.encode(), headers={
            'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
        if response.status_code != expected:
            raise RuntimeError(f"Unexpected HTTP {response.status_code}, expected {expected}")
        return response.json()

with ThreadPoolExecutor(max_workers=len(calls)) as pool:
    print(json.dumps(list(pool.map(send, calls))))
"""


def docker(*args: str, data: bytes | None = None, environment: dict[str, str] | None = None) -> str:
    """Вызывает Docker из корня проекта, не передавая управление командной оболочке."""
    result = subprocess.run(
        ["docker", *args],
        cwd=_ROOT,
        input=data,
        env={**os.environ, **(environment or {})},
        stdout=subprocess.PIPE,
        check=True,
        timeout=90,
    )
    return result.stdout.decode("utf-8").strip()


def public_key(key: Ed25519PrivateKey) -> str:
    """Возвращает открытый ключ тестового издателя в формате настроек сервиса."""
    return base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii")


class RuntimeClient:
    """Подписывает одноразовые запросы к штатному API, включая каждое чтение статуса."""

    def __init__(self, container: str, signer: Ed25519PrivateKey) -> None:
        self.container = container
        self.signer = signer

    def sign(
        self, owner: str, path: str, scope: str, payload: dict[str, Any] | None = None, *, expected: int = 200
    ) -> tuple[str, str, str, str, int]:
        """Связывает подпись с методом, путём и точным телом HTTP-запроса."""
        method = "GET" if scope == "tasks:read" else "POST"
        body = json.dumps(payload) if payload is not None else ""
        now = int(time.time())
        claims = {
            "sub": owner,
            "iss": "user-server",
            "aud": "agent-runtime",
            "iat": now,
            "exp": now + 45,
            "jti": str(uuid4()),
            "request_id": str(uuid4()),
            "scope": scope,
            "method": method,
            "path": path,
            "body_sha256": hashlib.sha256(body.encode()).hexdigest(),
        }
        token = jwt.encode(claims, self.signer, algorithm="EdDSA")
        return method, path, token, body, expected

    def batch(self, calls: list[tuple[str, str, str, str, int]]) -> list[dict[str, Any]]:
        """Одновременно открывает независимые соединения из клиентского контейнера."""
        return json.loads(
            docker(
                "exec",
                "-i",
                self.container,
                "python",
                "-c",
                _REQUEST,
                data=json.dumps(calls).encode(),
            )
        )

    def request(self, path: str, scope: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Отправляет одиночный запрос владельца тестовых инструментов."""
        expected = {"dialogs:create": 201, "messages:send": 202, "tasks:read": 200, "operations:decide": 202}[scope]
        return self.batch([self.sign("client-1", path, scope, payload, expected=expected)])[0]

    def task(self, thread: str, message: str) -> dict[str, Any]:
        """Ожидает завершения задания с ограничением времени и возвращает ответ графа."""
        receipt = self.request(f"/v1/dialogs/{thread}/messages", "messages:send", {"message": message})
        return self.wait_for_result(receipt)

    def wait_for_result(self, receipt: dict[str, Any]) -> dict[str, Any]:
        """Ожидает результат сообщения или решения по его квитанции."""
        until = time.monotonic() + 150
        while time.monotonic() < until:
            task = self.request("/v1/tasks/" + receipt["task_id"], "tasks:read")
            if task["status"] not in {"queued", "running"}:
                assert task["result"] is not None, task["error"]
                return task["result"]
            time.sleep(0.25)
        raise TimeoutError("Задание не завершено за 150 секунд.")


_CORE_STATUS = """
from pathlib import Path
listeners = {17000, 17001, 17002, 17003}
for entry in Path('/proc/net/tcp').read_text().splitlines()[1:]:
    fields = entry.split()
    address, port = fields[1].split(':')
    if fields[3] == '0A' and int(port, 16) in listeners:
        assert address == '0100007F' and fields[7] == '10001'
        listeners.remove(int(port, 16))
assert not listeners
pal = sorted(int(p.name) for p in Path('/proc').glob('[0-9]*')
             if (p / 'exe').exists() and (p / 'exe').readlink().name == 'libpal.so')
assert pal
print(*pal)
"""


def identity(container: str) -> str:
    """Проверяет loopback и фиксирует идентификаторы контейнера и загрузчика Gramine."""
    limits = docker(
        "inspect",
        "--format",
        "{{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.State.Running}} {{.State.OOMKilled}} {{.RestartCount}}",
        container,
    )
    assert limits == "2000000000 2147483648 true false 0", limits
    metadata = docker("inspect", "--format", "{{.Id}} {{.Image}} {{.State.Pid}} {{.State.StartedAt}}", container)
    return metadata + " PAL=" + docker("exec", container, "python", "-I", "-B", "-c", _CORE_STATUS)


# Только дочерний тестовый образ включает имитацию ответа Vertex в свой список SHA-256.
_MODEL = """
import json
from types import SimpleNamespace

def offline(self, client, instruction, message, **kwargs):
    try:
        tools = json.loads(message)["tools"]
    except (ValueError, KeyError, TypeError):
        tools = []
    reply = {"route": "answer", "text": message if message.startswith("probe-") else "Empty"}
    fields = (kwargs.get("response_schema") or {}).get("properties", {})
    if "reading" in fields:
        reply = {"reading": "rag_read", "refinement": ""}
    elif "supported" in fields:
        sources = json.loads(message)["sources"]
        assert all(row["quote"] == "Quote" for row in sources)
        selected = [1, len(sources)] if len(sources) > 1 else [1]
        reply = {"supported": True, "selected": selected, "conflict": [], "answer": "Quote"}
    elif any(topic in message for topic in ("Новости дня", "Найди инструкцию", "Проверь актуальность")):
        assert not tools
        reply = {"route": "rag", "text": "Search"}
    elif tools:
        selected, = tools
        reply = {"route": "external", "tool_id": selected["tool_id"],
                 "arguments": {"message": selected["description"]}}
    message = SimpleNamespace(role="assistant", content=json.dumps(reply), tool_calls=[])
    return SimpleNamespace(choices=[SimpleNamespace(message=message, finish_reason="stop")])

VertexModel._complete = offline
"""

_DRIVER = """
import json, os, socketserver
from http.server import BaseHTTPRequestHandler

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        frame = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        kind = os.environ["CHANNEL"]
        if kind == "mcp":
            assert self.path == "/mcp" and frame["method"] == "tools/call" and frame["jsonrpc"] == "2.0"
            params = frame["params"]
            call = dict(params["_meta"]["request"], arguments=params["arguments"])
            assert params["name"] == call["tool_id"] and params["_meta"]["method"] == "execute"
        elif kind == "browser":
            assert self.path == "/v1/scenario" and frame["origin"] == "https://example.test"
            call = frame["request"]
            assert frame["scenario"] == call["tool_id"] and frame["method"] == "execute"
        else:
            assert self.path in ("/v1/execute", "/v1/get_status")
            call = frame
        assert call["client_id"] == "client-1" and call["provider_id"] == "demo"
        operation = call["operation_id"]
        if call["tool_id"].startswith("fixture."):
            label = call["tool_id"].split(".")[1]
        elif self.path == "/v1/get_status":
            assert not call["arguments"] and operation == self.server.lost
            label = "get_status"
        else:
            label = call["arguments"]["message"]
        with open("/tmp/events", "a") as events:
            print(call["tool_id"], label, operation, file=events)
        if label == "Lost":
            self.server.lost = operation
            self.close_connection = True
            return
        out = {"operation_id": call["operation_id"], "status": "succeeded",
               "data": {"message": label}}
        if call["tool_id"].startswith("fixture."):
            family = label.split("_")[0]
            hit = {"title": "Title", "snippet": "Quote", "source_url": "https://example.org/" + family,
                   "document_id": family, "version": "v1"}
            out["data"] = {"status": "ok", "hits": [hit]}
        if kind == "mcp":
            out = {"jsonrpc": "2.0", "id": frame["id"], "result": {"structuredContent": out}}
        data = json.dumps(out).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass

os.umask(0o177)
with socketserver.UnixStreamServer("/app/drivers/demo.sock", Handler) as server:
    server.serve_forever()
"""


def publish(
    directory: Path, key: Ed25519PrivateKey, tool: str, revision: int, description: str | None, *, enabled: bool = True, write: bool = False
) -> None:
    """Атомарно меняет только каталог коннектора. Закрытый ключ не попадает в контейнеры."""
    schema = {
        "type": "object",
        "properties": {"message": {"type": "string"}},
        "required": ["message"],
        "additionalProperties": False,
    }
    tools = (
        []
        if description is None
        else [
            {
                "tool_id": tool,
                "domain": "analytics" if directory.name == "mcp" else "bank",
                "connection_id": "demo-account",
                "provider_id": "demo",
                "version": revision,
                "description": description,
                "effect": "write" if write else "read",
                "supports_status": write,
                "owners": ["client-1"],
                "enabled": enabled,
                "input_schema": schema,
                "output_schema": schema,
            }
        ]
    )
    publish_tools(directory, key, revision, tools)


def publish_tools(directory: Path, key: Ed25519PrivateKey, revision: int, tools: list[dict]) -> None:
    """Подписывает целую редакцию каталога и заменяет её одним переименованием."""
    catalog = {
        "kind": directory.name,
        "protocol": 1,
        "revision": revision,
        "expires_at": int(time.time()) + 600,
        "tools": tools,
    }
    payload = json.dumps(catalog, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
    envelope = {"catalog": catalog, "signature": base64.b64encode(key.sign(payload)).decode("ascii")}
    tmp = directory / "next.json"
    tmp.write_text(json.dumps(envelope), encoding="utf-8")
    tmp.replace(directory / "catalog.json")


def verify_knowledge(api: RuntimeClient, driver: str, catalog: Path, key: Ed25519PrivateKey) -> None:
    """Сверяет вызовы подграфа в Gramine с журналом изолированного UDS-драйвера."""
    tools = json.loads(subprocess.check_output(
        [sys.executable, "-m", "scripts.security.build_knowledge_catalog", "client-1"], cwd=_ROOT,
    ))
    for tool in tools:
        tool.update(provider_id="demo", tool_id="fixture." + tool["knowledge_action"])
    publish_tools(catalog, key, 7, tools)

    def events() -> list[str]:
        rows = docker("exec", driver, "python", "-c", "print(open('/tmp/events').read())")
        return [row.split()[1] for row in rows.splitlines() if row.startswith("fixture.")]

    rag = ["rag_search", "rag_read"]
    web = ["web_search", "web_extract"]
    for message, mode, expected in (
        ("Новости дня", "WEB_ONLY", web),
        ("Найди инструкцию", "RAG_ONLY", rag),
        ("Проверь актуальность", "RAG_AND_WEB", rag + web),
    ):
        thread = api.request("/v1/dialogs", "dialogs:create")["thread_id"]
        before = events()
        result = api.task(thread, message)
        assert events() == before + expected
        evidence = result["knowledge_data"]
        assert evidence["summary"] == "Quote" and evidence["citations"]
        assert evidence["mode"] == mode and evidence["sufficient"], evidence
        assert {fact["origin"] for fact in evidence["facts"]} == {item.split("_")[0] for item in expected}
        assert all(fact["quote"] == "Quote" for fact in evidence["facts"])
        print("PASS", mode, expected, flush=True)
    publish_tools(catalog, key, 8, [])


def wait_socket(container: str, path: str) -> None:
    """Ждёт UDS нового процесса и прекращает проверку при его аварийной остановке."""
    code = "import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(1); s.connect(sys.argv[1])"
    probe = ["/app/src/agent_runtime/api/healthcheck.py"] if path == "/app/run/runtime.sock" else ["-c", code, path]
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        if docker("inspect", "--format", "{{.State.Running}}", container) != "true":
            raise RuntimeError(f"Процесс {container[:12]} остановился")
        if (
            subprocess.run(
                ["docker", "exec", container, "python", *probe], stderr=subprocess.DEVNULL, timeout=6
            ).returncode
            == 0
        ):
            return
        time.sleep(0.3)
    raise TimeoutError(path)


def verify_tamper_rejection(base: Path, options: tuple[str, ...]) -> None:
    """Проверяет отказ загрузчика при подмене модуля API без изменения манифеста."""
    changed = base / "changed.py"
    changed.write_text("print('unexpected_execution')\n", encoding="utf-8")
    result = subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            *options,
            *_GRAMINE_OPTIONS,
            "--mount",
            f"type=bind,src={changed},dst=/app/src/agent_runtime/api/server.py,readonly",
            "--entrypoint",
            "/usr/bin/gramine-direct",
            "faa-runtime-smoke:local",
            "runtime",
        ],
        cwd=_ROOT,
        capture_output=True,
        timeout=90,
    )
    output = result.stdout + result.stderr
    assert result.returncode == 1 and b"unexpected_execution" not in output
    assert b"No module named src.agent_runtime.api.server" in output
    print("PASS rejected modified service", flush=True)


def verify_owners(api: RuntimeClient, core: str, initial: str) -> None:
    """Проверяет три волны независимых владельцев и отказ при обращении к чужим данным."""
    owners = [f"client-{i}" for i in range(1, 6)]
    dialogs = api.batch([api.sign(owner, "/v1/dialogs", "dialogs:create", expected=201) for owner in owners])
    threads = [item["thread_id"] for item in dialogs]
    assert len(set(threads)) == len(owners)
    pairs = list(zip(owners, threads, strict=True))
    forbidden = api.batch(
        [
            api.sign(
                owners[i - 1], f"/v1/dialogs/{thread}/messages", "messages:send", {"message": "foreign"}, expected=404
            )
            for i, thread in enumerate(threads)
        ]
    )
    assert forbidden == [{"detail": "not_found"}] * len(owners)
    seen = set()
    for wave in ("first", "second", "third"):
        markers = [f"probe-{wave}-{name}" for name in ("amber", "blue", "green", "red", "violet")]
        started = time.monotonic()
        receipts = api.batch(
            [
                api.sign(
                    owner, f"/v1/dialogs/{thread}/messages", "messages:send", {"message": markers[i]}, expected=202
                )
                for i, (owner, thread) in enumerate(pairs)
            ]
        )
        accepted = time.monotonic()
        pending = {}
        for index, item in enumerate(receipts):
            assert item["thread_id"] == threads[index] and item["task_id"] not in seen
            seen.add(item["task_id"])
            pending[index] = item["task_id"]
        while pending:
            assert time.monotonic() - started < 150, "Очередь не завершила пять заданий вовремя."
            states = api.batch(
                [api.sign(owners[i], f"/v1/tasks/{task_id}", "tasks:read") for i, task_id in pending.items()]
            )
            for i, state in zip(list(pending), states, strict=True):
                assert state["thread_id"] == threads[i] and state["task_id"] == pending[i]
                if state["status"] in ("queued", "running"):
                    continue
                assert state["status"] == "succeeded", state["error"]
                result = state["result"]
                assert result["thread_id"] == threads[i] and result["status"] == "answer"
                assert result["model_text"] == markers[i]
                del pending[i]
            if pending:
                time.sleep(0.25)
        elapsed = time.monotonic() - started
        denied = api.batch(
            [
                api.sign(owners[i - 1], "/v1/tasks/" + item["task_id"], "tasks:read", expected=404)
                for i, item in enumerate(receipts)
            ]
        )
        assert denied == [{"detail": "not_found"}] * len(owners)
        assert identity(core) == initial
        print(f"PASS 5 owners {wave} accepted={accepted - started:.3f}s completed={elapsed:.3f}s", flush=True)


def verify_write(api: RuntimeClient, driver: str, tool: str, initial: str) -> None:
    """Теряет ответ драйвера после записи и исключает повторное исполнение при сверке."""
    expected = initial.splitlines()
    for approved in (False, True):
        thread = api.request("/v1/dialogs", "dialogs:create")["thread_id"]
        draft = api.task(thread, "Выполни тестовую операцию")
        assert draft["status"] == "awaiting_confirmation", draft
        refs = {k: draft["confirmation"][k] for k in ("operation_id", "draft_hash")}
        op = refs["operation_id"]

        def check_events() -> None:
            """Сверяет все обращения к драйверу, включая запросы статуса."""
            events = docker("exec", driver, "python", "-c", "print(open('/tmp/events').read())")
            assert events.splitlines() == expected, events

        check_events()
        states = ("uncertain", "succeeded", "succeeded") if approved else ("rejected",)
        for state in states:
            receipt = api.request(f"/v1/dialogs/{thread}/decisions", "operations:decide", {**refs, "approved": approved})
            result = api.wait_for_result(receipt)
            assert result["status"] == ("operation_completed" if state == "succeeded" else "operation_" + state), result
            assert result["external_data"]["operation_id"] == op and result["external_data"]["status"] == state
            if state == "uncertain":
                expected.append(f"{tool} Lost {op}")
            elif state == "succeeded" and expected[-1] == f"{tool} Lost {op}":
                expected.append(f"{tool} get_status {op}")
            check_events()
    print("PASS rejection, lost response, reconciliation and replay", flush=True)


def main() -> None:
    """Проверяет один и тот же образ и процесс на протяжении полного цикла инструмента."""
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        model = base / "vertex.py"
        module = "src/agent_runtime/llm/vertex.py"
        model.write_text((_ROOT / module).read_text(encoding="utf-8") + "\n" + _MODEL, encoding="utf-8")
        approval, issuer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        verify = "AGENT_RUNTIME_CONNECTOR_KEY=" + public_key(approval)
        (base / "Dockerfile").write_text(
            "FROM faa-runtime-smoke:local\n"
            "USER root\n"
            f"COPY vertex.py /app/{module}\n"
            "RUN python -I -B /app/src/agent_runtime/enclave/build_manifest.py\n"
            "USER 10001:10001\n",
            encoding="utf-8",
        )
        tag = "faa-offline-" + uuid4().hex + ":local"
        docker("build", "-q", "--network", "none", "-t", tag, str(base))
        stack.callback(docker, "image", "rm", tag)
        runtime = docker("image", "inspect", "--format", "{{.Id}}", tag)
        connector = docker("image", "inspect", "--format", "{{.Id}}", "faa-connector-smoke:local")

        def new_volume() -> str:
            """Регистрирует освобождение временного тома сразу после его создания."""
            volume = docker("volume", "create")
            stack.callback(docker, "volume", "rm", volume)
            return volume

        channels = {kind: (new_volume(), new_volume()) for kind in ("api", "browser", "mcp")}
        network = docker("network", "create", "--internal", "--subnet", "10.90.50.0/24", "pg-" + uuid4().hex)
        stack.callback(docker, "network", "rm", network)
        certs = base / "certs"
        certs.mkdir()
        certificates(certs)
        cluster = Cluster(stack, certs, network=network)
        cluster.start()
        common = (
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=64m",
        )
        verify_tamper_rejection(base, common)

        def start(*args: str, core_network: bool = False) -> str:
            """Привязывает очистку к уникальному ID только что созданного контейнера."""
            env = {"AGENT_RUNTIME_DB_PASSWORD": cluster.passwords["runtime_app"]} if core_network else {}
            container = docker(
                "run", "-d", "--network", network if core_network else "none", *common, *args, environment=env
            )
            stack.callback(docker, "rm", "-f", container)
            return container

        env = [
            verify,
            "AGENT_RUNTIME_CONNECTOR_DIR=/app/connectors",
            "AGENT_RUNTIME_CONNECTOR_WRITES=true",
            "PYTHONPATH=/app",
            "AGENT_RUNTIME_ISSUER_KEY=" + public_key(issuer),
            "VERTEX_PROJECT=test-local",
            "MAIN_MODEL_NAME=vertex_ai/gemini-test",
            "AGENT_RUNTIME_SOCKET=/app/run/runtime.sock",
            "AGENT_RUNTIME_DB_HOST=postgres-db",
            "AGENT_RUNTIME_DB_NAME=runtime_db",
            "AGENT_RUNTIME_DB_PORT=5432",
            "AGENT_RUNTIME_DB_USER=runtime_app",
            "AGENT_RUNTIME_DB_PASSWORD",
            "AGENT_RUNTIME_DB_CA=/app/certs/ca.crt",
            "AGENT_RUNTIME_JOBS_KEY_FILE=/app/jobs-key/jobs.key",
            "AGENT_RUNTIME_PRIVACY_KEY_FILE=/app/jobs-key/privacy.key",
        ]
        api_socket = new_volume()
        core = start(
            *_GRAMINE_OPTIONS,
            *(arg for entry in env for arg in ("-e", entry)),
            "--tmpfs",
            "/app/jobs-key:uid=10001,gid=10001,mode=0700",
            "-v",
            f"{api_socket}:/app/run",
            *(arg for kind, (volume, _) in channels.items() for arg in ("-v", f"{volume}:/app/connectors/{kind}:ro")),
            "--mount",
            f"type=bind,src={certs / 'ca.crt'},dst=/app/certs/ca.crt,readonly",
            runtime,
            core_network=True,
        )

        def diagnostics() -> None:
            """Записывает причину отказа и расход памяти изолированной проверки."""
            state = docker("inspect", "--format", "{{.State.Running}} {{.State.ExitCode}} {{.State.OOMKilled}}", core)
            print("Runtime state (running/exit/oom):", state, flush=True)

        stack.callback(diagnostics)
        wait_socket(core, "/app/run/runtime.sock")
        initial = identity(core)
        # Выносит клиентов из cgroup измеряемого ядра. Доступен только том UDS.
        caller = start(
            "-v", f"{api_socket}:/app/run:ro", "--entrypoint", "python", runtime, "-c", "import signal; signal.pause()"
        )
        api = RuntimeClient(caller, issuer)
        verify_owners(api, core, initial)
        thread = api.request("/v1/dialogs", "dialogs:create")["thread_id"]

        def check(expected: str | None, message: str = "Проверь доступный инструмент") -> None:
            """Сверяет результат задания, содержимое ответа и непрерывность процесса."""
            result = api.task(thread, message)
            if expected is None:
                assert result["status"] == "answer" and result["model_text"] == "Empty", result
            else:
                assert result["status"] == "external_result", result
                data = result["external_data"]
                assert data["tool_id"] == tool and data["data"] == {"message": expected}, data
            assert identity(core) == initial
            print("PASS", expected or "empty", flush=True)

        parallel = api.request("/v1/dialogs", "dialogs:create")["thread_id"]
        with ThreadPoolExecutor(max_workers=2) as pool:
            tasks = [pool.submit(api.task, item, "Проверь доступный инструмент") for item in (thread, parallel)]
            for task in tasks:
                result = task.result()
                assert result["status"] == "answer" and result["model_text"] == "Empty", result
        assert identity(core) == initial
        print("PASS parallel dialogs", flush=True)
        for kind, (sockets, drivers) in channels.items():
            catalog = base / kind
            catalog.mkdir()
            print("Connecting", kind, flush=True)
            tool = "demo.x" + uuid4().hex
            publish(catalog, approval, tool, 1, "Alpha")
            driver = start(
                "-e",
                f"CHANNEL={kind}",
                "-v",
                f"{drivers}:/app/drivers",
                "--entrypoint",
                "python",
                connector,
                "-c",
                _DRIVER,
            )
            wait_socket(driver, "/app/drivers/demo.sock")
            bridge = start(
                "-v",
                f"{sockets}:/app/run",
                "-v",
                f"{drivers}:/app/drivers:ro",
                "-e",
                verify,
                "-e",
                f"CONNECTOR_KIND={kind}",
                "-e",
                'CONNECTOR_BROWSER_ORIGINS={"demo":"https://example.test"}',
                "--mount",
                f"type=bind,src={catalog},dst=/app/catalog,readonly",
                connector,
            )
            wait_socket(bridge, "/app/run/connector.sock")
            if kind == "mcp":
                check("Alpha", "Покажи сводку по банку и инвестициям")
            else:
                check("Alpha")
            first = (catalog / "catalog.json").read_bytes()
            publish(catalog, approval, tool, 2, "Beta")
            check("Beta")
            publish(catalog, approval, tool, 3, "Beta", enabled=False)
            check(None)
            publish(catalog, approval, tool, 4, None)
            check(None)
            (catalog / "catalog.json").write_bytes(first)
            check(None)
            events = docker("exec", driver, "python", "-c", "print(open('/tmp/events').read())")
            assert [row.rsplit(" ", 1)[0] for row in events.splitlines()] == [f"{tool} Alpha", f"{tool} Beta"]
            if kind == "api":
                publish(catalog, approval, tool, 5, "Lost", write=True)
                verify_write(api, driver, tool, events)
                publish(catalog, approval, tool, 6, None)
                check(None)
                verify_knowledge(api, driver, catalog, approval)
                check(None)
            print("PASS", tool, initial)
        print("PASS no restart", identity(core), flush=True)
        peak = "from pathlib import Path; p=Path('/sys/fs/cgroup/memory.peak'); print(p.read_text() if p.is_file() else '-')"
        print("Memory peak:", docker("exec", core, "python", "-I", "-c", peak), flush=True)
        docker("stop", "--time", "30", core)
        exit_code = docker("inspect", "--format", "{{.State.ExitCode}}", core)
        assert exit_code in {"0", "143"}, exit_code
        logs = subprocess.run(["docker", "logs", core], capture_output=True, timeout=10, check=True)
        assert b"Application shutdown complete." in logs.stdout + logs.stderr
        print("PASS graceful shutdown", exit_code, flush=True)


if __name__ == "__main__":
    main()
