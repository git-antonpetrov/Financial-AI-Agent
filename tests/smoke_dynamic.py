"""Проверяет смену каталога на одном запущенном процессе API в изолированном Docker."""

from __future__ import annotations

import base64
from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import subprocess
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

_ROOT = Path(__file__).resolve().parents[1]
# Клиент обращается через UDS. JWT и тело передаются по stdin, а не в командной строке.
_REQUEST = """
import httpx, json, sys
method, path, token, body = json.load(sys.stdin)
with httpx.Client(transport=httpx.HTTPTransport(uds='/app/run/runtime.sock'), base_url='http://runtime') as client:
    response = client.request(method, path, content=body.encode(), headers={
        'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
    response.raise_for_status()
    print(response.text)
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

    def request(self, path: str, scope: str, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Связывает подпись с методом, путём и точным телом HTTP-запроса."""
        method = "GET" if scope == "tasks:read" else "POST"
        body = json.dumps(payload) if payload is not None else ""
        now = int(time.time())
        claims = {
            "sub": "client-1",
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
        return json.loads(
            docker(
                "exec",
                "-i",
                self.container,
                "python",
                "-c",
                _REQUEST,
                data=json.dumps([method, path, token, body]).encode(),
            )
        )

    def task(self, thread: str, message: str) -> dict[str, Any]:
        """Ожидает завершения задания с ограничением времени и возвращает ответ графа."""
        receipt = self.request(f"/v1/dialogs/{thread}/messages", "messages:send", {"message": message})
        until = time.monotonic() + 60
        while time.monotonic() < until:
            task = self.request("/v1/tasks/" + receipt["task_id"], "tasks:read")
            if task["status"] not in {"queued", "running"}:
                assert task["result"] is not None, task["error"]
                return task["result"]
            time.sleep(0.25)
        raise TimeoutError("Задание не завершено за 60 секунд.")


def identity(container: str) -> str:
    """Фиксирует идентификатор, образ, PID и время старта для обнаружения перезапуска."""
    return docker("inspect", "--format", "{{.Id}} {{.Image}} {{.State.Pid}} {{.State.StartedAt}}", container)


# Только тестовый образ получает этот файл через read-only bind при запуске.
_MODEL = """
import json
from types import SimpleNamespace
from src.agent_runtime.shared.vertex import VertexModel

def offline(self, client, instruction, message, **kwargs):
    try:
        tools = json.loads(message)["tools"]
    except (ValueError, KeyError, TypeError):
        tools = []
    reply = {"route": "answer", "text": "Empty"}
    if tools:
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
            assert self.path == "/v1/execute"
            call = frame
        assert call["client_id"] == "client-1" and call["provider_id"] == "demo"
        with open("/tmp/events", "a") as events:
            print(call["tool_id"], call["arguments"]["message"], file=events)
        out = {"operation_id": call["operation_id"], "status": "succeeded",
               "data": {"message": call["arguments"]["message"]}}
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
    directory: Path, key: Ed25519PrivateKey, tool: str, revision: int, description: str | None, *, enabled: bool = True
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
                "effect": "read",
                "owners": ["client-1"],
                "enabled": enabled,
                "input_schema": schema,
                "output_schema": schema,
            }
        ]
    )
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


def wait_socket(container: str, path: str) -> None:
    """Ждёт UDS нового процесса и прекращает проверку при его аварийной остановке."""
    code = "import socket,sys; s=socket.socket(socket.AF_UNIX); s.settimeout(1); s.connect(sys.argv[1])"
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if docker("inspect", "--format", "{{.State.Running}}", container) != "true":
            raise RuntimeError(f"Процесс {container[:12]} остановился")
        if (
            subprocess.run(
                ["docker", "exec", container, "python", "-c", code, path], stderr=subprocess.DEVNULL, timeout=5
            ).returncode
            == 0
        ):
            return
        time.sleep(0.3)
    raise TimeoutError(path)


def main() -> None:
    """Проверяет один и тот же образ и процесс на протяжении полного цикла инструмента."""
    with ExitStack() as stack:
        base = Path(stack.enter_context(tempfile.TemporaryDirectory()))
        model = base / "sitecustomize.py"
        model.write_text(_MODEL, encoding="utf-8")
        approval, issuer = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        verify = "AGENT_RUNTIME_CONNECTOR_KEY=" + public_key(approval)
        runtime = docker("image", "inspect", "--format", "{{.Id}}", "faa-runtime-smoke:local")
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
            "/tmp:rw,noexec,nosuid",
        )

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
        core = start(
            *(arg for entry in env for arg in ("-e", entry)),
            *(
                arg
                for folder in ("run", "jobs-key")
                for arg in ("--tmpfs", f"/app/{folder}:uid=10001,gid=10001,mode=0700")
            ),
            *(arg for kind, (volume, _) in channels.items() for arg in ("-v", f"{volume}:/app/connectors/{kind}:ro")),
            "--mount",
            f"type=bind,src={model},dst=/app/sitecustomize.py,readonly",
            "--mount",
            f"type=bind,src={certs / 'ca.crt'},dst=/app/certs/ca.crt,readonly",
            runtime,
            core_network=True,
        )
        wait_socket(core, "/app/run/runtime.sock")
        initial = identity(core)
        api = RuntimeClient(core, issuer)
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

        check(None)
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
            assert events.splitlines() == [f"{tool} Alpha", f"{tool} Beta"]
            print("PASS", tool, initial)


if __name__ == "__main__":
    main()
