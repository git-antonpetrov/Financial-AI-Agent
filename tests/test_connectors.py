"""Проверяет горячую замену каталога и изоляцию трёх коннекторов."""

import base64
import hashlib
from http.server import BaseHTTPRequestHandler
import json
import os
from pathlib import Path
import socketserver
from threading import Thread
import time
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient
import pytest
import yaml

from src.common.connector_wire import KINDS, WireRequest, WireResult, canonical_json
from src.connectors import service, simulation
from src.connectors.drivers import browser_origins, driver_envelope, parse_response


@pytest.fixture
def signer() -> Ed25519PrivateKey:
    """Выпускает временный ключ издателя для одного сценария."""
    return Ed25519PrivateKey.generate()


def _public(signer: Ed25519PrivateKey) -> str:
    """Кодирует открытый ключ тестового издателя."""
    return base64.b64encode(signer.public_key().public_bytes_raw()).decode()


def _publish(
    path: Path, signer: Ed25519PrivateKey, kind: str, *, revision: int = 1, enabled: bool = True,
    effect: str = "read", tool_id: str = "custom.lookup", domain: str = "bank", provider_id: str = "demo",
) -> dict:
    """Публикует проверяемый снимок и формирует контекст разрешённого вызова."""
    empty = {"type": "object", "properties": {}, "additionalProperties": False}
    tool = {
        "tool_id": tool_id, "domain": domain, "version": revision, "effect": effect, "description": "Сводка",
        "enabled": enabled, "provider_id": provider_id, "connection_id": "owner-account", "owners": ["owner"],
        "input_schema": empty, "output_schema": {**empty, "properties": {"count": {"type": "integer"}},
                                                "required": ["count"]},
        "supports_status": True, "supports_cancel": effect == "write",
    }
    catalog = {"kind": kind, "protocol": 1, "revision": revision, "expires_at": int(time.time()) + 600, "tools": [tool]}
    raw = canonical_json(catalog)
    path.write_bytes(canonical_json({"catalog": catalog, "signature": base64.b64encode(signer.sign(raw)).decode()}))
    return {
        "tool_id": tool_id, "operation_id": "ticket", "client_id": "owner", "provider_id": provider_id,
        "connection_id": "owner-account", "arguments": {}, "confirmed": effect == "write",
        "digest": hashlib.sha256(raw).hexdigest(),
    }


@pytest.mark.parametrize("kind", KINDS)
def test_reloads_and_rechecks_snapshot(
    kind: str, signer: Ed25519PrivateKey, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Не отправляет запрос после смены контракта, отзыва и подмены идентификаторов."""
    path = tmp_path / "catalog.json"
    calls = []

    async def dispatch(directory, channel, method, call, origins):
        """Фиксирует число реально переданных запросов."""
        calls.append((channel, method, call.operation_id))
        return WireResult(operation_id=call.operation_id, status="succeeded", data={"count": 1})

    monkeypatch.setattr(service, "call_driver", dispatch)
    with TestClient(service.create_app(kind, _public(signer), path, tmp_path)) as client:
        assert client.get("/health").json() == {"kind": kind, "status": "ok"}
        assert client.get("/v1/list_tools").status_code == 404
        data = _publish(path, signer, kind)
        assert client.get("/v1/list_tools").content == path.read_bytes()
        assert client.get("/v1/describe_tool/custom.lookup").json()["digest"] == data["digest"]
        assert client.post("/v1/execute", json=data).json()["data"] == {"count": 1}
        for change in (
            {"provider_id": "other"}, {"connection_id": "other"}, {"client_id": "other"},
            {"confirmed": True}, {"arguments": {"method": "delete"}}, {"tool_id": "unknown"},
        ):
            assert client.post("/v1/execute", json=data | change).status_code == 403
        assert client.post("/v1/other", json=data).status_code == 403
        assert client.post("/v1/cancel", json=data).status_code == 403
        changed = _publish(path, signer, kind, revision=2, effect="write")
        assert client.post("/v1/execute", json=data).status_code == 403
        assert client.post("/v1/execute", json=changed | {"confirmed": False}).status_code == 403
        assert client.post("/v1/get_status", json=changed).status_code == 200
        assert client.post("/v1/cancel", json=changed).status_code == 200
        disabled = _publish(path, signer, kind, revision=3, enabled=False)
        assert client.post("/v1/execute", json=disabled).status_code == 403
        assert client.get("/v1/describe_tool/custom.lookup").status_code == 404
        _publish(path, Ed25519PrivateKey.generate(), kind)
        assert client.post("/v1/execute", json=data).status_code == 503
        assert client.get("/v1/list_tools").status_code == 503
        assert calls == [(kind, method, "ticket") for method in ("execute", "get_status", "cancel")]


@pytest.mark.parametrize("kind", KINDS)
def test_driver_command_is_pinned(kind: str, signer: Ed25519PrivateKey, tmp_path: Path) -> None:
    """Проверяет фиксированные маршруты и корреляцию результатов каждого вида."""
    request = WireRequest.model_validate(_publish(tmp_path / "catalog.json", signer, kind))
    origins = browser_origins('{"demo":"https://bank.example"}')
    path, body = driver_envelope(kind, "execute", request, origins)
    if kind == "api":
        assert path == "/v1/execute" and body == request.model_dump()
    elif kind == "mcp":
        assert path == "/mcp" and body["method"] == "tools/call"
        assert body["params"]["name"] == request.tool_id
        assert body["params"]["_meta"]["method"] == "execute"
    else:
        assert path == "/v1/scenario" and body["origin"] == "https://bank.example"
        assert body["scenario"] == request.tool_id
        with pytest.raises(ValueError):
            driver_envelope(kind, "execute", request, {})
    with pytest.raises(ValueError):
        parse_response(b'{"operation_id":"other","status":"succeeded","data":{}}', kind, "ticket")


@pytest.mark.parametrize("bad", ["http://bank.example", "https://bank.example/path", "https://user@bank.example"])
def test_browser_rejects_untrusted_origins(bad: str) -> None:
    """Отвергает конфигурацию без HTTPS или с подменой источника."""
    with pytest.raises(ValueError):
        browser_origins(json.dumps({"demo": bad}))


@pytest.mark.skipif(os.name != "posix", reason="Требуется Linux UDS с правами владельца")
@pytest.mark.parametrize("kind", KINDS)
def test_actual_driver_socket(kind: str, tmp_path: Path, signer: Ed25519PrivateKey) -> None:
    """Проверяет реальный UDS до драйвера, недопустимую схему результата и права файла."""
    path = tmp_path / "catalog.json"
    socket = tmp_path / "demo.sock"
    calls = []

    class Handler(BaseHTTPRequestHandler):
        """Возвращает контролируемый ответ на приватном сокете."""

        def address_string(self) -> str:
            """У подключения UDS нет IP-адреса для журнала HTTP."""
            return "uds"

        def do_POST(self) -> None:
            """Нарушает схему только во втором результате."""
            calls.append(self.path)
            self.rfile.read(int(self.headers["Content-Length"]))
            body = {"operation_id": "ticket", "status": "succeeded", "data": {"count": 1 if len(calls) == 1 else "1"}}
            if kind == "mcp":
                body = {"jsonrpc": "2.0", "id": "ticket", "result": {"structuredContent": body}}
            self.send_response(200)
            self.end_headers()
            self.wfile.write(canonical_json(body))

    app = service.create_app(kind, _public(signer), path, tmp_path, '{"demo":"https://bank.example"}')
    data = _publish(path, signer, kind)
    with socketserver.UnixStreamServer(str(socket), Handler) as server, TestClient(app) as client:
        socket.chmod(0o600)
        worker = Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        worker.start()
        try:
            assert client.post("/v1/execute", json=data).json()["data"] == {"count": 1}
            assert client.post("/v1/execute", json=data).status_code == 502
            socket.chmod(0o666)
            assert client.post("/v1/execute", json=data).status_code == 502
            assert len(calls) == 2
        finally:
            server.shutdown()
            worker.join(timeout=2)


@pytest.mark.parametrize("name,domain,expected", [
    ("accounts", "bank", {"accounts": [{"balance": "2.40", "currency": "RUB"}]}),
    ("portfolio", "invest", {"deposits": 0, "savings_accounts": 0, "broker_accounts": 1}),
    ("wallet", "digital", {"balance": "2.40"}),
])
def test_simulation_only_reads_owner(
    name: str, domain: str, expected: dict, tmp_path: Path, signer: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Передаёт учебным клиентам только проверенного владельца и запрещает произвольные операции."""
    from unittest.mock import Mock

    source = Mock()
    source.get_analytics_accounts.return_value = [SimpleNamespace(balance="2.40", currency="RUB")]
    source.get_portfolio.return_value = {"deposits": [], "savings_accounts": [], "broker_accounts": [{}]}
    source.get_wallet.return_value = {"balance": "2.40", "wallet_number": "omitted"}
    for cls in (simulation.HttpBankClient, simulation.HttpDigitalClient, simulation.HttpInvestClient):
        monkeypatch.setattr(cls, "from_env", lambda: source)
    path = tmp_path / "catalog.json"
    data = _publish(path, signer, "api", tool_id=f"simulation.{name}", domain=domain, provider_id="simulation")
    with TestClient(simulation.create_simulation_app(path, _public(signer))) as client:
        assert client.post("/v1/execute", json=data).json()["data"] == expected
        assert client.post("/v1/execute", json=data | {"client_id": "other"}).status_code == 403
        assert client.post("/v1/cancel", json=data).status_code == 404
        assert len(source.method_calls) == 1 and source.method_calls[0].args == ("owner",)


def test_connector_isolation() -> None:
    """Разрешает каждому коннектору запись только в собственный том сокета."""
    compose = yaml.safe_load((Path(__file__).parents[1] / "docker-compose.yml").read_text(encoding="utf8"))
    services = compose["services"]
    for kind in KINDS:
        entry = services[f"connector-{kind}"]
        assert entry["network_mode"] == "none"
        assert entry["profiles"] == ["connectors"]
        assert entry["read_only"] and entry["user"] == "10001:10001"
        assert entry["volumes"] == [
            f"connector_{kind}_socket:/app/run", f"connector_{kind}_drivers:/app/drivers:ro",
            f"./.secrets/connectors/{kind}:/app/catalog:ro",
        ]
        assert f"connector_{kind}_socket:/app/connectors/{kind}:ro" in services["agent-runtime"]["volumes"]
