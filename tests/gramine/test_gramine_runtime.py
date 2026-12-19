"""Проверяет внутренние адреса Gramine, ограничение маршрутов и отказ при ошибках транспорта."""

import base64
from pathlib import Path
import socket
from unittest.mock import Mock, patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx
from fastapi.testclient import TestClient
import pytest

from src.agent_runtime.tools.connectors import gateway as external
from src.agent_runtime.api import server as service
from src.agent_runtime.shared import transport


def _gateway(tmp_path: Path) -> external.ExternalGateway:
    """Настраивает локальный шлюз с отдельным временным ключом каталога."""
    public_key = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
    return external.ExternalGateway(
        key=base64.b64encode(public_key).decode(), directory=tmp_path, state="runtime"
    )


@pytest.mark.parametrize(("mode", "workers"), [("loopback", 1), ("uds", 2)])
def test_worker_limit(monkeypatch: pytest.MonkeyPatch, mode: str, workers: int, tmp_path: Path) -> None:
    """Проверяет число обработчиков при штатном открытии очереди для каждого транспорта."""
    monkeypatch.setenv("AGENT_RUNTIME_TRANSPORT", mode)
    monkeypatch.setenv("AGENT_RUNTIME_JOBS_KEY_FILE", str(tmp_path / "jobs.key"))
    with (
        patch.object(service, "validate_configuration"),
        patch.object(service, "RequestVerifier") as verifier,
        patch.object(service, "Jobs", wraps=service.Jobs) as jobs,
    ):
        verifier.return_value.enabled = True
        worker = Mock(spec=service.GramineWorker) if mode == "loopback" else None
        if worker is not None:
            with pytest.raises(RuntimeError, match="заранее запущенный процесс"), TestClient(service._create_app()):
                pytest.fail("Очередь Gramine запущена без обработчика.")
        with TestClient(service._create_app(worker)) as client:
            assert client.get("/health").status_code == 200
            assert jobs.call_args.kwargs["workers"] == workers
        if worker is not None:
            worker.close.assert_called_once()


def test_private_listener(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет привязку сервера к IPv4 loopback без обращения к нативным UDS."""
    monkeypatch.setenv("AGENT_RUNTIME_TRANSPORT", "loopback")
    monkeypatch.delenv("AGENT_RUNTIME_SOCKET", raising=False)
    assert service.API_PORT == 17000
    monkeypatch.setattr(service, "API_PORT", 0)
    with service._listener() as listener:
        assert listener.family == socket.AF_INET
        assert listener.getsockname()[0] == "127.0.0.1"
    assert listener.fileno() == -1


def test_unknown_transport(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Исключает выбор транспорта из произвольного адреса и запасной переход к UDS."""
    monkeypatch.delenv("AGENT_RUNTIME_TRANSPORT", raising=False)
    assert not transport.uses_loopback()
    monkeypatch.setenv("AGENT_RUNTIME_TRANSPORT", "http://example.invalid")
    with pytest.raises(ValueError, match="AGENT_RUNTIME_TRANSPORT"), service._listener():
        pytest.fail("Открыт сокет с неизвестным транспортом.")
    with pytest.raises(ValueError, match="AGENT_RUNTIME_TRANSPORT"):
        _gateway(tmp_path)


@pytest.mark.parametrize(("kind", "port"), [("api", 17001), ("mcp", 17002), ("browser", 17003)])
def test_connector_ports(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, kind: str, port: int
) -> None:
    """Разрешает только закреплённый маршрут и запрещает прокси и перенаправление коннектора."""
    monkeypatch.setenv("AGENT_RUNTIME_TRANSPORT", "loopback")
    monkeypatch.setenv("HTTP_PROXY", "http://example.invalid")
    gateway = _gateway(tmp_path)
    calls = []

    def redirect(request: httpx.Request) -> httpx.Response:
        """Предлагает перейти к постороннему узлу."""
        calls.append(str(request.url))
        return httpx.Response(307, headers={"Location": "http://example.invalid"})

    def make_transport(**options: object) -> httpx.MockTransport:
        """Проверяет отказ от скрытых повторов при обращении к локальному мосту."""
        assert options == {"retries": 0, "trust_env": False}
        return httpx.MockTransport(redirect)

    monkeypatch.setattr(httpx, "HTTPTransport", make_transport)
    with pytest.raises(ValueError, match="не подтвердил"):
        gateway._exchange(kind, "list_tools")
    with pytest.raises(ValueError, match="Неизвестный маршрут"):
        gateway._exchange("other", "execute", b"{}")
    assert calls == [f"http://127.0.0.1:{port}/v1/list_tools"]
