"""Проверяет TLS-маршруты ядра в двух закрытых сетях без обращения к Google."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
import inspect
import json
from pathlib import Path
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
from uuid import uuid4

_ALLOWED = ("oauth2.googleapis.com", "aiplatform.googleapis.com", "us-central1-aiplatform.googleapis.com")
_DENIED = ("example.invalid", "europe-west1-aiplatform.googleapis.com", "oauth2.googleapis.com.invalid")


def _certificate(path: Path) -> None:
    """Выпускает одноразовый сертификат, действительный даже для запрещённых имён."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .issuer_name(name)
        .subject_name(name)
        .serial_number(x509.random_serial_number())
        .public_key(key.public_key())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in _ALLOWED + _DENIED]), False)
        .sign(key, hashes.SHA256())
    )
    (path / "server.crt").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (path / "server.key").write_bytes(
        key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )


def _serve() -> None:
    """Принимает реальные TLS-подключения к тестовому провайдеру."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/server.crt", "/server.key")
    with socket.create_server(("0.0.0.0", 443)) as listener:
        while True:
            stream, _ = listener.accept()
            with stream:
                stream.settimeout(5)
                with context.wrap_socket(stream, server_side=True) as connection:
                    connection.sendall(b"ok")


def _probe(gramine: bool = False) -> None:
    """Сверяет разрешённые имена, запрет остальных SNI и отсутствие прямого маршрута."""
    if gramine:
        from src.agent_runtime.shared.vertex import _load_litellm

        assert callable(_load_litellm().completion)
    context = ssl.create_default_context(cafile="/app/certs/server.crt" if gramine else "/server.crt")
    for name in _ALLOWED + _DENIED:
        with socket.create_connection((name, 443), timeout=7) as stream:
            assert stream.getpeername()[0] == "10.90.40.20"
            try:
                with context.wrap_socket(stream, server_hostname=name) as connection:
                    assert connection.recv(2) == b"ok"
            except (ssl.SSLEOFError, ConnectionResetError):
                if name in _ALLOWED:
                    raise
            else:
                assert name in _ALLOWED, name
    if not gramine:
        assert not any(row.split()[1] == "00000000" for row in Path("/proc/net/route").read_text().splitlines()[1:])
    print("TLS verified", "direct" if gramine else "native")


def _manifest(path: Path) -> None:
    """Заменяет только точку входа копии манифеста в одноразовом тестовом проекте."""
    content = subprocess.check_output(
        [
            "docker",
            "run",
            "--rm",
            "--network",
            "none",
            "--entrypoint",
            "cat",
            "faa-direct-check:local",
            "/app/runtime.manifest",
        ],
        timeout=30,
    ).decode()
    (original,) = (line for line in content.splitlines() if line.startswith("loader.argv ="))
    source = (
        "import socket, ssl\n"
        f"_ALLOWED = {_ALLOWED!r}\n_DENIED = {_DENIED!r}\n" + inspect.getsource(_probe) + "\n_probe(True)"
    )
    args = ["/usr/local/bin/python3.11", "-B", "-s", "-c", source]
    (path / "check.manifest").write_bytes(
        content.replace(original, "loader.argv = " + json.dumps(args, ensure_ascii=False)).encode()
    )


def main() -> None:
    """Запускает копию штатного шлюза без открытых портов и удаляет тестовый проект."""
    import yaml

    root = Path(__file__).resolve().parents[2]
    config = yaml.safe_load((root / "docker-compose.yml").read_text(encoding="utf-8"))
    gateway = config["services"]["vertex-egress"]
    gateway["environment"] = {"VERTEX_LOCATION": "us-central1"}
    gateway["volumes"] = [f"{root.as_posix()}/src/infra/vertex_egress/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro"]
    nets = {k: config["networks"][k] for k in gateway["networks"]}
    nets["vertex_net"]["internal"] = True
    common = [f"{Path(__file__).resolve().as_posix()}:/test.py:ro", "./server.crt:/server.crt:ro"]
    server = {
        "image": "python:3.11-slim",
        "volumes": [*common, "./server.key:/server.key:ro"],
        "command": ["python", "/test.py", "serve"],
        "networks": {"vertex_net": {"aliases": list(_ALLOWED + _DENIED)}},
    }
    hosts = config["services"]["agent-runtime"]["extra_hosts"]
    client = {
        "image": "python:3.11-slim",
        "volumes": common,
        "command": ["python", "/test.py", "probe"],
        "networks": ["agent_runtime_net"],
        "extra_hosts": [h.replace("${VERTEX_LOCATION:-global}", "us-central1") for h in hosts]
        + [f"{n}=10.90.40.20" for n in _DENIED],
    }
    direct = {
        **client,
        "image": "faa-direct-check:local",
        "entrypoint": ["gramine-direct"],
        "command": ["check"],
        "volumes": ["./server.crt:/app/certs/server.crt:ro", "./check.manifest:/app/check.manifest:ro"],
        "security_opt": ["no-new-privileges:true", f"seccomp={root.as_posix()}/src/agent_runtime/enclave/seccomp.json"],
        "read_only": True,
        "cap_drop": ["ALL"],
    }
    services = {"provider": server, "vertex-egress": gateway, "client": client, "direct": direct}
    with TemporaryDirectory() as tmp:
        path = Path(tmp)
        _certificate(path)
        _manifest(path)
        (path / "compose.yaml").write_text(yaml.safe_dump({"services": services, "networks": nets}), encoding="utf-8")
        cmd = ["docker", "compose", "-p", "egress-" + uuid4().hex]
        try:
            subprocess.run(
                [*cmd, "up", "-d", "--wait", "--wait-timeout", "45", "provider", "vertex-egress"],
                cwd=path,
                check=True,
                timeout=120,
            )
            subprocess.run([*cmd, "run", "--rm", "--no-deps", "client"], cwd=path, check=True, timeout=60)
            result = subprocess.check_output([*cmd, "run", "--rm", "--no-deps", "direct"], cwd=path, timeout=100)
            assert b"TLS verified direct" in result
            print("TLS verified direct")
        finally:
            subprocess.run([*cmd, "down", "--timeout", "4"], cwd=path, check=True, timeout=60)


if __name__ == "__main__":
    if sys.argv[1:] == ["serve"]:
        _serve()
    elif sys.argv[1:] == ["probe"]:
        _probe()
    else:
        main()
