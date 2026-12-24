"""Проверяет владение процессом, доступ к IPC и восстановление прогресса на сборке."""

import argparse
import json
import os
import secrets
import signal
import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from time import monotonic, sleep

import psutil
import requests


def _certificates(root: Path, env: dict[str, str]) -> None:
    """Выдаёт процессу только временные публичные сертификаты учебной пары."""
    if not __package__:
        sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from tests.helpers.crypto_material import create_test_ca_and_client_cert

    ca, client, _ = create_test_ca_and_client_cert()
    for variable, name, pem in (("CA_CERT_PATH", "ca.crt", ca), ("ADMIN_CLIENT_CERT_PATH", "client.crt", client)):
        path = root / name
        path.write_text(pem, encoding="ascii")
        env[variable] = str(path)


def _settings(client: requests.Session, base: str, configured: bool, bundled: bool) -> None:
    """Проверяет первое сохранение и восстановление настроек после перезапуска."""
    url = base + "/api/local/workstation"
    assert client.get(url + "/progress?model=qwen3-vl-4b", timeout=15).json() == {}
    state = client.get(url, timeout=30).json()
    assert state["configured"] is configured and [item["id"] for item in state["models"]] == [
        "qwen3-vl-2b",
        "qwen3-vl-4b",
        "qwen3-vl-8b-instruct",
        "qwen3-vl-8b-thinking",
    ]
    for model in state["models"]:
        assert model["provider"] == "huggingface" and model["available"] is bundled
    assert state["limit"] == (2 if configured else 1)
    assert state["limits"]["local"]["value"] == state["limit"]
    assert state["limits"]["transfer"]["value"] == (4 if configured else 3)
    if configured:
        assert state["model"] == "qwen3-vl-4b" and state["location"] == "server"
    else:
        payload = {"action": "save", "model": "qwen3-vl-4b", "location": "server", "limit": 2, "transfer_limit": 4}
        assert client.post(url, json=payload, timeout=30).json()["configured"]


def _exercise(client: requests.Session, base: str, root: Path) -> None:
    """Проходит вход, обрыв SSE и чтение редакции без повторной загрузки."""
    api = base + "/api/local"
    login = {"server_url": "https://localhost", "password": secrets.token_hex(), "otp_code": "123456"}
    assert client.post(api + "/auth/login", json=login, timeout=15).json()["status"] == "ok"
    snapshot = client.get(base + "/ipc/state", timeout=15).json()
    assert snapshot["authenticated"]
    _settings(client, base, False, False)
    cursor = {key: snapshot[key] for key in ("instance_id", "session_id")}
    cursor["after"] = snapshot["sequence"]
    with client.get(base + "/ipc/events", params=cursor, stream=True, timeout=15) as stream:
        frame = next(line for line in stream.iter_lines() if line.startswith(b"data:"))
        saved = json.loads(frame[5:])
        assert saved["reason"] == "workstation" and saved["sequence"] == cursor["after"] + 1
        cursor["after"] = saved["sequence"]
    limits = client.get(api + "/documents/processing-limit", timeout=15).json()["limits"]
    assert limits["server"]["value"] == 2
    fields = {"agent_name": "main", "reason": "Учебная редакция"}
    files = {"file": ("sample.txt", b"Sample document", "text/plain")}
    job = client.post(api + "/process", data=fields, files=files, timeout=15).json()["job_id"]
    progress = api + "/progress/" + job
    with client.get(progress, stream=True, timeout=15) as stream:
        updates = (json.loads(line[5:]) for line in stream.iter_lines() if line.startswith(b"data:"))
        assert any(event["status"] == "transferring" for event in updates)
    (root / "resume").touch()
    # Сервер должен закончить индексацию и без открытого читателя SSE.
    deadline = monotonic() + 20
    while True:
        jobs = client.get(base + "/ipc/state", timeout=15).json()["jobs"]
        state = next(item["status"] for item in jobs if item["job_id"] == job)
        if state == "completed":
            break
        assert state not in {"error", "cancelled"} and monotonic() < deadline, state
        sleep(0.1)
    with client.get(progress, stream=True, timeout=15) as stream:
        events = [json.loads(line[5:]) for line in stream.iter_lines() if line.startswith(b"data:")]
    statuses = [event["status"] for event in events]
    assert statuses.index("transferring") < statuses.index("receipt") < statuses.index("server_processing")
    assert statuses[-1] == "completed"
    receipt = events[-1]["result"]
    assert receipt["upload_id"] == job
    assert receipt["publication_status"] == "unpublished"
    revision = receipt["revision_id"]
    card = client.get(api + "/documents/registry/" + revision, timeout=15).json()
    assert card == {"revision_id": revision, "filename": "sample.txt", "origins": [], "origins_total": 0}
    assert client.post(api + "/auth/logout", timeout=15).json()["status"] == "ok"
    assert not client.get(base + "/ipc/state", timeout=15).json()["authenticated"]
    assert client.get(progress, timeout=15).status_code == 404
    with client.get(base + "/ipc/events", params=cursor, stream=True, timeout=15) as stream:
        frame = next(line for line in stream.iter_lines() if line.startswith(b"data:"))
        assert json.loads(frame[5:]) == {"reset": True}
    assert not (root / "financial_ai_admin_uploads" / job).exists()


def _probe(client: requests.Session, base: str, secret: str) -> int:
    """Проверяет общий запрет чтения, изменения, скачивания и подписки."""
    client.trust_env = False
    client.max_redirects = 0
    registry = "/api/local/documents/registry/00000000-0000-0000-0000-000000000001/original"
    for token in ("", secrets.token_hex(32)):
        client.headers["X-Local-Secret"] = token
        for route in ("/ipc/ready", "/ipc/state", "/ipc/events", "/api/local/workstation",
                      "/api/local/workstation/progress?model=qwen3-vl-4b", "/api/local/progress/unknown", registry):
            assert client.get(base + route, timeout=15).status_code == 403
        assert client.post(base + "/api/local/process", timeout=15).status_code == 403
        assert client.post(base + "/api/local/jobs/unknown/cancel", timeout=15).status_code == 403
    client.headers["X-Local-Secret"] = secret
    ready = client.get(base + "/ipc/ready", timeout=15).json()
    assert ready["version"] == 1 and {"snapshot", "events"} <= set(ready["capabilities"])
    return ready["pid"]


def _run(path: Path, root: Path, mode: str, fixed: bool, isolated: bool) -> None:
    """Проверяет один запуск, включая штатную остановку и освобождение ресурсов."""
    secret = secrets.token_hex(32)
    env = {**os.environ, "SIDECAR_IPC_SECRET": secret, "FAA_WORKSTATION_ROOT": str(root / "workstation")}
    for key in ("TEMP", "TMP", "TMPDIR", "LOCALAPPDATA", "APPDATA"):
        env[key] = str(root)
    for key in ("FAA_MODELS_SOURCE", "FAA_MODELS_PUBLIC_KEY"):
        env.pop(key, None)
    _certificates(root, env)
    port = 0
    if fixed:
        with socket.socket() as reservation:
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
    args = [str(path.resolve()), "--mode", mode, "--port", str(port)]
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    with ThreadPoolExecutor(1) as reader, subprocess.Popen(
        args, env=env, cwd=root, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, creationflags=flags
    ) as child:
        try:
            line = reader.submit(child.stdout.readline).result(timeout=60)
            assert line.startswith("SIDECAR_PORT=")
            actual = int(line.split("=")[1])
            assert actual == port or not fixed
            base = f"http://127.0.0.1:{actual}"
            if mode == "standalone":
                child.stdin.close()
            with requests.Session() as client:
                pid = _probe(client, base, secret)
                descendants = psutil.Process(child.pid).children(recursive=True)
                assert pid in {child.pid, *(p.pid for p in descendants)}
                if isolated:
                    _exercise(client, base, root)
                elif mode == "managed":
                    _settings(client, base, fixed, (path.resolve().parent / "processor/runtime/python.exe").is_file())
            if mode == "managed":
                child.stdin.close()
            else:
                with requests.Session() as second:
                    assert _probe(second, base, secret) == pid
                child.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
            assert child.wait(timeout=30) == 0
            assert not psutil.wait_procs(descendants, timeout=5)[1]
            with socket.socket() as probe:
                probe.settimeout(2)
                assert probe.connect_ex(("127.0.0.1", actual)) != 0
            print("IPC OK", mode, "fixed" if fixed else "dynamic", "isolated" if isolated else "production")
        finally:
            if child.poll() is None:
                for process in psutil.Process(child.pid).children(recursive=True):
                    try:
                        process.kill()
                    except psutil.NoSuchProcess:
                        pass
                child.kill()
                child.wait()


def check(path: Path, *, require_processor: bool = False, isolated_backend: Path | None = None) -> None:
    """Проверяет комплект и при наличии отдельную сборку с учебным сервером."""
    if require_processor and not (path.resolve().parent / "processor/runtime/python.exe").is_file():
        raise AssertionError("В поставке отсутствует локальный обработчик")
    with TemporaryDirectory() as folder:
        for mode in ("managed", "standalone"):
            for fixed in (False, True):
                _run(path, Path(folder), mode, fixed, False)
    if isolated_backend:
        with TemporaryDirectory() as folder:
            _run(isolated_backend, Path(folder), "standalone", False, True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sidecar", type=Path)
    parser.add_argument("--require-processor", action="store_true")
    parser.add_argument("--isolated-backend", type=Path)
    args = parser.parse_args()
    check(args.sidecar, require_processor=args.require_processor, isolated_backend=args.isolated_backend)
