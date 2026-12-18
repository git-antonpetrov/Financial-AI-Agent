"""Проверяет IPC первого запуска на собранном Python sidecar без внешнего сервера."""

import argparse
import json
import os
from pathlib import Path
import secrets
import subprocess
from tempfile import TemporaryDirectory
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def check(path: Path, *, require_processor: bool = False) -> None:
    """Проверяет защиту IPC, сохранение решения и штатную остановку процесса."""
    with TemporaryDirectory() as folder:
        for configured in (False, True):
            secret = secrets.token_hex(32)
            env = {**os.environ, "SIDECAR_IPC_SECRET": secret, "FAA_WORKSTATION_ROOT": folder}
            env.pop("FAA_MODELS_SOURCE", None)
            env.pop("FAA_MODELS_PUBLIC_KEY", None)
            with subprocess.Popen(
                [str(path.resolve()), "--port", "0"],
                env=env,
                cwd=folder,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            ) as child:
                try:
                    for line in child.stdout:
                        if line.startswith("SIDECAR_PORT="):
                            break
                    else:
                        raise RuntimeError("Sidecar завершился до запуска IPC")
                    url = f"http://127.0.0.1:{int(line.split('=')[1])}/api/local/workstation"
                    progress = url + "/progress?model=qwen3-4b"
                    for endpoint in (url, progress):
                        try:
                            urlopen(endpoint, timeout=15)
                        except HTTPError as exc:
                            with exc:
                                assert exc.code == 403
                                exc.read()
                        else:
                            raise AssertionError("Нет проверки секрета")
                    headers = {"X-Local-Secret": secret, "Content-Type": "application/json"}
                    with urlopen(Request(progress, headers=headers), timeout=15) as response:
                        assert json.load(response) == {}
                    with urlopen(Request(url, headers=headers), timeout=30) as response:
                        state = json.load(response)
                    assert state["configured"] is configured and len(state["models"]) == 4
                    bundled = (path.resolve().parent / "processor/runtime/python.exe").is_file()
                    if require_processor and not bundled:
                        raise AssertionError("В поставке отсутствует локальный обработчик")
                    for model in state["models"]:
                        assert model["provider"] == "huggingface" and model["available"] is bundled
                    assert state["limit"] == (2 if configured else 1)
                    if configured:
                        assert state["model"] == "qwen3-4b" and state["location"] == "server"
                    else:
                        payload = {"action": "save", "model": "qwen3-4b", "location": "server", "limit": 2}
                        with urlopen(
                            Request(url, headers=headers, data=json.dumps(payload).encode()), timeout=30
                        ) as response:
                            assert json.load(response)["configured"]
                    print("IPC OK", configured, state["recommended_location"], state["recommended_model"])
                finally:
                    child.stdin.close()
                    try:
                        assert child.wait(timeout=15) == 0
                    except subprocess.TimeoutExpired:
                        child.kill()
                        child.wait()
                        raise


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sidecar", type=Path)
    parser.add_argument("--require-processor", action="store_true")
    args = parser.parse_args()
    check(args.sidecar, require_processor=args.require_processor)
