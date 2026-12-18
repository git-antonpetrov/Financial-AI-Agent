"""Проверяет полный локальный контур ядра командой python tests/smoke/smoke_core.py."""

from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

import yaml
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

_REPOSITORY = Path(__file__).resolve().parents[2]
if str(_REPOSITORY) not in sys.path:
    sys.path.insert(0, str(_REPOSITORY))

from tests.helpers.core_scenario import run_scenario
from tests.helpers.core_vertex import prepare_vertex
if __package__:
    from .smoke_dynamic import public_key
else:
    from smoke_dynamic import public_key
_HOST_KEYS = (
    "PATH", "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "SYSTEMROOT", "PATHEXT",
    "TEMP", "TMP", "TMPDIR", "XDG_RUNTIME_DIR", "PROGRAMFILES", "PROGRAMDATA", "WINDIR",
)


def _snapshot(root: Path) -> None:
    """Копирует рабочие версии отслеживаемых исходников без данных и локальных настроек."""
    tracked = subprocess.check_output(
        [
            "git", "ls-files", "-z", "--", "src", "scripts/deploy/setup_env.py",
            "docker-compose.yml", ".env.example", ".dockerignore", "docs/security/docker-links.json",
        ],
        cwd=_REPOSITORY,
    )
    for name in tracked.decode("utf-8").split("\0"):
        if not name:
            continue
        source = _REPOSITORY / name
        if source.resolve() != source:
            raise RuntimeError(f"В снимке стенда недопустима ссылка {name}")
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, target)
        target.chmod(target.stat().st_mode | 0o444)
    # Приватный временный корень закрывает снимок на хосте. Внутри контейнеров UID различаются.
    for folder in (root / "src", *(root / "src").rglob("*")):
        if folder.is_dir():
            folder.chmod(0o755)
    # Снимок сохраняет те же правила контекста, что и обычная сборка.
    for required in (".dockerignore", "docs/security/docker-links.json"):
        if not (root / required).is_file():
            raise RuntimeError(f"В изолированном контексте сборки отсутствует {required}")
    for kind in ("api", "mcp", "browser"):
        catalog = root / ".secrets" / "connectors" / kind
        catalog.mkdir(parents=True)
        catalog.chmod(0o755)


class CoreStack:
    """Управляет одноразовым Compose-проектом с собственными образами и томами."""

    def __init__(self, root: Path) -> None:
        """Назначает уникальные имена и исключает наследование прикладных переменных хоста."""
        self.root = root
        self.project = "faa-core-" + uuid4().hex[:12]
        self.issuer = Ed25519PrivateKey.generate()
        self.approval = Ed25519PrivateKey.generate()
        self._env = {key: os.environ[key] for key in _HOST_KEYS if key in os.environ}
        self._images: list[str] = []

    def prepare(self) -> None:
        """Изолирует сети и ключи стенда до создания ресурсов Docker."""
        if not __debug__:
            raise RuntimeError("Проверки стенда требуют Python без оптимизации")
        endpoint = subprocess.check_output(
            ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
            cwd=self.root, env=self._env, timeout=30,
        ).strip()
        if not endpoint.startswith((b"unix:///", b"npipe:////./pipe/")):
            raise RuntimeError("Для проверки нужен локальный Docker Engine")
        _snapshot(self.root)
        subprocess.run(
            [sys.executable, "scripts/deploy/setup_env.py"], cwd=self.root, env=self._env,
            stdout=subprocess.DEVNULL, check=True, timeout=60,
        )
        (self.root / "data").chmod(0o755)
        path = self.root / "docker-compose.yml"
        config = yaml.safe_load(path.read_text(encoding="utf-8"))
        for name, service in config["services"].items():
            service.pop("container_name", None)
            service.pop("ports", None)
            if "build" in service and "connectors" in service.get("profiles", ["connectors"]):
                service["image"] = f"{self.project}-{name}:local"
                self._images.append(service["image"])
        self._env.update(
            AGENT_RUNTIME_CLIENT_ID="client-1",
            AGENT_RUNTIME_ISSUER_KEY=public_key(self.issuer),
            AGENT_RUNTIME_CONNECTOR_KEY=public_key(self.approval),
            AGENT_RUNTIME_RAG_PROVIDER="http_mtls",
        )
        self._env.update(prepare_vertex(self.root, config))
        (self.root / "data/document-models").mkdir(exist_ok=True)
        worker = config["services"]["document-worker"]["volumes"]
        worker[worker.index("${DOCUMENT_MODELS_DIR:-./data/document-models}:/models:ro")] = (
            "./data/document-models:/models:ro"
        )
        # Административный поиск проверяется без доступа к модели эмбеддингов.
        admin = config["services"]["admin-server"]
        admin["environment"] = [
            entry for entry in admin["environment"] if not entry.startswith("VERTEX_PROJECT=")
        ]
        for network in config["networks"].values():
            network["internal"] = True
        for resource in (*config["networks"].values(), *config["volumes"].values()):
            if resource and ("name" in resource or resource.get("external")):
                raise RuntimeError("Стенд допускает только ресурсы своего проекта")
        for service in config["services"].values():
            if service.get("network_mode", "none") != "none" or service.get("ports"):
                raise RuntimeError("Стенд допускает только закрытые сети")
            for mount in service.get("volumes", []):
                source = mount.split(":", 1)[0]
                if source in config["volumes"]:
                    continue
                if not source.startswith("./") or "$" in source or not (self.root / source).resolve().is_relative_to(
                    self.root
                ):
                    raise RuntimeError("Точка монтирования находится за пределами стенда")
        path.write_text(yaml.safe_dump(config, sort_keys=False), encoding="utf-8")
        self.compose("config", "--quiet")

    def compose(self, *args: str, data: bytes | None = None, timeout: int = 90) -> str:
        """Выполняет команду в изолированном проекте и возвращает её стандартный вывод."""
        result = subprocess.run(
            ["docker", "compose", "--progress", "quiet", "-p", self.project, "--profile", "connectors", *args],
            cwd=self.root, env=self._env, input=data, stdout=subprocess.PIPE, check=True, timeout=timeout,
        )
        return result.stdout.decode("utf-8").strip()

    def run(self) -> None:
        """Собирает и проверяет стенд, освобождает его ресурсы и при ошибке сценария."""
        self.prepare()
        print(f"{self.project}: build", flush=True)
        built = False
        try:
            self.compose("build", "--quiet", timeout=1200)
            built = True
            print(f"{self.project}: up", flush=True)
            tools = json.loads(subprocess.check_output(
                [sys.executable, "-m", "scripts.security.build_knowledge_catalog", "client-1"], cwd=_REPOSITORY, env=self._env,
            ))
            catalog = {
                "protocol": 1, "revision": 1, "kind": "api", "expires_at": int(time.time()) + 900,
                "tools": [tool for tool in tools if tool["provider_id"] == "rag"],
            }
            raw = json.dumps(catalog, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
            signature = base64.b64encode(self.approval.sign(raw)).decode()
            file = self.root / ".secrets/connectors/api/catalog.json"
            file.write_text(json.dumps({"catalog": catalog, "signature": signature}), encoding="ascii")
            file.chmod(0o644)
            self.compose("up", "-d", "--no-build", "--wait", "--wait-timeout", "240", timeout=300)
            run_scenario(self)
        finally:
            self.compose("down", "--volumes", "--timeout", "15", timeout=180)
            subprocess.run(
                ["docker", "image", "rm", *self._images],
                cwd=self.root, env=self._env, stdout=subprocess.DEVNULL, check=built, timeout=90,
            )


if __name__ == "__main__":
    with TemporaryDirectory(prefix="faa-core-") as directory:
        CoreStack(Path(directory)).run()
    print("Core integration OK")
