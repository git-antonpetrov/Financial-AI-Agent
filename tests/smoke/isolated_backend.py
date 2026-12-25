"""Собирает отдельный тестовый процесс без доступа к сети и личным ключам."""

import json
import secrets
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic, sleep
from types import SimpleNamespace
from uuid import uuid4

import requests

from src.admin.client.backend.api import uploads
from src.admin.client.backend.main import main
from src.admin.client.backend.remote import session, transport


def monitoring_report() -> dict:
    """Возвращает учебный снимок для штатной проверки и расчёта топологии в Python."""
    return {
        "status": "ok",
        "certificates": [],
        "checks": [],
        "network_catalog": [
            {
                "from": "caddy-app", "to": "app-server", "network": "admin_net", "port": 8000,
                "protocol": "HTTP", "ru": "Запрос API", "en": "API request",
            }
        ],
        "snapshot": {
            "version": 2,
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "tcp_status": "ok",
            "unattributed_tcp": 0,
            "services": [
                {
                    "service": name, "container": name, "state": "running", "health": "healthy",
                    "networks": ["admin_net"],
                }
                for name in ("caddy-app", "app-server")
            ],
            "networks": [{"name": "admin_net", "internal": True, "subnets": []}],
            "links": [{"source": "caddy-app", "target": "app-server", "port": 8000, "connections": 1}],
            "events": [],
            "history": [],
        },
    }


class Registry:
    """Имитирует приём одного оригинала и чтение принятой редакции."""

    def __init__(self) -> None:
        """Выделяет временную сессию загрузчика."""
        self.session = requests.Session()
        self.revision = ""
        self.polls = 0

    def upload(self, source: Path, *, upload_id: str, **options: object) -> SimpleNamespace:
        """Ждёт отключения первого читателя, затем принимает файл один раз."""
        if self.revision or source.read_bytes() != b"Sample document":
            raise ValueError("Повторная загрузка или повреждённый файл")
        deadline = monotonic() + 30
        while not Path("resume").exists():
            if monotonic() >= deadline:
                raise TimeoutError("Клиент не возобновил чтение")
            sleep(0.05)
        on_receipt = options["on_receipt"]
        assert callable(on_receipt)
        on_receipt()
        self.revision = str(uuid4())
        return SimpleNamespace(status="accepted", revision_id=self.revision, upload_id=upload_id, route="RAW")

    def send(self, request: requests.PreparedRequest, **options: object) -> requests.Response:
        """Обслуживает учебный сеанс, мониторинг, заявки и карточку принятого файла."""
        # Обслуживает фиксированный адрес оболочки и локальный адрес автономной проверки без сетевого запроса.
        url = request.url or ""
        if url.startswith("https://admin.finance-ai.site/"):
            url = "https://localhost/" + url.removeprefix("https://admin.finance-ai.site/")
        payload: dict | list
        if url == "https://localhost/login" and request.method == "POST":
            payload = {"access_token": secrets.token_hex(), "refresh_token": secrets.token_hex()}
        elif url == "https://localhost/api/monitoring":
            payload = monitoring_report()
        elif url == "https://localhost/api/agent-requests":
            payload = []
        elif url == "https://localhost/api/auth/logout":
            payload = {"status": "ok"}
        elif url == "https://localhost/api/auth/mtls/status":
            payload = {"verified": True}
        elif url == "https://localhost/api/documents/processing-limit":
            payload = {"limit": 2}
        elif self.revision and url == f"https://localhost/api/documents/registry/{self.revision}/status":
            self.polls += 1
            payload = {
                "revision_id": self.revision,
                "status": "running" if self.polls == 1 else "completed",
                "stage": "indexing" if self.polls == 1 else "publication",
                "publication": "unpublished",
            }
        elif self.revision and url == (
            f"https://localhost/api/documents/registry/{self.revision}?origins_limit=20&origins_offset=0"
        ):
            payload = {"revision_id": self.revision, "filename": "sample.txt", "origins": [], "origins_total": 0}
        else:
            raise requests.ConnectionError("Неизвестная операция учебного сервера")
        response = requests.Response()
        response.status_code = 200
        response._content = json.dumps(payload).encode()
        return response


if __name__ == "__main__":
    registry = Registry()
    transport.configure_mtls = lambda *args: (None, None, None)
    transport.WindowsMtlsSession.send = registry.send
    session.get_active_windows_identity = lambda: None
    uploads._prepare_upload_client = lambda url, token, *_args, **_kwargs: registry
    main()
