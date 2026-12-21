"""Изолирует локальный профиль и системные сертификаты клиента администратора."""

from collections.abc import Iterator
from pathlib import Path

import pytest

from src.admin.client.backend.platforms.windows import certificate_store as windows_store


@pytest.fixture(autouse=True)
def isolated_client_profile(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Оставляет штатный поиск и разбор сертификатов, заменяя только чтение Win32."""

    def empty_store(store_name: str) -> Iterator[bytes]:
        yield from ()

    monkeypatch.setattr(windows_store, "_store_records", empty_store)
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "local"))
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    monkeypatch.setenv("FINANCIAL_AGENT_CERTS_CACHE_DIR", str(tmp_path / "cert-cache"))
    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path / "workstation"))
    for variable in ("CA_CERT_PATH", "ADMIN_CLIENT_CERT_PATH", "ADMIN_CLIENT_KEY_PATH"):
        monkeypatch.delenv(variable, raising=False)
