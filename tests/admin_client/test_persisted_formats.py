"""Проверяет чтение обезличенных данных рабочей станции без обращения к личному профилю."""

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.admin.client.backend.documents.upload import _Pending
from src.admin.client.backend.platforms import security
from src.admin.client.backend.platforms.windows import profile as windows_profile
from src.admin.client.backend.security.identity import state
from src.admin.client.backend.workstation import settings


def test_workstation_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Повторное сохранение выбора сохраняет результаты диагностики той же модели."""
    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path))
    profile = {
        "configured": True,
        "location": "local",
        "model": "qwen3-vl-2b",
        "limit": 2,
        "benchmark": "Учебный замер",
        "measurement": {"model": "qwen3-vl-2b", "peak": 1073741824, "seconds": 2.5, "stable": True},
    }
    path = tmp_path / "workstation.json"
    path.write_text(json.dumps(profile), encoding="utf-8")

    root = settings.root_path()
    assert root == tmp_path.resolve()
    assert settings.load(root) == profile
    settings.save(root, "server", profile["model"], 1)
    assert json.loads(path.read_text(encoding="utf-8")) == {**profile, "location": "server", "limit": 1}


def test_enrollment_profile(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет только формат хранилища, без разбора сертификатов или вызовов Windows."""
    monkeypatch.setattr(security, "is_windows", lambda: True)
    monkeypatch.setattr(windows_profile, "sys", SimpleNamespace(platform="win32"))
    monkeypatch.setenv("LOCALAPPDATA", str(tmp_path))
    active = {"thumbprint": "A" * 40, "expires_at": "2030-01-01T00:00:00+00:00", "certificate_pem": "example"}
    request = {"request_id": "1" * 32, "csr_pem": "example", "csr_sha256": "2" * 64}
    profile = {"active": active, "renewal": {**request, "previous_sha256": "3" * 64}}
    path = tmp_path / "FinancialAgent" / "enrollment" / "state.json"
    path.parent.mkdir(parents=True)
    path.write_text(json.dumps(profile), encoding="utf-8")

    assert state._read_state() == profile
    state._write_state({"pending": request})
    assert json.loads(path.read_text(encoding="utf-8")) == {"pending": request}
    path.write_text('{"active": []}', encoding="utf-8")
    with pytest.raises(state.EnrollmentError):
        state._read_state()


def test_pending_receipt_format(tmp_path: Path) -> None:
    """Маркер завершения содержит только метаданные и не заменяет параллельную запись."""
    marker = tmp_path / ("0" * 64)
    example = {
        "upload_id": "00000000-0000-4000-8000-000000000001",
        "document_id": None,
        "original_size": 128,
        "artifact_size": None,
        "checksum": "a" * 64,
    }
    pending = _Pending(**example)
    pending.save(marker)
    with pytest.raises(FileExistsError):
        _Pending(**{**example, "original_size": 256}).save(marker)

    assert json.loads(marker.read_bytes()) == example
    assert list(tmp_path.iterdir()) == [marker]
