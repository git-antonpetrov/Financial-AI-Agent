"""Проверяет метку работоспособности индексатора."""

from unittest.mock import MagicMock

import pytest


def test_progress_heartbeat(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет путь метки здоровья и обработку отказа tmpfs без потери задания."""
    from src.admin.servers.rag.workers.vectors import worker

    path = MagicMock()
    monkeypatch.setattr(worker, "Path", path)
    worker._record_progress()
    path.assert_called_once_with("/run/vector-health/progress")
    path.return_value.touch.assert_called_once_with()
    path.return_value.touch.side_effect = OSError
    worker._record_progress()
