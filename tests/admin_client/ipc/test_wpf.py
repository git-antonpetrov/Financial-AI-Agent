"""Проверяет использование транспорта в WPF."""

from pathlib import Path

repo_root = Path(__file__).resolve().parents[3]


def test_frontend_zero_trust_strict_static_analysis():
    """Проверяет, что только транспортный слой клиента обращается к локальному HTTP API."""
    wpf = repo_root / "src/admin/client/frontend/wpf"
    transport = (wpf / "LocalApi.cs").read_text(encoding="utf-8")
    screens = "\n".join(path.read_text(encoding="utf-8") for path in wpf.glob("*.cs") if path.name != "LocalApi.cs")
    for forbidden in ("new HttpClient", "access_token", "refresh_token"):
        assert forbidden not in screens
    for endpoint in ("auth/login", "monitoring", "agent-requests", "process"):
        assert f"/api/local/{endpoint}" in screens
    assert "http://127.0.0.1:{port}/" in transport
    assert "X-Local-Secret" in transport and "?secret=" not in transport
    assert "UseProxy = false" in transport and "AllowAutoRedirect = false" in transport
    assert "/ipc/state" in transport
    assert "/api/local/progress/" in transport
