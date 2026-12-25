"""Проверяет защиту IP от подмены и структуру JWT административного API."""

from unittest.mock import MagicMock


def test_get_client_ip_anti_spoofing() -> None:
    """Проверяет защиту от спуфинга IP-адреса клиента в заголовке X-Forwarded-For."""
    from src.admin.servers.app.security.rate_limit import get_client_ip

    # 1. Заголовок со спуфингом: проверяет извлечение последнего надежного адреса
    req = MagicMock()
    req.headers = {"x-forwarded-for": "1.2.3.4, 10.0.0.1, 203.0.113.195"}
    req.client.host = "172.18.0.2"
    assert get_client_ip(req) == "203.0.113.195"

    # 2. Прямое соединение без промежуточных прокси-заголовков
    req_direct = MagicMock()
    req_direct.headers = {}
    req_direct.client.host = "192.168.1.50"
    assert get_client_ip(req_direct) == "192.168.1.50"

    # 3. Некорректный формат адреса в заголовке
    req_invalid = MagicMock()
    req_invalid.headers = {"x-forwarded-for": "invalid-ip"}
    req_invalid.client.host = "192.168.1.50"
    assert get_client_ip(req_invalid) == "192.168.1.50"


def test_create_access_token_jti_and_iat() -> None:
    """Проверяет генерацию токена с уникальным идентификатором jti и метками времени iat/exp."""
    from src.admin.servers.app.security import create_access_token, settings
    import jwt

    token = create_access_token({"sub": "admin"}, role="superadmin")
    payload = jwt.decode(token, settings.PUBLIC_KEY, algorithms=[settings.ALGORITHM])

    assert payload.get("sub") == "admin"
    assert "jti" in payload
    assert isinstance(payload["jti"], str)
    assert len(payload["jti"]) > 10
    assert "iat" in payload
    assert "exp" in payload
    assert payload["exp"] > payload["iat"]
