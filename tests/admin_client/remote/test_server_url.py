"""Проверяет допустимые адреса административного сервера."""

import socket
from unittest.mock import patch

import pytest

from src.admin.client.backend.remote.server_url import validate_server_url


def test_validate_server_url_allows_localhost_and_public():
    """Проверяет успешный пропуск локальных HTTPS-адресов разработки и публичных доменов."""
    # Локальные адреса должны быть разрешены по HTTPS
    validate_server_url("https://localhost:8001")
    validate_server_url("https://127.0.0.1:8005")
    validate_server_url("https://[::1]:8005")

    # Публичный домен (при моке публичного IP)
    with patch("socket.getaddrinfo") as mock_dns:
        mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        validate_server_url("https://example.com")


def test_validate_server_url_rejects_invalid_schemes():
    """Проверяет отклонение небезопасной схемы http, прочих схем и пустых адресов."""
    with pytest.raises(ValueError):
        validate_server_url("http://localhost:8001")

    with pytest.raises(ValueError):
        validate_server_url("http://example.com")

    with pytest.raises(ValueError):
        validate_server_url("ftp://example.com")

    with pytest.raises(ValueError):
        validate_server_url("file:///etc/passwd")

    with pytest.raises(ValueError):
        validate_server_url("")


def test_validate_server_url_blocks_private_and_metadata_ips():
    """Проверяет блокировку прямых приватных IP и сервисов облачных метаданных (SSRF)."""
    # 192.168.x.x
    with pytest.raises(ValueError) as exc_info:
        validate_server_url("https://192.168.1.1:8080")
    assert "SSRF protection" in str(exc_info.value)

    # 10.x.x.x
    with pytest.raises(ValueError) as exc_info:
        validate_server_url("https://10.0.0.1:9000")
    assert "SSRF protection" in str(exc_info.value)

    # 169.254.169.254 (Cloud metadata)
    with pytest.raises(ValueError) as exc_info:
        validate_server_url("https://169.254.169.254/latest/meta-data/")
    assert "SSRF protection" in str(exc_info.value)


def test_validate_server_url_blocks_dns_rebinding_to_private():
    """Проверяет блокировку DNS-имен, резолвящихся во внутренние приватные подсети."""
    with patch("socket.getaddrinfo") as mock_dns:
        mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.200.1.10", 443))]
        with pytest.raises(ValueError) as exc_info:
            validate_server_url("https://internal-corp-service.local")
        assert "SSRF protection" in str(exc_info.value)


def test_validate_server_url_handles_unresolvable_hosts():
    """Проверяет корректную обработку ошибки резолвинга DNS."""
    with patch("socket.getaddrinfo", side_effect=socket.gaierror("Name or service not known")):
        with pytest.raises(ValueError) as exc_info:
            validate_server_url("https://non-existent-hostname-xyz.org")
        assert "unable to resolve hostname" in str(exc_info.value)
