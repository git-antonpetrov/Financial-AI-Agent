import os
from pathlib import Path
import pytest
import yaml

from fastapi import Request, HTTPException
from fastapi.testclient import TestClient

from src.admin.servers.app.security import (
    settings,
    extract_cn_from_subject,
    parse_mtls_client_certificate,
    verify_mtls_client_certificate,
)
from src.admin.servers.app.app import app


# ------------------------------------------------------------------------------
# 1. Тесты микросегментации сетей Docker Compose
# ------------------------------------------------------------------------------

def test_docker_compose_network_microsegmentation():
    """Проверяет изоляцию хранилищ, PKI и публичного контура."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    assert compose_path.exists(), "docker-compose.yml не найден"

    with open(compose_path, "r", encoding="utf-8") as f:
        compose = yaml.safe_load(f)

    assert "networks" in compose, "В docker-compose.yml должна быть секция 'networks'"
    networks = compose["networks"]

    assert "pki_net" in networks, "Сеть pki_net отсутствует"
    assert "edge_net" in networks, "Сеть edge_net отсутствует"
    assert "admin_net" in networks, "Сеть admin_net отсутствует"
    assert "connectors_net" in networks, "Сеть connectors_net отсутствует"
    assert "rag_api_net" in networks, "Сеть rag_api_net отсутствует"
    assert "data_net" in networks, "Сеть data_net отсутствует"

    # 2. Внутренние сети должны иметь internal: true для изоляции от внешнего интернета
    assert networks["pki_net"].get("internal") is True, "Сеть pki_net должна быть помечена как 'internal: true'"
    assert networks["admin_net"].get("internal") is True, "Сеть admin_net должна быть помечена как 'internal: true'"
    assert networks["connectors_net"].get("internal") is True, "Сеть connectors_net должна быть помечена как 'internal: true'"
    assert networks["rag_api_net"].get("internal") is True, "Сеть rag_api_net должна быть помечена как 'internal: true'"
    assert networks["data_net"].get("internal") is True, "Сеть data_net должна быть помечена как 'internal: true'"

    services = compose["services"]

    assert "caddy-app" in services
    assert "caddy-rag" in services
    caddy_app_nets = list(services["caddy-app"].get("networks", {}).keys())
    assert set(caddy_app_nets) == {"edge_net", "admin_net"}
    caddy_rag_nets = list(services["caddy-rag"].get("networks", {}).keys())
    assert set(caddy_rag_nets) == {"agent_runtime_net", "connectors_net", "rag_api_net"}

    # Проверяем, что в edge_net больше нет ни одного другого сервиса
    for s_name, s_conf in services.items():
        s_nets = s_conf.get("networks", [])
        if isinstance(s_nets, dict):
            s_nets = list(s_nets.keys())
        if s_name != "caddy-app":
            assert "edge_net" not in s_nets, f"Сервис {s_name} не должен иметь доступа к публичной edge_net"

    assert services["minio"].get("networks") == ["data_net"]
    assert services["chromadb"].get("networks") == ["data_net"]
    assert services["redis"].get("networks") == ["data_net"]

    # 7. PostgreSQL подключен к изолированным data_net и runtime_pg_net
    assert services["postgres-db"].get("networks") == ["data_net", "runtime_pg_net"]
    assert networks["runtime_pg_net"]["internal"] is True

    # 8. Admin Server и RAG API изолированы от edge_net и друг от друга
    admin_nets = set(services["app-server"].get("networks", []))
    assert admin_nets == {"admin_net", "data_net", "vertex_net"}, "Admin Server не должен иметь прямого подключения к edge_net"
    rag_nets = set(services["rag-api"].get("networks", []))
    assert rag_nets == {"rag_api_net", "data_net", "vertex_net"}, "RAG API не должен иметь прямого подключения к edge_net или admin_net"


# ------------------------------------------------------------------------------
# 2. Тесты конфигурации Caddy (TLS 1.3 / mTLS / Headers)
# ------------------------------------------------------------------------------

def test_caddyfile_tls_and_mtls_configuration():
    """
    Проверяет настройки безопасности в src/infra/caddy/Caddyfile.app и Caddyfile.rag:
    протоколы TLS 1.3, client_auth и проксирование mTLS-заголовков.
    """
    caddy_dir = Path(__file__).resolve().parents[2] / "src" / "infra" / "caddy"
    assert not (caddy_dir / "Caddyfile").exists(), "Устаревший общий src/infra/caddy/Caddyfile должен быть удалён"

    app_content = (caddy_dir / "Caddyfile.app").read_text(encoding="utf-8")
    rag_content = (caddy_dir / "Caddyfile.rag").read_text(encoding="utf-8")

    for name, content in (("Caddyfile.app", app_content), ("Caddyfile.rag", rag_content)):
        assert "protocols tls1.3" in content, f"{name} должен требовать TLS 1.3"
        assert "protocols tls1.2 tls1.3" not in content
        assert "client_auth" in content, f"{name} должен содержать блок client_auth"
        for h in (
            "X-Client-Cert-Verify",
            "X-Client-Cert-Subject",
            "X-Client-Cert-Issuer",
            "X-Client-Cert-Serial",
            "X-Client-Cert-Fingerprint",
        ):
            assert h in content, f"{name} должен передавать заголовок {h}"

    assert "trust_pool file" in app_content
    assert "reverse_proxy app-server:8000" in app_content
    assert "PROXY_APP_SECRET" in app_content
    assert "@runtime_internal" not in app_content
    assert "pem_file /etc/caddy/certs/ca.crt" in rag_content
    assert "reverse_proxy rag-api:8000" in rag_content
    assert "PROXY_RAG_SECRET" in rag_content


# ------------------------------------------------------------------------------
# 3. Модульные тесты парсинга и валидации mTLS в FastAPI
# ------------------------------------------------------------------------------

def test_extract_cn_from_subject():
    """Проверяет корректность извлечения Common Name (CN) из Subject сертификата."""
    assert extract_cn_from_subject("CN=admin-client,O=FinancialAI,C=RU") == "admin-client"
    assert extract_cn_from_subject("/C=RU/O=FinancialAI/CN=desktop-operator") == "desktop-operator"
    assert extract_cn_from_subject("CN=user.name@example.com") == "user.name@example.com"
    assert extract_cn_from_subject("O=FinancialAI,OU=Dev") is None
    assert extract_cn_from_subject(None) is None


def test_parse_mtls_client_certificate():
    """Проверяет разбор mTLS-заголовков из запроса."""
    scope = {
        "type": "http",
        "headers": [
            (b"x-proxy-secret", os.environ["PROXY_APP_SECRET"].encode()),
            (b"x-client-cert-verify", b"SUCCESS"),
            (b"x-client-cert-subject", b"CN=admin-client,O=FinancialAI,C=RU"),
            (b"x-client-cert-issuer", b"CN=FinancialAI Internal Root CA,O=FinancialAI"),
            (b"x-client-cert-serial", b"1001"),
            (b"x-client-cert-fingerprint", b"AABBCCDDEEFF"),
        ]
    }
    request = Request(scope)
    cert_info = parse_mtls_client_certificate(request)

    assert cert_info["verified"] is True
    assert cert_info["common_name"] == "admin-client"
    assert cert_info["subject"] == "CN=admin-client,O=FinancialAI,C=RU"
    assert cert_info["issuer"] == "CN=FinancialAI Internal Root CA,O=FinancialAI"
    assert cert_info["serial"] == "1001"
    assert cert_info["fingerprint"] == "AABBCCDDEEFF"
    assert cert_info["is_present"] is True


def test_parse_mtls_client_certificate_unverified_or_missing():
    """Проверяет разбор отсутствующего или непрошедшего валидацию сертификата."""
    scope = {
        "type": "http",
        "headers": [
            (b"x-proxy-secret", os.environ["PROXY_APP_SECRET"].encode()),
            (b"x-client-cert-verify", b"FAILED:certificate expired"),
        ]
    }
    request = Request(scope)
    cert_info = parse_mtls_client_certificate(request)

    assert cert_info["verified"] is False
    assert cert_info["raw_verify_status"] == "FAILED:certificate expired"
    assert cert_info["common_name"] is None


def test_verify_mtls_permissive_mode(monkeypatch):
    """
    В режиме REQUIRE_MTLS=False валидация не блокирует запросы даже без сертификата.
    """
    monkeypatch.setattr(settings, "REQUIRE_MTLS", False)
    scope = {"type": "http", "headers": []}
    request = Request(scope)

    cert_info = verify_mtls_client_certificate(request)
    assert cert_info["verified"] is False
    assert cert_info["is_present"] is False


def test_verify_mtls_strict_mode_blocks_unverified(monkeypatch):
    """
    В режиме REQUIRE_MTLS=True запросы без валидного сертификата отклоняются (401).
    """
    monkeypatch.setattr(settings, "REQUIRE_MTLS", True)
    scope = {"type": "http", "headers": []}
    request = Request(scope)

    with pytest.raises(HTTPException) as exc_info:
        verify_mtls_client_certificate(request)
    assert exc_info.value.status_code == 401
    assert "mTLS" in exc_info.value.detail


def test_verify_mtls_strict_mode_allowed_subjects(monkeypatch):
    """
    Проверяет фильтрацию по списку доверенных субъектов (ALLOWED_MTLS_SUBJECTS).
    """
    monkeypatch.setattr(settings, "REQUIRE_MTLS", True)
    monkeypatch.setattr(settings, "ALLOWED_MTLS_SUBJECTS", ["admin-client", "trusted-service"])

    # 1. Авторизованный субъект -> Успех
    auth_scope = {
        "type": "http",
        "headers": [
            (b"x-proxy-secret", os.environ["PROXY_APP_SECRET"].encode()),
            (b"x-client-cert-verify", b"SUCCESS"),
            (b"x-client-cert-subject", b"CN=admin-client,O=FinancialAI"),
        ]
    }
    res = verify_mtls_client_certificate(Request(auth_scope))
    assert res["verified"] is True
    assert res["common_name"] == "admin-client"

    # 2. Неавторизованный субъект -> 403 Forbidden
    unauth_scope = {
        "type": "http",
        "headers": [
            (b"x-proxy-secret", os.environ["PROXY_APP_SECRET"].encode()),
            (b"x-client-cert-verify", b"SUCCESS"),
            (b"x-client-cert-subject", b"CN=untrusted-client,O=FinancialAI"),
        ]
    }
    with pytest.raises(HTTPException) as exc_info:
        verify_mtls_client_certificate(Request(unauth_scope))
    assert exc_info.value.status_code == 403
    assert "не авторизован" in exc_info.value.detail

    embedded = {
        "type": "http",
        "headers": [
            (b"x-proxy-secret", os.environ["PROXY_APP_SECRET"].encode()),
            (b"x-client-cert-verify", b"SUCCESS"),
            (b"x-client-cert-subject", b"CN=not-admin-client,O=FinancialAI"),
        ],
    }
    with pytest.raises(HTTPException) as embedded_error:
        verify_mtls_client_certificate(Request(embedded))
    assert embedded_error.value.status_code == 403


def test_verify_mtls_strict_mode_allowed_issuers(monkeypatch):
    """
    Проверяет фильтрацию по списку доверенных эмитентов (ALLOWED_MTLS_ISSUERS).
    """
    monkeypatch.setattr(settings, "REQUIRE_MTLS", True)
    monkeypatch.setattr(settings, "ALLOWED_MTLS_SUBJECTS", [])
    monkeypatch.setattr(settings, "ALLOWED_MTLS_ISSUERS", ["FinancialAI Internal Root CA"])

    # 1. Доверенный эмитент -> Успех
    auth_scope = {
        "type": "http",
        "headers": [
            (b"x-proxy-secret", os.environ["PROXY_APP_SECRET"].encode()),
            (b"x-client-cert-verify", b"SUCCESS"),
            (b"x-client-cert-subject", b"CN=admin-client"),
            (b"x-client-cert-issuer", b"CN=FinancialAI Internal Root CA,O=FinancialAI"),
        ]
    }
    res = verify_mtls_client_certificate(Request(auth_scope))
    assert res["verified"] is True

    # 2. Недоверенный эмитент -> 403 Forbidden
    unauth_scope = {
        "type": "http",
        "headers": [
            (b"x-proxy-secret", os.environ["PROXY_APP_SECRET"].encode()),
            (b"x-client-cert-verify", b"SUCCESS"),
            (b"x-client-cert-subject", b"CN=admin-client"),
            (b"x-client-cert-issuer", b"CN=Attacker Rogue CA"),
        ]
    }
    with pytest.raises(HTTPException) as exc_info:
        verify_mtls_client_certificate(Request(unauth_scope))
    assert exc_info.value.status_code == 403
    assert "доверенных центров" in exc_info.value.detail

    embedded_issuer = {
        "type": "http",
        "headers": [
            (b"x-proxy-secret", os.environ["PROXY_APP_SECRET"].encode()),
            (b"x-client-cert-verify", b"SUCCESS"),
            (b"x-client-cert-subject", b"CN=admin-client"),
            (b"x-client-cert-issuer", b"CN=Not FinancialAI Internal Root CA,O=Other"),
        ],
    }
    with pytest.raises(HTTPException) as embedded_issuer_error:
        verify_mtls_client_certificate(Request(embedded_issuer))
    assert embedded_issuer_error.value.status_code == 403


# ------------------------------------------------------------------------------
# 4. Интеграционный тест эндпоинта /api/auth/mtls/status
# ------------------------------------------------------------------------------

def test_api_auth_mtls_status_endpoint(monkeypatch):
    """
    Проверяет работу HTTP-эндпоинта /api/auth/mtls/status через TestClient.
    """
    client = TestClient(app)

    # 1. Запрос без клиентского сертификата (режим permissive)
    monkeypatch.setattr(settings, "REQUIRE_MTLS", False)
    resp = client.get("/api/auth/mtls/status")
    assert resp.status_code == 200
    data = resp.json()
    assert data["mtls_required"] is False
    assert data["verified"] is False
    assert data["is_present"] is False

    # 2. Запрос с mTLS-заголовками от Caddy
    headers = {
        "X-Proxy-Secret": os.environ["PROXY_APP_SECRET"],
        "X-Client-Cert-Verify": "SUCCESS",
        "X-Client-Cert-Subject": "CN=admin-client,O=FinancialAI",
        "X-Client-Cert-Issuer": "CN=FinancialAI Internal Root CA",
        "X-Client-Cert-Serial": "20261005",
        "X-Client-Cert-Fingerprint": "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855",
    }
    resp = client.get("/api/auth/mtls/status", headers=headers)
    assert resp.status_code == 200
    data = resp.json()
    assert data["verified"] is True
    assert data["common_name"] == "admin-client"
    assert data["serial"] == "20261005"
    assert data["fingerprint"] == "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"


# ------------------------------------------------------------------------------
# 5. Тесты параметров шифрования внутренних протоколов (In-Transit Encryption)
# ------------------------------------------------------------------------------

def test_in_transit_ssl_settings():
    """
    Проверяет наличие и корректность параметров шифрования для MinIO, Redis и PostgreSQL.
    """
    assert hasattr(settings, "MINIO_SECURE")
    assert hasattr(settings, "REDIS_SSL")
    assert hasattr(settings, "POSTGRES_SSLMODE")
    security_source = (
        Path(__file__).resolve().parents[2] / "src" / "admin" / "servers" / "app" / "security" / "config.py"
    ).read_text(
        encoding="utf-8"
    )
    assert 'os.getenv("POSTGRES_SSLMODE", "verify-full")' in security_source

    from src.admin.servers.app.db import database
    assert hasattr(database, "POSTGRES_SSLMODE")


def test_zero_trust_pki_dockerfile_and_bootstrap_exist():
    """
    Проверяет наличие src/pki/Dockerfile и скрипта bootstrap_pki для изолированной генерации сертификатов в контейнере.
    """
    root_dir = Path(__file__).resolve().parents[2]
    dockerfile_ca = root_dir / "src" / "pki" / "Dockerfile"
    bootstrap_py = root_dir / "src" / "pki" / "bootstrap_pki.py"
    assert dockerfile_ca.exists(), "src/pki/Dockerfile должен существовать"
    dockerfile = dockerfile_ca.read_text(encoding="utf-8")
    assert "/export/postgres_certs" in dockerfile
    assert "/export/redis_certs" in dockerfile
    assert "/export/minio_certs" in dockerfile
    assert bootstrap_py.exists(), "src/pki/bootstrap_pki.py должен существовать"


def test_pki_bootstrap_in_transit_certificates(tmp_path, monkeypatch):
    """
    Проверяет корректность генерации полного комплекта сертификатов сервисов
    через центральный Zero-Trust PKI bootstrap engine (src.pki.bootstrap_pki).
    """
    monkeypatch.delenv("ADMIN_CERTS_DIR", raising=False)
    monkeypatch.delenv("ADMIN_CLIENT_CERTS_DIR", raising=False)
    monkeypatch.delenv("CA_PUBLIC_DIR", raising=False)
    from src.pki.bootstrap_pki import bootstrap_pki
    data_dir = tmp_path / "ca_data"
    export_dir = tmp_path / "shared_certs"
    manifest = bootstrap_pki(data_dir=data_dir, export_dir=export_dir, passphrase="test-passphrase-2026")

    assert (export_dir / "ca.crt").exists()
    assert (export_dir / "ca.crl").exists()
    assert (export_dir / "server.crt").exists()
    assert (export_dir / "server.key").exists()
    assert not (export_dir / "client.crt").exists()
    assert not (export_dir / "client.key").exists()
    assert (export_dir / "postgres.crt").exists()
    assert (export_dir / "postgres.key").exists()
    assert (export_dir / "redis.crt").exists()
    assert (export_dir / "redis.key").exists()
    assert (export_dir / "minio.crt").exists()
    assert (export_dir / "minio.key").exists()
    assert (export_dir / "minio" / "public.crt").exists()
    assert (export_dir / "minio" / "private.key").exists()
    assert (export_dir / "minio" / "CAs" / "ca.crt").exists()
    assert "root_ca" in manifest
    assert "postgres" in manifest["services"]
    assert "redis" in manifest["services"]
    assert "minio" in manifest["services"]
