"""
Комплексные тесты жизненного цикла PKI (Phase 7: test_pki_lifecycle.py).
Проверяет выпуск, валидацию X.509 расширений, цепочек доверия, изоляцию ключей CA и отзыв сертификатов (CRL).
"""

import datetime
import os
import stat
import sys
from unittest.mock import MagicMock
import pytest

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi import HTTPException, Request

# Моки внешних сервисов
for mod in ["minio", "litellm", "asyncpg", "chromadb", "psycopg2"]:
    if mod not in sys.modules:
        sys.modules[mod] = MagicMock()

# Пути
sys.path.insert(0, os.path.abspath("src/pki"))

from src.pki.bootstrap_pki import (
    LOCAL_ADMIN_DNS_NAME,
    PUBLIC_ADMIN_DNS_NAME,
    bootstrap_pki,
    certificate_remains_usable,
    validate_dns_domain,
)
from src.pki.core.ca_engine import RootCAEngine
from src.pki.core.cert_issuer import CertificateIssuer
from src.admin.servers.shared.security.mtls import _revoked_certs_memory
from src.admin.servers.app.security import (
    verify_mtls_client_identity,
    revoke_certificate_in_redis,
    is_certificate_revoked_in_redis,
)


@pytest.fixture(autouse=True)
def clean_revoked_memory():
    """Очищает локальный in-memory кэш отозванных сертификатов перед каждым тестом."""
    _revoked_certs_memory.clear()
    yield
    _revoked_certs_memory.clear()


@pytest.fixture
def pki_test_env(tmp_path, monkeypatch):
    """Инициализирует тестовое изолированное окружение PKI."""
    for env_name in (
        "ADMIN_CERTS_DIR",
        "ADMIN_CLIENT_CERTS_DIR",
        "CA_PUBLIC_DIR",
        "EDGE_CERTS_DIR",
        "CADDY_INTERNAL_CERTS_DIR",
        "AGENT_RUNTIME_CERTS_DIR",
        "POSTGRES_CERTS_DIR",
        "REDIS_CERTS_DIR",
        "MINIO_CERTS_DIR",
        "ADMIN_DOMAIN",
        "ADMIN_LOCAL_DOMAIN",
        "ISOLATE_PRIVATE_KEYS",
        "ISOLATE_ADMIN_CLIENT_KEY",
        "REVOKE_SERIALS",
    ):
        monkeypatch.delenv(env_name, raising=False)
    data_dir = tmp_path / "ca_data"
    export_dir = tmp_path / "certs_export"
    passphrase = "StrictProductionPassphrase_2026_Test!"

    manifest = bootstrap_pki(
        data_dir=data_dir,
        export_dir=export_dir,
        passphrase=passphrase,
        force=True
    )
    return {
        "data_dir": data_dir,
        "export_dir": export_dir,
        "passphrase": passphrase,
        "manifest": manifest
    }


def test_rag_certificate_migrates_once_without_legacy_keys(pki_test_env, monkeypatch, tmp_path):
    """Переносит только проверенную пару RAG и не перечитывает старый том после переноса."""
    old = pki_test_env["export_dir"] / "agent_runtime_certs"
    destination = tmp_path / "new-runtime"
    monkeypatch.setenv("LEGACY_RUNTIME_CERTS_DIR", str(old))
    monkeypatch.setenv("AGENT_RUNTIME_CERTS_DIR", str(destination))
    monkeypatch.setenv("ISOLATE_PRIVATE_KEYS", "true")
    source = old / "rag_runtime.key"
    prior = source.read_bytes()
    source.unlink()
    arguments = {
        "data_dir": pki_test_env["data_dir"],
        "export_dir": pki_test_env["export_dir"],
        "passphrase": pki_test_env["passphrase"],
        "force": False,
    }
    with pytest.raises(ValueError, match="Неполный комплект"):
        bootstrap_pki(**arguments)
    source.write_bytes(b"broken")
    with pytest.raises(ValueError, match="не прошли проверку"):
        bootstrap_pki(**arguments)
    source.write_bytes(prior)
    migrated = bootstrap_pki(**arguments)
    assert migrated["services"]["rag-runtime"]["status"] == "VALID"
    assert (destination / "rag_runtime.key").read_bytes() == prior
    assert {file.name for file in destination.glob("*.key")} == {"rag_runtime.key"}
    assert bootstrap_pki(**arguments)["services"]["rag-runtime"]["serial"] == (
        pki_test_env["manifest"]["services"]["rag-runtime"]["serial"]
    )


@pytest.mark.parametrize("survivor", ["rag_runtime.crt", "rag_runtime.key"])
def test_interrupted_rag_migration_preserves_serial_and_rejects_conflict(
    pki_test_env, monkeypatch, tmp_path, survivor,
):
    """Восстанавливает каждую половину пары без отзыва, при конфликте оставляет том без изменений."""
    export = pki_test_env["export_dir"]
    old = tmp_path / "legacy"
    target = tmp_path / "runtime"
    old.mkdir()
    target.mkdir()
    for name in ("rag_runtime.crt", "rag_runtime.key"):
        (old / name).write_bytes((export / name).read_bytes())
    # Повторяет запуск с изоляцией, при котором запасной ключ отсутствует в общем томе.
    (export / "rag_runtime.key").unlink()
    (export / "agent_runtime_certs" / "rag_runtime.key").unlink()
    monkeypatch.setenv("LEGACY_RUNTIME_CERTS_DIR", str(old))
    monkeypatch.setenv("AGENT_RUNTIME_CERTS_DIR", str(target))
    monkeypatch.setenv("ISOLATE_PRIVATE_KEYS", "true")
    arguments = {
        "data_dir": pki_test_env["data_dir"],
        "export_dir": export,
        "passphrase": pki_test_env["passphrase"],
        "force": False,
    }
    serial = pki_test_env["manifest"]["services"]["rag-runtime"]["serial"]
    fingerprint = (export / "rag_runtime.sha256").read_bytes()
    crl_before = (export / "ca.crl").read_bytes()
    (target / survivor).write_bytes(b"conflict")
    with pytest.raises(ValueError, match="Конфликт материалов"):
        bootstrap_pki(**arguments)
    assert list(target.iterdir()) == [target / survivor]
    assert (target / survivor).read_bytes() == b"conflict"
    assert (export / "ca.crl").read_bytes() == crl_before
    assert (export / "rag_runtime.sha256").read_bytes() == fingerprint

    (target / survivor).write_bytes((old / survivor).read_bytes())
    result = bootstrap_pki(**arguments)["services"]["rag-runtime"]
    assert result["serial"] == serial and result["status"] == "VALID"
    assert (export / "rag_runtime.sha256").read_bytes() == fingerprint
    crl = x509.load_pem_x509_crl((export / "ca.crl").read_bytes())
    assert crl.get_revoked_certificate_by_serial_number(serial) is None
    for name in ("rag_runtime.crt", "rag_runtime.key"):
        assert (target / name).read_bytes() == (old / name).read_bytes()


def test_pki_bootstrap_full_lifecycle(pki_test_env):
    """Проверяет полный цикл bootstrap PKI: наличие корневого CA, всех сервисных сертификатов и MinIO структуры."""
    export_dir = pki_test_env["export_dir"]
    manifest = pki_test_env["manifest"]

    assert (export_dir / "ca.crt").exists()
    assert (pki_test_env["data_dir"] / "ca.key").exists()

    service_files = [
        "admin_server",
        "caddy",
        "caddy_internal",
        "rag_runtime",
        "postgres",
        "redis",
        "minio",
    ]
    for svc in service_files:
        assert (export_dir / f"{svc}.crt").exists()
        assert (export_dir / f"{svc}.key").exists()

    expected_manifest_services = [
        "admin-server",
        "caddy",
        "caddy-internal",
        "rag-runtime",
        "postgres",
        "redis",
        "minio",
    ]
    for svc in expected_manifest_services:
        assert svc in manifest["services"]
        assert manifest["services"][svc]["status"] == "ISSUED"
    assert "admin-client" not in manifest["services"]
    assert not (export_dir / "admin_client_certs").exists()
    assert not (export_dir / "admin_client.key").exists()
    assert not (export_dir / "client.key").exists()

    # Проверка отпечатка rag_runtime.sha256
    assert (export_dir / "rag_runtime.sha256").is_file()
    assert (export_dir / "ca_public" / "rag_runtime.sha256").is_file()
    assert (export_dir / "admin_certs" / "rag_runtime.sha256").is_file()

    # Проверка структуры MinIO
    assert (export_dir / "minio" / "public.crt").exists()
    assert (export_dir / "minio" / "private.key").exists()
    assert (export_dir / "minio" / "CAs" / "ca.crt").exists()


def test_bootstrap_sets_mode_0600_on_private_keys(tmp_path, monkeypatch):
    """Проверяет, что после copyfile каждый закрытый ключ получает режим 0600."""
    import sys

    bootstrap_module = sys.modules["src.pki.bootstrap_pki"]
    recorded: list[tuple[str, int]] = []
    original_chmod = bootstrap_module.os.chmod

    def spy_chmod(path, mode):
        recorded.append((os.fspath(path), mode))
        return original_chmod(path, mode)

    monkeypatch.setattr(bootstrap_module.os, "chmod", spy_chmod)
    for env_name in (
        "ADMIN_CERTS_DIR",
        "ADMIN_CLIENT_CERTS_DIR",
        "CA_PUBLIC_DIR",
        "EDGE_CERTS_DIR",
        "CADDY_INTERNAL_CERTS_DIR",
        "AGENT_RUNTIME_CERTS_DIR",
        "POSTGRES_CERTS_DIR",
        "REDIS_CERTS_DIR",
        "MINIO_CERTS_DIR",
        "ADMIN_DOMAIN",
        "ADMIN_LOCAL_DOMAIN",
        "ISOLATE_PRIVATE_KEYS",
        "ISOLATE_ADMIN_CLIENT_KEY",
        "REVOKE_SERIALS",
    ):
        monkeypatch.delenv(env_name, raising=False)

    export_dir = tmp_path / "certs_export"
    bootstrap_pki(
        data_dir=tmp_path / "ca_data",
        export_dir=export_dir,
        passphrase="StrictProductionPassphrase_2026_Test!",
        force=True,
    )

    key_records = [(path, mode) for path, mode in recorded if path.endswith(".key")]
    assert key_records
    assert {mode for _, mode in key_records} == {0o600}
    normalized = [path.replace("\\", "/") for path, _ in key_records]
    assert any(path.endswith("minio/private.key") for path in normalized)
    assert (export_dir / "minio" / "private.key").is_file()


def test_pki_x509_extensions_and_key_usage(pki_test_env):
    """Проверяет корректность расширений X.509 v3: BasicConstraints, KeyUsage и ExtendedKeyUsage."""
    export_dir = pki_test_env["export_dir"]

    # 1. Корневой сертификат (Root CA)
    ca_bytes = (export_dir / "ca.crt").read_bytes()
    ca_cert = x509.load_pem_x509_certificate(ca_bytes)

    bc = ca_cert.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS).value
    assert bc.ca is True

    ca_ku = ca_cert.extensions.get_extension_for_oid(x509.ExtensionOID.KEY_USAGE).value
    assert ca_ku.key_cert_sign is True
    assert ca_ku.crl_sign is True

    # 2. Серверный сертификат (admin_server.crt)
    server_bytes = (export_dir / "admin_server.crt").read_bytes()
    server_cert = x509.load_pem_x509_certificate(server_bytes)
    server_bc = server_cert.extensions.get_extension_for_oid(x509.ExtensionOID.BASIC_CONSTRAINTS).value
    assert server_bc.ca is False

    server_eku = server_cert.extensions.get_extension_for_oid(x509.ExtensionOID.EXTENDED_KEY_USAGE).value
    assert ExtendedKeyUsageOID.SERVER_AUTH in server_eku
    server_san = server_cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert PUBLIC_ADMIN_DNS_NAME in server_san.get_values_for_type(x509.DNSName)
    admin_dir = export_dir / "admin_certs"
    assert (admin_dir / "admin_server.crt").exists()
    assert (admin_dir / "admin_server.key").exists()
    assert not (admin_dir / "admin_client.key").exists()
    assert not (admin_dir / "worker.key").exists()
    edge_dir = export_dir / "edge_certs"
    assert (edge_dir / "caddy.crt").exists()
    assert (edge_dir / "caddy.key").exists()
    assert not (edge_dir / "admin_server.key").exists()

    # 3. Клиентский сертификат чтения RAG
    client_bytes = (export_dir / "rag_runtime.crt").read_bytes()
    client_cert = x509.load_pem_x509_certificate(client_bytes)
    client_eku = client_cert.extensions.get_extension_for_oid(x509.ExtensionOID.EXTENDED_KEY_USAGE).value
    assert ExtendedKeyUsageOID.CLIENT_AUTH in client_eku


def test_pki_chain_validation_across_all_services(pki_test_env):
    """Проверяет валидацию цепочки доверия X.509 всех выпущенных сертификатов по Root CA."""
    export_dir = pki_test_env["export_dir"]
    root = x509.load_pem_x509_certificate((export_dir / "ca.crt").read_bytes())

    for svc in [
        "admin_server",
        "caddy",
        "caddy_internal",
        "rag_runtime",
        "postgres",
        "redis",
        "minio",
    ]:
        x509.load_pem_x509_certificate((export_dir / f"{svc}.crt").read_bytes()).verify_directly_issued_by(root)


def test_pki_crl_revocation_blocks_access(pki_test_env):
    """Проверяет сценарий отзыва сертификата (CRL) и блокировку доступа через verify_mtls_client_identity."""
    export_dir = pki_test_env["export_dir"]
    client_cert_path = export_dir / "rag_runtime.crt"
    client_cert = x509.load_pem_x509_certificate(client_cert_path.read_bytes())
    serial = str(client_cert.serial_number)

    # 1. До отзыва сертификат не заблокирован
    assert is_certificate_revoked_in_redis(serial) is False

    # 2. Отзываем сертификат
    revoke_certificate_in_redis(serial, reason="key_compromise")
    assert is_certificate_revoked_in_redis(serial) is True

    # 3. verify_mtls_client_identity блокирует запрос с отозванным серийным номером (HTTP 401)
    req = Request({
        "type": "http",
        "method": "POST",
        "url": "http://testserver/api/v2/rag/uploads",
        "headers": [
            (b"x-proxy-secret", os.environ["PROXY_APP_SECRET"].encode()),
            (b"x-client-cert-verify", b"SUCCESS"),
            (b"x-client-cert-subject", b"CN=superadmin-workstation"),
            (b"x-client-cert-serial", serial.encode("utf-8")),
        ]
    })

    with pytest.raises(HTTPException) as exc_info:
        verify_mtls_client_identity(req)
    assert exc_info.value.status_code == 401
    assert "отозван" in exc_info.value.detail.lower()


def test_pki_zero_trust_key_isolation(pki_test_env):
    """Проверяет изоляцию ключа Root CA: сервисы загружают только свой ключ и ca.crt, без доступа к ca.key."""
    export_dir = pki_test_env["export_dir"]

    for directory in ("admin_certs", "agent_runtime_certs", "redis_certs", "postgres_certs", "edge_certs"):
        assert (export_dir / directory / "ca.crt").is_file()
        assert not (export_dir / directory / "ca.key").exists()
    assert not (export_dir / "bank_certs").exists()


def _self_signed_certificate(dns_names: list[str], days: int, now: datetime.datetime) -> x509.Certificate:
    """Выпускает самоподписанный сертификат для проверки решения о перевыпуске."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "admin-server")])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now)
        .not_valid_after(now + datetime.timedelta(days=days))
    )
    if dns_names:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(item) for item in dns_names]),
            critical=False,
        )
    return builder.sign(key, hashes.SHA256())


def test_certificate_without_public_name_is_reissued():
    """Проверяет, что сертификат без публичного имени администратора не остаётся в обороте."""
    now = datetime.datetime.now(datetime.UTC)
    missing_name = _self_signed_certificate(["admin-server", "localhost"], days=200, now=now)
    assert certificate_remains_usable(missing_name, [PUBLIC_ADMIN_DNS_NAME, "localhost"], now) is False

    covered = _self_signed_certificate([PUBLIC_ADMIN_DNS_NAME, "localhost"], days=200, now=now)
    assert certificate_remains_usable(covered, [PUBLIC_ADMIN_DNS_NAME], now) is True

    expiring = _self_signed_certificate([PUBLIC_ADMIN_DNS_NAME], days=10, now=now)
    assert certificate_remains_usable(expiring, [PUBLIC_ADMIN_DNS_NAME], now) is False


def test_admin_certificate_with_public_name_is_reused(pki_test_env):
    """Проверяет, что повторный выпуск оставляет сертификат с публичным именем."""
    second = bootstrap_pki(
        data_dir=pki_test_env["data_dir"],
        export_dir=pki_test_env["export_dir"],
        passphrase=pki_test_env["passphrase"],
        force=False,
    )
    first_serial = pki_test_env["manifest"]["services"]["admin-server"]["serial"]
    assert second["services"]["admin-server"]["status"] == "VALID"
    assert second["services"]["admin-server"]["serial"] == first_serial


def test_replaced_client_certificate_is_rejected_by_crl(pki_test_env, monkeypatch):
    """Проверяет, что заменённый клиентский сертификат попадает в CRL и больше не проходит проверку."""
    export_dir = pki_test_env["export_dir"]
    old_bytes = (export_dir / "rag_runtime.crt").read_bytes()
    old_cert = x509.load_pem_x509_certificate(old_bytes)
    (export_dir / "rag_runtime.key").unlink()
    bootstrap_pki(
        data_dir=pki_test_env["data_dir"],
        export_dir=export_dir,
        passphrase=pki_test_env["passphrase"],
        force=False,
    )

    revocation_list = x509.load_pem_x509_crl((export_dir / "ca.crl").read_bytes())
    assert revocation_list.get_revoked_certificate_by_serial_number(old_cert.serial_number) is not None
    assert (export_dir / "admin_certs" / "ca.crl").is_file()
    root = x509.load_pem_x509_certificate((export_dir / "ca.crt").read_bytes())
    assert revocation_list.is_signature_valid(root.public_key())
    renewed = x509.load_pem_x509_certificate((export_dir / "rag_runtime.crt").read_bytes())
    renewed.verify_directly_issued_by(root)
    assert revocation_list.get_revoked_certificate_by_serial_number(renewed.serial_number) is None

    monkeypatch.setenv("CRL_PATH", str(export_dir / "ca.crl"))
    monkeypatch.setenv("ROOT_CA_CERT_PATH", str(export_dir / "ca.crt"))
    monkeypatch.setenv("STRICT_SECURITY", "false")
    request = Request(
        {
            "type": "http",
            "method": "GET",
            "url": "http://testserver/api/health",
            "headers": [
                (b"x-proxy-secret", os.environ["PROXY_APP_SECRET"].encode()),
                (b"x-client-cert-verify", b"SUCCESS"),
                (b"x-client-cert-subject", b"CN=superadmin-workstation"),
                (b"x-client-cert-serial", str(old_cert.serial_number).encode("utf-8")),
            ],
        }
    )
    with pytest.raises(HTTPException) as revoked:
        verify_mtls_client_identity(request)
    assert revoked.value.status_code == 401


def test_certificate_revoke_fails_closed_without_redis(monkeypatch):
    """Не подтверждает отзыв сертификата, если строгий режим не записал его в Redis."""

    class BrokenRedis:
        def setex(self, *_args, **_kwargs):
            raise ConnectionError("redis down")

        def publish(self, *_args, **_kwargs):
            return 1

    monkeypatch.setenv("STRICT_SECURITY", "true")
    monkeypatch.setattr("src.admin.servers.app.security.config.redis_blacklist", None)
    with pytest.raises(HTTPException) as missing:
        revoke_certificate_in_redis(serial="5150")
    assert missing.value.status_code == 503

    with pytest.raises(HTTPException) as broken:
        revoke_certificate_in_redis(serial="5151", redis_conn=BrokenRedis())
    assert broken.value.status_code == 503


def test_assign_private_key_owner_sets_service_uid(tmp_path, monkeypatch):
    """Отдаёт закрытые ключи выделенного тома пользователю целевого сервиса."""
    from pathlib import Path

    bootstrap_module = sys.modules["src.pki.bootstrap_pki"]

    key_file = tmp_path / "worker.key"
    cert_file = tmp_path / "worker.crt"
    key_file.write_text("key", encoding="utf-8")
    cert_file.write_text("cert", encoding="utf-8")
    recorded: list[tuple[str, int, int]] = []
    monkeypatch.setattr(bootstrap_module.os, "geteuid", lambda: 0, raising=False)
    monkeypatch.setattr(
        bootstrap_module.os,
        "chown",
        lambda path, uid, gid: recorded.append((Path(path).name, uid, gid)),
        raising=False,
    )

    bootstrap_module.assign_private_key_owner(tmp_path, 10001, 10001)

    assert recorded == [("worker.key", 10001, 10001)]
    assert bootstrap_module.KEY_OWNER_BY_DIRECTORY["AGENT_RUNTIME_CERTS_DIR"] == (10001, 10001)
    assert bootstrap_module.KEY_OWNER_BY_DIRECTORY["ADMIN_CERTS_DIR"] == (10001, 10001)
    assert bootstrap_module.KEY_OWNER_BY_DIRECTORY["AGENT_RUNTIME_CERTS_DIR"] == (10001, 10001)
    assert bootstrap_module.KEY_OWNER_BY_DIRECTORY["CADDY_INTERNAL_CERTS_DIR"] == (0, 0)
    assert bootstrap_module.KEY_OWNER_BY_DIRECTORY["EDGE_CERTS_DIR"] == (0, 0)
    assert bootstrap_module.KEY_OWNER_BY_DIRECTORY["REDIS_CERTS_DIR"] == (999, 1000)


def test_pki_caddy_internal_and_agent_runtime_cert_isolation(pki_test_env):
    """Проверяет сертификаты caddy_internal, rag_runtime и строгую изоляцию их томов."""
    export_dir = pki_test_env["export_dir"]
    ca_cert = x509.load_pem_x509_certificate((export_dir / "ca.crt").read_bytes())

    caddy_internal = x509.load_pem_x509_certificate((export_dir / "caddy_internal.crt").read_bytes())
    caddy_eku = caddy_internal.extensions.get_extension_for_oid(x509.ExtensionOID.EXTENDED_KEY_USAGE).value
    assert ExtendedKeyUsageOID.SERVER_AUTH in caddy_eku
    caddy_san = caddy_internal.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    dns_names = set(caddy_san.get_values_for_type(x509.DNSName))
    assert dns_names == {"admin-server.internal", "rag-api.internal"}

    caddy_internal_dir = export_dir / "caddy_internal_certs"
    assert sorted(p.name for p in caddy_internal_dir.iterdir()) == [
        "ca.crt",
        "caddy_internal.crt",
        "caddy_internal.key",
    ]

    rag_runtime = x509.load_pem_x509_certificate((export_dir / "rag_runtime.crt").read_bytes())
    assert rag_runtime.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "agent-runtime-rag"
    assert rag_runtime.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)[0].value == (
        "Financial AI RAG Reader"
    )
    assert ExtendedKeyUsageOID.CLIENT_AUTH in (
        rag_runtime.extensions.get_extension_for_oid(x509.ExtensionOID.EXTENDED_KEY_USAGE).value
    )

    expected_sha = rag_runtime.fingerprint(hashes.SHA256()).hex()
    assert (export_dir / "rag_runtime.sha256").read_text(encoding="utf-8").strip() == expected_sha
    assert (export_dir / "ca_public" / "rag_runtime.sha256").read_text(encoding="utf-8").strip() == expected_sha
    assert (export_dir / "admin_certs" / "rag_runtime.sha256").read_text(encoding="utf-8").strip() == expected_sha

    caddy_internal.verify_directly_issued_by(ca_cert)
    rag_runtime.verify_directly_issued_by(ca_cert)
    assert caddy_internal.issuer == ca_cert.subject

    agent_dir = export_dir / "agent_runtime_certs"
    assert sorted(p.name for p in agent_dir.iterdir()) == [
        "admin_server.crt",
        "ca.crt",
        "rag_runtime.crt",
        "rag_runtime.key",
    ]
    assert not any(
        (agent_dir / forbidden).exists()
        for forbidden in ("ca.key", "admin_server.key", "worker.key", "admin_client.key", "caddy_internal.key")
    )


def test_bootstrap_pki_isolated_private_keys_idempotent_second_run(tmp_path, monkeypatch):
    """Проверяет идемпотентность повторного bootstrap_pki(force=False) при ISOLATE_PRIVATE_KEYS=true."""
    bootstrap_module = sys.modules["src.pki.bootstrap_pki"]
    dirs = {
        "CA_PUBLIC_DIR": tmp_path / "ca_public",
        "ADMIN_CERTS_DIR": tmp_path / "admin_certs",
        "EDGE_CERTS_DIR": tmp_path / "edge_certs",
        "CADDY_INTERNAL_CERTS_DIR": tmp_path / "caddy_internal_certs",
        "RAG_API_CERTS_DIR": tmp_path / "rag_api_certs",
        "RAG_DRIVER_CERTS_DIR": tmp_path / "rag_driver_certs",
        "AGENT_RUNTIME_CERTS_DIR": tmp_path / "agent_runtime_certs",
        "ADMIN_CLIENT_CERTS_DIR": tmp_path / "admin_client_certs",
        "POSTGRES_CERTS_DIR": tmp_path / "postgres_certs",
        "REDIS_CERTS_DIR": tmp_path / "redis_certs",
        "MINIO_CERTS_DIR": tmp_path / "minio_certs",
    }
    for env_key, dir_path in dirs.items():
        monkeypatch.setenv(env_key, str(dir_path))
    monkeypatch.setenv("ISOLATE_ADMIN_CLIENT_KEY", "true")
    monkeypatch.setenv("ISOLATE_PRIVATE_KEYS", "true")
    monkeypatch.delenv("ADMIN_DOMAIN", raising=False)
    monkeypatch.delenv("ADMIN_LOCAL_DOMAIN", raising=False)
    monkeypatch.delenv("REVOKE_SERIALS", raising=False)

    chmod_calls: list[tuple[str, int]] = []
    original_chmod = bootstrap_module.os.chmod

    def spy_chmod(path, mode):
        chmod_calls.append((os.fspath(path), mode))
        return original_chmod(path, mode)

    monkeypatch.setattr(bootstrap_module.os, "chmod", spy_chmod)

    data_dir = tmp_path / "ca_data"
    export_dir = tmp_path / "shared_certs"
    passphrase = "StrictIsolationIdempotent_2026!"

    first = bootstrap_pki(data_dir=data_dir, export_dir=export_dir, passphrase=passphrase, force=True)
    assert all(entry["status"] == "ISSUED" for entry in first["services"].values())
    assert list(export_dir.rglob("*.key")) == []

    first_serials = {name: info["serial"] for name, info in first["services"].items()}
    first_rag_sha = (dirs["CA_PUBLIC_DIR"] / "rag_runtime.sha256").read_text(encoding="utf-8")
    chmod_calls.clear()

    second = bootstrap_pki(data_dir=data_dir, export_dir=export_dir, passphrase=passphrase, force=False)

    assert set(second["services"]) == set(first["services"])
    for name, info in second["services"].items():
        assert info["status"] == "VALID", f"Сертификат {name} не должен перевыпускаться при повторном запуске"
        assert info["serial"] == first_serials[name]

    assert list(export_dir.rglob("*.key")) == []
    assert not (export_dir / "admin_client_certs").exists()

    for crl_path in (
        export_dir / "ca.crl",
        dirs["CA_PUBLIC_DIR"] / "ca.crl",
        dirs["ADMIN_CERTS_DIR"] / "ca.crl",
    ):
        crl = x509.load_pem_x509_crl(crl_path.read_bytes())
        assert len(list(crl)) == 0

    expected_files = {
        "CA_PUBLIC_DIR": ["ca.crl", "ca.crt", "rag_runtime.sha256"],
        "ADMIN_CERTS_DIR": [
            "admin_server.crt", "admin_server.key", "ca.crl", "ca.crt", "rag_driver.sha256", "rag_runtime.sha256",
        ],
        "RAG_API_CERTS_DIR": ["ca.crl", "ca.crt", "rag_api.crt", "rag_api.key", "rag_driver.sha256", "rag_runtime.sha256"],
        "RAG_DRIVER_CERTS_DIR": ["admin_server.crt", "ca.crt", "rag_driver.crt", "rag_driver.key"],
        "EDGE_CERTS_DIR": ["ca.crt", "caddy.crt", "caddy.key"],
        "CADDY_INTERNAL_CERTS_DIR": ["ca.crt", "caddy_internal.crt", "caddy_internal.key"],
        "AGENT_RUNTIME_CERTS_DIR": [
            "admin_server.crt",
            "ca.crt",
            "rag_runtime.crt",
            "rag_runtime.key",
        ],
        "POSTGRES_CERTS_DIR": ["ca.crt", "postgres.crt", "postgres.key"],
        "REDIS_CERTS_DIR": ["ca.crt", "redis.crt", "redis.key"],
    }
    for env_key, names in expected_files.items():
        assert sorted(p.name for p in dirs[env_key].iterdir()) == names
    assert not dirs["ADMIN_CLIENT_CERTS_DIR"].exists()

    minio_root = dirs["MINIO_CERTS_DIR"]
    assert (minio_root / "ca.crt").is_file()
    assert (minio_root / "minio" / "public.crt").is_file()
    assert (minio_root / "minio" / "private.key").is_file()
    assert (minio_root / "minio" / "CAs" / "ca.crt").is_file()

    assert (dirs["CA_PUBLIC_DIR"] / "rag_runtime.sha256").read_text(encoding="utf-8") == first_rag_sha
    assert (dirs["ADMIN_CERTS_DIR"] / "rag_runtime.sha256").read_text(encoding="utf-8") == first_rag_sha
    assert second["services"]["rag-runtime"]["sha256"] == first_rag_sha.strip()
    driver_pin = (dirs["ADMIN_CERTS_DIR"] / "rag_driver.sha256").read_text(encoding="utf-8").strip()
    assert driver_pin == second["services"]["rag-driver"]["sha256"] != first_rag_sha.strip()

    key_chmod_modes = {mode for path, mode in chmod_calls if path.endswith(".key")}
    assert key_chmod_modes == {0o600}
    for dir_path in dirs.values():
        for key_path in dir_path.rglob("*.key"):
            if os.name == "posix":
                assert stat.S_IMODE(key_path.stat().st_mode) == 0o600

    ca = x509.load_pem_x509_certificate((dirs["CA_PUBLIC_DIR"] / "ca.crt").read_bytes())
    crl = x509.load_pem_x509_crl((dirs["CA_PUBLIC_DIR"] / "ca.crl").read_bytes())
    assert crl.is_signature_valid(ca.public_key())
    for cert_path in (
        dirs["ADMIN_CERTS_DIR"] / "admin_server.crt",
        dirs["EDGE_CERTS_DIR"] / "caddy.crt",
        dirs["CADDY_INTERNAL_CERTS_DIR"] / "caddy_internal.crt",
        dirs["AGENT_RUNTIME_CERTS_DIR"] / "rag_runtime.crt",
        dirs["POSTGRES_CERTS_DIR"] / "postgres.crt",
        dirs["REDIS_CERTS_DIR"] / "redis.crt",
        dirs["MINIO_CERTS_DIR"] / "minio" / "public.crt",
    ):
        certificate = x509.load_pem_x509_certificate(cert_path.read_bytes())
        certificate.verify_directly_issued_by(ca)
        assert crl.get_revoked_certificate_by_serial_number(certificate.serial_number) is None


def test_bootstrap_pki_isolated_reissues_only_missing_key_and_revoked_serial(tmp_path, monkeypatch):
    """Проверяет точечный перевыпуск и отзыв только проблемных сертификатов при ISOLATE_PRIVATE_KEYS=true."""
    dirs = {
        "CA_PUBLIC_DIR": tmp_path / "ca_public",
        "ADMIN_CERTS_DIR": tmp_path / "admin_certs",
        "EDGE_CERTS_DIR": tmp_path / "edge_certs",
        "CADDY_INTERNAL_CERTS_DIR": tmp_path / "caddy_internal_certs",
        "RAG_API_CERTS_DIR": tmp_path / "rag_api_certs",
        "RAG_DRIVER_CERTS_DIR": tmp_path / "rag_driver_certs",
        "AGENT_RUNTIME_CERTS_DIR": tmp_path / "agent_runtime_certs",
        "ADMIN_CLIENT_CERTS_DIR": tmp_path / "admin_client_certs",
        "POSTGRES_CERTS_DIR": tmp_path / "postgres_certs",
        "REDIS_CERTS_DIR": tmp_path / "redis_certs",
        "MINIO_CERTS_DIR": tmp_path / "minio_certs",
    }
    for env_key, dir_path in dirs.items():
        monkeypatch.setenv(env_key, str(dir_path))
    monkeypatch.setenv("ISOLATE_ADMIN_CLIENT_KEY", "true")
    monkeypatch.setenv("ISOLATE_PRIVATE_KEYS", "true")
    monkeypatch.delenv("ADMIN_DOMAIN", raising=False)
    monkeypatch.delenv("ADMIN_LOCAL_DOMAIN", raising=False)

    data_dir = tmp_path / "ca_data"
    export_dir = tmp_path / "shared_certs"
    passphrase = "StrictIsolationSelective_2026!"

    first = bootstrap_pki(data_dir=data_dir, export_dir=export_dir, passphrase=passphrase, force=True)
    revoked_caddy_serial = first["services"]["caddy"]["serial"]
    old_runtime_serial = first["services"]["rag-runtime"]["serial"]

    (dirs["AGENT_RUNTIME_CERTS_DIR"] / "rag_runtime.key").unlink()
    monkeypatch.setenv("REVOKE_SERIALS", str(revoked_caddy_serial))

    second = bootstrap_pki(data_dir=data_dir, export_dir=export_dir, passphrase=passphrase, force=False)
    assert second["services"]["rag-runtime"]["status"] == "ISSUED"
    assert second["services"]["rag-runtime"]["serial"] != old_runtime_serial
    assert second["services"]["caddy"]["status"] == "ISSUED"
    assert second["services"]["caddy"]["serial"] != revoked_caddy_serial

    for unchanged in (
        "admin-server",
        "postgres",
        "redis",
        "minio",
        "caddy-internal",
    ):
        assert second["services"][unchanged]["status"] == "VALID"
        assert second["services"][unchanged]["serial"] == first["services"][unchanged]["serial"]

    crl = x509.load_pem_x509_crl((dirs["CA_PUBLIC_DIR"] / "ca.crl").read_bytes())
    revoked_numbers = {entry.serial_number for entry in crl}
    assert revoked_numbers == {revoked_caddy_serial, old_runtime_serial}
    assert list(export_dir.rglob("*.key")) == []


def test_bootstrap_reuses_legacy_admin_pem_without_replacing_missing_key(pki_test_env, monkeypatch, tmp_path):
    """Сохраняет действующую PEM-пару в отдельном томе и пропускает выпуск при потере ключа."""
    data_dir = pki_test_env["data_dir"]
    export_dir = pki_test_env["export_dir"]
    passphrase = pki_test_env["passphrase"]
    admin_client_dir = tmp_path / "dedicated_admin_client_certs"
    admin_client_dir.mkdir()
    cert_path = admin_client_dir / "admin_client.crt"
    key_path = admin_client_dir / "admin_client.key"
    issuer = CertificateIssuer(RootCAEngine(data_dir, passphrase))
    cert, key = issuer.issue_certificate(
        common_name="superadmin-workstation",
        role="admin_operator",
        san_dns_names=["localhost"],
        validity_days=7,
        is_server=False,
        is_client=True,
    )
    issuer.save_cert_and_key(cert, key, cert_path, key_path)
    original_cert = cert_path.read_bytes()
    original_key = key_path.read_bytes()
    monkeypatch.setenv("ADMIN_CLIENT_CERTS_DIR", str(admin_client_dir))
    monkeypatch.setenv("ISOLATE_PRIVATE_KEYS", "true")

    reused = bootstrap_pki(data_dir, export_dir, passphrase)

    assert reused["services"]["admin-client"]["status"] == "VALID"
    assert reused["services"]["admin-client"]["serial"] == cert.serial_number
    assert cert_path.read_bytes() == original_cert
    assert key_path.read_bytes() == original_key
    assert not (export_dir / "admin_client.key").exists()
    assert not (export_dir / "client.key").exists()

    key_path.unlink()
    skipped = bootstrap_pki(data_dir, export_dir, passphrase)

    assert "admin-client" not in skipped["services"]
    assert cert_path.read_bytes() == original_cert
    assert not key_path.exists()


def test_force_bootstrap_pki_resets_revoked_registry_and_clears_old_crl(tmp_path, monkeypatch):
    """Проверяет, что force=True сбрасывает revoked.json и очищает ca.crl от старых серийников прежнего CA."""
    dirs = {
        "CA_PUBLIC_DIR": tmp_path / "ca_public",
        "ADMIN_CERTS_DIR": tmp_path / "admin_certs",
        "EDGE_CERTS_DIR": tmp_path / "edge_certs",
        "CADDY_INTERNAL_CERTS_DIR": tmp_path / "caddy_internal_certs",
        "RAG_API_CERTS_DIR": tmp_path / "rag_api_certs",
        "RAG_DRIVER_CERTS_DIR": tmp_path / "rag_driver_certs",
        "AGENT_RUNTIME_CERTS_DIR": tmp_path / "agent_runtime_certs",
        "ADMIN_CLIENT_CERTS_DIR": tmp_path / "admin_client_certs",
        "POSTGRES_CERTS_DIR": tmp_path / "postgres_certs",
        "REDIS_CERTS_DIR": tmp_path / "redis_certs",
        "MINIO_CERTS_DIR": tmp_path / "minio_certs",
    }
    for env_key, dir_path in dirs.items():
        monkeypatch.setenv(env_key, str(dir_path))
    monkeypatch.setenv("ISOLATE_ADMIN_CLIENT_KEY", "true")
    monkeypatch.setenv("ISOLATE_PRIVATE_KEYS", "true")
    monkeypatch.delenv("ADMIN_DOMAIN", raising=False)
    monkeypatch.delenv("ADMIN_LOCAL_DOMAIN", raising=False)
    monkeypatch.delenv("REVOKE_SERIALS", raising=False)

    data_dir = tmp_path / "ca_data"
    export_dir = tmp_path / "shared_certs"
    passphrase = "StrictForceResetRevoked_2026!"

    # 1. Инициализируем первый Root CA и отзываем серийный номер старого сертификата.
    first = bootstrap_pki(data_dir=data_dir, export_dir=export_dir, passphrase=passphrase, force=True)
    old_root_pem = (export_dir / "ca.crt").read_bytes()
    old_caddy_serial = first["services"]["caddy"]["serial"]
    monkeypatch.setenv("REVOKE_SERIALS", str(old_caddy_serial))
    bootstrap_pki(data_dir=data_dir, export_dir=export_dir, passphrase=passphrase, force=False)
    monkeypatch.delenv("REVOKE_SERIALS", raising=False)

    assert (data_dir / "revoked.json").is_file()
    old_crl = x509.load_pem_x509_crl((export_dir / "ca.crl").read_bytes())
    assert old_crl.get_revoked_certificate_by_serial_number(old_caddy_serial) is not None

    # 2. Перегенерируем Root CA с force=True: реестр отзыва и CRL должны очиститься.
    second = bootstrap_pki(data_dir=data_dir, export_dir=export_dir, passphrase=passphrase, force=True)
    new_root_pem = (export_dir / "ca.crt").read_bytes()
    assert new_root_pem != old_root_pem
    new_root_cert = x509.load_pem_x509_certificate(new_root_pem)

    assert not (data_dir / "revoked.json").exists()
    engine = RootCAEngine(data_dir=data_dir, passphrase=passphrase)
    assert engine.load_revoked_serials() == []

    for crl_path in (
        export_dir / "ca.crl",
        dirs["CA_PUBLIC_DIR"] / "ca.crl",
        dirs["ADMIN_CERTS_DIR"] / "ca.crl",
    ):
        crl = x509.load_pem_x509_crl(crl_path.read_bytes())
        assert crl.is_signature_valid(new_root_cert.public_key()) is True
        assert list(crl) == []

    # Новый сертификат, получивший тот же серийный номер, что был отозван у старого CA, валиден.
    assert second["services"]["caddy"]["serial"] == old_caddy_serial
    current_caddy = x509.load_pem_x509_certificate((dirs["EDGE_CERTS_DIR"] / "caddy.crt").read_bytes())
    current_caddy.verify_directly_issued_by(new_root_cert)

    # 3. Прямой вызов RootCAEngine.initialize(..., force=True) также очищает revoked.json.
    engine.revoke_serial(99)
    assert (data_dir / "revoked.json").is_file()
    engine.initialize(force=True)
    assert not (data_dir / "revoked.json").exists()
    assert engine.load_revoked_serials() == []


def _isolated_pki_dirs(tmp_path):
    """Создаёт словарь изолированных каталогов PKI во временной директории."""
    return {
        "CA_PUBLIC_DIR": tmp_path / "ca_public",
        "ADMIN_CERTS_DIR": tmp_path / "admin_certs",
        "EDGE_CERTS_DIR": tmp_path / "edge_certs",
        "CADDY_INTERNAL_CERTS_DIR": tmp_path / "caddy_internal_certs",
        "RAG_API_CERTS_DIR": tmp_path / "rag_api_certs",
        "RAG_DRIVER_CERTS_DIR": tmp_path / "rag_driver_certs",
        "AGENT_RUNTIME_CERTS_DIR": tmp_path / "agent_runtime_certs",
        "ADMIN_CLIENT_CERTS_DIR": tmp_path / "admin_client_certs",
        "POSTGRES_CERTS_DIR": tmp_path / "postgres_certs",
        "REDIS_CERTS_DIR": tmp_path / "redis_certs",
        "MINIO_CERTS_DIR": tmp_path / "minio_certs",
    }


def _cert_cn_and_san_dns(cert_path) -> tuple[str, list[str]]:
    """Извлекает CN и список DNS-имён SAN из PEM-сертификата."""
    cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
    cn = str(cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value)
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    return cn, san.get_values_for_type(x509.DNSName)


def test_bootstrap_pki_custom_admin_domains_and_empty_fallback(tmp_path, monkeypatch):
    """Проверяет выпуск сертификатов с настраиваемыми доменами и fallback пустых значений."""
    dirs = _isolated_pki_dirs(tmp_path / "custom")
    for env_key, dir_path in dirs.items():
        monkeypatch.setenv(env_key, str(dir_path))
    monkeypatch.setenv("ISOLATE_ADMIN_CLIENT_KEY", "true")
    monkeypatch.setenv("ISOLATE_PRIVATE_KEYS", "true")
    monkeypatch.delenv("REVOKE_SERIALS", raising=False)
    monkeypatch.setenv("ADMIN_DOMAIN", "  Admin.Finance-AI.Site  ")
    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", "  Intranet.Finance-AI.Local  ")

    data_dir = tmp_path / "custom_ca"
    export_dir = tmp_path / "custom_shared"
    passphrase = "CustomAdminDomains_2026_Test!"

    bootstrap_pki(data_dir=data_dir, export_dir=export_dir, passphrase=passphrase, force=True)

    caddy_cn, caddy_san = _cert_cn_and_san_dns(dirs["EDGE_CERTS_DIR"] / "caddy.crt")
    assert caddy_cn == "admin.finance-ai.site"
    assert caddy_san == ["admin.finance-ai.site", "intranet.finance-ai.local", "localhost"]

    admin_cn, admin_san = _cert_cn_and_san_dns(dirs["ADMIN_CERTS_DIR"] / "admin_server.crt")
    assert admin_cn == "admin-server"
    assert admin_san == [
        "admin-server",
        "admin-server.internal",
        "intranet.finance-ai.local",
        "admin.finance-ai.site",
        "localhost",
    ]
    assert (dirs["AGENT_RUNTIME_CERTS_DIR"] / "admin_server.crt").read_bytes() == (
        dirs["RAG_API_CERTS_DIR"] / "rag_api.crt"
    ).read_bytes()

    monkeypatch.setenv("ADMIN_DOMAIN", "   ")
    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", "")
    fallback_dirs = _isolated_pki_dirs(tmp_path / "fallback")
    for env_key, dir_path in fallback_dirs.items():
        monkeypatch.setenv(env_key, str(dir_path))

    bootstrap_pki(
        data_dir=tmp_path / "fallback_ca",
        export_dir=tmp_path / "fallback_shared",
        passphrase=passphrase,
        force=True,
    )

    fb_caddy_cn, fb_caddy_san = _cert_cn_and_san_dns(fallback_dirs["EDGE_CERTS_DIR"] / "caddy.crt")
    assert fb_caddy_cn == PUBLIC_ADMIN_DNS_NAME
    assert fb_caddy_san == [PUBLIC_ADMIN_DNS_NAME, LOCAL_ADMIN_DNS_NAME, "localhost"]

    _fb_admin_cn, fb_admin_san = _cert_cn_and_san_dns(fallback_dirs["ADMIN_CERTS_DIR"] / "admin_server.crt")
    assert fb_admin_san == [
        "admin-server",
        "admin-server.internal",
        LOCAL_ADMIN_DNS_NAME,
        PUBLIC_ADMIN_DNS_NAME,
        "localhost",
    ]


def test_bootstrap_pki_deduplicates_identical_admin_domains(tmp_path, monkeypatch):
    """Проверяет дедупликацию SAN с сохранением порядка при совпадении доменов."""
    dirs = _isolated_pki_dirs(tmp_path)
    for env_key, dir_path in dirs.items():
        monkeypatch.setenv(env_key, str(dir_path))
    monkeypatch.setenv("ISOLATE_PRIVATE_KEYS", "true")
    monkeypatch.delenv("REVOKE_SERIALS", raising=False)
    monkeypatch.setenv("ADMIN_DOMAIN", "admin.finance-ai.site")
    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", "admin.finance-ai.site")

    bootstrap_pki(
        data_dir=tmp_path / "ca_data",
        export_dir=tmp_path / "shared_certs",
        passphrase="DedupeAdminDomains_2026!",
        force=True,
    )

    caddy_cn, caddy_san = _cert_cn_and_san_dns(dirs["EDGE_CERTS_DIR"] / "caddy.crt")
    assert caddy_cn == "admin.finance-ai.site"
    assert caddy_san == ["admin.finance-ai.site", "localhost"]
    assert len(caddy_san) == len(set(caddy_san))

    _admin_cn, admin_san = _cert_cn_and_san_dns(dirs["ADMIN_CERTS_DIR"] / "admin_server.crt")
    assert admin_san == [
        "admin-server",
        "admin-server.internal",
        "admin.finance-ai.site",
        "localhost",
    ]
    assert len(admin_san) == len(set(admin_san))


@pytest.mark.parametrize(
    ("env_name", "bad_value"),
    [
        ("ADMIN_DOMAIN", "https://admin.finance-ai.site"),
        ("ADMIN_DOMAIN", "admin.finance-ai.site/login"),
        ("ADMIN_DOMAIN", "admin.finance-ai.site?next=/"),
        ("ADMIN_DOMAIN", "admin.finance-ai.site#frag"),
        ("ADMIN_DOMAIN", "user@admin.finance-ai.site"),
        ("ADMIN_DOMAIN", "admin.finance-ai.site:443"),
        ("ADMIN_DOMAIN", "*.finance-ai.site"),
        ("ADMIN_DOMAIN", "admin finance-ai.site"),
        ("ADMIN_DOMAIN", ".admin.finance-ai.site"),
        ("ADMIN_DOMAIN", "admin.finance-ai.site."),
        ("ADMIN_DOMAIN", "admin..finance-ai.site"),
        ("ADMIN_DOMAIN", "-admin.finance-ai.site"),
        ("ADMIN_DOMAIN", "admin-.finance-ai.site"),
        ("ADMIN_DOMAIN", "127.0.0.1"),
        ("ADMIN_DOMAIN", f"{'a' * 50}.{'b' * 12}.ru"),
        ("ADMIN_LOCAL_DOMAIN", "https://admin.finance-ai.local"),
        ("ADMIN_LOCAL_DOMAIN", "*.finance-ai.local"),
        ("ADMIN_LOCAL_DOMAIN", "admin.finance-ai.local/api"),
        ("ADMIN_LOCAL_DOMAIN", "admin.finance-ai.local:8443"),
        ("ADMIN_LOCAL_DOMAIN", f"{'a' * 62}.{'b' * 60}.{'c' * 60}.{'d' * 63}.local"),
    ],
)
def test_bootstrap_pki_rejects_invalid_admin_domains(tmp_path, monkeypatch, env_name, bad_value):
    """Отклоняет некорректные доменные имена через ValueError с указанием переменной."""
    monkeypatch.delenv("ADMIN_DOMAIN", raising=False)
    monkeypatch.delenv("ADMIN_LOCAL_DOMAIN", raising=False)
    monkeypatch.setenv(env_name, bad_value)

    data_dir = tmp_path / "ca_data"
    export_dir = tmp_path / "shared_certs"
    with pytest.raises(ValueError) as exc_info:
        bootstrap_pki(
            data_dir=data_dir,
            export_dir=export_dir,
            passphrase="RejectInvalidDomains_2026!",
            force=True,
        )
    assert env_name in str(exc_info.value)
    assert not data_dir.exists()


def test_validate_dns_domain_enforces_cn_and_dns_length_boundaries():
    """Проверяет граничные длины CN <= 64 и DNS <= 253 для публичного и локального доменов."""
    cn_64 = f"{'a' * 50}.{'b' * 10}.ru"
    assert len(cn_64) == 64
    assert validate_dns_domain(cn_64, env_name="ADMIN_DOMAIN", max_length=64) == cn_64

    local_69 = f"{'a' * 50}.{'b' * 12}.local"
    assert len(local_69) == 69
    assert validate_dns_domain(local_69, env_name="ADMIN_LOCAL_DOMAIN", max_length=253) == local_69

    dns_253 = f"{'a' * 61}.{'b' * 60}.{'c' * 60}.{'d' * 63}.local"
    assert len(dns_253) == 253
    assert validate_dns_domain(dns_253, env_name="ADMIN_LOCAL_DOMAIN", max_length=253) == dns_253


def test_bootstrap_pki_reissues_and_revokes_on_domain_change_isolated(tmp_path, monkeypatch):
    """Проверяет автоперевыпуск и отзыв в CRL при смене ADMIN_DOMAIN/ADMIN_LOCAL_DOMAIN без force=True."""
    dirs = _isolated_pki_dirs(tmp_path)
    for env_key, dir_path in dirs.items():
        monkeypatch.setenv(env_key, str(dir_path))
    monkeypatch.setenv("ISOLATE_ADMIN_CLIENT_KEY", "true")
    monkeypatch.setenv("ISOLATE_PRIVATE_KEYS", "true")
    monkeypatch.delenv("REVOKE_SERIALS", raising=False)
    monkeypatch.delenv("ADMIN_DOMAIN", raising=False)
    monkeypatch.delenv("ADMIN_LOCAL_DOMAIN", raising=False)

    data_dir = tmp_path / "ca_data"
    export_dir = tmp_path / "shared_certs"
    passphrase = "DomainRotationIsolated_2026!"

    first = bootstrap_pki(data_dir=data_dir, export_dir=export_dir, passphrase=passphrase, force=True)
    old_caddy_serial = first["services"]["caddy"]["serial"]
    old_admin_serial = first["services"]["admin-server"]["serial"]
    old_caddy_pem = (dirs["EDGE_CERTS_DIR"] / "caddy.crt").read_bytes()
    old_admin_pem = (dirs["ADMIN_CERTS_DIR"] / "admin_server.crt").read_bytes()

    # Смена публичного домена без force=True должна перевыпустить только caddy и admin-server.
    monkeypatch.setenv("ADMIN_DOMAIN", "admin.finance-ai.site")
    second = bootstrap_pki(data_dir=data_dir, export_dir=export_dir, passphrase=passphrase, force=False)

    assert second["services"]["caddy"]["status"] == "ISSUED"
    assert second["services"]["admin-server"]["status"] == "ISSUED"
    assert second["services"]["caddy"]["serial"] != old_caddy_serial
    assert second["services"]["admin-server"]["serial"] != old_admin_serial

    unchanged_services = (
        "postgres",
        "redis",
        "minio",
        "caddy-internal",
        "rag-runtime",
    )
    for unchanged in unchanged_services:
        assert second["services"][unchanged]["status"] == "VALID"
        assert second["services"][unchanged]["serial"] == first["services"][unchanged]["serial"]

    for crl_path in (
        export_dir / "ca.crl",
        dirs["CA_PUBLIC_DIR"] / "ca.crl",
        dirs["ADMIN_CERTS_DIR"] / "ca.crl",
    ):
        crl = x509.load_pem_x509_crl(crl_path.read_bytes())
        revoked_numbers = {entry.serial_number for entry in crl}
        assert revoked_numbers == {old_caddy_serial, old_admin_serial}

    caddy_cn, caddy_san = _cert_cn_and_san_dns(dirs["EDGE_CERTS_DIR"] / "caddy.crt")
    assert caddy_cn == "admin.finance-ai.site"
    assert caddy_san == ["admin.finance-ai.site", LOCAL_ADMIN_DNS_NAME, "localhost"]
    _admin_cn, admin_san = _cert_cn_and_san_dns(dirs["ADMIN_CERTS_DIR"] / "admin_server.crt")
    assert admin_san == [
        "admin-server",
        "admin-server.internal",
        LOCAL_ADMIN_DNS_NAME,
        "admin.finance-ai.site",
        "localhost",
    ]
    assert (dirs["AGENT_RUNTIME_CERTS_DIR"] / "admin_server.crt").read_bytes() == (
        dirs["RAG_API_CERTS_DIR"] / "rag_api.crt"
    ).read_bytes()

    # Новые ключи соответствуют новым сертификатам в выделенных томах.
    new_caddy_cert = x509.load_pem_x509_certificate((dirs["EDGE_CERTS_DIR"] / "caddy.crt").read_bytes())
    new_caddy_key = serialization.load_pem_private_key(
        (dirs["EDGE_CERTS_DIR"] / "caddy.key").read_bytes(), password=None
    )
    assert new_caddy_cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) == new_caddy_key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )

    ca = x509.load_pem_x509_certificate((dirs["CA_PUBLIC_DIR"] / "ca.crt").read_bytes())
    crl = x509.load_pem_x509_crl((dirs["CA_PUBLIC_DIR"] / "ca.crl").read_bytes())
    assert crl.is_signature_valid(ca.public_key())
    for retired in (old_caddy_pem, old_admin_pem):
        cert = x509.load_pem_x509_certificate(retired)
        assert crl.get_revoked_certificate_by_serial_number(cert.serial_number) is not None
    for active in (dirs["EDGE_CERTS_DIR"] / "caddy.crt", dirs["ADMIN_CERTS_DIR"] / "admin_server.crt"):
        cert = x509.load_pem_x509_certificate(active.read_bytes())
        cert.verify_directly_issued_by(ca)
        assert crl.get_revoked_certificate_by_serial_number(cert.serial_number) is None
    assert list(export_dir.rglob("*.key")) == []

    # Смена локального домена также перевыпускает только caddy и admin-server.
    mid_caddy_serial = second["services"]["caddy"]["serial"]
    mid_admin_serial = second["services"]["admin-server"]["serial"]
    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", "admin.finance-ai.local")
    third = bootstrap_pki(data_dir=data_dir, export_dir=export_dir, passphrase=passphrase, force=False)

    assert third["services"]["caddy"]["status"] == "ISSUED"
    assert third["services"]["admin-server"]["status"] == "ISSUED"
    for unchanged in unchanged_services:
        assert third["services"][unchanged]["status"] == "VALID"
        assert third["services"][unchanged]["serial"] == first["services"][unchanged]["serial"]

    crl_after_local = x509.load_pem_x509_crl((dirs["CA_PUBLIC_DIR"] / "ca.crl").read_bytes())
    assert {entry.serial_number for entry in crl_after_local} == {
        old_caddy_serial,
        old_admin_serial,
        mid_caddy_serial,
        mid_admin_serial,
    }
    _c_cn, c_san = _cert_cn_and_san_dns(dirs["EDGE_CERTS_DIR"] / "caddy.crt")
    assert c_san == ["admin.finance-ai.site", "admin.finance-ai.local", "localhost"]
    assert (dirs["AGENT_RUNTIME_CERTS_DIR"] / "admin_server.crt").read_bytes() == (
        dirs["RAG_API_CERTS_DIR"] / "rag_api.crt"
    ).read_bytes()

    # Повторный запуск с теми же доменами оставляет все сертификаты в статусе VALID.
    fourth = bootstrap_pki(data_dir=data_dir, export_dir=export_dir, passphrase=passphrase, force=False)
    assert all(entry["status"] == "VALID" for entry in fourth["services"].values())
    assert list(export_dir.rglob("*.key")) == []

    # При сужении набора имён прежний SAN покрывает новые имена, но должен быть заменён.
    monkeypatch.setenv("ADMIN_LOCAL_DOMAIN", "admin.finance-ai.site")
    fifth = bootstrap_pki(data_dir=data_dir, export_dir=export_dir, passphrase=passphrase, force=False)
    narrowed_crl = x509.load_pem_x509_crl((dirs["CA_PUBLIC_DIR"] / "ca.crl").read_bytes())
    revoked_after_narrowing = {entry.serial_number for entry in narrowed_crl}
    for service in ("caddy", "admin-server"):
        assert fifth["services"][service]["status"] == "ISSUED"
        assert fourth["services"][service]["serial"] in revoked_after_narrowing
    assert _cert_cn_and_san_dns(dirs["EDGE_CERTS_DIR"] / "caddy.crt")[1] == [
        "admin.finance-ai.site", "localhost",
    ]
    assert "admin.finance-ai.local" not in _cert_cn_and_san_dns(dirs["ADMIN_CERTS_DIR"] / "admin_server.crt")[1]
