"""Проверяет инфраструктуру контейнеризации, PKI и инициализации БД для запуска и выпуска."""

from pathlib import Path

import pytest

from src.common import production_secrets
from src.common.production_secrets import is_known_placeholder_secret, reject_known_placeholder_secrets
from src.pki.bootstrap_pki import bootstrap_pki

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_agent_runtime_dockerfile_uses_plain_python_non_root_and_lf():
    """Проверяет plain Python 3.11 Dockerfile рантайма без Gramine и с непривилегированным uid 10001."""
    dockerfile_path = PROJECT_ROOT / "src" / "agent_runtime" / "Dockerfile"
    raw = dockerfile_path.read_bytes()
    assert b"\r\n" not in raw, "Dockerfile не должен содержать CRLF"
    text = raw.decode("utf-8")

    assert text.startswith("FROM python:3.11-slim\n")
    assert "gramine" not in text.lower()
    assert "isgx" not in text.lower()
    assert "ENTRYPOINT" not in text
    assert "groupadd -g 10001 appuser" in text
    assert "useradd -u 10001 -g 10001" in text
    assert "/app/var" in text
    assert "chown -R 10001:10001 /app" in text
    assert "COPY src/agent_runtime/requirements.txt /app/requirements.txt" in text
    assert "COPY --chown=10001:10001 src/common /app/src/common" in text
    assert "COPY --chown=10001:10001 src/agent_runtime /app/src/agent_runtime" in text
    assert "PYTHONPATH=/app" in text
    assert "USER 10001:10001" in text
    assert "src.agent_runtime.__main__" in text
    assert "/tmp/agent-runtime.ready" in text
    assert "SIGTERM" in text and "SIGINT" in text


def test_postgres_wrapper_and_init_roles_manage_sentinel_and_lf():
    """Проверяет sentinel готовности ролей PostgreSQL и отсутствие CRLF в shell-скриптах."""
    wrapper_raw = (PROJECT_ROOT / "src" / "simulations" / "db" / "postgres-wrapper.sh").read_bytes()
    init_raw = (PROJECT_ROOT / "src" / "simulations" / "db" / "init_app_roles.sh").read_bytes()
    assert b"\r\n" not in wrapper_raw
    assert b"\r\n" not in init_raw

    wrapper_text = wrapper_raw.decode("utf-8")
    init_text = init_raw.decode("utf-8")
    sentinel = "/var/run/postgresql/.app_roles_ready"

    assert sentinel in wrapper_text
    assert 'rm -f "$ROLES_READY_SENTINEL"' in wrapper_text
    assert "02-init_app_roles.sh" in wrapper_text
    assert wrapper_text.index('rm -f "$ROLES_READY_SENTINEL"') < wrapper_text.index(': > "$ROLES_READY_SENTINEL"')
    assert init_text.rstrip().endswith("chmod 644 /var/run/postgresql/.app_roles_ready 2>/dev/null || true")


def test_production_secrets_rejects_bcrypt_placeholder(monkeypatch):
    """Проверяет отклонение плейсхолдера ADMIN_PASSWORD_HASH в строгом режиме."""
    assert (
        is_known_placeholder_secret("ADMIN_PASSWORD_HASH", "$2b$12$eXampLeHaShValueForAdMinPassWordPlaceholder")
        is True
    )

    monkeypatch.setattr(production_secrets.os, "environ", {"STRICT_SECURITY": "true"})
    with pytest.raises(RuntimeError, match="ADMIN_PASSWORD_HASH"):
        reject_known_placeholder_secrets({"ADMIN_PASSWORD_HASH": "$2b$12$eXampLeHaShValueForAdMinPassWordPlaceholder"})

    monkeypatch.setattr(production_secrets.os, "environ", {"STRICT_SECURITY": "false"})
    reject_known_placeholder_secrets({"ADMIN_PASSWORD_HASH": "$2b$12$eXampLeHaShValueForAdMinPassWordPlaceholder"})


def test_bootstrap_isolate_private_keys_cleans_shared_dir_and_separates_runtime_mounts(tmp_path, monkeypatch):
    """Проверяет ISOLATE_PRIVATE_KEYS=true для caddy_internal, runtime_sim и rag_runtime."""
    dirs = {
        "CA_PUBLIC_DIR": tmp_path / "ca_public",
        "ADMIN_CERTS_DIR": tmp_path / "admin_certs",
        "EDGE_CERTS_DIR": tmp_path / "edge_certs",
        "CADDY_INTERNAL_CERTS_DIR": tmp_path / "caddy_internal_certs",
        "AGENT_RUNTIME_CERTS_DIR": tmp_path / "agent_runtime_certs",
        "BANK_CERTS_DIR": tmp_path / "bank_certs",
        "ADMIN_CLIENT_CERTS_DIR": tmp_path / "admin_client_certs",
        "ENCLAVE_CERTS_DIR": tmp_path / "enclave_certs",
        "POSTGRES_CERTS_DIR": tmp_path / "postgres_certs",
        "REDIS_CERTS_DIR": tmp_path / "redis_certs",
        "MINIO_CERTS_DIR": tmp_path / "minio_certs",
    }
    for env_key, dir_path in dirs.items():
        monkeypatch.setenv(env_key, str(dir_path))
    monkeypatch.setenv("ISOLATE_ADMIN_CLIENT_KEY", "true")
    monkeypatch.setenv("ISOLATE_PRIVATE_KEYS", "true")

    export_dir = tmp_path / "shared_certs"
    bootstrap_pki(
        data_dir=tmp_path / "ca_data",
        export_dir=export_dir,
        passphrase="StrictIsolationPassphrase_2026!",
        force=True,
    )

    for leaked_key in (
        "caddy.key",
        "caddy_internal.key",
        "runtime_sim.key",
        "rag_runtime.key",
        "admin_server.key",
        "bank.key",
        "admin_client.key",
    ):
        assert not (export_dir / leaked_key).exists(), f"{leaked_key} не должен оставаться в shared_certs"

    assert sorted(p.name for p in dirs["CADDY_INTERNAL_CERTS_DIR"].iterdir()) == [
        "ca.crt",
        "caddy_internal.crt",
        "caddy_internal.key",
    ]
    assert sorted(p.name for p in dirs["AGENT_RUNTIME_CERTS_DIR"].iterdir()) == [
        "admin_server.crt",
        "bank.crt",
        "ca.crt",
        "rag_runtime.crt",
        "rag_runtime.key",
        "runtime_sim.crt",
        "runtime_sim.key",
    ]
    assert (dirs["CA_PUBLIC_DIR"] / "rag_runtime.sha256").is_file()
    assert (dirs["ADMIN_CERTS_DIR"] / "rag_runtime.sha256").is_file()


def test_dockerfile_ca_and_host_bootstrap_directories_and_lf():
    """Проверяет каталоги /export/* в Dockerfile.ca и отсутствие CRLF в инфраструктурных файлах."""
    dockerfile_ca_raw = (PROJECT_ROOT / "src" / "pki" / "Dockerfile.ca").read_bytes()
    host_bootstrap_raw = (PROJECT_ROOT / "scripts" / "host_bootstrap.sh").read_bytes()
    assert b"\r\n" not in dockerfile_ca_raw
    assert b"\r\n" not in host_bootstrap_raw

    dockerfile_ca = dockerfile_ca_raw.decode("utf-8")
    for export_subdir in (
        "/export/ca_public",
        "/export/admin_certs",
        "/export/edge_certs",
        "/export/caddy_internal_certs",
        "/export/agent_runtime_certs",
        "/export/bank_certs",
        "/export/admin_client_certs",
        "/export/enclave_certs",
        "/export/postgres_certs",
        "/export/redis_certs",
        "/export/minio_certs",
    ):
        assert export_subdir in dockerfile_ca
    assert "chown -R appuser:appgroup /data/ca /shared_certs /export /app" in dockerfile_ca
