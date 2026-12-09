"""Проверяет инфраструктуру контейнеризации, шлюзов, PKI и инициализации БД для запуска и деплоя."""

import json
import shutil
import subprocess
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


def test_gateways_enforce_constant_time_hmac_timeout_and_unified_secret():
    """Проверяет тайминго-стойкий HMAC, таймаут Vertex >=120с и единый GATEWAY_SECRET в JS-шлюзах."""
    gemini_text = (PROJECT_ROOT / "src" / "gateways" / "gemini-gate.js").read_text(encoding="utf-8")
    tavily_text = (PROJECT_ROOT / "src" / "gateways" / "tavily-gate.js").read_text(encoding="utf-8")

    assert "const UPSTREAM_TIMEOUT_MS = 150000;" in gemini_text
    assert "const UPSTREAM_TIMEOUT_MS = 30000;" in tavily_text

    for text in (gemini_text, tavily_text):
        assert "a.length !== b.length" not in text
        assert 'crypto.subtle.sign("HMAC"' in text
        assert "env.GATEWAY_SECRET" in text
        assert "await timingSafeEqual(" in text

    node_bin = shutil.which("node")
    if node_bin is None:
        return

    script = r"""
import gemini from './src/gateways/gemini-gate.js';
import tavily from './src/gateways/tavily-gate.js';

globalThis.fetch = async () => new Response(JSON.stringify({ ok: true }), {
  status: 200,
  headers: { 'Content-Type': 'application/json' },
});

const env = {
  GATEWAY_SECRET: 'uniform-gateway-secret-123456',
  GCP_SA_CLIENT_EMAIL: 'bot@example.iam.gserviceaccount.com',
  GCP_SA_PRIVATE_KEY: 'unused-for-auth-rejection-test',
  TAVILY_API_KEY: 'tvly-live-secret',
};

const badShort = await gemini.fetch(
  new Request('https://gemini.example/v1/models', { method: 'POST', headers: { 'X-Gateway-Secret': 'short' } }),
  env,
);
const badSameLen = await gemini.fetch(
  new Request('https://gemini.example/v1/models', {
    method: 'POST',
    headers: { 'X-Gateway-Secret': 'uniform-gateway-secret-000000' },
  }),
  env,
);
const missingEnv = await tavily.fetch(
  new Request('https://tavily.example/search', {
    method: 'POST',
    headers: { 'X-Gateway-Secret': 'any' },
  }),
  {},
);
const okTavily = await tavily.fetch(
  new Request('https://tavily.example/search', {
    method: 'POST',
    headers: { 'X-Gateway-Secret': 'uniform-gateway-secret-123456', 'Content-Type': 'application/json' },
    body: JSON.stringify({ query: 'cbr rate' }),
  }),
  env,
);

console.log(JSON.stringify({
  badShort: badShort.status,
  badSameLen: badSameLen.status,
  missingEnv: missingEnv.status,
  okTavily: okTavily.status,
}));
"""
    completed = subprocess.run(
        [node_bin, "--input-type=module", "-e", script],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        check=True,
    )
    statuses = json.loads(completed.stdout.strip().splitlines()[-1])
    assert statuses == {"badShort": 401, "badSameLen": 401, "missingEnv": 500, "okTavily": 200}


def test_production_secrets_rejects_gateway_and_bcrypt_placeholders(monkeypatch):
    """Проверяет отклонение плейсхолдеров GATEWAY_SECRET и ADMIN_PASSWORD_HASH в STRICT_SECURITY=true."""
    assert is_known_placeholder_secret("GATEWAY_SECRET", "change_this_gateway_secret") is True
    assert (
        is_known_placeholder_secret("ADMIN_PASSWORD_HASH", "$2b$12$eXampLeHaShValueForAdMinPassWordPlaceholder")
        is True
    )

    monkeypatch.setattr(production_secrets.os, "environ", {"STRICT_SECURITY": "true"})
    with pytest.raises(RuntimeError, match="GATEWAY_SECRET"):
        reject_known_placeholder_secrets({"GATEWAY_SECRET": "change_this_gateway_secret"})

    with pytest.raises(RuntimeError, match="ADMIN_PASSWORD_HASH"):
        reject_known_placeholder_secrets({"ADMIN_PASSWORD_HASH": "$2b$12$eXampLeHaShValueForAdMinPassWordPlaceholder"})

    monkeypatch.setattr(production_secrets.os, "environ", {"STRICT_SECURITY": "false"})
    reject_known_placeholder_secrets({"GATEWAY_SECRET": "change_this_gateway_secret"})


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
