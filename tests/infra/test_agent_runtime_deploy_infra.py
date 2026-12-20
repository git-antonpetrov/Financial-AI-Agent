"""Проверяет инфраструктуру контейнеризации, PKI и инициализации БД для запуска и выпуска."""

from hashlib import sha256
import json
from pathlib import Path
import re
import tomllib

import pytest

from src.agent_runtime.enclave import build_manifest
from src.common.security import production_secrets
from src.common.security.production_secrets import is_known_placeholder_secret, reject_known_placeholder_secrets
from src.pki.bootstrap_pki import bootstrap_pki

PROJECT_ROOT = Path(__file__).resolve().parents[2]
ENCLAVE = PROJECT_ROOT / "src" / "agent_runtime" / "enclave"


def test_agent_runtime_dockerfile_pins_gramine_direct_and_unprivileged_user() -> None:
    """Проверяет фиксированные образы, пакет Gramine, запуск моста и непривилегированный UID."""
    dockerfile_path = PROJECT_ROOT / "src" / "agent_runtime" / "Dockerfile"
    raw = dockerfile_path.read_bytes()
    assert b"\r\n" not in raw, "Dockerfile не должен содержать CRLF"
    text = raw.decode("utf-8")

    assert re.match(r"FROM python:3\.11-slim@sha256:[0-9a-f]{64} AS base\n", text)
    assert re.search(
        r"ADD --checksum=sha256:[0-9a-f]{64} https://packages\.gramineproject\.io/"
        r"pool/main/g/gramine/gramine_1\.9_amd64\.deb /tmp/gramine\.deb",
        text,
    )
    assert "COPY --from=gramine /opt/gramine/usr/bin/gramine-direct /usr/bin/" in text
    assert "gramine-sgx" not in text.lower()
    assert text.index("RUN python -I -B /app/src/agent_runtime/enclave/build_manifest.py") > text.rindex("COPY ")
    assert "ENTRYPOINT" not in text
    assert "groupadd -g 10001 appuser" in text
    assert "useradd -u 10001 -g 10001" in text
    assert "/app/var" in text
    assert "chown -R 10001:10001 /app" in text
    assert "COPY src/agent_runtime/requirements.txt /app/requirements.txt" in text
    assert "COPY --chown=10001:10001 src/common /app/src/common" in text
    assert "COPY --chown=10001:10001 src/agent_runtime /app/src/agent_runtime" in text
    ignore = dockerfile_path.with_name("Dockerfile.dockerignore").read_text(encoding="utf-8").splitlines()
    catalog = "src/agent_runtime/agents/digital_ruble/catalog.json"
    assert (PROJECT_ROOT / catalog).is_file()
    assert f"!{catalog}" in ignore
    assert "PYTHONPATH=/app" in text
    assert "USER 10001:10001" in text
    assert text.rstrip().endswith('CMD ["python", "-I", "-B", "/app/src/agent_runtime/enclave/bridge.py"]')
    assert "chmod 700 /app/run /app/jobs-key" in text


def test_gramine_manifest_limits_external_inputs() -> None:
    """Проверяет запуск, разрешённые внешние файлы и отсутствие импорта произвольного окружения."""
    manifest = tomllib.loads((ENCLAVE / "runtime.manifest").read_text(encoding="utf-8"))
    loader = manifest["loader"]
    assert loader["uid"] == loader["gid"] == 10001
    assert loader["log_level"] == "error"
    assert loader["argv"] == [manifest["libos"]["entrypoint"], "-B", "-s", "-m", "src.agent_runtime.api.server"]
    assert PROJECT_ROOT.joinpath(*loader["argv"][-1].split(".")).with_suffix(".py").is_file()
    assert not any(name.startswith("insecure__") for name in loader)
    env = loader["env"]
    assert env["AGENT_RUNTIME_TRANSPORT"] == "loopback"
    assert env["PYTHONPATH"] == "/app"
    assert env["AGENT_RUNTIME_DB_PASSWORD"] == {"passthrough": True}
    for name, value in env.items():
        if isinstance(value, dict):
            assert name.startswith("AGENT_RUNTIME_") or name in {
                "GOOGLE_APPLICATION_CREDENTIALS",
                "MAIN_MODEL_NAME",
                "VERTEX_PROJECT",
                "VERTEX_LOCATION",
            }
    assert manifest["fs"]["root"]["uri"] == "file:/app/empty"
    assert not {"/", "/app", "/app/run", "/app/connectors"} & {m["path"] for m in manifest["fs"]["mounts"]}
    assert manifest["sgx"].get("file_check_policy", "strict") == "strict"
    assert set(manifest["sgx"]["allowed_files"]) == {
        "file:/etc/hosts",
        "file:/app/jobs-key/",
        "file:/app/certs/",
        "file:/app/data/gcp-service-account.json",
        "file:/legacy-state/",
    }


def test_manifest_hashes_loader_and_all_code(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет хеши LibOS и приложения и фиксирует изменение кода при пересборке."""
    loader = tmp_path / "libsysdb.so"
    loader.write_bytes(b"loader")
    template = tmp_path / "template"
    template.write_text(f'loader.entrypoint.uri = "file:{loader.as_posix()}"\n', encoding="utf-8")
    output = tmp_path / "manifest"
    app = tmp_path / "app"
    app.mkdir()
    source = app / "example.py"
    monkeypatch.setattr(build_manifest, "_TEMPLATE", template)
    monkeypatch.setattr(build_manifest, "_OUTPUT", output)
    monkeypatch.setattr(build_manifest, "_TRUSTED_PATHS", (app,))
    for content in (b"initial", b"modified"):
        source.write_bytes(content)
        build_manifest.main()
        manifest = tomllib.loads(output.read_text(encoding="utf-8"))
        assert manifest["loader"]["entrypoint"]["sha256"] == sha256(b"loader").hexdigest()
        assert manifest["sgx"]["trusted_files"] == [{"uri": f"file:{source}", "sha256": sha256(content).hexdigest()}]


def test_direct_seccomp_limits_personality_and_namespaces() -> None:
    """Разрешает PAL только запрос personality и флаг эмуляции fork, сохраняя запрет новых пространств имён."""
    profile = json.loads((ENCLAVE / "seccomp.json").read_bytes())
    assert profile["defaultAction"] == "SCMP_ACT_ERRNO"
    assert profile["architectures"] == ["SCMP_ARCH_X86_64"]
    allowed = [rule for rule in profile["syscalls"] if rule["action"] == "SCMP_ACT_ALLOW"]
    names = {name for rule in allowed for name in rule["names"]}
    assert not names & {"mount", "unshare", "setns", "clone3", "bpf", "ptrace", "process_vm_readv", "process_vm_writev"}
    assert [rule["args"] for rule in allowed if "clone" in rule["names"]] == [
        [{"index": 0, "value": 2114060288, "valueTwo": 0, "op": "SCMP_CMP_MASKED_EQ"}]
    ]
    assert [rule["args"] for rule in allowed if "personality" in rule["names"]] == [
        [{"index": 0, "value": value, "op": "SCMP_CMP_EQ"}] for value in (0xFFFFFFFF, 0x40000)
    ]


def test_postgres_wrapper_and_init_roles_manage_sentinel_and_lf():
    """Проверяет sentinel готовности ролей PostgreSQL и отсутствие CRLF в shell-скриптах."""
    wrapper_raw = (PROJECT_ROOT / "src" / "infra" / "storage" / "postgres" / "postgres-wrapper.sh").read_bytes()
    init_raw = (PROJECT_ROOT / "src" / "infra" / "storage" / "postgres" / "init_app_roles.sh").read_bytes()
    assert b"\r\n" not in wrapper_raw
    assert b"\r\n" not in init_raw

    wrapper_text = wrapper_raw.decode("utf-8")
    init_text = init_raw.decode("utf-8")
    sentinel = "/var/run/postgresql/.app_roles_ready"

    assert sentinel in wrapper_text
    assert wrapper_text.index(f"rm -f {sentinel}") < wrapper_text.index("02-init_app_roles.sh")
    assert init_text.index("COMMIT;") < init_text.index(f": > {sentinel}")


def test_production_secrets_rejects_bcrypt_placeholder(monkeypatch):
    """Проверяет отклонение плейсхолдера ADMIN_PASSWORD_HASH в строгом режиме."""
    assert (
        is_known_placeholder_secret("ADMIN_PASSWORD_HASH", "$2b$12$eXampLeHaShValueForAdMinPassWordPlaceholder") is True
    )

    monkeypatch.setattr(production_secrets.os, "environ", {"STRICT_SECURITY": "true"})
    with pytest.raises(RuntimeError, match="ADMIN_PASSWORD_HASH"):
        reject_known_placeholder_secrets({"ADMIN_PASSWORD_HASH": "$2b$12$eXampLeHaShValueForAdMinPassWordPlaceholder"})

    monkeypatch.setattr(production_secrets.os, "environ", {"STRICT_SECURITY": "false"})
    reject_known_placeholder_secrets({"ADMIN_PASSWORD_HASH": "$2b$12$eXampLeHaShValueForAdMinPassWordPlaceholder"})


def test_bootstrap_isolate_private_keys_cleans_shared_dir_and_separates_runtime_mounts(tmp_path, monkeypatch):
    """Проверяет ISOLATE_PRIVATE_KEYS=true для caddy_internal и rag_runtime."""
    dirs = {
        "CA_PUBLIC_DIR": tmp_path / "ca_public",
        "ADMIN_CERTS_DIR": tmp_path / "admin_certs",
        "EDGE_CERTS_DIR": tmp_path / "edge_certs",
        "CADDY_INTERNAL_CERTS_DIR": tmp_path / "caddy_internal_certs",
        "AGENT_RUNTIME_CERTS_DIR": tmp_path / "agent_runtime_certs",
        "RAG_API_CERTS_DIR": tmp_path / "rag_api_certs",
        "RAG_DRIVER_CERTS_DIR": tmp_path / "rag_driver_certs",
        "ADMIN_CLIENT_CERTS_DIR": tmp_path / "admin_client_certs",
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
        "rag_runtime.key",
        "admin_server.key",
        "rag_driver.key",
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
        "ca.crt",
        "rag_runtime.crt",
        "rag_runtime.key",
    ]
    assert (dirs["CA_PUBLIC_DIR"] / "rag_runtime.sha256").is_file()
    assert (dirs["ADMIN_CERTS_DIR"] / "rag_runtime.sha256").is_file()


def test_dockerfile_ca_and_host_bootstrap_directories_and_lf():
    """Проверяет каталоги /export/* в src/pki/Dockerfile и отсутствие CRLF в инфраструктурных файлах."""
    dockerfile_ca_raw = (PROJECT_ROOT / "src" / "pki" / "Dockerfile").read_bytes()
    host_bootstrap_raw = (PROJECT_ROOT / "scripts" / "deploy" / "bootstrap_host.sh").read_bytes()
    assert b"\r\n" not in dockerfile_ca_raw
    assert b"\r\n" not in host_bootstrap_raw

    dockerfile_ca = dockerfile_ca_raw.decode("utf-8")
    for export_subdir in (
        "/export/ca_public",
        "/export/admin_certs",
        "/export/edge_certs",
        "/export/caddy_internal_certs",
        "/export/agent_runtime_certs",
        "/export/rag_api_certs",
        "/export/rag_driver_certs",
        "/export/admin_client_certs",
        "/export/postgres_certs",
        "/export/redis_certs",
        "/export/minio_certs",
    ):
        assert export_subdir in dockerfile_ca
    assert "chown -R appuser:appgroup /data/ca /shared_certs /export /app" in dockerfile_ca
