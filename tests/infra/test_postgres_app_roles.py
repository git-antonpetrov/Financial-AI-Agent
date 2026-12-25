"""Проверяет ограничения ролей PostgreSQL и порядок перехода с существующего кластера."""

import os
from pathlib import Path
import subprocess

import pytest

ROOT = Path(__file__).resolve().parents[2]
STORAGE = ROOT / "src" / "infra" / "storage" / "postgres"


def test_hba_only_accepts_application_roles_over_tls() -> None:
    """Сверяет ограничения TCP и аутентификацию локального сокета."""
    hba = (STORAGE / "pg_hba.conf").read_text(encoding="utf-8")
    assert [line.split() for line in hba.splitlines() if line and not line.startswith("#")] == [
        ["local", "all", "all", "scram-sha-256"],
        ["hostssl", "runtime_db", "runtime_app", "127.0.0.1/32", "scram-sha-256"],
        ["hostssl", "runtime_db", "runtime_app", "10.90.50.0/24", "scram-sha-256"],
        ["host", "all", "all", "10.90.50.0/24", "reject"],
        ["hostssl", "admin_db", "admin_app,vector_app,document_app,rag_api_app", "0.0.0.0/0", "scram-sha-256"],
        ["hostssl", "admin_db", "admin_app,vector_app,document_app,rag_api_app", "::/0", "scram-sha-256"],
        ["host", "all", "all", "0.0.0.0/0", "reject"],
        ["host", "all", "all", "::/0", "reject"],
    ]


def test_migration_privileges_and_password_handling() -> None:
    """Проверяет границы транзакции, передачу секретов и сохранность данных."""
    sql = (STORAGE / "init_app_roles.sh").read_text(encoding="utf-8")
    assert "<<'SQL'" in sql and "ON_ERROR_STOP=1" in sql
    for service in ("admin", "vector", "rag_api", "runtime"):
        role = service + "_app"
        assert f"\\getenv {service}_password {service.upper()}_DB_PASSWORD" in sql
        assert f"PASSWORD :'{service}_password'" in sql
        assert f"ALTER ROLE {role} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT" in sql
        assert f"WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='{role}')" in sql
    assert "GRANT USAGE ON SCHEMA public TO rag_api_app;" in sql
    assert "GRANT USAGE ON SCHEMA public TO vector_app" not in sql
    assert "ON public.documents TO rag_api_app" not in sql
    assert "ON public.documents TO vector_app" not in sql
    assert "GRANT SELECT, INSERT ON public.agent_requests TO rag_api_app" in sql
    assert "public.audit_logs TO rag_api_app" not in sql
    assert "pg_get_serial_sequence('public.audit_logs'" not in sql
    app_db_py = (ROOT / "src" / "admin" / "servers" / "app" / "db" / "database.py").read_text(encoding="utf-8")
    assert "ON TABLE public.documents TO rag_api_app" not in app_db_py
    assert "ON TABLE public.documents TO vector_app" not in app_db_py
    assert "GRANT SELECT, INSERT ON TABLE public.agent_requests TO rag_api_app;" in app_db_py
    assert "GRANT USAGE, SELECT ON SEQUENCE public.agent_requests_id_seq TO rag_api_app;" in app_db_py
    assert "audit_logs" not in app_db_py
    registry_sql = (STORAGE / "document_registry.sql").read_text(encoding="utf-8")
    assert "GRANT USAGE ON SCHEMA document_registry TO admin_app, vector_app, document_app, rag_api_app;" in registry_sql
    assert "GRANT SELECT ON ALL TABLES IN SCHEMA document_registry TO rag_api_app;" not in registry_sql
    assert "document_registry.source_categories TO rag_api_app;" in registry_sql
    assert "GRANT SELECT ON document_registry.search_epoch, document_registry.revisions," in registry_sql
    assert "document_registry.publications" in registry_sql
    assert "ALTER DATABASE %I RENAME TO admin_db" in sql
    assert "GRANT CONNECT ON DATABASE runtime_db TO runtime_app" in sql
    assert "REVOKE INSERT, UPDATE, DELETE ON security.schema_migrations FROM runtime_app" in sql
    assert "REVOKE UPDATE, DELETE ON security.sqlite_imports FROM runtime_app" in sql
    assert sql.index("001_initial.sql") < sql.index("002_domains.sql") < sql.rindex("COMMIT;")
    assert "ALTER ROLE %I NOLOGIN" in sql
    assert "ALTER TABLE public.%I OWNER TO admin_app" in sql
    assert "relname IN ('agent_requests','audit_logs','system_settings')" in sql
    assert "REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, vector_app" in sql
    drop_documents = "DROP TABLE IF EXISTS public.documents"
    assert sql.count(drop_documents) == 1
    assert sql.index("\\connect admin_db") < sql.index("BEGIN;") < sql.index(drop_documents) < sql.index("COMMIT;")
    assert sql.index("COMMIT;") < sql.index(".app_roles_ready")
    remainder = sql.replace(drop_documents, "")
    assert not any(stmt in remainder.upper() for stmt in ("DROP DATABASE", "DROP SCHEMA", "DROP TABLE", "TRUNCATE"))


@pytest.mark.skipif(os.name != "posix", reason="Исполняет POSIX-оболочку контейнера")
@pytest.mark.parametrize(
    "case",
    [
        "upgrade", "failed", "same_secret", "placeholder", "bad_name", "runtime_same", "runtime_missing",
        "rag_owner", "rag_missing", "rag_placeholder", "rag_same_admin", "rag_same_document",
    ],
)
def test_upgrade_keeps_tcp_closed_until_permissions_commit(tmp_path: Path, case: str) -> None:
    """Запускает обёртку с тестовым pg_ctl и проверяет остановку при отказе миграции."""
    pgdata = tmp_path / "db"
    pgdata.mkdir()
    (pgdata / "PG_VERSION").write_text("15\n")
    cert = tmp_path / "source.key"
    cert.write_text("temporary")
    ready = tmp_path / ".app_roles_ready"
    wrapper = (STORAGE / "postgres-wrapper.sh").read_text(encoding="utf-8")
    roles = (STORAGE / "init_app_roles.sh").read_text(encoding="utf-8")
    init = tmp_path / "init.sh"
    init.write_text(roles.replace("/var/run/postgresql", str(tmp_path)), encoding="utf-8")
    for original, replacement in (
        ("/var/run/postgresql", tmp_path),
        ("/docker-entrypoint-initdb.d/02-init_app_roles.sh", init),
        ("/tmp/pg_certs", tmp_path / "certs"),
        ("cp /certs/postgres.key", "cp " + str(cert)),
        ("/etc/postgresql/pg_hba.conf", STORAGE / "pg_hba.conf"),
    ):
        wrapper = wrapper.replace(original, str(replacement))
    log = tmp_path / "events"
    for name, body in {
        "chown": "exit 0",
        "gosu": 'echo "$*" >> "$EVENTS"',
        "docker-entrypoint.sh": 'echo public >> "$EVENTS"',
        "psql": (
            'test "$PGPASSWORD" = "$POSTGRES_PASSWORD" || exit 9\n'
            'echo migrate >> "$EVENTS"\n'
            'cat >/dev/null\n'
            'test "$CASE" != failed'
        ),
    }.items():
        command = tmp_path / name
        command.write_text("#!/bin/sh\n" + body + "\n")
        command.chmod(0o700)
    env = {
        "PATH": str(tmp_path) + os.pathsep + os.defpath,
        "PGDATA": str(pgdata),
        "POSTGRES_USER": "rag_api_app" if case == "rag_owner" else "owner",
        "POSTGRES_DB": "admin_db",
        "POSTGRES_PREVIOUS_DB": "all" if case == "bad_name" else "financial_agent",
        "RUNTIME_DB_PASSWORD": {"runtime_missing": "", "runtime_same": "test-admin"}.get(case, "test-runtime"),
        "POSTGRES_PASSWORD": "test-owner",
        "ADMIN_DB_PASSWORD": "test-admin",
        "DOCUMENT_DB_PASSWORD": "test-document",
        "RAG_API_DB_PASSWORD": {
            "rag_missing": "",
            "rag_placeholder": "change_this_test",
            "rag_same_admin": "test-admin",
            "rag_same_document": "test-document",
        }.get(case, "test-rag-api"),
        "VECTOR_DB_PASSWORD": {"same_secret": "test-admin", "placeholder": "change_this_test"}.get(case, "test-vector"),
        "CASE": case,
        "EVENTS": str(log),
    }
    result = subprocess.run(["sh", "-c", wrapper], env=env, text=True, capture_output=True, timeout=10)
    assert all(env[key] not in result.stdout + result.stderr for key in env if key.endswith("PASSWORD") and env[key])
    assert ready.exists() == (case == "upgrade")
    assert (result.returncode == 0) == (case == "upgrade")
    if case in ("failed", "upgrade"):
        events = log.read_text().splitlines()
        assert "listen_addresses=''" in events[0]
        assert events[1] == "migrate"
        assert events[2].endswith("stop")
        assert events[3:] == (["public"] if case == "upgrade" else [])
    else:
        assert not log.exists()
