"""Проверяет изоляцию самостоятельного сервиса rag-api, разделение маршрутов и секретов прокси."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from src.admin.servers.app.app import app as admin_app
from src.admin.servers.rag.api.app import app as rag_app
from src.admin.servers.shared.security.mtls import resolve_proxy_secret


def _iter_routes(route_list):
    """Рекурсивно обходит маршруты FastAPI, включая вложенные _IncludedRouter."""
    for route in route_list:
        subroutes = getattr(route, "routes", None)
        if subroutes is None:
            orig = getattr(route, "original_router", None)
            subroutes = getattr(orig, "routes", None) if orig is not None else None
        if subroutes is not None:
            yield from _iter_routes(subroutes)
        else:
            yield route


def _route_set(target_app) -> set[tuple[str, str]]:
    """Возвращает множество пар (путь, HTTP-метод) для переданного FastAPI-приложения."""
    return {
        (route.path, method)
        for route in _iter_routes(target_app.routes)
        for method in getattr(route, "methods", ())
    }


def test_rag_redis_username() -> None:
    """Проверяет, что клиент Redis выбирает выделенную учётную запись RAG."""
    from src.admin.servers.rag.api import app as module

    with patch.object(module, "REDIS_SSL", False), patch.object(module.redis, "Redis") as factory:
        assert module._open_redis_blacklist() is factory.return_value
        assert factory.call_args.kwargs["username"] == "rag_api_app"
        factory.return_value.ping.assert_called_once_with()


def test_strict_rag_startup_requires_redis(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет отказ запуска при сбое PING и готовность после повторной инициализации."""
    from src.admin.servers.rag.api import app as module

    monkeypatch.setenv("PROXY_RAG_SECRET", "rag-test-only")
    monkeypatch.setattr(module, "_strict_security_enabled", lambda: True)
    monkeypatch.setattr(module, "validate_database_env", lambda: None)
    monkeypatch.setattr(module, "REDIS_SSL", False)
    with patch.object(module.redis, "Redis") as factory, patch.object(module, "run_revocation_listener"):
        factory.return_value.ping.side_effect = [ConnectionError("offline"), True]
        monkeypatch.setattr(module, "redis_blacklist", module._open_redis_blacklist())
        with pytest.raises(RuntimeError, match="STRICT_SECURITY: Redis"):
            with TestClient(module.app):
                pytest.fail("Сервис запустился без Redis")

        client = module._open_redis_blacklist()
        monkeypatch.setattr(module, "redis_blacklist", client)
        monkeypatch.setattr(module.app.state, "redis", client)
        with TestClient(module.app) as api:
            assert api.get("/health").status_code == 200
        assert factory.return_value.ping.call_count == 2


def test_rag_api_imports_without_jwt_private_key_or_app_security() -> None:
    """Подтверждает автономный импорт rag-api без JWT_PRIVATE_KEY и без загрузки app.security.auth."""
    repo_root = Path(__file__).resolve().parents[2]
    clean_env = {
        key: value
        for key, value in os.environ.items()
        if key not in ("JWT_PRIVATE_KEY", "JWT_PUBLIC_KEY", "JWT_PRIVATE_KEY_PATH", "JWT_PUBLIC_KEY_PATH")
    }
    clean_env.update(
        {
            "POSTGRES_PASSWORD": "test-rag-only-password",
            "POSTGRES_SSLMODE": "disable",
            "STRICT_SECURITY": "false",
            "REDIS_SSL": "false",
            "PYTHONPATH": str(repo_root),
            "PYTHONIOENCODING": "utf-8",
        }
    )
    script = (
        "import sys; "
        "from src.admin.servers.rag.api.app import app; "
        "assert 'src.admin.servers.app.security.auth' not in sys.modules; "
        "assert 'src.admin.servers.app.app' not in sys.modules; "
        "assert app.title == 'Financial MAS - RAG API'"
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=str(repo_root),
        env=clean_env,
        capture_output=True,
        encoding="utf-8",
        check=False,
    )
    assert result.returncode == 0, f"stderr: {result.stderr}"


def test_rag_api_exposes_only_system_rag_and_health_routes() -> None:
    """Проверяет, что rag-api обслуживает только системные маршруты RAG и /health."""
    routes = _route_set(rag_app)
    expected_present = {
        ("/health", "GET"),
        ("/api/v1/rag/search", "POST"),
        ("/api/v1/rag/sources/{document_id}/{version}", "GET"),
        ("/api/v1/rag/runtime-report", "POST"),
        ("/api/v1/rag/requests", "POST"),
    }
    assert expected_present <= routes
    assert ("/login", "POST") not in routes
    assert ("/api/certificates/revoke", "POST") not in routes
    assert not any(path.startswith("/api/auth/") for path, _ in routes)


def test_admin_server_does_not_expose_system_rag_routes() -> None:
    """Проверяет, что app-server больше не содержит системных маршрутов rag-api."""
    routes = _route_set(admin_app)
    removed_routes = {
        ("/api/v1/rag/search", "POST"),
        ("/api/v1/rag/sources/{document_id}/{version}", "GET"),
        ("/api/v1/rag/runtime-report", "POST"),
        ("/api/v1/rag/requests", "POST"),
    }
    assert routes.isdisjoint(removed_routes)


def test_proxy_app_and_rag_secrets_are_isolated_without_internal_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет разделение PROXY_APP_SECRET и PROXY_RAG_SECRET без перехода на PROXY_INTERNAL_SECRET."""
    monkeypatch.setenv("PROXY_INTERNAL_SECRET", "shared-legacy-secret")
    monkeypatch.delenv("PROXY_APP_SECRET", raising=False)
    monkeypatch.delenv("PROXY_RAG_SECRET", raising=False)
    assert resolve_proxy_secret("PROXY_APP_SECRET") == ""
    assert resolve_proxy_secret("PROXY_RAG_SECRET") == ""

    monkeypatch.setenv("PROXY_APP_SECRET", "app-only-secret")
    monkeypatch.setenv("PROXY_RAG_SECRET", "rag-only-secret")
    assert resolve_proxy_secret("PROXY_APP_SECRET") == "app-only-secret"
    assert resolve_proxy_secret("PROXY_RAG_SECRET") == "rag-only-secret"

    client = TestClient(rag_app)
    assert client.get("/health").status_code == 200
    assert client.post("/api/v1/rag/search", content=b"{}", headers={"X-Proxy-Secret": "app-only-secret"}).status_code == 403


def test_rag_signed_request_strict_security_with_acl_redis(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет _signed_request при STRICT_SECURITY=true с ACL-Redis и без глобального app.security."""
    import base64
    from datetime import UTC, datetime, timedelta
    import secrets
    import time
    from types import SimpleNamespace

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID
    from fastapi import HTTPException
    from redis.exceptions import ResponseError
    from starlette.requests import Request

    from src.admin.servers.rag.api import signed as rag_signed
    from src.admin.servers.rag.api.routers import search as rag_search
    from src.admin.servers.shared.security import mtls, signatures, x509 as x509_mod
    from src.common.wire.rag import request_payload

    class _RagAclRedis:
        """Имитирует Redis ACL учётной записи rag_api_app с отказом NOPERM на чужие ключи."""

        def __init__(self) -> None:
            self.keys: set[str] = set()
            self.nonces: set[str] = set()
            self.reports: dict[str, str] = {}

        def exists(self, key: str) -> int:
            """Разрешает чтение только ключей отзыва сертификатов и агентов."""
            if not (key.startswith("revoked:cert:") or key.startswith("revoked:agent:")):
                raise ResponseError("NOPERM this user has no permissions to access one of the keys used as arguments")
            return 1 if key in self.keys else 0

        def set(self, key: str, value: str, ex: int | None = None, nx: bool = False) -> bool:
            """Разрешает запись одноразовых nonce только в пространство admin:nonce:rag:*."""
            if not key.startswith("admin:nonce:rag:"):
                raise ResponseError("NOPERM this user has no permissions to access one of the keys used as arguments")
            if nx and key in self.nonces:
                return False
            self.nonces.add(key)
            return True

        def setex(self, key: str, ttl: int, value: str) -> bool:
            """Разрешает запись отчёта рантайма только в ключ rag:runtime-report."""
            if key != "rag:runtime-report":
                raise ResponseError("NOPERM this user has no permissions to access one of the keys used as arguments")
            self.reports[key] = value
            return True

        def pubsub(self):
            """Возвращает подписчик, ограниченный каналом security:revocations."""

            class _PubSub:
                def subscribe(self, channel: str) -> None:
                    if channel != "security:revocations":
                        raise ResponseError("NOPERM channel is forbidden")

            return _PubSub()

    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test RAG Root CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    client_key = ec.generate_private_key(ec.SECP256R1())
    client_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rag-driver")])
    client_cert = (
        x509.CertificateBuilder()
        .subject_name(client_name)
        .issuer_name(ca_name)
        .public_key(client_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    crl = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(ca_name)
        .last_update(now - timedelta(minutes=1))
        .next_update(now + timedelta(hours=1))
        .sign(ca_key, hashes.SHA256())
    )

    ca_path = tmp_path / "ca.crt"
    crl_path = tmp_path / "ca.crl"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    crl_path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))

    client_der = client_cert.public_bytes(serialization.Encoding.DER)
    client_fp = client_cert.fingerprint(hashes.SHA256()).hex()
    acl_redis = _RagAclRedis()

    monkeypatch.setenv("STRICT_SECURITY", "true")
    monkeypatch.setenv("PROXY_RAG_SECRET", "rag-strict-secret")
    monkeypatch.setenv("RAG_DRIVER_CERT_SHA256", client_fp)
    monkeypatch.setenv("RAG_CLIENT_CERT_SHA256", "b" * 64)
    monkeypatch.setenv("ROOT_CA_CERT_PATH", str(ca_path))
    monkeypatch.setenv("CRL_PATH", str(crl_path))
    monkeypatch.setattr(mtls, "get_redis_blacklist", lambda: None)
    monkeypatch.setattr(signatures, "get_redis_blacklist", lambda: None)
    monkeypatch.setattr(x509_mod, "_trusted_root_ca_cache", None)

    def _build_signed_request(body: bytes) -> tuple[Request, str]:
        """Собирает ASGI-запрос с валидной mTLS-шапкой и подписью тела."""
        ts = str(int(time.time()))
        nonce = secrets.token_urlsafe(32)[:43]
        canonical = request_payload("POST", rag_search.SEARCH_PATH, ts, nonce, body)
        sig = base64.b64encode(client_key.sign(canonical, ec.ECDSA(hashes.SHA256()))).decode("ascii")
        headers = [
            (b"x-proxy-secret", b"rag-strict-secret"),
            (b"x-client-cert-verify", b"SUCCESS"),
            (b"x-client-cert-serial", format(client_cert.serial_number, "x").encode("ascii")),
            (b"x-client-cert-fingerprint", client_fp.encode("ascii")),
            (b"x-client-cert-der", base64.b64encode(client_der)),
            (b"x-timestamp", ts.encode("ascii")),
            (b"x-nonce", nonce.encode("ascii")),
            (b"x-signature", sig.encode("ascii")),
        ]
        scope = {
            "type": "http",
            "method": "POST",
            "path": rag_search.SEARCH_PATH,
            "query_string": b"",
            "headers": headers,
            "app": SimpleNamespace(state=SimpleNamespace(redis=acl_redis)),
        }
        return Request(scope), nonce

    body = b'{"query": "test"}'
    req, expected_nonce = _build_signed_request(body)
    nonce, canonical = rag_signed.verify_signed_request(req, body)
    assert nonce == expected_nonce
    assert canonical
    assert req.state.rag_principal == client_fp

    # Отзыв по CN агента в Redis ACL должен отклонять запрос через переданный redis_conn.
    acl_redis.keys.add("revoked:agent:rag-driver")
    revoked_req, _ = _build_signed_request(body)
    with pytest.raises(HTTPException) as exc_info:
        rag_signed.verify_signed_request(revoked_req, body)
    assert exc_info.value.status_code == 401


def test_rag_api_app_postgres_least_privilege(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет на реальном PostgreSQL, что rag_api_app получает только минимальные права."""
    import asyncio
    from contextlib import closing
    from datetime import UTC, datetime
    import hashlib
    from uuid import uuid4

    import psycopg2
    from psycopg2.extensions import parse_dsn
    from sqlalchemy import URL, func, select, text
    from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

    from src.admin.servers.app.db import database as app_database
    from src.admin.servers.shared.db.database import Base
    from src.admin.servers.shared.db.models import AgentRequest, AuditLog, SystemSetting
    from src.admin.servers.shared.documents.registry import Registry
    from tests.helpers.pg_support import _connection

    dsn = os.environ["TEST_POSTGRES_DSN"]
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", "a" * 64)
    monkeypatch.setattr(app_database, "POSTGRES_USER", "admin_app")

    repo_root = Path(__file__).resolve().parents[2]
    registry_ddl = (repo_root / "src" / "infra" / "storage" / "postgres" / "document_registry.sql").read_text(
        encoding="utf-8"
    )
    database_name = "rag_grants_" + uuid4().hex
    role_names = ("admin_app", "vector_app", "runtime_app", "document_app", "rag_api_app")
    roles = {name: f"{name}_{uuid4().hex}" for name in role_names}
    for original, isolated in roles.items():
        registry_ddl = registry_ddl.replace(original, isolated)

    dsn_params = parse_dsn(dsn)
    async_url = URL.create(
        "postgresql+asyncpg",
        username=dsn_params.get("user"),
        password=dsn_params.get("password"),
        host=dsn_params.get("host"),
        port=int(dsn_params["port"]) if dsn_params.get("port") else None,
        database=database_name,
    )

    async def _verify_sqlalchemy_queries() -> None:
        """Создаёт таблицы public, применяет grant_rag_api_access и проверяет PG-пути rag_api_app."""
        admin_engine = create_async_engine(async_url)
        try:
            async with admin_engine.begin() as conn:
                await conn.exec_driver_sql(f"SET LOCAL ROLE {roles['admin_app']}")
                await conn.run_sync(Base.metadata.create_all)
                await conn.exec_driver_sql("DROP TABLE IF EXISTS public.documents")
                present = await conn.exec_driver_sql("SELECT to_regclass('public.documents')")
                assert present.scalar() is None

                class _RoleRewritingConn:
                    """Подставляет изолированное имя роли rag_api_app при выполнении grant_rag_api_access."""

                    async def exec_driver_sql(self, statement: str) -> None:
                        """Выполняет выдачу прав из штатной функции для тестовой роли."""
                        await conn.exec_driver_sql(statement.replace("rag_api_app", roles["rag_api_app"]))

                await app_database.grant_vector_access(_RoleRewritingConn())
                await app_database.grant_rag_api_access(_RoleRewritingConn())

            now = datetime.now(UTC)
            admin_session_factory = async_sessionmaker(admin_engine, class_=AsyncSession, expire_on_commit=False)
            async with admin_session_factory() as seed_session:
                async with seed_session.begin():
                    await seed_session.execute(text(f"SET LOCAL ROLE {roles['admin_app']}"))
                    seed_session.add(
                        AuditLog(
                            timestamp=now,
                            actor="admin",
                            actor_ip="127.0.0.1",
                            action="RAG_DOCUMENTS_DELETE_SUBMITTED",
                            resource="documents",
                            status="SUCCESS",
                            details='{"agent":"main","short_names":[]}',
                            prev_hash="0" * 64,
                            record_hash="1" * 64,
                        )
                    )
                    seed_session.add(SystemSetting(key="secret_flag", value="classified"))

            rag_session_factory = async_sessionmaker(admin_engine, class_=AsyncSession, expire_on_commit=False)
            async with rag_session_factory() as rag_session:
                async with rag_session.begin():
                    await rag_session.execute(text(f"SET LOCAL ROLE {roles['rag_api_app']}"))
                    empty = (
                        await rag_session.execute(text("SELECT 1 FROM document_registry.revisions LIMIT 1"))
                    ).first()
                    assert empty is None

            key = bytes.fromhex("a" * 64)
            with closing(psycopg2.connect(dsn, dbname=database_name)) as admin_db:
                with admin_db, admin_db.cursor() as admin_cur:
                    admin_cur.execute(f"SET ROLE {roles['admin_app']}")
                registry = Registry(admin_db, key)
                digest = hashlib.sha256(b"registry-original").hexdigest()
                document_id, revision_id = str(uuid4()), str(uuid4())
                registry.create_revision(
                    document_id, revision_id, digest, "law.md", "txt",
                    f"v2/{document_id}/original/{digest}", 18,
                )

            async with rag_session_factory() as rag_session:
                async with rag_session.begin():
                    await rag_session.execute(text(f"SET LOCAL ROLE {roles['rag_api_app']}"))
                    present = (
                        await rag_session.execute(text("SELECT 1 FROM document_registry.revisions LIMIT 1"))
                    ).scalar_one()
                    assert present == 1

                    await rag_session.execute(select(func.pg_advisory_xact_lock(func.hashtext("rag-topic:115-ФЗ"))))
                    rag_session.add(
                        AgentRequest(
                            agent_name="main",
                            document_name_ru="115-ФЗ",
                            document_name_en="115-FZ",
                            justification_ru="Обоснование",
                            justification_en="Justification",
                            status="pending",
                        )
                    )
                    await rag_session.flush()
                    pending = (
                        await rag_session.execute(
                            select(AgentRequest.id).where(
                                AgentRequest.agent_name == "main",
                                AgentRequest.document_name_ru == "115-ФЗ",
                                AgentRequest.status == "pending",
                            )
                        )
                    ).scalar_one()
                    assert isinstance(pending, int)
        finally:
            await admin_engine.dispose()

    created_db = False
    created_roles: list[str] = []
    with closing(_connection()) as owner, owner.cursor() as cur:
        try:
            cur.execute(f"CREATE DATABASE {database_name}")
            created_db = True
            for role in roles.values():
                cur.execute(
                    f"CREATE ROLE {role} WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT "
                    "NOREPLICATION NOBYPASSRLS"
                )
                created_roles.append(role)

            with closing(psycopg2.connect(dsn, dbname=database_name)) as setup_db:
                with setup_db, setup_db.cursor() as setup_cur:
                    setup_cur.execute("SET LOCAL search_path = pg_catalog")
                    setup_cur.execute(
                        f"REVOKE ALL ON SCHEMA public FROM PUBLIC, {roles['admin_app']}, "
                        f"{roles['vector_app']}, {roles['runtime_app']}, {roles['rag_api_app']}"
                    )
                    setup_cur.execute(f"GRANT USAGE, CREATE ON SCHEMA public TO {roles['admin_app']}")
                    setup_cur.execute(f"GRANT USAGE ON SCHEMA public TO {roles['vector_app']}, {roles['rag_api_app']}")
                    setup_cur.execute(registry_ddl)

            asyncio.run(_verify_sqlalchemy_queries())

            # Проверка прав на document_registry и запрещённых операций через psycopg2 с SET ROLE.
            with closing(psycopg2.connect(dsn, dbname=database_name)) as rag_db:
                with rag_db, rag_db.cursor() as rag_cur:
                    rag_cur.execute(f"SET ROLE {roles['rag_api_app']}")
                    allowed_registry_tables = (
                        "search_epoch",
                        "revisions",
                        "artifacts",
                        "index_generations",
                        "publications",
                        "acts",
                        "legal_records",
                        "legal_effects",
                        "legal_fragments",
                        "categories",
                        "source_profiles",
                        "source_categories",
                    )
                    for table in allowed_registry_tables:
                        rag_cur.execute(f"SELECT count(*) FROM document_registry.{table}")
                        assert rag_cur.fetchone() is not None

                denied_statements = (
                    "SELECT * FROM public.audit_logs",
                    "SELECT id FROM public.audit_logs",
                    "INSERT INTO public.audit_logs (actor, action, status, prev_hash, record_hash) "
                    "VALUES ('rag_api', 'RAG_SEARCH', 'SUCCESS', '2', '3')",
                    "SELECT * FROM public.system_settings",
                    "INSERT INTO public.system_settings (key, value) VALUES ('k', 'v')",
                    "UPDATE public.agent_requests SET status = 'approved'",
                    "DELETE FROM public.agent_requests",
                    "SELECT * FROM document_registry.documents",
                    "SELECT * FROM document_registry.uploads",
                    "SELECT * FROM document_registry.processing_results",
                    "INSERT INTO document_registry.categories (category_id, name) VALUES (gen_random_uuid(), 'x')",
                    "DELETE FROM document_registry.revisions",
                    "CREATE TABLE public.unwanted (id int)",
                    "CREATE TABLE document_registry.unwanted (id int)",
                )
                for statement in denied_statements:
                    with pytest.raises(psycopg2.errors.InsufficientPrivilege):
                        with rag_db, rag_db.cursor() as denied_cur:
                            denied_cur.execute(f"SET LOCAL ROLE {roles['rag_api_app']}")
                            denied_cur.execute(statement)
                    rag_db.rollback()
        finally:
            if created_db:
                cur.execute(
                    "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
                    "WHERE datname = %s AND pid <> pg_backend_pid()",
                    (database_name,),
                )
                cur.execute(f"DROP DATABASE IF EXISTS {database_name}")
            for role in reversed(created_roles):
                cur.execute(f"DROP ROLE IF EXISTS {role}")
