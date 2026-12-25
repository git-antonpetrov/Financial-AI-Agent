"""Проверяет чистый запуск, миграцию и повторный старт PostgreSQL в Docker без внешней сети."""

import asyncio
from contextlib import ExitStack
from datetime import UTC, datetime, timedelta
import os
from pathlib import Path
import runpy
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import yaml

ROOT = Path(__file__).resolve().parents[2]
DB = "admin_db"
LEGACY_DB = "financial_agent"
OWNER = "bootstrap_test"
LEGACY_DOCUMENTS = """
CREATE TABLE documents (
    id serial PRIMARY KEY, filename text, file_hash text, system_name text, short_name text,
    agent_name text, status text, message text, raw_content text, created_at timestamptz
);
INSERT INTO documents(filename, file_hash, system_name, short_name, agent_name, status, message, raw_content)
VALUES ('doc.md', 'sample', 'doc_01012026', 'doc', 'main', 'new', 'ok', 'private');
"""
APP_TABLES = """
CREATE TABLE agent_requests(id serial PRIMARY KEY, status text);
CREATE TABLE audit_logs(
    id serial PRIMARY KEY, timestamp timestamptz, actor text, action text, status text, details text
);
CREATE TABLE system_settings(id serial PRIMARY KEY, value text);
INSERT INTO system_settings(value) VALUES ('retained');
"""


def certificates(directory: Path) -> None:
    """Создаёт временную цепочку с именем postgres-db для проверки TLS verify-full."""
    now = datetime.now(UTC)
    root = rsa.generate_private_key(65537, 2048)
    authority = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Storage test")])
    pem = serialization.Encoding.PEM
    for name in ("ca", "postgres"):
        ca = name == "ca"
        key = root if ca else rsa.generate_private_key(65537, 2048)
        subject = authority if ca else x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "postgres-db")])
        builder = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(authority)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=5))
            .not_valid_after(now + timedelta(hours=1))
            .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        )
        if not ca:
            builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName("postgres-db")]), critical=False)
            (directory / "postgres.key").write_bytes(
                key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
            )
        (directory / f"{name}.crt").write_bytes(builder.sign(root, hashes.SHA256()).public_bytes(pem))


def docker(*args: str, environment: dict[str, str] | None = None, failure: str = "") -> str:
    """Запускает Docker без вывода паролей. Отрицательные проверки требуют конкретного ответа PostgreSQL."""
    result = subprocess.run(
        ["docker", *args],
        capture_output=True,
        timeout=90,
        env={**os.environ, **(environment or {})},
    )
    if failure:
        if not result.returncode or failure not in result.stderr.decode(errors="replace"):
            raise RuntimeError(f"Не подтверждено ограничение PostgreSQL ({failure})")
    elif result.returncode:
        raise RuntimeError(f"Ошибка Docker {args[0]} при проверке хранилища")
    return result.stdout.decode().strip()


class Cluster:
    """Управляет кластером с отдельным одноразовым томом и четырьмя случайными паролями."""

    def __init__(self, stack: ExitStack, certs: Path, network: str = "none") -> None:
        self.service = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf8"))["services"][
            "postgres-db"
        ]
        self.volume = docker("volume", "create")
        stack.callback(docker, "volume", "rm", self.volume)
        self.network = network
        self.certs = certs
        roles = (OWNER, "admin_app", "vector_app", "document_app", "rag_api_app", "runtime_app")
        self.passwords = {name: secrets.token_hex(32) for name in roles}
        self.container = ""
        stack.callback(self.stop)

    def stop(self) -> None:
        """Освобождает только созданный этим экземпляром контейнер."""
        if self.container:
            docker("stop", "-t", "10", self.container)
            docker("rm", self.container)
            self.container = ""

    def start(self, *, legacy: bool = False, expected_error: str = "") -> None:
        """Поднимает исходный образ либо запускает штатную обёртку с параметрами из Compose."""
        env = {
            "POSTGRES_USER": OWNER,
            "POSTGRES_DB": LEGACY_DB if legacy else DB,
            "POSTGRES_PASSWORD": self.passwords[OWNER],
        }
        args = [
            "--network",
            self.network,
            "--add-host",
            "postgres-db:127.0.0.1",
            "-v",
            f"{self.volume}:/var/lib/postgresql/data",
        ]
        if self.network != "none":
            args.extend(["--network-alias", "postgres-db"])
        command = []
        if not legacy:
            env.update(
                ADMIN_DB_PASSWORD=self.passwords["admin_app"],
                VECTOR_DB_PASSWORD=self.passwords["vector_app"],
                RAG_API_DB_PASSWORD=self.passwords["rag_api_app"],
                DOCUMENT_DB_PASSWORD=self.passwords["document_app"],
                RUNTIME_DB_PASSWORD=self.passwords["runtime_app"],
            )
            for mount in self.service["volumes"]:
                if mount.startswith(("./src/infra/storage/postgres/", "./src/agent_runtime/storage/migrations:")):
                    args.extend(["-v", f"{ROOT / mount.split(':')[0]}:{mount.split(':')[1]}:ro"])
            entrypoint, *params = self.service["entrypoint"]
            args.extend(["-v", f"{self.certs}:/certs:ro", "--entrypoint", entrypoint])
            command = [*params, *self.service["command"]]
        for key in env:
            args.extend(["-e", key])
        self.container = docker("run", "-d", *args, self.service["image"], *command, environment=env)
        deadline = time.monotonic() + 65
        while time.monotonic() < deadline:
            if docker("inspect", "-f", "{{.State.Running}}", self.container) != "true":
                if expected_error:
                    logs = subprocess.run(
                        ["docker", "logs", self.container], capture_output=True, timeout=15, check=True
                    )
                    if expected_error.encode() in logs.stderr:
                        return
                raise RuntimeError("PostgreSQL остановился до готовности")
            # Временный сервер миграции доступен только через Unix-сокет.
            try:
                ready = docker("exec", self.container, "sh", "-c", "pg_isready -q -h 127.0.0.1 && echo ok || true")
            except RuntimeError:
                # При конфликте контейнер может остановиться между inspect и exec. Проверяет причину по журналу.
                if expected_error and docker("inspect", "-f", "{{.State.Running}}", self.container) == "false":
                    continue
                raise
            if ready == "ok":
                if expected_error:
                    raise RuntimeError("PostgreSQL открыл TCP при конфликте миграции")
                return
            time.sleep(0.5)
        raise TimeoutError("PostgreSQL не открыл порт в изолированном контейнере")

    def sql(
        self,
        statement: str,
        user: str = "admin_app",
        *,
        database: str = DB,
        mode: str = "verify-full",
        failure: str = "",
    ) -> str:
        """Выполняет проверку через psql и требует явного подтверждения ожидаемых ошибок."""
        address = [] if mode == "socket" else ["-h", "postgres-db"]
        return docker(
            "exec",
            "-e",
            "PGPASSWORD",
            "-e",
            "PGSSLMODE",
            "-e",
            "PGSSLROOTCERT=/certs/ca.crt",
            self.container,
            "psql",
            "-XqAt",
            "-v",
            "ON_ERROR_STOP=1",
            *address,
            "-U",
            user,
            "-d",
            database,
            "-c",
            statement,
            failure=failure,
            environment={"PGPASSWORD": self.passwords[user], "PGSSLMODE": "disable" if not address else mode},
        )

    async def exec_driver_sql(self, statement: str) -> None:
        """Исполняет штатный GRANT административного сервера от имени владельца таблицы."""
        self.sql(statement)

    def verify(self) -> None:
        """Проверяет сохранённые данные, последовательности, TLS и границы роли индексатора."""
        assert self.sql("SELECT value FROM system_settings WHERE id=1") == "retained"
        assert self.sql("INSERT INTO system_settings(value) VALUES ('next') RETURNING id").isdigit()
        assert self.sql("SELECT count(*) FROM pg_database WHERE datname='financial_agent'") == "0"
        assert self.sql("SELECT to_regclass('public.documents') IS NULL") == "t"
        assert self.sql("SELECT to_regclass('public.agent_requests') IS NOT NULL") == "t"
        assert self.sql("SELECT to_regclass('public.audit_logs') IS NOT NULL") == "t"
        assert self.sql("SELECT to_regclass('public.system_settings') IS NOT NULL") == "t"
        self.sql("SELECT 1", "runtime_app", failure="rejects connection")
        self.sql("SELECT file_limit FROM document_registry.worker_settings", "document_app")
        self.sql("UPDATE document_registry.worker_settings SET file_limit=2", "document_app", failure="permission denied")
        self.sql("SELECT 1 FROM document_registry.revisions LIMIT 1", "rag_api_app")
        assert self.sql("SELECT count(*) FROM document_registry.revisions", "rag_api_app").isdigit()
        self.sql("SELECT count(*) FROM document_registry.publications", "rag_api_app")
        self.sql("SELECT * FROM document_registry.search_epoch", "rag_api_app")
        self.sql("INSERT INTO agent_requests(status) VALUES ('pending') RETURNING id", "rag_api_app")
        for statement in (
            "SELECT * FROM system_settings",
            "SELECT * FROM audit_logs",
            "INSERT INTO audit_logs(action) VALUES ('search')",
            "UPDATE agent_requests SET status='approved'",
            "DELETE FROM document_registry.revisions",
        ):
            self.sql(statement, "rag_api_app", failure="permission denied")
        for user in ("admin_app", "vector_app", "document_app", "rag_api_app"):
            self.sql("SELECT 1", user, database="runtime_db", failure="rejects connection")
        runtime = {"user": "runtime_app", "database": "runtime_db"}
        assert self.sql("SELECT version FROM security.schema_migrations ORDER BY version", **runtime) == "1\n2"
        assert self.sql(
            "SELECT bool_and(has_sequence_privilege(pg_get_serial_sequence(tbl, col), 'UPDATE')) "
            "FROM (VALUES ('operations.bank_operations', 'seq'), ('analytics.analytics_snapshots', 'id')) ids(tbl, col)",
            **runtime,
        ) == "t"
        assert self.sql(
            "BEGIN; LOCK TABLE runtime_nonces IN SHARE ROW EXCLUSIVE MODE; "
            "INSERT INTO runtime_nonces VALUES ('nonce', 1) RETURNING expires; ROLLBACK", **runtime
        ) == "1"
        for statement in (
            "CREATE TABLE security.unwanted(id int)",
            "CREATE TEMP TABLE unwanted(id int)",
            "CREATE SCHEMA unwanted",
            "DELETE FROM security.schema_migrations",
            "INSERT INTO security.schema_migrations VALUES (3)",
            "DELETE FROM security.sqlite_imports",
        ):
            self.sql(statement, **runtime, failure="permission denied")
        self.sql("SELECT 1", OWNER, failure="rejects connection")
        self.sql("SELECT 1", mode="disable", failure="rejects connection")
        self.sql("SELECT 1", database="postgres", failure="rejects connection")
        self.sql("SELECT file_limit FROM document_registry.worker_settings", "vector_app")
        for statement in (
            "SELECT * FROM public.system_settings",
            "CREATE TABLE public.unwanted(id int)",
        ):
            self.sql(statement, "vector_app", failure="permission denied")


def main() -> None:
    """Сравнивает пустой том и том с ранее созданными данными, включая повторную миграцию."""
    if not __debug__:
        raise RuntimeError("Для проверки требуется Python без -O")
    with TemporaryDirectory() as temporary, ExitStack() as stack:
        # PostgreSQL читает сертификаты под своим UID. Родительский каталог хоста остаётся приватным.
        certs = Path(temporary) / "certs"
        certs.mkdir()
        certs.chmod(0o755)
        certificates(certs)
        sys.path.insert(0, str(ROOT))
        environment = {"POSTGRES_USER": "admin_app", "SSL_CERT_FILE": str(certs / "ca.crt")}
        if os.name == "nt":
            # OpenSSL при первом создании контекста TLS обращается к системному каталогу Windows.
            environment["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
        with patch.dict(os.environ, environment, clear=True):
            database = runpy.run_path(str(ROOT / "src/admin/servers/app/db/database.py"))

        for legacy in (False, True):
            cluster = Cluster(stack, certs)
            if legacy:
                cluster.start(legacy=True)
                cluster.sql(LEGACY_DOCUMENTS + APP_TABLES, OWNER, database=LEGACY_DB, mode="socket")
                cluster.sql("CREATE ROLE bank_app LOGIN", OWNER, database=LEGACY_DB, mode="socket")
                cluster.sql("CREATE DATABASE bank_db", OWNER, database=LEGACY_DB, mode="socket")
                cluster.sql(
                    "CREATE TABLE archive(id int); INSERT INTO archive VALUES (42)",
                    OWNER,
                    database="bank_db",
                    mode="socket",
                )
                cluster.stop()
            cluster.start()
            if not legacy:
                assert cluster.sql("SELECT count(*) FROM pg_database WHERE datname LIKE '%_db'") == "2"
                cluster.sql(APP_TABLES)
            asyncio.run(database["grant_vector_access"](cluster))
            asyncio.run(database["grant_rag_api_access"](cluster))
            cluster.verify()
            cluster.stop()
            cluster.passwords["runtime_app"] = secrets.token_hex(32)
            cluster.passwords["vector_app"] = secrets.token_hex(32)
            cluster.start()
            cluster.verify()
            if legacy:
                assert (
                    cluster.sql("SELECT rolcanlogin FROM pg_roles WHERE rolname='bank_app'", OWNER, mode="socket")
                    == "f"
                )
                assert cluster.sql("SELECT id FROM archive", OWNER, database="bank_db", mode="socket") == "42"
                cluster.sql("SELECT 1", database="bank_db", failure="rejects connection")
            if legacy:
                cluster.sql("CREATE DATABASE financial_agent", OWNER, mode="socket")
                error = "Проверь исходную и целевую административные базы"
            else:
                cluster.sql(
                    "INSERT INTO security.schema_migrations VALUES (3)", OWNER, database="runtime_db", mode="socket"
                )
                error = "Несовместимая версия схемы runtime_db"
            cluster.stop()
            cluster.start(expected_error=error)
            cluster.stop()
            print("PASS", "migration" if legacy else "clean", "and restart, rejected conflict", flush=True)


if __name__ == "__main__":
    main()
