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

ROOT = Path(__file__).resolve().parents[1]
DB = "financial_agent"
OWNER = "bootstrap_test"
DOCUMENTS = """
CREATE TABLE documents (
    id serial PRIMARY KEY, file_hash text, agent_name text, status text, short_name text,
    message text, raw_content text
);
INSERT INTO documents(file_hash, agent_name, status, short_name, raw_content)
VALUES ('sample', 'main', 'new', 'doc', 'private');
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
    """Управляет кластером с отдельным одноразовым томом и тремя случайными паролями."""

    def __init__(self, stack: ExitStack, certs: Path) -> None:
        self.service = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf8"))["services"][
            "postgres-db"
        ]
        self.volume = docker("volume", "create")
        stack.callback(docker, "volume", "rm", self.volume)
        self.certs = certs
        self.passwords = {name: secrets.token_hex(32) for name in (OWNER, "admin_app", "vector_app")}
        self.container = ""
        stack.callback(self.stop)

    def stop(self) -> None:
        """Освобождает только созданный этим экземпляром контейнер."""
        if self.container:
            docker("stop", "-t", "10", self.container)
            docker("rm", self.container)
            self.container = ""

    def start(self, *, legacy: bool = False) -> None:
        """Поднимает исходный образ либо запускает штатную обёртку с параметрами из Compose."""
        env = {"POSTGRES_USER": OWNER, "POSTGRES_DB": DB, "POSTGRES_PASSWORD": self.passwords[OWNER]}
        args = [
            "--network",
            "none",
            "--add-host",
            "postgres-db:127.0.0.1",
            "-v",
            f"{self.volume}:/var/lib/postgresql/data",
        ]
        command = []
        if not legacy:
            env.update(ADMIN_DB_PASSWORD=self.passwords["admin_app"], VECTOR_DB_PASSWORD=self.passwords["vector_app"])
            for mount in self.service["volumes"]:
                if mount.startswith("./src/storage/postgres/"):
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
                raise RuntimeError("PostgreSQL остановился до готовности")
            # Временный сервер миграции доступен только через Unix-сокет.
            if docker("exec", self.container, "sh", "-c", "pg_isready -q -h 127.0.0.1 && echo ok || true") == "ok":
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
        self.sql("SELECT 1", OWNER, failure="rejects connection")
        self.sql("SELECT 1", mode="disable", failure="rejects connection")
        self.sql("SELECT 1", database="postgres", failure="rejects connection")
        self.sql("UPDATE documents SET status='done', message='ok' WHERE file_hash='sample'", "vector_app")
        assert self.sql("SELECT agent_name,status,short_name FROM documents", "vector_app") == "main|done|doc"
        for statement in (
            "SELECT raw_content FROM documents",
            "SELECT * FROM system_settings",
            "UPDATE documents SET agent_name='other'",
            "DELETE FROM documents",
            "CREATE TABLE unwanted(id int)",
        ):
            self.sql(statement, "vector_app", failure="permission denied")


def main() -> None:
    """Сравнивает пустой том и том с ранее созданными данными, включая повторную миграцию."""
    if not __debug__:
        raise RuntimeError("Для проверки требуется Python без -O")
    with TemporaryDirectory() as temporary, ExitStack() as stack:
        certs = Path(temporary)
        certificates(certs)
        sys.path.insert(0, str(ROOT))
        with patch.dict(os.environ, {"POSTGRES_USER": "admin_app", "SSL_CERT_FILE": str(certs / "ca.crt")}, clear=True):
            grant_vector_access = runpy.run_path(str(ROOT / "src/admin_server/fastapi/db/database.py"))[
                "grant_vector_access"
            ]

        for legacy in (False, True):
            cluster = Cluster(stack, certs)
            if legacy:
                cluster.start(legacy=True)
                cluster.sql(DOCUMENTS, OWNER, mode="socket")
                cluster.sql("CREATE ROLE bank_app LOGIN", OWNER, mode="socket")
                cluster.sql("CREATE DATABASE bank_db", OWNER, mode="socket")
                cluster.sql(
                    "CREATE TABLE archive(id int); INSERT INTO archive VALUES (42)",
                    OWNER,
                    database="bank_db",
                    mode="socket",
                )
                cluster.stop()
            cluster.start()
            if not legacy:
                assert cluster.sql("SELECT count(*) FROM pg_database WHERE datname LIKE '%_db'") == "0"
                cluster.sql(DOCUMENTS)
            asyncio.run(grant_vector_access(cluster))
            cluster.verify()
            cluster.stop()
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
            cluster.stop()
            print("PASS", "migration" if legacy else "clean", "and restart", flush=True)


if __name__ == "__main__":
    main()
