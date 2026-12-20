"""Проверяет реестр с PostgreSQL, MinIO и ChromaDB в одноразовой внутренней сети.

Сборка тестового клиента использует образ воркера и команду
docker build -t faa-document-check:local -f src/admin/servers/rag/workers/vectors/Dockerfile .
Сами проверки выполняет команда python tests/smoke/smoke_document_services.py.
"""

from base64 import b64encode
from collections.abc import Iterator
from contextlib import ExitStack, closing, contextmanager
from datetime import UTC, datetime, timedelta
import os
from pathlib import Path
import secrets
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from uuid import uuid4

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import yaml

if __package__:
    from .smoke_storage import Cluster, certificates, docker
else:
    from smoke_storage import Cluster, certificates, docker

ROOT = Path(__file__).resolve().parents[2]


def minio_certificate(directory: Path) -> None:
    """Выпускает самоподписанный сертификат одноразового сервера с DNS-именем minio."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "minio")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("minio")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    pem = serialization.Encoding.PEM
    (directory / "public.crt").write_bytes(cert.public_bytes(pem))
    (directory / "private.key").write_bytes(
        key.private_bytes(pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    )


def check_services() -> None:
    """Соединяется из тестового контейнера с тремя хранилищами без доступа к БД хоста."""
    import chromadb
    from minio import Minio
    import psycopg2
    import urllib3

    from smoke_document_storage import run

    if not __debug__:
        raise RuntimeError("Для проверки требуется Python без -O.")
    pool = urllib3.PoolManager(cert_reqs="CERT_REQUIRED", ca_certs="/trust/minio.crt")
    for url in ("https://minio:9000/minio/health/live", "http://chromadb:8000/api/v2/heartbeat"):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                if pool.request("GET", url, timeout=2, retries=False).status == 200:
                    break
            except urllib3.exceptions.SSLError:
                raise
            except urllib3.exceptions.HTTPError:
                pass
            time.sleep(0.5)
        else:
            raise TimeoutError(f"Сервис недоступен по адресу {url}")
    store = Minio(
        "minio:9000", os.environ["MINIO_ROOT_USER"], os.environ["MINIO_ROOT_PASSWORD"], secure=True, http_client=pool
    )
    chroma = chromadb.HttpClient(host="chromadb", port=8000)
    with ExitStack() as stack:
        connections = []
        for role in ("admin_app", "vector_app"):
            connection = psycopg2.connect(
                host="postgres-db",
                dbname="admin_db",
                user=role,
                password=os.environ[role.upper()],
                sslmode="verify-full",
                sslrootcert="/trust/ca.crt",
                connect_timeout=5,
            )
            connections.append(stack.enter_context(closing(connection)))
        run(*connections, store, chroma)


@contextmanager
def document_services(*, with_chroma: bool) -> Iterator[tuple[list[str], dict[str, str]]]:
    """Создаёт стенд с отдельными ключами и удаляет его ресурсы при любом исходе."""
    services = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))["services"]
    with TemporaryDirectory() as temp, ExitStack() as stack:
        directory = Path(temp)
        pg, s3 = directory / "pg", directory / "s3"
        pg.mkdir()
        s3.mkdir()
        certificates(pg)
        minio_certificate(s3)
        network = f"faa-doc-{uuid4().hex}"
        docker("network", "create", "--internal", network)
        stack.callback(docker, "network", "rm", network)
        cluster = Cluster(stack, pg, network)
        cluster.start()
        env = {"MINIO_ROOT_USER": secrets.token_hex(10), "MINIO_ROOT_PASSWORD": secrets.token_hex(24)}
        kms = "test:" + b64encode(secrets.token_bytes(32)).decode("ascii")
        storage = docker(
            "run",
            "-d",
            "--network",
            network,
            "--network-alias",
            "minio",
            "-v",
            f"{s3}:/certs:ro",
            "-e",
            "MINIO_ROOT_USER",
            "-e",
            "MINIO_ROOT_PASSWORD",
            "-e",
            "MINIO_KMS_SECRET_KEY",
            services["minio"]["image"].removeprefix("${MINIO_IMAGE:-").removesuffix("}"),
            "server",
            "/data",
            "--certs-dir",
            "/certs",
            environment={**env, "MINIO_KMS_SECRET_KEY": kms},
        )
        stack.callback(docker, "rm", "-fv", storage)
        if with_chroma:
            chroma = docker(
                "run", "-d", "--network", network, "--network-alias", "chromadb", services["chromadb"]["image"]
            )
            stack.callback(docker, "rm", "-fv", chroma)
        env.update(ADMIN_APP=cluster.passwords["admin_app"], VECTOR_APP=cluster.passwords["vector_app"])
        if not with_chroma:
            env["DOCUMENT_APP"] = cluster.passwords["document_app"]
        args = ["docker", "run", "--rm", "--network", network, "--workdir", "/check", "--entrypoint", "python"]
        for key in env:
            args.extend(["-e", key])
        for source, target in (
            (pg / "ca.crt", "/trust/ca.crt"),
            (s3 / "public.crt", "/trust/minio.crt"),
            (ROOT / "tests", "/check/tests"),
        ):
            args.extend(["-v", f"{source}:{target}:ro"])
        yield args, env


def main() -> None:
    """Проверяет постоянное хранение и индексацию на одноразовом стенде."""
    with document_services(with_chroma=True) as (args, env):
        args.extend(["-v", f"{ROOT / 'src' / 'admin' / 'servers'}:/check/src/admin/servers:ro"])
        subprocess.run(
            [
                *args,
                "-e",
                "PYTHONPATH=/check:/app:/app/src",
                "faa-document-check:local",
                "-B",
                "tests/smoke/smoke_document_services.py",
                "--inside",
            ],
            env={**os.environ, **env},
            check=True,
        )
    print("PostgreSQL, MinIO, ChromaDB OK")


if __name__ == "__main__":
    if sys.argv[1:] == ["--inside"]:
        check_services()
    else:
        main()
