"""Проверяет подписанную загрузку в одноразовой сети с PostgreSQL и MinIO.

Запуск из корня через python tests/smoke_document_upload.py. Образ faa-test-py311:local
должен содержать Python 3.11, зависимости из requirements.txt и pytest.
"""

from contextlib import ExitStack, closing
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from uuid import uuid4


def main() -> None:
    """Подключает тестовый процесс только к временным контейнерам стенда."""
    from smoke_document_services import ROOT, document_services

    with document_services(with_chroma=False) as (args, env):
        subprocess.run(
            [
                *args,
                "-v",
                f"{ROOT / 'src'}:/check/src:ro",
                "-e",
                "LITELLM_LOCAL_MODEL_COST_MAP=True",
                os.environ.get("DOCUMENT_TEST_IMAGE", "faa-test-py311:local"),
                "-B",
                "-m",
                "pytest",
                "-q",
                "-p",
                "no:cacheprovider",
                "--tb=short",
                "tests/smoke_document_upload.py",
            ],
            env={**os.environ, **env},
            check=True,
        )


if __name__ == "__main__":
    main()
    sys.exit(0)


from minio import Minio  # noqa: E402
import psycopg2  # noqa: E402
import pytest  # noqa: E402
import urllib3  # noqa: E402

pytest_plugins = ("tests.test_admin_mtls_and_rag",)


@pytest.fixture(scope="module")
def root_ca_fixture(pki_test_dir: Path) -> tuple:
    """Выдаёт клиентский сертификат от того же тестового центра, что и серверный."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    path = pki_test_dir / "ca.crt"
    pem = path.read_bytes()
    key = serialization.load_pem_private_key(path.with_suffix(".key").read_bytes(), password=None)
    return key, x509.load_pem_x509_certificate(pem), pem.decode()


def storage(stack: ExitStack) -> tuple:
    """Открывает выделенные соединения и закрытый бакет во временной сети."""
    pool = urllib3.PoolManager(cert_reqs="CERT_REQUIRED", ca_certs="/trust/minio.crt")
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            if pool.request("GET", "https://minio:9000/minio/health/live", timeout=2, retries=False).status == 200:
                break
        except urllib3.exceptions.SSLError:
            raise
        except urllib3.exceptions.HTTPError:
            pass
        time.sleep(0.5)
    else:
        raise TimeoutError("MinIO не готов.")
    client = Minio(
        "minio:9000", os.environ["MINIO_ROOT_USER"], os.environ["MINIO_ROOT_PASSWORD"], secure=True, http_client=pool
    )
    bucket = f"upload-{uuid4().hex}"
    client.make_bucket(bucket)

    def connect():
        return stack.enter_context(
            closing(
                psycopg2.connect(
                    host="postgres-db",
                    dbname="admin_db",
                    user="admin_app",
                    password=os.environ["ADMIN_APP"],
                    sslmode="verify-full",
                    sslrootcert="/trust/ca.crt",
                    connect_timeout=5,
                )
            )
        )

    return connect, client, bucket


def test_upload(client_keypair, client_x509_cert, tmp_path: Path, monkeypatch) -> None:
    """Проверяет повтор после обрыва, смену режима и единственность выдачи каждой задачи."""
    from fastapi.testclient import TestClient
    import requests
    from routers import document_upload
    from server import app
    from src.admin_client.backend.core.crypto.signer import ZeroTrustClientSigner
    from src.admin_client.backend.document_upload import UploadClient
    from src.admin_server.core.document_store import DocumentStore
    from src.admin_server.core.registry import Registry
    from src.admin_server.core.uploads import UploadQueue
    from src.document_processing import Block, Document, Page, Result, Stage, write_artifact
    from src.document_processing.upload import CHUNK_SIZE, PIPELINE_VERSION
    from tests.pdf_sample import sample_pdf

    api = TestClient(app, base_url="https://testserver")

    class Transport(requests.Session):
        """Имитирует заголовки прокси и обрыв уже после фиксации операции сервером."""

        lose = ["chunk", "finish"]
        offsets: list[int] = []

        def post(self, url, data, headers, **kwargs):
            response = api.post(
                url,
                content=data,
                headers={
                    **headers,
                    "X-Proxy-Secret": os.environ["PROXY_INTERNAL_SECRET"],
                    "X-Client-Cert-Verify": "SUCCESS",
                    "X-Client-Cert-Subject": "CN=superadmin-workstation,O=FinancialAI",
                    "X-Client-Cert-Serial": "100500",
                },
            )
            operation = json.loads(data)
            assert response.is_success, (response.status_code, response.text[:200])
            if operation["operation"] == "chunk":
                self.offsets.append(operation["offset"])
            if self.lose and operation["operation"] == self.lose[0]:
                self.lose.pop(0)
                raise requests.Timeout("Потерян ответ")
            return response

        def get(self, url, **kwargs):
            return api.get(url)

    signer = ZeroTrustClientSigner(
        mode="software",
        key_pem=client_keypair[1],
        cert_pem=client_x509_cert[1],
        ca_cert_path=os.environ["ROOT_CA_CERT_PATH"],
    )
    transport = Transport()
    uploader = UploadClient("https://testserver", transport, {}, signer)
    with ExitStack() as stack:
        connect, client, bucket = storage(stack)
        import server

        monkeypatch.setattr(server, "minio_client", client)
        monkeypatch.setattr(document_upload, "UPLOAD_BUCKET", bucket)
        monkeypatch.setattr(document_upload.database, "POSTGRES_PASSWORD", os.environ["ADMIN_APP"])
        monkeypatch.setenv("SSL_CERT_FILE", "/trust/ca.crt")
        key = document_upload.resolve_encryption_key()
        store = DocumentStore(Registry(connect(), key), client, bucket)
        queue = UploadQueue(connect(), key, store)
        source = tmp_path / "test.pdf"
        source.write_bytes(sample_pdf(CHUNK_SIZE))
        raw_id = str(uuid4())
        raw = uploader.upload(source, raw_id, "pdf", None, None, None)
        assert raw.status == "queued" and raw.route == "extraction" and raw.result_id is None
        assert not transport.lose and transport.offsets == [0, CHUNK_SIZE]
        assert uploader.upload(source, raw_id, "pdf", None, None, None) == raw
        assert transport.offsets == [0, CHUNK_SIZE]
        with store.original(raw.revision_id) as saved:
            assert saved.read() == source.read_bytes()

        page = Page(number=1, width=120, height=100, content_type="scanned", method="ocr", coverage=1.0)
        block = Block(block_id="one", reading_order=0, page_number=1, raw_text="Проверка загрузки")
        result = Result(
            stages=(Stage(name="ocr", status="completed"), Stage(name="pdf_validation", status="completed"))
        )
        artifact = tmp_path / "result.jsonl"
        for version in (PIPELINE_VERSION, "1.0"):
            doc = Document(
                document_id=str(uuid4()),
                filename=source.name,
                actual_format="pdf",
                original_sha256=sha256(source.read_bytes()).hexdigest(),
                pages=(page,),
            )
            with source.open("rb") as original, artifact.open("wb") as out:
                write_artifact(out, original, doc, [block], result)
            upload_id = str(uuid4())
            receipt = uploader.upload(source, upload_id, "pdf", artifact, version, doc.document_id)
            assert receipt.status == "queued"
            assert uploader.upload(source, upload_id, "pdf", artifact, version, doc.document_id) == receipt
            if version == PIPELINE_VERSION:
                assert receipt.route == "metadata" and receipt.result_id
                blocks = []
                assert store.read(receipt.revision_id, receipt.result_id, blocks.append) == result
                assert blocks == [block]
            else:
                assert receipt.route == "extraction" and receipt.reason == "obsolete_pipeline"
                assert receipt.result_id is None

        with connect() as db, db.cursor() as cur:
            cur.execute(
                "SELECT count(*),count(DISTINCT receipt_id) FROM document_registry.uploads WHERE status='queued'"
            )
            assert cur.fetchone() == (3, 3)
            cur.execute("SELECT count(encrypted_data) FROM document_registry.upload_chunks")
            assert cur.fetchone() == (0,)
            cur.execute("SELECT count(*) FROM document_registry.processing_results")
            assert cur.fetchone() == (1,)
        claims = [queue.claim() for _ in range(3)]
        assert len({claim.receipt.receipt_id for claim in claims}) == 3
        assert queue.claim() is None
        for claim in claims:
            queue.complete(claim, success=True)
        assert uploader.upload(source, raw_id, "pdf", None, None, None).status == "completed"
        assert queue.claim() is None
