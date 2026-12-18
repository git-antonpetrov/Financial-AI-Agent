"""Принимает подписанные части оригиналов и результатов обработки через API v2."""

from contextlib import closing, contextmanager
from hashlib import sha256
import os
import time

from cryptography.hazmat.primitives import hashes
from fastapi import APIRouter, Depends, Header, HTTPException, Request
import psycopg2
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from src.admin.document_processing.upload import (
    MAX_BODY,
    SIGNATURE_PREFIX,
    UPLOAD_PATH,
    Envelope,
    Receipt,
    Request as UploadRequest,
    SignedReceipt,
)

from . import rag_documents as auth

if __package__ == "routers":
    from core.document_store import DocumentStore
    from core.registry import Registry
    from core.uploads import UploadConflict, UploadNotFound, UploadQueue
    from db import database
    from security import resolve_encryption_key
else:
    from src.admin.server.core.document_store import DocumentStore
    from src.admin.server.core.registry import Registry
    from src.admin.server.core.uploads import UploadConflict, UploadNotFound, UploadQueue
    from ..db import database
    from ..security import resolve_encryption_key

UPLOAD_BUCKET = "document-registry"
router = APIRouter(tags=["Загрузка документов"])


@contextmanager
def registry_connection():
    """Открывает сеанс реестра с проверкой имени сервера."""
    params = dict(
        host=database.DB_HOST,
        dbname=database.POSTGRES_DB,
        user=database.POSTGRES_USER,
        password=database.POSTGRES_PASSWORD,
        sslmode="verify-full",
        sslrootcert=os.getenv("SSL_CERT_FILE", "/certs/ca.crt"),
        connect_timeout=5,
    )
    with closing(psycopg2.connect(**params)) as db:
        yield db


def open_registry_store(db) -> DocumentStore:
    """Использует один ключ шифрования для загрузки и чтения оригинала."""
    client, _ = auth._get_external_services()
    if client is None:
        raise RuntimeError("Хранилище недоступно")
    sse = None
    if auth.settings.MINIO_SSE_TYPE == "ssec":
        sse = resolve_encryption_key(auth.settings.MINIO_SSE_C_KEY or auth.settings.DATA_ENCRYPTION_KEY)
    return DocumentStore(Registry(db, resolve_encryption_key()), client, UPLOAD_BUCKET, sse)


def dispatch(owner: str, request: UploadRequest) -> Receipt:
    """Изолирует транзакции загрузки и постоянного реестра на время одной операции."""
    with registry_connection() as db, registry_connection() as registry_db:
        return UploadQueue(db, resolve_encryption_key(), open_registry_store(registry_db)).handle(owner, request)


async def _body(request: Request) -> bytes:
    """Ограничивает размер даже без Content-Length."""
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BODY:
            raise HTTPException(413, "Запрос превышает 3 МиБ. Передавай документ частями до 2 МиБ.")
        body.extend(chunk)
    return bytes(body)


def _submit(request: Request, identity: dict, timestamp: int, nonce: str, signature: str, body: bytes) -> Envelope:
    """Проверяет полномочия и подпись до декодирования частей и обращения к очереди."""
    if abs(time.time() - timestamp) > auth._TIMESTAMP_WINDOW_SECONDS:
        raise HTTPException(401, "Истекло время действия подписи.")
    _, redis = auth._get_external_services()
    headers = request.headers
    agent, device, enclave = headers.get("x-agent-cert"), headers.get("x-cert"), headers.get("x-enclave-cert")
    leaf, key = auth._authorize_rag_write_certificate(
        request=request,
        raw_cert=agent or device or headers.get("x-client-cert-pem"),
        explicit_device_cert=device if not agent and not enclave else None,
        x_enclave_cert=enclave,
        cert_identity=identity,
        redis_client=redis,
        action_label="загрузка документов v2",
    )
    digest = auth.compute_rag_canonical_digest(timestamp=timestamp, nonce=nonce, body_bytes=SIGNATURE_PREFIX + body)
    if not auth.verify_digital_signature(key, signature, digest):
        raise HTTPException(401, "Недействительная подпись загрузки.")
    if not auth._record_nonce_or_503(nonce, redis):
        raise HTTPException(409, "Подпиши повторный запрос с новым nonce и прежним upload_id.")
    try:
        operation = UploadRequest.model_validate_json(body)
    except ValidationError as exc:
        errors = exc.errors(include_input=False, include_context=False)
        if any(error["loc"] == ("manifest", "schema_version") for error in errors):
            raise HTTPException(422, "Обнови клиент. Требуется схема загрузки версии 2.") from None
        raise HTTPException(
            422, "Проверь upload_id, processing_state, размеры, SHA-256 и состав результата PROCESSED."
        ) from None
    try:
        receipt = dispatch(leaf.fingerprint(hashes.SHA256()).hex(), operation)
    except UploadNotFound:
        raise HTTPException(404, "Загрузка не найдена.") from None
    except UploadConflict as exc:
        raise HTTPException(409, str(exc)) from None
    except ValueError:
        raise HTTPException(422, "Проверь размер, SHA-256, структуру и соответствие результата оригиналу.") from None
    except Exception:
        raise HTTPException(503, "Хранилище недоступно. Проверь статус по upload_id.") from None
    signed = SignedReceipt(
        receipt=receipt, timestamp=int(time.time()), nonce=nonce, request_sha256=sha256(body).hexdigest()
    )
    server_signature, fingerprint = auth._sign_receipt_strict(signed.model_dump(mode="json"))
    cert = auth.settings.SERVER_CERT or ""
    return Envelope(
        receipt=signed,
        signature=server_signature,
        server_key_fingerprint=fingerprint,
        server_cert=cert if cert.strip().startswith("-----BEGIN CERTIFICATE-----") else None,
    )


@router.post(UPLOAD_PATH)
async def upload_document(
    request: Request,
    x_signature: str = Header(min_length=1, max_length=8192),
    x_nonce: str = Header(pattern=r"^[a-zA-Z0-9._:-]{1,256}$"),
    x_timestamp: int = Header(gt=0, le=9999999999),
    identity: dict = Depends(auth.verify_mtls_client_identity),
) -> Envelope:
    """Принимает одну подписанную операцию и подтверждает зафиксированное состояние."""
    return await run_in_threadpool(_submit, request, identity, x_timestamp, x_nonce, x_signature, await _body(request))
