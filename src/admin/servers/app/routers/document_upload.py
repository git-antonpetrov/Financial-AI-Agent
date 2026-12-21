"""Принимает подписанные части оригиналов и результатов обработки через API v2."""

from contextlib import closing, contextmanager
from hashlib import sha256
import hmac
import os
import time
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import NameOID
from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
import psycopg2
from pydantic import ValidationError
from starlette.concurrency import run_in_threadpool

from src.admin.document_processing.contracts.upload import (
    MAX_BODY,
    ORIGIN_CAPABILITY_HEADER,
    ORIGIN_CAPABILITY_VERSION,
    SIGNATURE_PREFIX,
    UPLOAD_PATH,
    Envelope,
    Receipt,
    Request as UploadRequest,
    SignedReceipt,
)

from src.admin.servers.app.db import database
from src.admin.servers.app.routers.device_renewal import get_rag_workstation_issuer
from src.admin.servers.app.security import (
    CurrentUser,
    Permission,
    ReplayStoreUnavailable,
    config,
    compute_rag_canonical_digest,
    get_current_admin,
    rag_client_fingerprint,
    record_admin_nonce_if_new,
    resolve_encryption_key,
    settings,
    sign_server_receipt,
    validate_x509_certificate_chain,
    verify_digital_signature,
    verify_mtls_client_identity,
)
from src.admin.servers.shared.db import audit
from src.common.logging import log_error, log_warning
from src.common.security.crl import parse_serial_number
from src.admin.servers.shared.documents.registry import Registry
from src.admin.servers.shared.documents.store import DocumentStore
from src.admin.servers.shared.documents.uploads import (
    UploadActor,
    UploadConflict,
    UploadForbidden,
    UploadNotFound,
    UploadQueue,
    UploadUnauthorized,
)

UPLOAD_BUCKET = "document-registry"
router = APIRouter(tags=["Загрузка документов"])


_TIMESTAMP_WINDOW_SECONDS = 300
_NONCE_TTL_SECONDS = 2 * _TIMESTAMP_WINDOW_SECONDS + 1
_READER_ONLY_OUS = frozenset({"Financial AI RAG Reader"})
_READER_ONLY_CNS = frozenset({"rag-runtime", "agent-runtime-rag"})


def _parse_cert_serial_matches(expected_serial: int, header_serial: str) -> bool:
    """Сравнивает серийный номер из заголовка mTLS прокси с серийным номером X.509 сертификата."""
    cleaned = (header_serial or "").strip()
    if not cleaned:
        return False
    return expected_serial in parse_serial_number(cleaned)


def _sign_receipt_strict(receipt_data: dict[str, Any]) -> tuple[str, str]:
    """Подписывает квитанцию сервера и завершается ошибкой 503 при сбое криптографии."""
    try:
        server_sig, server_fp = sign_server_receipt(receipt_data)
    except Exception as exc:
        log_error("Криптография", f"Сбой подписания квитанции RAG: {exc}")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Подписание квитанции сервера недоступно",
        ) from exc
    if not server_sig or not server_fp or server_fp == "sha256:unknown":
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Подписание квитанции сервера недоступно",
        )
    return server_sig, server_fp


def _record_nonce_or_503(x_nonce: str, redis_client: Any) -> bool:
    """Атомарно фиксирует nonce или возвращает HTTP 503 при недоступности replay-хранилища."""
    try:
        return record_admin_nonce_if_new(x_nonce, ttl_seconds=_NONCE_TTL_SECONDS, redis_conn=redis_client)
    except ReplayStoreUnavailable as replay_err:
        log_warning("RAG Security", f"Хранилище одноразовых nonce недоступно: {replay_err}")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Сервис защиты от повторов временно недоступен",
        ) from replay_err


def _authorize_rag_write_certificate(
    *,
    raw_cert: str | None,
    x_enclave_cert: str | None,
    cert_identity: dict[str, Any],
    redis_client: Any,
    action_label: str,
    request: Request | None = None,
    explicit_device_cert: str | None = None,
) -> tuple[Any, Any]:
    """Проверяет цепочку X.509, привязку к Caddy mTLS и запрещает запись сертификатом чтения RAG."""
    if not raw_cert:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Клиентский сертификат X.509 обязателен (отсутствует заголовок X-Cert / X-Agent-Cert)",
        )

    renewal_issuer = (
        get_rag_workstation_issuer(request, explicit_device_cert, cert_identity) if request is not None else None
    )
    leaf_cert, client_pub_key = validate_x509_certificate_chain(
        cert_input=raw_cert, enclave_cert_input=x_enclave_cert, root_ca_input=renewal_issuer, redis_conn=redis_client
    )

    from cryptography.x509.oid import NameOID

    leaf_fp = leaf_cert.fingerprint(hashes.SHA256()).hex().lower()
    mtls_fp = str(cert_identity.get("fingerprint") or "").strip().lower()
    if mtls_fp and not hmac.compare_digest(leaf_fp, mtls_fp):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Предъявленный сертификат X-Cert/X-Agent-Cert не совпадает с отпечатком mTLS-соединения",
        )
    mtls_serial = cert_identity.get("serial")
    if mtls_serial and not _parse_cert_serial_matches(leaf_cert.serial_number, str(mtls_serial)):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Предъявленный сертификат X-Cert/X-Agent-Cert не совпадает с серийным номером mTLS-соединения",
        )
    if cert_identity.get("verified") and settings.REQUIRE_MTLS and not (mtls_fp or mtls_serial):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Отсутствуют идентификаторы mTLS для привязки клиентского сертификата",
        )

    leaf_subject_str = leaf_cert.subject.rfc4514_string()
    leaf_ous = [attr.value for attr in leaf_cert.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)]
    leaf_cns = [attr.value for attr in leaf_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]

    rag_pin = rag_client_fingerprint()
    if (
        (rag_pin and hmac.compare_digest(leaf_fp, rag_pin))
        or leaf_fp == rag_client_fingerprint(driver=True)
        or any(ou in _READER_ONLY_OUS for ou in leaf_ous)
        or any(cn.lower() in _READER_ONLY_CNS for cn in leaf_cns)
    ):
        log_warning(
            "RAG Security",
            f"Отказ в доступе ({action_label}): сертификат чтения '{leaf_subject_str}' запрещён",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Сертификат разрешён только для чтения базы знаний",
        )

    allowed_roles = {"admin_operator", "Security Operations"}
    has_valid_role = (
        any(ou in allowed_roles for ou in leaf_ous)
        or any(cn in ("superadmin-workstation", "admin-server") for cn in leaf_cns)
    )
    is_enclave_agent = bool(x_enclave_cert) and (
        any("agent" in cn.lower() for cn in leaf_cns)
        or any(ou in ("bank_operator", "agent") for ou in leaf_ous)
    )

    if not (has_valid_role or is_enclave_agent):
        log_warning(
            "RAG Security",
            (
                f"Отказ в доступе ({action_label}): роль/субъект сертификата "
                f"'{leaf_subject_str}' не авторизованы (HTTP 403)"
            ),
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Недостаточно прав: роль субъекта '{leaf_subject_str}' не авторизована "
                "(требуется admin_operator или Security Operations)"
            ),
        )

    return leaf_cert, client_pub_key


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
    from src.admin.servers.app.app import minio_client as client

    if client is None:
        raise RuntimeError("Хранилище недоступно")
    sse = None
    if settings.MINIO_SSE_TYPE == "ssec":
        sse = resolve_encryption_key(settings.MINIO_SSE_C_KEY or settings.DATA_ENCRYPTION_KEY)
    return DocumentStore(Registry(db, resolve_encryption_key()), client, UPLOAD_BUCKET, sse)


def dispatch(
    owner: str,
    request: UploadRequest,
    *,
    uploaded_by: str | None = None,
    actor: UploadActor | None = None,
    meta: dict[str, Any] | None = None,
) -> Receipt:
    """Изолирует транзакции загрузки и постоянного реестра на время одной операции."""
    with registry_connection() as db, registry_connection() as registry_db:
        queue = UploadQueue(db, resolve_encryption_key(), open_registry_store(registry_db))
        receipt = queue.handle(owner, request, uploaded_by=uploaded_by, actor=actor)
        if meta is not None:
            meta["origins_created"] = queue.last_origins_created
            meta["uploaded_by"] = queue.last_uploaded_by
        return receipt


async def _body(request: Request) -> bytes:
    """Ограничивает размер даже без Content-Length."""
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > MAX_BODY:
            raise HTTPException(413, "Запрос превышает 3 МиБ. Передавай документ частями до 2 МиБ.")
        body.extend(chunk)
    return bytes(body)


def _extract_bearer_token(request: Request) -> str | None:
    """Извлекает Bearer-токен из заголовка Authorization, если он передан."""
    raw = (request.headers.get("authorization") or "").strip()
    if not raw:
        return None
    scheme, _, token = raw.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Некорректный заголовок Authorization",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return token.strip()


def _cert_actor(leaf_cert: Any) -> str:
    """Возвращает CN клиентского сертификата для legacy-загрузок без JWT."""
    cns = [attr.value for attr in leaf_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    return str(cns[0]).strip() if cns and str(cns[0]).strip() else leaf_cert.subject.rfc4514_string()


async def _resolve_upload_user(request: Request) -> CurrentUser | None:
    """Проверяет переданный JWT-токен и базовое право записи документов."""
    token = _extract_bearer_token(request)
    if token is None:
        return None
    user = await get_current_admin(token)
    if not user.has_permission(Permission.DOCUMENTS_WRITE):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Недостаточно прав для загрузки документов",
        )
    return user


async def _audit_finish_origins(
    actor: str,
    receipt: Receipt,
) -> None:
    """Записывает в журнал аудита факт фиксации оснований только с идентификаторами."""
    if not receipt.origin_ids:
        return
    try:
        async with database.async_session() as db:
            await audit.log_audit_event(
                db,
                actor=actor,
                action="DOCUMENT_UPLOAD_ORIGINS_RECORDED",
                status="SUCCESS",
                resource=f"revision:{receipt.revision_id}",
                details={
                    "upload_id": receipt.upload_id,
                    "revision_id": receipt.revision_id,
                    "document_id": receipt.document_id,
                    "origin_ids": list(receipt.origin_ids),
                },
            )
    except Exception as exc:
        log_warning("Audit", f"Не удалось записать аудит оснований загрузки: {exc}")


def _submit(
    request: Request,
    identity: dict,
    timestamp: int,
    nonce: str,
    signature: str,
    body: bytes,
    current_user: CurrentUser | None,
) -> tuple[Envelope, str, UploadRequest, bool]:
    """Проверяет полномочия и подпись до декодирования частей и обращения к очереди."""
    if abs(time.time() - timestamp) > _TIMESTAMP_WINDOW_SECONDS:
        raise HTTPException(401, "Истекло время действия подписи.")
    redis = config.redis_client
    headers = request.headers
    agent, device, enclave = headers.get("x-agent-cert"), headers.get("x-cert"), headers.get("x-enclave-cert")
    leaf, key = _authorize_rag_write_certificate(
        request=request,
        raw_cert=agent or device or headers.get("x-client-cert-pem"),
        explicit_device_cert=device if not agent and not enclave else None,
        x_enclave_cert=enclave,
        cert_identity=identity,
        redis_client=redis,
        action_label="загрузка документов v2",
    )
    digest = compute_rag_canonical_digest(timestamp=timestamp, nonce=nonce, body_bytes=SIGNATURE_PREFIX + body)
    if not verify_digital_signature(key, signature, digest):
        raise HTTPException(401, "Недействительная подпись загрузки.")
    if not _record_nonce_or_503(nonce, redis):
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
    origin = operation.manifest.origin if operation.manifest is not None else None
    if origin is not None and origin.source_type == "agent_request":
        if current_user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Для загрузки по заявке агента требуется авторизация пользователя",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if not current_user.has_permission(Permission.REQUESTS_READ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Недостаточно прав для привязки заявок агента",
            )
    if current_user is not None:
        actor = UploadActor(
            username=current_user.username,
            is_authenticated=True,
            can_write_documents=current_user.has_permission(Permission.DOCUMENTS_WRITE),
            can_read_requests=current_user.has_permission(Permission.REQUESTS_READ),
        )
    else:
        actor = UploadActor(username=_cert_actor(leaf), is_authenticated=False)
    meta: dict[str, Any] = {}
    try:
        receipt = dispatch(
            leaf.fingerprint(hashes.SHA256()).hex(),
            operation,
            uploaded_by=actor.username,
            actor=actor,
            meta=meta,
        )
    except UploadUnauthorized as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from None
    except UploadForbidden as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from None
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
    server_signature, fingerprint = _sign_receipt_strict(signed.model_dump(mode="json"))
    cert = settings.SERVER_CERT or ""
    envelope = Envelope(
        receipt=signed,
        signature=server_signature,
        server_key_fingerprint=fingerprint,
        server_cert=cert if cert.strip().startswith("-----BEGIN CERTIFICATE-----") else None,
    )
    audit_actor = meta.get("uploaded_by") or actor.username
    origins_created = bool(meta.get("origins_created", True))
    return envelope, audit_actor, operation, origins_created


@router.post(UPLOAD_PATH)
async def upload_document(
    request: Request,
    response: Response,
    x_signature: str = Header(min_length=1, max_length=8192),
    x_nonce: str = Header(pattern=r"^[a-zA-Z0-9._:-]{1,256}$"),
    x_timestamp: int = Header(gt=0, le=9999999999),
    identity: dict = Depends(verify_mtls_client_identity),
) -> Envelope:
    """Принимает одну подписанную операцию и подтверждает зафиксированное состояние."""
    response.headers[ORIGIN_CAPABILITY_HEADER] = ORIGIN_CAPABILITY_VERSION
    current_user = await _resolve_upload_user(request)
    body = await _body(request)
    envelope, audit_actor, operation, origins_created = await run_in_threadpool(
        _submit, request, identity, x_timestamp, x_nonce, x_signature, body, current_user
    )
    if operation.operation == "finish" and origins_created and envelope.receipt.receipt.origin_ids:
        await _audit_finish_origins(audit_actor, envelope.receipt.receipt)
    return envelope
