"""
Роутер безопасного приема и векторизации документов в RAG (Zero-Trust Endpoint).
Реализует спецификацию:
1. Защита от атак повторения (Nonce Replay Protection via Redis);
2. Временное окно актуальности запроса (Timestamp window <= 300s);
3. Проверка mTLS клиентского сертификата (X-Client-Cert-*);
4. Проверка криптографической цифровой подписи полезной нагрузки (X-Signature);
5. Шифрование сырого документа при хранении в PostgreSQL (AES-256-GCM);
6. Постановка задачи векторизации в очередь Redis для vector-worker;
7. Возврат криптографически подписанной сервером квитанции (AckReceipt).
"""

import base64
import hashlib
import hmac
import json
import re
import time
import uuid
from typing import Any

from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status

try:
    from admin_device_renewal import get_rag_workstation_issuer
except ImportError:
    from ..admin_device_renewal import get_rag_workstation_issuer

try:
    from src.common.security.crl import parse_serial_number
except ImportError:
    from common.security.crl import parse_serial_number

try:
    from core.utils.console_logger import log_error, log_success, log_warning
    from security import (
        ReplayStoreUnavailable,
        compute_rag_canonical_digest,
        discard_admin_nonce,
        get_minio_sse,
        rag_client_fingerprint,
        record_admin_nonce_if_new,
        settings,
        sign_server_receipt,
        validate_x509_certificate_chain,
        verify_digital_signature,
        verify_mtls_client_identity,
    )
except ImportError:
    try:
        from ..core.utils.console_logger import (
            log_error,
            log_success,
            log_warning,
        )
        from ..security import (
            ReplayStoreUnavailable,
            compute_rag_canonical_digest,
            discard_admin_nonce,
            get_minio_sse,
            rag_client_fingerprint,
            record_admin_nonce_if_new,
            settings,
            sign_server_receipt,
            validate_x509_certificate_chain,
            verify_digital_signature,
            verify_mtls_client_identity,
        )
    except ImportError:
        from src.admin.server.core.utils.console_logger import (
            log_error,
            log_success,
            log_warning,
        )
        from src.admin.server.fastapi.security import (
            ReplayStoreUnavailable,
            compute_rag_canonical_digest,
            discard_admin_nonce,
            get_minio_sse,
            rag_client_fingerprint,
            record_admin_nonce_if_new,
            settings,
            sign_server_receipt,
            validate_x509_certificate_chain,
            verify_digital_signature,
            verify_mtls_client_identity,
        )

try:
    from db import audit, crud, models
    from db.database import get_db
except ImportError:
    try:
        from ..db import audit, crud, models
        from ..db.database import get_db
    except ImportError:
        from src.admin.server.fastapi.db import audit, crud, models
        from src.admin.server.fastapi.db.database import get_db


router = APIRouter(prefix="/api/v1/rag", tags=["RAG Documents Zero-Trust"])


# --- Pydantic Схемы ---


def _audit_reason(value: object) -> str | None:
    """Ограничивает обоснование из подписанного запроса одной строкой в журнале."""
    if not isinstance(value, str):
        return None
    return " ".join(value[:500].split()) or None


class RAGDocumentRequest(BaseModel):
    document_title: str = Field(..., description="Название документа")
    collection_name: str = Field(default="financial_kb", description="Имя коллекции или целевой базы знаний")
    content: str = Field(..., description="Текст документа для индексации")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Метаданные документа")


class RAGDocumentResponse(BaseModel):
    receipt_id: str
    status: str
    document_id: str
    document_title: str
    collection_name: str
    timestamp: int
    nonce: str
    signature: str
    server_key_fingerprint: str
    server_cert: str | None = None


class RAGDocumentDeleteRequest(BaseModel):
    short_names: list[str] = Field(
        default_factory=list,
        description="Список коротких имен (short_name) актов для отмены",
    )
    collection_name: str = Field(default="financial_kb", description="Имя коллекции или целевой базы знаний")
    reason: str | None = Field(default="Repealed by newer regulation", description="Причина отмены")
    metadata: dict[str, Any] = Field(default_factory=dict, description="Метаданные запроса")


class RAGDocumentDeleteResponse(BaseModel):
    receipt_id: str
    status: str
    document_id: str
    deleted_targets: list[str]
    collection_name: str
    timestamp: int
    nonce: str
    signature: str
    server_key_fingerprint: str
    server_cert: str | None = None


def _get_external_services():
    """Безопасно извлекает minio_client и redis_client из server."""
    minio = None
    red = None
    try:
        import server

        minio = getattr(server, "minio_client", None)
        red = getattr(server, "redis_client", None)
    except Exception:
        pass
    return minio, red


_TIMESTAMP_WINDOW_SECONDS = 300
_NONCE_TTL_SECONDS = 2 * _TIMESTAMP_WINDOW_SECONDS + 1
_MAX_DOCUMENT_SIZE = 1024 * 1024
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

    from cryptography.hazmat.primitives import hashes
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


@router.post(
    "/documents",
    response_model=RAGDocumentResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Прием и постановка в очередь документа RAG с цифровой подписью и защитой от повторов",
)
async def submit_rag_document(
    request: Request,
    response: Response,
    doc_req: RAGDocumentRequest,
    x_signature: str = Header(
        ...,
        alias="X-Signature",
        description="Цифровая подпись полезной нагрузки (Base64)",
    ),
    x_nonce: str = Header(..., alias="X-Nonce", description="Уникальный одноразовый Nonce"),
    x_timestamp: str = Header(..., alias="X-Timestamp", description="Временная метка запроса (Unix Epoch)"),
    x_cert: str | None = Header(
        None,
        alias="X-Cert",
        description="Клиентский сертификат X.509 в формате PEM/Base64",
    ),
    x_agent_cert: str | None = Header(
        None,
        alias="X-Agent-Cert",
        description="Клиентский сертификат агента X.509 (alias)",
    ),
    x_enclave_cert: str | None = Header(
        None,
        alias="X-Enclave-Cert",
        description="Промежуточный сертификат Анклава (при наличии)",
    ),
    db: AsyncSession = Depends(get_db),
    cert_identity: dict = Depends(verify_mtls_client_identity),
):
    """
    Эндпоинт защищенной загрузки документов в базу знаний RAG:
    - Проверяет срок действия временной метки (окно 300 секунд);
    - Защищает от Replay-атак через атомарный захват Nonce в Redis;
    - Валидирует mTLS идентичность через verify_mtls_client_identity;
    - Выполняет строгую серверную валидацию клиентского сертификата X.509 против Root CA,
      проверку срока действия, запрет самоподписанных сертификатов и проверку отзыва в Redis;
    - Проверяет аппаратную цифровую подпись X-Signature;
    - Шифрует сырой документ в PostgreSQL с помощью AES-256-GCM;
    - Загружает файл в MinIO (с поддержкой SSE);
    - Публикует задачу в очередь Redis document_tasks для vector-worker;
    - Возвращает заверенную приватным ключом сервера квитанцию AckReceipt.
    """
    now = time.time()

    # 1. Проверка временного окна (Timestamp Window <= 300s)
    try:
        req_ts = float(x_timestamp.strip())
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Некорректный формат заголовка X-Timestamp (ожидается Unix epoch timestamp)",
        )

    time_drift = abs(now - req_ts)
    if time_drift > _TIMESTAMP_WINDOW_SECONDS:
        log_warning(
            "RAG Security",
            f"Отклонен запрос с устаревшей меткой времени (дрейф: {time_drift:.1f}с > 300с)",
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Срок действия запроса истек: временная метка отклоняется на {time_drift:.1f} сек (максимум 300 сек)"
            ),
        )

    # 2. Защита от Replay-атак (Атомарная фиксация Nonce на всю ширину окна ±300 с)
    minio_client, redis_client = _get_external_services()
    is_nonce_valid = _record_nonce_or_503(x_nonce, redis_client)
    if not is_nonce_valid:
        log_warning(
            "RAG Security",
            f"Обнаружена повторная атака (Replay Attack) с Nonce: {x_nonce}",
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Replay attack detected: Nonce '{x_nonce}' уже был использован",
        )

    # 3. Разрешение, привязка mTLS и строгая Zero-Trust валидация клиентского сертификата X.509
    try:
        raw_cert = (
            x_agent_cert
            or x_cert
            or request.headers.get("x-agent-cert")
            or request.headers.get("x-client-cert")
            or request.headers.get("x-client-cert-pem")
        )
        leaf_cert, client_pub_key = _authorize_rag_write_certificate(
            request=request,
            raw_cert=raw_cert,
            explicit_device_cert=x_cert if not x_agent_cert and not x_enclave_cert else None,
            x_enclave_cert=x_enclave_cert,
            cert_identity=cert_identity,
            redis_client=redis_client,
            action_label="загрузка RAG",
        )

        # 4. Верификация цифровой подписи (X-Signature)
        raw_body = await request.body()
        canonical_bytes = compute_rag_canonical_digest(timestamp=int(req_ts), nonce=x_nonce, body_bytes=raw_body)

        sig_verified = verify_digital_signature(
            public_key_or_cert=client_pub_key,
            signature_b64=x_signature,
            data_bytes=canonical_bytes,
        )

        # Запасная проверка на случай различий в сериализации JSON
        if not sig_verified:
            normalized_body = json.dumps(doc_req.model_dump(), sort_keys=True, ensure_ascii=False).encode("utf-8")
            canonical_fallback = compute_rag_canonical_digest(
                timestamp=int(req_ts), nonce=x_nonce, body_bytes=normalized_body
            )
            sig_verified = verify_digital_signature(
                public_key_or_cert=client_pub_key,
                signature_b64=x_signature,
                data_bytes=canonical_fallback,
            )

        if not sig_verified:
            discard_admin_nonce(x_nonce, redis_conn=redis_client)
            log_warning(
                "RAG Security",
                f"Цифровая подпись X-Signature не прошла валидацию для документа '{doc_req.document_title}'",
            )
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Недействительная цифровая подпись запроса (X-Signature verification failed)",
            )
    except Exception:
        discard_admin_nonce(x_nonce, redis_conn=redis_client)
        raise

    # 4. Проверка размера открытого документа до записи в БД/MinIO/очередь (лимит 1 MiB)
    content_bytes = doc_req.content.encode("utf-8")
    if len(content_bytes) > _MAX_DOCUMENT_SIZE:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Размер документа превышает допустимый предел (1 MiB)",
        )

    file_hash = hashlib.sha256(content_bytes).hexdigest()
    safe_title = re.sub(r"[^a-zA-Z0-9_\-\.]", "_", doc_req.document_title)
    short_name = re.sub(r"_[0-9]{8}$", "", safe_title) or safe_title
    filename = f"{safe_title[:64]}.md"

    # Определение агента/коллекции
    collection_name = doc_req.collection_name.strip()
    if collection_name.startswith("knowledge-"):
        agent_name = collection_name.replace("knowledge-", "")
    else:
        agent_name = "main"

    if redis_client is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Очередь векторизации недоступна, документ не принят",
        )

    # Формирование и подписание квитанции выполняем до внешних записей, чтобы сбой ключа не оставлял мусора.
    receipt_id = str(uuid.uuid4())
    ack_timestamp = int(now)
    receipt_data = {
        "receipt_id": receipt_id,
        "status": "QUEUED_FOR_INDEXING",
        "document_id": file_hash,
        "document_title": doc_req.document_title,
        "collection_name": collection_name,
        "timestamp": ack_timestamp,
        "nonce": x_nonce,
    }
    server_sig, server_fp = _sign_receipt_strict(receipt_data)

    client_orig_hash = doc_req.metadata.get("file_hash")
    client_orig_filename = doc_req.metadata.get("filename")

    doc_record = None
    try:
        doc_record = await crud.update_checking_to_processing(
            db=db,
            file_hash=client_orig_hash or file_hash,
            agent_name=agent_name,
            system_name=doc_req.document_title,
            short_name=short_name,
            message="Документ принят через Zero-Trust API и ожидает индексации",
            filename=client_orig_filename or filename,
            raw_content=doc_req.content,
            new_file_hash=file_hash,
        )
    except Exception:
        log_error("RAG Database", "Ошибка сохранения/обновления документа в БД")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Database error while saving document state",
        ) from None

    # 5. Загрузка в MinIO (с SSE при включении)
    bucket_name = f"knowledge-{agent_name}"
    object_name = f"rag/{file_hash[:16]}_{filename}"
    uploaded_to_minio = False

    if minio_client is not None:
        try:
            import io

            import anyio

            if not minio_client.bucket_exists(bucket_name):
                minio_client.make_bucket(bucket_name)

            content_stream = io.BytesIO(content_bytes)
            sse_obj = get_minio_sse()
            put_kwargs = {
                "bucket_name": bucket_name,
                "object_name": object_name,
                "data": content_stream,
                "length": len(content_bytes),
                "content_type": "text/markdown",
            }
            if sse_obj is not None:
                put_kwargs["sse"] = sse_obj

            await anyio.to_thread.run_sync(lambda: minio_client.put_object(**put_kwargs))
            uploaded_to_minio = True
            log_success("MinIO", f"Сохранен документ {object_name} в бакет {bucket_name}")
        except Exception as e:
            log_error("MinIO", f"Ошибка загрузки в MinIO: {e}")
            if doc_record is not None and hasattr(db, "delete"):
                try:
                    await db.delete(doc_record)
                    await db.commit()
                except Exception:
                    log_error(
                        "RAG Database",
                        "Не удалось очистить осиротевшую запись в БД",
                    )
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Storage failure",
            )

    try:
        import anyio

        queue_payload = {
            "agent": agent_name,
            "action": "upsert",
            "file_path": object_name,
            "bucket": bucket_name,
            "file_hash": file_hash,
            "system_name": doc_req.document_title,
            "short_name": safe_title,
            "filename": filename,
            # Обоснование относится к журналу администратора, а не к метаданным векторов.
            "metadata": {key: value for key, value in doc_req.metadata.items() if key != "reason"},
        }
        await anyio.to_thread.run_sync(redis_client.lpush, "document_tasks", json.dumps(queue_payload))
        log_success("Redis", f"Задача векторизации для {filename} поставлена в очередь")
    except Exception as exc:
        log_error("Redis", f"Постановка задачи в Redis не выполнена: {exc}")
        if uploaded_to_minio and minio_client is not None:
            try:
                await anyio.to_thread.run_sync(minio_client.remove_object, bucket_name, object_name)
            except Exception as minio_err:
                log_warning("MinIO", f"Не удалось удалить объект {object_name} при откате Redis: {minio_err}")
        if doc_record is not None and hasattr(db, "delete"):
            try:
                await db.delete(doc_record)
                await db.commit()
            except Exception:
                log_error("RAG Database", "Не удалось отменить документ без очереди")
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Очередь векторизации недоступна, документ не принят",
        ) from exc

    # 8. Фиксация в криптографическом журнале аудита
    try:
        actor_name = cert_identity.get("common_name") or cert_identity.get("subject") or "admin-workstation"
        await audit.log_audit_event(
            db=db,
            actor=actor_name,
            action="RAG_DOCUMENT_SUBMITTED",
            status="SUCCESS",
            resource=f"rag:{file_hash}",
            details={
                "document_title": doc_req.document_title,
                "reason": _audit_reason(doc_req.metadata.get("reason")),
                "receipt_id": receipt_id,
                "agent": agent_name,
                "collection": collection_name,
                "nonce": x_nonce,
            },
        )
    except Exception:
        log_warning("Audit", "Не удалось записать событие аудита")

    # Заголовки взаимной верификации сервера
    response.headers["X-Admin-Signature"] = server_sig
    response.headers["X-Server-Signature"] = server_sig
    response.headers["X-Server-Key-Fingerprint"] = server_fp
    response.headers["X-Ack-Nonce"] = x_nonce
    if settings.SERVER_CERT:
        response.headers["X-Server-Cert"] = base64.b64encode(settings.SERVER_CERT.encode("utf-8")).decode("ascii")

    return RAGDocumentResponse(
        receipt_id=receipt_id,
        status="QUEUED_FOR_INDEXING",
        document_id=file_hash,
        document_title=doc_req.document_title,
        collection_name=collection_name,
        timestamp=ack_timestamp,
        nonce=x_nonce,
        signature=server_sig,
        server_key_fingerprint=server_fp,
        server_cert=settings.SERVER_CERT or None,
    )


@router.post(
    "/documents/delete",
    response_model=RAGDocumentDeleteResponse,
    status_code=status.HTTP_200_OK,
    summary="Zero-Trust эндпоинт отмены и удаления нормативных актов из RAG",
)
async def submit_rag_documents_delete(
    request: Request,
    response: Response,
    del_req: RAGDocumentDeleteRequest,
    x_signature: str = Header(
        ...,
        alias="X-Signature",
        description="Цифровая подпись полезной нагрузки (Base64)",
    ),
    x_nonce: str = Header(..., alias="X-Nonce", description="Уникальный одноразовый Nonce"),
    x_timestamp: str = Header(..., alias="X-Timestamp", description="Временная метка запроса (Unix Epoch)"),
    x_cert: str | None = Header(
        None,
        alias="X-Cert",
        description="Клиентский сертификат X.509 в формате PEM/Base64",
    ),
    x_agent_cert: str | None = Header(
        None,
        alias="X-Agent-Cert",
        description="Клиентский сертификат агента X.509 (alias)",
    ),
    x_enclave_cert: str | None = Header(
        None,
        alias="X-Enclave-Cert",
        description="Промежуточный сертификат Анклава (при наличии)",
    ),
    db: AsyncSession = Depends(get_db),
    cert_identity: dict = Depends(verify_mtls_client_identity),
):
    """
    Эндпоинт защищенной отмены документов RAG:
    - Проверяет срок действия временной метки (окно 300 секунд);
    - Защищает от Replay-атак через атомарный захват Nonce в Redis;
    - Требует клиентский сертификат X.509 и валидирует цепочку доверия Root CA;
    - Проверяет авторизацию роли субъекта (admin_operator или Security Operations);
    - Проверяет цифровую подпись X-Signature;
    - Помечает документы отмененными в PostgreSQL;
    - Формирует задачу удаления для vector-worker в Redis;
    - Возвращает заверенную подписью сервера квитанцию AckReceipt.
    """
    now = time.time()

    # 1. Проверка временного окна (<= 300s)
    try:
        req_ts = float(x_timestamp.strip())
    except (ValueError, TypeError):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Некорректный формат заголовка X-Timestamp (ожидается Unix epoch timestamp)",
        )

    time_drift = abs(now - req_ts)
    if time_drift > _TIMESTAMP_WINDOW_SECONDS:
        log_warning(
            "RAG Security",
            f"Отклонен запрос на удаление с устаревшей меткой времени (дрейф: {time_drift:.1f}с > 300с)",
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=(
                f"Срок действия запроса истек: временная метка отклоняется на {time_drift:.1f} сек (максимум 300 сек)"
            ),
        )

    # 2. Защита от Replay-атак (TTL покрывает всю ширину окна ±300 с)
    minio_client, redis_client = _get_external_services()
    is_nonce_valid = _record_nonce_or_503(x_nonce, redis_client)
    if not is_nonce_valid:
        log_warning(
            "RAG Security",
            f"Обнаружена повторная атака (Replay Attack) при удалении с Nonce: {x_nonce}",
        )
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Replay attack detected: Nonce '{x_nonce}' уже был использован",
        )

    # 3. Валидация сертификата X.509 и привязка к Caddy mTLS
    raw_cert = (
        x_agent_cert
        or x_cert
        or request.headers.get("x-agent-cert")
        or request.headers.get("x-client-cert")
        or request.headers.get("x-client-cert-pem")
    )
    try:
        leaf_cert, client_pub_key = _authorize_rag_write_certificate(
            request=request,
            raw_cert=raw_cert,
            explicit_device_cert=x_cert if not x_agent_cert and not x_enclave_cert else None,
            x_enclave_cert=x_enclave_cert,
            cert_identity=cert_identity,
            redis_client=redis_client,
            action_label="удаление RAG",
        )
    except HTTPException:
        discard_admin_nonce(x_nonce, redis_conn=redis_client)
        raise

    # 4. Верификация цифровой подписи (X-Signature)
    raw_body = await request.body()
    canonical_bytes = compute_rag_canonical_digest(timestamp=int(req_ts), nonce=x_nonce, body_bytes=raw_body)

    sig_verified = verify_digital_signature(
        public_key_or_cert=client_pub_key,
        signature_b64=x_signature,
        data_bytes=canonical_bytes,
    )

    if not sig_verified:
        normalized_body = json.dumps(del_req.model_dump(), sort_keys=True, ensure_ascii=False).encode("utf-8")
        canonical_fallback = compute_rag_canonical_digest(
            timestamp=int(req_ts), nonce=x_nonce, body_bytes=normalized_body
        )
        sig_verified = verify_digital_signature(
            public_key_or_cert=client_pub_key,
            signature_b64=x_signature,
            data_bytes=canonical_fallback,
        )

    if not sig_verified:
        discard_admin_nonce(x_nonce, redis_conn=redis_client)
        log_warning(
            "RAG Security",
            "Цифровая подпись X-Signature не прошла валидацию для запроса на удаление",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Недействительная цифровая подпись запроса на удаление (X-Signature verification failed)",
        )

    collection_name = del_req.collection_name.strip()
    if collection_name.startswith("knowledge-"):
        agent_name = collection_name.replace("knowledge-", "")
    else:
        agent_name = "main"

    if redis_client is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Очередь векторизации недоступна, удаление не принято",
        )

    delete_content = "\n".join(del_req.short_names)
    del_content_bytes = delete_content.encode("utf-8")
    del_hash = hashlib.sha256(del_content_bytes).hexdigest()
    safe_name = f"delete_{del_hash[:16]}.md"
    object_name = f"delete/{safe_name}"
    bucket_name = f"knowledge-{agent_name}"

    receipt_id = str(uuid.uuid4())
    ack_timestamp = int(now)
    receipt_data = {
        "receipt_id": receipt_id,
        "status": "QUEUED_FOR_DELETION",
        "document_id": del_hash,
        "deleted_targets": del_req.short_names,
        "collection_name": collection_name,
        "timestamp": ack_timestamp,
        "nonce": x_nonce,
    }
    server_sig, server_fp = _sign_receipt_strict(receipt_data)

    audit_details = {
        "short_names": del_req.short_names,
        "reason": _audit_reason(del_req.reason) if "reason" in del_req.model_fields_set else None,
        "receipt_id": receipt_id,
        "agent": agent_name,
        "collection": collection_name,
        "nonce": x_nonce,
    }
    # Поиск блокирует корпус, если не может прочитать историю отмен.
    if len(json.dumps(audit_details, ensure_ascii=False)) > models.MAX_RAG_EVENT_CHARS:
        raise HTTPException(status_code=413, detail="Запись об отмене слишком велика. Раздели запрос на части.")

    # Снимаем исходные статусы затрагиваемых документов для компенсационного отката при сбое MinIO/Redis.
    doc_snapshots: list[tuple[models.Document, str, str | None]] = []
    if del_req.short_names and callable(getattr(db, "get_bind", None)) and db.get_bind() is not None:
        try:
            like_filters = [models.Document.short_name.in_(del_req.short_names)]
            like_filters.extend(models.Document.system_name.like(f"{sn}_%") for sn in del_req.short_names)
            snap_res = await db.execute(
                select(models.Document).where(
                    or_(*like_filters),
                    models.Document.agent_name == agent_name,
                    models.Document.status != "repealed",
                )
            )
            dated_patterns = [re.compile(rf"^{re.escape(sn)}_[0-9]{{8}}$") for sn in del_req.short_names]
            for row in snap_res.scalars().all():
                if not (hasattr(row, "short_name") and hasattr(row, "status") and hasattr(row, "message")):
                    continue
                if row.short_name in del_req.short_names or any(
                    pat.match(row.system_name or "") for pat in dated_patterns
                ):
                    doc_snapshots.append((row, row.status, row.message))
        except Exception:
            doc_snapshots = []

    async def _restore_repealed_snapshot() -> None:
        if not doc_snapshots:
            return
        try:
            for row, prev_status, prev_message in doc_snapshots:
                row.status = prev_status
                row.message = prev_message
            await db.commit()
        except Exception:
            log_error("RAG Database", "Не удалось восстановить статус документов при откате")

    for sn in del_req.short_names:
        try:
            await crud.mark_document_repealed(
                db=db,
                short_name=sn,
                agent_name=agent_name,
                message=f"Документ отменен через Zero-Trust API (причина: {del_req.reason})",
            )
        except Exception:
            log_warning(
                "RAG Database",
                "Не удалось обновить статус отмененного документа в БД",
            )
            await _restore_repealed_snapshot()
            raise HTTPException(status_code=503, detail="Не удалось зафиксировать отзыв документа") from None

    # Сохранение файла удаления в MinIO (для vector-worker)
    uploaded_delete_to_minio = False
    if minio_client is not None:
        try:
            import io

            import anyio

            if not minio_client.bucket_exists(bucket_name):
                minio_client.make_bucket(bucket_name)
            content_stream = io.BytesIO(del_content_bytes)
            sse_obj = get_minio_sse()
            del_put_kwargs = {
                "bucket_name": bucket_name,
                "object_name": object_name,
                "data": content_stream,
                "length": len(del_content_bytes),
                "content_type": "text/markdown",
            }
            if sse_obj is not None:
                del_put_kwargs["sse"] = sse_obj

            await anyio.to_thread.run_sync(lambda: minio_client.put_object(**del_put_kwargs))
            uploaded_delete_to_minio = True
        except Exception as e:
            log_error("MinIO", f"Ошибка сохранения файла удаления в MinIO: {e}")
            await _restore_repealed_snapshot()
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Storage failure",
            )

    # Постановка задачи в очередь Redis (отказы приводят к откату БД/MinIO и HTTP 503)
    try:
        import anyio

        queue_payload = {
            "agent": agent_name,
            "action": "delete",
            "file_path": object_name,
            "bucket": bucket_name,
            "file_hash": del_hash,
            "content": delete_content,
            "short_names": del_req.short_names,
            "reason": del_req.reason,
        }
        await anyio.to_thread.run_sync(redis_client.lpush, "document_tasks", json.dumps(queue_payload))
        log_success(
            "Redis",
            f"Задача удаления для {len(del_req.short_names)} актов поставлена в очередь",
        )
    except Exception:
        log_error("Redis", "Отправка задачи удаления в Redis не выполнена")
        if uploaded_delete_to_minio and minio_client is not None:
            try:
                await anyio.to_thread.run_sync(minio_client.remove_object, bucket_name, object_name)
            except Exception as minio_err:
                log_warning("MinIO", f"Не удалось удалить файл удаления {object_name} при откате Redis: {minio_err}")
        await _restore_repealed_snapshot()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Очередь векторизации недоступна, удаление не принято",
        ) from None

    # 7. Фиксация в аудите
    try:
        actor_name = cert_identity.get("common_name") or cert_identity.get("subject") or "admin-workstation"
        await audit.log_audit_event(
            db=db,
            actor=actor_name,
            action="RAG_DOCUMENTS_DELETE_SUBMITTED",
            status="SUCCESS",
            resource=f"rag:delete:{del_hash}",
            details=audit_details,
        )
    except Exception:
        log_warning("Audit", "Не удалось записать событие аудита удаления")

    response.headers["X-Admin-Signature"] = server_sig
    response.headers["X-Server-Signature"] = server_sig
    response.headers["X-Server-Key-Fingerprint"] = server_fp
    response.headers["X-Ack-Nonce"] = x_nonce
    if settings.SERVER_CERT:
        response.headers["X-Server-Cert"] = base64.b64encode(settings.SERVER_CERT.encode("utf-8")).decode("ascii")

    return RAGDocumentDeleteResponse(
        receipt_id=receipt_id,
        status="QUEUED_FOR_DELETION",
        document_id=del_hash,
        deleted_targets=del_req.short_names,
        collection_name=collection_name,
        timestamp=ack_timestamp,
        nonce=x_nonce,
        signature=server_sig,
        server_key_fingerprint=server_fp,
        server_cert=settings.SERVER_CERT or None,
    )
