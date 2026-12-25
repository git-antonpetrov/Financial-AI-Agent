"""Проверяет mTLS, цифровую подпись, одноразовость nonce и подписывает квитанции RAG API."""

import base64
import hmac
import os
from pathlib import Path
import re
import time

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from fastapi import HTTPException, Request, Response
from starlette.concurrency import run_in_threadpool

from src.admin.servers.shared.security.mtls import verify_rag_client_certificate
from src.admin.servers.shared.security.signatures import (
    ReplayStoreUnavailable,
    record_admin_nonce_if_new,
    sign_server_receipt,
    verify_digital_signature,
)
from src.admin.servers.shared.security.x509 import validate_x509_certificate_chain
from src.common.security.crl import parse_serial_number
from src.common.wire.rag import request_payload, response_receipt

_MAX_CERTIFICATE_HEADER = 16 * 1024
_CLOCK_SKEW_SECONDS = 60
NO_STORE_HEADERS = {"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"}


def _resolve_receipt_signing_key() -> str:
    """Загружает выделенный ключ квитанций RAG без доступа к ключам администратора."""
    path = Path(os.getenv("RAG_API_KEY_PATH", "/certs/rag_api.key"))
    try:
        key = path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeError):
        key = ""
    if not key:
        raise HTTPException(status_code=503, detail="Подпись ответа недоступна", headers=NO_STORE_HEADERS)
    return key


def verify_signed_request(request: Request, body: bytes) -> tuple[str, bytes]:
    """Проверяет клиентский mTLS-сертификат, подпись запроса и одноразовость nonce.

    Аргументы:
        request: Входящий HTTP-запрос FastAPI.
        body: Точные байты тела запроса, участвующие в канонической подписи.

    Возвращает:
        Кортеж ``(nonce, canonical_payload)``.

    Вызывает:
        HTTPException: 401/403 при неверной подписи или сертификате, 409 при повторе nonce,
        503 при недоступности хранилища одноразовых nonce.
    """
    cert_info = verify_rag_client_certificate(request, redis_conn=request.app.state.redis)
    timestamp = request.headers.get("x-timestamp", "")
    nonce = request.headers.get("x-nonce", "")
    signature = request.headers.get("x-signature", "")
    if (
        request.scope.get("query_string")
        or re.fullmatch(r"[0-9]{10}", timestamp) is None
        or abs(int(time.time()) - int(timestamp)) > _CLOCK_SKEW_SECONDS
        or re.fullmatch(r"[a-zA-Z0-9_-]{43}", nonce) is None
        or re.fullmatch(r"[a-zA-Z0-9+/=]{1,2048}", signature) is None
    ):
        raise HTTPException(status_code=401, detail="Подписанный запрос недействителен", headers=NO_STORE_HEADERS)

    try:
        forwarded = request.headers.getlist("x-client-cert-der")
        if len(forwarded) != 1 or not 0 < len(forwarded[0]) <= _MAX_CERTIFICATE_HEADER:
            raise ValueError("Ожидается один заголовок с сертификатом")
        der = base64.b64decode(forwarded[0], validate=True)
        certificate = x509.load_der_x509_certificate(der)
    except ValueError:
        raise HTTPException(
            status_code=403, detail="Сертификат клиента поиска недействителен", headers=NO_STORE_HEADERS
        ) from None

    fingerprint = certificate.fingerprint(hashes.SHA256()).hex()
    if not hmac.compare_digest(fingerprint, cert_info["fingerprint"].lower()) or (
        certificate.serial_number not in parse_serial_number(cert_info["serial"])
    ):
        raise HTTPException(status_code=403, detail="Сертификат клиента поиска недействителен", headers=NO_STORE_HEADERS)
    validate_x509_certificate_chain(certificate, redis_conn=request.app.state.redis)
    canonical = request_payload(request.method, request.url.path, timestamp, nonce, body)
    if not verify_digital_signature(certificate, signature, canonical):
        raise HTTPException(status_code=403, detail="Подпись запроса недействительна", headers=NO_STORE_HEADERS)
    try:
        accepted = record_admin_nonce_if_new(
            f"rag:{fingerprint}:{nonce}",
            2 * _CLOCK_SKEW_SECONDS + 1,
            redis_conn=request.app.state.redis,
            require_redis=True,
        )
    except ReplayStoreUnavailable:
        raise HTTPException(
            status_code=503, detail="Проверка одноразовости запроса недоступна", headers=NO_STORE_HEADERS
        ) from None
    if not accepted:
        raise HTTPException(status_code=409, detail="Повтор подписанного запроса", headers=NO_STORE_HEADERS)
    request.state.rag_principal = fingerprint
    return nonce, canonical


async def verified_request(request: Request, body: bytes) -> tuple[str, bytes]:
    """Выполняет синхронную криптографическую проверку запроса в пуле потоков."""
    return await run_in_threadpool(verify_signed_request, request, body)


async def read_request_body(request: Request, limit: int) -> bytes:
    """Читает ограниченное по размеру точное тело запроса для проверки подписи."""
    body = bytearray()
    async for block in request.stream():
        if len(body) + len(block) > limit:
            raise HTTPException(
                status_code=413, detail="Тело запроса превышает допустимый размер", headers=NO_STORE_HEADERS
            )
        body.extend(block)
    return bytes(body)


def sign_response(response: Response, nonce: str, canonical: bytes) -> Response:
    """Подписывает код и точные байты ответа квитанцией, привязанной к запросу."""
    signature, _ = sign_server_receipt(
        response_receipt(nonce, canonical, response.status_code, response.body),
        private_key_pem=_resolve_receipt_signing_key(),
    )
    if not signature:
        raise HTTPException(status_code=503, detail="Подпись ответа недоступна", headers=NO_STORE_HEADERS)
    response.headers.update(NO_STORE_HEADERS)
    response.headers["X-Server-Signature"] = signature
    return response
