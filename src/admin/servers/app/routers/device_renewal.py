"""Продлевает удостоверение Windows через изолированный сервис подписи."""

import asyncio
from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import ValidationError

from src.admin.servers.app import security
from src.admin.servers.app.services import device_renewal as renewal_service
from src.admin.servers.app.services.device_renewal import (
    CERTIFICATE_ERRORS,
    MAX_FRAME_BYTES,
    RENEWAL_CA_CN,
    DeviceRenewalRequest,
    DeviceRenewalResponse,
)

router = APIRouter()


async def _read_candidate(request: Request) -> DeviceRenewalRequest:
    """Ограничивает размер HTTP-тела до разбора JSON и не возвращает данные ошибки валидации."""
    content = bytearray()
    async for chunk in request.stream():
        if len(content) + len(chunk) > MAX_FRAME_BYTES:
            raise HTTPException(status.HTTP_413_CONTENT_TOO_LARGE, "Запрос продления превышает допустимый размер")
        content.extend(chunk)
    try:
        return DeviceRenewalRequest.model_validate_json(content)
    except ValidationError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Некорректный запрос продления сертификата") from exc


@router.post("/api/auth/device-certificate/renew", response_model=DeviceRenewalResponse)
async def renew_admin_device_certificate(
    request: Request,
    response: Response,
    current_user: Annotated[security.CurrentUser, Depends(security.get_current_admin)],
) -> DeviceRenewalResponse:
    """Продлевает удостоверение Windows для администратора, вошедшего с TOTP и действующим mTLS."""
    if current_user.role != security.Role.SUPERADMIN:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Продление доступно администратору")
    if not current_user.totp_verified:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "device_renewal_relogin_required")
    now = datetime.now(UTC)
    try:
        issuer = renewal_service.load_renewal_ca(now)
    except CERTIFICATE_ERRORS + (OSError,) as exc:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Сервис продления сертификата недоступен") from exc
    predecessor = renewal_service.verify_predecessor(request, issuer, now)
    issuer_allowlist = security.settings.ALLOWED_MTLS_ISSUERS
    issuer_names = {RENEWAL_CA_CN, issuer.subject.rfc4514_string()}
    if issuer_allowlist and issuer_names.isdisjoint(issuer_allowlist):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "ЦС продления не входит в ALLOWED_MTLS_ISSUERS")

    candidate = await _read_candidate(request)
    result = await asyncio.to_thread(
        renewal_service.signer_exchange, request.headers["x-client-cert-der"], candidate
    )
    renewal_service.verify_revocation(predecessor)
    renewal_service.verify_successor(result, candidate, predecessor, issuer)
    response.headers["Cache-Control"] = "no-store"
    return result
