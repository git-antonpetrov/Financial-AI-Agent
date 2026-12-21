"""Регистрирует и продлевает удостоверение рабочей станции."""

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from ..remote.errors import RemoteClientError, SessionExpiredError
from ..security.identity import (
    EnrollmentError,
    get_enrollment_status,
    install_response,
    prepare_request,
    renew_windows_identity,
)
from .dependencies import Client

router = APIRouter()


class WindowsEnrollmentInstallRequest(BaseModel):
    """Принимает публичный сертификат для незавершённого запроса рабочей станции."""

    request_id: str = Field(min_length=1, max_length=128)
    certificate_pem: str = Field(min_length=1, max_length=32768)


@router.get("/api/local/security/enrollment")
def local_get_windows_enrollment() -> dict[str, object]:
    """Возвращает состояние локальной регистрации сертификата Windows."""
    try:
        return get_enrollment_status()
    except EnrollmentError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/api/local/security/enrollment/request")
def local_prepare_windows_enrollment(replace_pending: bool = False) -> dict[str, str]:
    """Создаёт запрос на выпуск сертификата для ключа текущего пользователя."""
    try:
        return prepare_request(replace_pending=replace_pending)
    except EnrollmentError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.post("/api/local/security/enrollment/install")
def local_install_windows_certificate(client: Client, body: WindowsEnrollmentInstallRequest) -> dict[str, str]:
    """Активирует проверенный сертификат и завершает старую локальную сессию."""
    try:
        result = install_response(body.request_id, body.certificate_pem)
    except EnrollmentError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if client.is_authenticated():
        client.logout()
    return result


@router.post("/api/local/security/enrollment/renew")
async def local_renew_windows_certificate(request: Request, client: Client) -> dict[str, str]:
    """Продлевает действующий сертификат через защищённую сессию администратора."""
    if not client.is_authenticated():
        raise HTTPException(status_code=401, detail="Войди с паролем и кодом 2FA для продления сертификата.")
    try:
        return await request.app.state.monitor.trigger_renewal(
            client=client,
            renew_fn=renew_windows_identity,
        )
    except EnrollmentError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except SessionExpiredError as exc:
        raise HTTPException(status_code=401, detail=str(exc)) from exc
    except RemoteClientError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc
