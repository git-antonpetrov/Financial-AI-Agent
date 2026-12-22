"""Управляет входом, привязкой 2FA и диагностикой mTLS."""

import asyncio

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel

from ..remote.errors import SessionExpiredError
from ..remote.server_url import validate_server_url
from .dependencies import Client
from .errors import handle_remote_error

router = APIRouter()


class LoginRequest(BaseModel):
    """Принимает параметры аутентификации."""

    server_url: str
    username: str = "admin"
    password: str
    otp_code: str = ""


class Pair2FARequest(BaseModel):
    """Принимает параметры аутентификации."""

    server_url: str | None = None
    username: str = "admin"
    password: str


@router.post("/api/local/auth/login")
def local_auth_login(request: Request, client: Client, req: LoginRequest) -> dict:
    """Выполняет аутентификацию администратора на удаленном сервере по mTLS."""
    try:
        validate_server_url(req.server_url)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))

    try:
        return client.login(
            server_url=req.server_url,
            username=req.username,
            password=req.password,
            otp_code=req.otp_code,
            expected_generation=request.state.generation,
        )
    except Exception as e:
        handle_remote_error(e, authenticating=True)


@router.get("/api/local/auth/status")
def local_auth_status(client: Client) -> dict:
    """Возвращает информацию о текущей активной сессии администратора."""
    return client.get_session_info()


@router.post("/api/local/auth/logout")
async def local_auth_logout(request: Request, client: Client) -> dict:
    """Аннулирует текущую сессию администратора и сбрасывает кэш мониторинга."""
    try:
        await asyncio.to_thread(client.logout, expected_generation=request.state.generation)
    except SessionExpiredError as exc:
        handle_remote_error(exc)
    monitoring = getattr(request.app.state, "monitoring", None)
    if monitoring is not None:
        monitoring.invalidate()
    return {"status": "ok"}


@router.post("/api/local/auth/2fa/pair")
def local_auth_2fa_pair(client: Client, req: Pair2FARequest) -> dict:
    """Инициирует генерацию секрета и QR-кода двухфакторной аутентификации (2FA)."""
    if req.server_url:
        try:
            validate_server_url(req.server_url)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
        client.set_server_url(req.server_url)
    try:
        return client.pair_2fa(username=req.username, password=req.password)
    except Exception as e:
        handle_remote_error(e, authenticating=True)


@router.get("/api/local/auth/mtls/status")
async def local_get_mtls_status(request: Request, client: Client) -> dict[str, object]:
    """Возвращает локальный статус mTLS и кэшированное состояние подключения без сетевого запроса."""
    base_status = await asyncio.to_thread(client.get_mtls_status)
    return request.app.state.monitor.mtls_status(client, base_status=base_status)


@router.post("/api/local/auth/mtls/probe")
async def local_probe_mtls(request: Request, client: Client) -> dict[str, object]:
    """Запускает или коалесцирует проверку подключения mTLS для активной сессии."""
    if not client.is_authenticated():
        raise HTTPException(status_code=401, detail="Session expired")
    try:
        await request.app.state.monitor.trigger_probe()
    except SessionExpiredError as exc:
        raise HTTPException(status_code=401, detail="Session expired") from exc
    base_status = await asyncio.to_thread(client.get_mtls_status)
    return request.app.state.monitor.mtls_status(client, base_status=base_status)
