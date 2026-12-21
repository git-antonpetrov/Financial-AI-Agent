"""Собирает локальное приложение и владеет ресурсами одного запуска."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from starlette.exceptions import HTTPException

from .api.errors import ipc_error

from .api import agent_requests, audit, auth, documents, enrollment, monitoring, ipc, uploads, workstation
from .documents.jobs import DocumentJobs
from .ipc.middleware import ipc_security_guard
from .monitoring.service import MonitoringService
from .remote.session import RemoteAdminClient
from .session.monitor import SessionMonitor
from .workstation.models import ModelTransfers


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Запускает обслуживание заданий, фоновый мониторинг и освобождает ресурсы при остановке."""
    await app.state.jobs.start()
    await app.state.monitor.start()
    try:
        yield
    finally:
        await app.state.monitor.aclose()
        await app.state.jobs.close()
        app.state.remote_client.session.close()


def create_app(secret: str, remote_client: RemoteAdminClient | None = None) -> FastAPI:
    """Создаёт изолированное приложение с собственным состоянием."""
    app = FastAPI(title="Local Admin Client Backend", lifespan=lifespan)
    for exception in (HTTPException, RequestValidationError, Exception):
        app.add_exception_handler(exception, ipc_error)
    app.state.ipc_secret = secret
    app.state.remote_client = remote_client if remote_client is not None else RemoteAdminClient()
    app.state.jobs = DocumentJobs(app.state.remote_client)
    app.state.monitoring = MonitoringService(app.state.remote_client)
    app.state.monitor = SessionMonitor(
        app.state.remote_client,
        app.state.jobs,
        on_session_change=app.state.monitoring.invalidate,
    )
    app.state.transfers = ModelTransfers()
    app.middleware("http")(ipc_security_guard)
    for module in (agent_requests, audit, auth, documents, enrollment, monitoring, ipc, uploads, workstation):
        app.include_router(module.router)
    return app
