"""Предоставляет внутренний HTTP API через Unix-сокет или локальный мост контейнера."""

import asyncio
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, closing, contextmanager, nullcontext
import json
import os
from pathlib import Path
import socket
from uuid import UUID

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
import uvicorn

from ..agents.supervisor.execution import execute, install_privacy_log_filter, validate_configuration
from ..jobs.queue import JobError, Jobs
from ..jobs.worker import GramineWorker
from ..privacy import PrivacyError, PrivacyKeyError, PrivacyStorageError
from ..agents.knowledge.rag.reporting import RagReportingClient
from .auth import Principal, RequestVerifier
from ..storage import postgres
from ..shared.models import validate_identifier
from ..agents.supervisor.graph import MAX_MESSAGE_LENGTH
from ..shared.transport import API_PORT, HOST, uses_loopback

_MAX_BODY = 64 * 1024


class Message(BaseModel):
    """Принимает только текст, без указаний владельца и прав доступа."""

    model_config = ConfigDict(extra="forbid", strict=True)
    message: str = Field(min_length=1, max_length=MAX_MESSAGE_LENGTH)


class Decision(BaseModel):
    """Связывает явно выраженное решение с конкретной версией проекта."""

    model_config = ConfigDict(extra="forbid", strict=True)
    operation_id: str
    draft_hash: str = Field(pattern=r"^[0-9a-f]{64}$")
    approved: bool


class Receipt(BaseModel):
    """Не раскрывает сохранённый результат повторной отправке без права tasks:read."""

    task_id: str
    thread_id: str
    status: str


def _parse(body: bytes) -> dict:
    """Разбирает плоский объект UTF-8 без повторённых ключей и неоднозначных полей согласия."""
    def unique(pairs: list[tuple[str, object]]) -> dict:
        """Отклоняет повторённые имена, в том числе с альтернативным экранированием."""
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError
        return fields

    return json.loads(body.decode("utf-8"), object_pairs_hook=unique)


async def _read_body(request: Request) -> bytes:
    """Принимает ограниченное тело без кодирования и параметров URL."""
    if request.scope["query_string"] or request.headers.get("content-encoding"):
        raise HTTPException(400, "invalid_request")
    size = request.headers.get("content-length")
    if size and (not size.isascii() or not size.isdigit() or len(size) > 6 or int(size) > _MAX_BODY):
        raise HTTPException(413, "body_too_large")
    body = bytearray()
    try:
        async with asyncio.timeout(5):
            async for chunk in request.stream():
                if len(body) + len(chunk) > _MAX_BODY:
                    raise HTTPException(413, "body_too_large")
                body.extend(chunk)
    except TimeoutError:
        raise HTTPException(408, "request_timeout") from None
    return bytes(body)


async def _authorize(request: Request, scope: str, *, payload: bool = False) -> tuple[Principal, bytes]:
    """Проверяет подпись над исходными байтами до разбора прикладного JSON."""
    body = await _read_body(request)
    headers = request.headers.getlist("authorization")
    if len(headers) != 1:
        raise HTTPException(401, "invalid_context")
    verifier: RequestVerifier = request.app.state.verifier
    principal = await asyncio.to_thread(verifier.verify, headers[0], request.method, request.scope["path"], body, scope)
    if body and not payload:
        raise HTTPException(400, "unexpected_body")
    if payload and request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
        raise HTTPException(415, "expected_json")
    return principal, body


def _report(jobs: Jobs) -> None:
    """Перечитывает клиентские сертификаты после возможного обновления."""
    client = RagReportingClient.from_env()
    if client is not None:
        client.report(jobs.metrics())


async def _report_loop(jobs: Jobs) -> None:
    """Проверяет RAG независимо от наличия ключа выдачи пользовательских токенов."""
    while True:
        try:
            await asyncio.to_thread(_report, jobs)
        except Exception:
            # Недоступность мониторинга не должна останавливать обработку заданий.
            pass
        await asyncio.sleep(30)


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Проверяет конфигурацию и открывает единую очередь. При остановке завершает её работников."""
    install_privacy_log_filter()
    path = postgres.state_locator()
    key = os.environ.get("AGENT_RUNTIME_ISSUER_KEY", "")
    validate_configuration(require_model=bool(key))
    verifier = RequestVerifier(path, key)
    app.state.verifier = verifier
    if uses_loopback() and verifier.enabled and app.state.worker is None:
        raise RuntimeError("Для очереди Gramine требуется заранее запущенный процесс.")
    # В Gramine один поток владеет каналом постоянного дочернего процесса.
    jobs = Jobs(
        path, execute, key_path=os.environ["AGENT_RUNTIME_JOBS_KEY_FILE"],
        workers=1 if uses_loopback() else 2, enabled=verifier.enabled,
        process=app.state.worker,
    )
    app.state.jobs = jobs
    jobs.start()
    reporter = asyncio.create_task(_report_loop(jobs))
    try:
        yield
    finally:
        reporter.cancel()
        await asyncio.gather(reporter, return_exceptions=True)
        jobs.close()
        # Uvicorn повторно направляет SIGTERM после окончания lifespan.
        if app.state.worker is not None:
            app.state.worker.close()


def _create_app(worker: GramineWorker | None = None) -> FastAPI:
    """Собирает API без схемы, отладочных страниц и перенаправлений."""
    install_privacy_log_filter()
    app = FastAPI(openapi_url=None, redirect_slashes=False, lifespan=_lifespan)
    app.state.worker = worker

    @app.exception_handler(JobError)
    async def job_error(request: Request, error: JobError) -> JSONResponse:
        """Возвращает согласованный код без внутренних деталей."""
        return JSONResponse({"detail": error.code}, status_code=error.status_code)

    @app.exception_handler(PrivacyError)
    async def privacy_error(request: Request, error: PrivacyError) -> JSONResponse:
        """Возвращает согласованный код ошибки защиты данных без ПДн и секретов."""
        status_code = 503 if isinstance(error, (PrivacyKeyError, PrivacyStorageError)) else 422
        return JSONResponse({"detail": error.code}, status_code=status_code)

    @app.exception_handler(postgres.PostgresError)
    @app.exception_handler(OSError)
    async def storage_error(request: Request, error: Exception) -> JSONResponse:
        """Скрывает расположение хранилища и параметры исключений."""
        return JSONResponse({"detail": "unavailable"}, status_code=503)

    @app.get("/health")
    @app.get("/ready")
    def health(request: Request) -> dict:
        """Различает исправность процесса и возможность принимать подписанные запросы."""
        if not request.app.state.jobs.healthy():
            raise HTTPException(503, "unavailable")
        enabled = request.app.state.verifier.enabled
        if request.scope["path"] == "/ready" and not enabled:
            raise HTTPException(503, "issuer_not_configured")
        return {"status": "ok", "authorized_api": enabled}

    @app.post("/v1/dialogs", status_code=201)
    async def create_dialog(request: Request) -> dict:
        """Создаёт принадлежащий проверенному владельцу диалог."""
        user, _ = await _authorize(request, "dialogs:create")
        return await asyncio.to_thread(request.app.state.jobs.create, user.client_id, user.request_id)

    @app.post("/v1/dialogs/{thread_id:uuid}/messages", status_code=202, response_model=Receipt)
    async def submit_message(request: Request, thread_id: UUID) -> dict:
        """Ставит новое сообщение в очередь конкретного диалога."""
        user, body = await _authorize(request, "messages:send", payload=True)
        try:
            message = Message.model_validate(_parse(body)).message
            message.encode("utf-8")
            if not message.strip():
                raise ValueError
        except (ValueError, RecursionError):
            raise HTTPException(422, "invalid_message") from None
        return await asyncio.to_thread(
            request.app.state.jobs.submit, user.client_id, user.request_id, str(thread_id), message=message,
        )

    @app.post("/v1/dialogs/{thread_id:uuid}/decisions", status_code=202, response_model=Receipt)
    async def submit_decision(request: Request, thread_id: UUID) -> dict:
        """Подтверждает или отклоняет проект без вызова модели."""
        user, body = await _authorize(request, "operations:decide", payload=True)
        try:
            decision = Decision.model_validate(_parse(body))
            decision.operation_id.encode("utf-8")
            if validate_identifier(decision.operation_id) != decision.operation_id:
                raise ValueError
        except (ValueError, RecursionError):
            raise HTTPException(422, "invalid_decision") from None
        return await asyncio.to_thread(
            request.app.state.jobs.submit, user.client_id, user.request_id, str(thread_id), **decision.model_dump(),
        )

    @app.get("/v1/tasks/{task_id:uuid}")
    async def read_task(request: Request, task_id: UUID) -> dict:
        """Показывает состояние и результат задачи владельцу."""
        user, _ = await _authorize(request, "tasks:read")
        return await asyncio.to_thread(request.app.state.jobs.get, user.client_id, str(task_id))

    @app.post("/v1/tasks/{task_id:uuid}/cancel")
    async def cancel_task(request: Request, task_id: UUID) -> dict:
        """Отменяет ещё не начатую задачу владельца."""
        user, _ = await _authorize(request, "tasks:cancel")
        return await asyncio.to_thread(request.app.state.jobs.cancel, user.client_id, str(task_id))

    return app


class RuntimeServer(uvicorn.Server):
    """Завершает HTTP-сервис при отказе очереди, чтобы Compose восстановил весь процесс."""

    async def on_tick(self, counter: int) -> bool:
        """Запрашивает штатную остановку с закрытием PostgreSQL и дочерних процессов."""
        jobs = self.config.app.state.jobs
        # Проверяем сессию с блокировкой даже без запросов и заданий.
        if counter % 50 == 0 and not jobs.failed:
            await asyncio.to_thread(jobs.healthy)
        return jobs.failed or await super().on_tick(counter)


@contextmanager
def _listener() -> Iterator[socket.socket]:
    """Открывает сокет внутри контейнера. Второй экземпляр не может заменить работающий сокет."""
    if uses_loopback():
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind((HOST, API_PORT))
            yield listener
        return

    import fcntl

    path = Path(os.environ["AGENT_RUNTIME_SOCKET"])
    with path.with_suffix(".lock").open("a") as lock, socket.socket(socket.AF_UNIX) as listener:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if path.is_socket():
            path.unlink()
        listener.bind(str(path))
        try:
            yield listener
        finally:
            path.unlink(missing_ok=True)


def main() -> None:
    """Запускает один экземпляр подписанного API на выделенном локальном сокете."""
    os.umask(0o077)
    start_worker = uses_loopback() and bool(os.environ.get("AGENT_RUNTIME_ISSUER_KEY"))
    worker = closing(GramineWorker(execute)) if start_worker else nullcontext()
    with worker as process, _listener() as listener:
        config = uvicorn.Config(
            _create_app(process), access_log=False, proxy_headers=False, server_header=False, ws="none",
            limit_concurrency=32, timeout_keep_alive=0 if uses_loopback() else 5,
            timeout_graceful_shutdown=10, lifespan="on",
        )
        server = RuntimeServer(config)
        server.run(sockets=[listener])
        if not server.started or config.app.state.jobs.failed:
            raise SystemExit(1)


if __name__ == "__main__":
    main()
