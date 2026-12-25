"""Принимает документы из очереди Avalonia и транслирует прогресс."""

import hashlib
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from uuid import UUID, uuid4

import requests
from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool
from starlette.datastructures import FormData, UploadFile
from starlette.formparsers import MultiPartException, MultiPartParser

from src.admin.document_processing.contracts.upload import MAX_ORIGIN_REQUEST_IDS, UploadOrigin

from ..documents import temporary_files
from ..documents.client import create_upload_client
from ..documents.jobs import DocumentJobs, QueueFull
from ..documents.progress import progress_events
from ..documents.provenance import build_upload_origin, origin_digest
from ..documents.queue.state import DocumentJob
from ..documents.upload import UploadClient
from ..remote.errors import SessionExpiredError
from ..remote.session import RemoteAdminClient
from ..security.identity import EnrollmentError, get_active_windows_identity

router = APIRouter()


def _make_refresh_auth(
    remote_client: RemoteAdminClient,
    server_url: str,
    initial_token: str,
    expected_generation: int,
) -> Callable[[], str | None]:
    """Создаёт провайдер обновления Bearer-токена в пределах одного поколения сеанса."""
    last_token = initial_token

    def _refresh() -> str | None:
        """Обновляет access-токен сессии или возвращает None при её истечении."""
        nonlocal last_token
        try:
            new_token = remote_client._refresh_bound_session(
                remote_client.session,
                server_url,
                last_token,
                expected_generation,
            )
        except (SessionExpiredError, requests.RequestException, ValueError):
            return None
        last_token = new_token
        return new_token

    return _refresh


def _prepare_upload_client(
    url: str,
    token: str,
    refresh_auth: Callable[[], str | None] | None = None,
) -> UploadClient:
    """Читает удостоверение и настраивает защищённую сессию в рабочем потоке."""
    return create_upload_client(url, token, get_active_windows_identity(), refresh_auth)


async def _stream(request: Request, jobs: DocumentJobs, job_id: str, job: DocumentJob) -> AsyncIterator[bytes]:
    """Проверяет фактические байты до записи Starlette, включая запросы без Content-Length."""
    total = 0
    async for chunk in request.stream():
        if job.cancelled.is_set():
            raise HTTPException(409, "Upload cancelled")
        total += len(chunk)
        if total > temporary_files.MAX_BYTES + 64 * 1024:
            raise temporary_files.SizeExceeded
        jobs.account(job_id, total * 2)
        yield chunk


def _validate(form: FormData) -> tuple[UploadFile, UploadOrigin]:
    """Проверяет файл, совместимые поля формы и структурированное основание загрузки."""
    file = form.get("file")
    if not isinstance(file, UploadFile):
        raise HTTPException(422, "Invalid upload form")
    if "agent_name" in form:
        if form["agent_name"] not in {"main", "bank", "invest", "digital"}:
            raise HTTPException(400, "Invalid agent")
    elif "source_type" not in form:
        raise HTTPException(422, "Invalid upload form")
    if form.get("new_upload", "false") not in ("true", "false"):
        raise HTTPException(422, "Invalid new_upload")
    raw_source_type = form.get("source_type", "manual")
    raw_reason = form.get("reason")
    raw_language = form.get("reason_language")
    raw_comment = form.get("operator_comment")
    raw_request_ids = form.getlist("request_ids") if "request_ids" in form else None
    if not isinstance(raw_source_type, str):
        raise HTTPException(422, "Invalid source_type")
    if raw_reason is not None and not isinstance(raw_reason, str):
        raise HTTPException(422, "Invalid reason")
    if raw_language is not None and not isinstance(raw_language, str):
        raise HTTPException(422, "Invalid reason_language")
    if raw_comment is not None and not isinstance(raw_comment, str):
        raise HTTPException(422, "Invalid operator_comment")
    try:
        origin = build_upload_origin(
            source_type=raw_source_type,
            request_ids=raw_request_ids,
            reason=raw_reason,
            reason_language=raw_language,
            operator_comment=raw_comment,
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return file, origin


def _retry(job: DocumentJob, jobs: DocumentJobs, form: FormData, origin: UploadOrigin) -> None:
    """Фиксирует основание и проверяет неизменность файла и основания при повторе."""
    job.origin = origin
    job.new_upload = form.get("new_upload") == "true"
    retry_id = form.get("retry_id")
    if not retry_id:
        return
    if job.new_upload or not isinstance(retry_id, str):
        raise HTTPException(422, "Invalid retry")
    try:
        job.retry_id = str(UUID(retry_id))
    except ValueError as exc:
        raise HTTPException(422, "Invalid retry identifier") from exc
    previous = jobs.get(job.retry_id)
    if previous:
        if previous.status not in {"cancelled", "error"} or previous.events[-1].get("result"):
            raise HTTPException(409, "Check existing revision")
        if (job.digest, job.filename) != (previous.digest, previous.filename):
            raise HTTPException(409, "Select the original file")
        if origin_digest(job.origin) != origin_digest(previous.origin):
            raise HTTPException(409, "Origin changed for retry")
        job.retry_id = previous.retry_id or (job.retry_id if previous.transmitted else None)


@router.post("/api/local/process")
async def process_document(request: Request) -> dict[str, str | None]:
    """Резервирует место до разбора формы и передаёт задание диспетчеру после приёма."""
    if not request.headers.get("content-type", "").lower().startswith("multipart/form-data"):
        raise HTTPException(422, "Expected multipart form")
    jobs: DocumentJobs = request.app.state.jobs
    monitor = request.app.state.monitor
    job_id = str(uuid4())
    path = client = None
    submitted = False
    try:
        if request.state.session_id != monitor.snapshot()["session_id"]:
            raise HTTPException(401, "Session changed")
        job = jobs.reserve(job_id)
        parser = MultiPartParser(
            request.headers,
            _stream(request, jobs, job_id, job),
            max_files=1,
            max_fields=MAX_ORIGIN_REQUEST_IDS + 16,
            max_part_size=8192,
        )
        form = await parser.parse()
        try:
            file, origin = _validate(form)
            if request.state.session_id != monitor.snapshot()["session_id"]:
                raise HTTPException(401, "Session changed")
            remote_client = request.app.state.remote_client
            url, token = remote_client.upload_credentials()
            refresh_auth = _make_refresh_auth(remote_client, url, token, request.state.generation)
            try:
                client = await run_in_threadpool(_prepare_upload_client, url, token, refresh_auth)
            except EnrollmentError:
                raise
            except (ValueError, OSError, RuntimeError) as exc:
                raise HTTPException(422, "Проверь сертификаты и ключ подписи рабочей станции.") from exc
            path = await temporary_files.save(file, job_id)
            job.digest = await run_in_threadpool(_digest, path)
            job.filename = path.name
            _retry(job, jobs, form, origin)
        finally:
            await form.close()
        if await request.is_disconnected():
            raise HTTPException(409, "Upload cancelled")
        if request.state.session_id != monitor.snapshot()["session_id"]:
            raise HTTPException(401, "Session changed")
        if job.cancelled.is_set():
            raise HTTPException(409, "Upload cancelled")
        jobs.account(job_id, path.stat().st_size)
        jobs.submit(path, client, request.state.generation)
        submitted = True
        return {"job_id": job_id, "filename": file.filename}
    except SessionExpiredError as exc:
        raise HTTPException(401, "Session expired") from exc
    except EnrollmentError as exc:
        raise HTTPException(422, str(exc)) from exc
    except temporary_files.SizeExceeded as exc:
        raise HTTPException(413, "File too large. Maximum size is 100MB.") from exc
    except QueueFull as exc:
        raise HTTPException(429, "Document queue full") from exc
    except (ValueError, MultiPartException) as exc:
        raise HTTPException(422, "Invalid document or form") from exc
    except OSError as exc:
        raise HTTPException(507, "Temporary storage unavailable") from exc
    finally:
        if not submitted:
            if path is not None:
                temporary_files.remove(path)
            jobs.reservations.pop(job_id, None)
            jobs.discard(job_id)
            if client is not None:
                client.session.close()


def _digest(path: Path) -> str:
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


@router.post("/api/local/jobs/{job_id}/cancel")
async def cancel_job(request: Request, job_id: str) -> dict[str, str]:
    """При отправленном документе сохраняет действительный статус вместо ложной отмены."""
    jobs: DocumentJobs = request.app.state.jobs
    request.app.state.monitor.snapshot()
    job = jobs.get(job_id)
    if not job:
        raise HTTPException(404, "Job not found")
    jobs.cancel(job)
    return {"status": job.status}


@router.get("/api/local/progress/{job_id}")
async def get_progress(request: Request, job_id: str) -> StreamingResponse:
    """Открывает поток событий зарегистрированного задания."""
    jobs: DocumentJobs = request.app.state.jobs
    monitor = request.app.state.monitor
    monitor.snapshot()
    job = jobs.get(job_id)
    if job is None:
        raise HTTPException(404, "Job not found")
    return StreamingResponse(progress_events(monitor, job), media_type="text/event-stream")
