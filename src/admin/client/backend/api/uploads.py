"""Принимает документы из очереди WPF и транслирует прогресс."""

from fastapi import APIRouter, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import StreamingResponse
from starlette.concurrency import run_in_threadpool

from ..documents import temporary_files
from ..documents.client import create_upload_client
from ..documents.jobs import DocumentJobs
from ..documents.progress import progress_events
from ..documents.upload import UploadClient
from ..remote.errors import SessionExpiredError
from ..security.identity import EnrollmentError, get_active_windows_identity

router = APIRouter()


def _prepare_upload_client(url: str, token: str) -> UploadClient:
    """Читает удостоверение и настраивает защищённую сессию в рабочем потоке."""
    return create_upload_client(url, token, get_active_windows_identity())


@router.post("/api/local/process")
async def process_document(
    request: Request,
    agent_name: str = Form(...),
    reason: str = Form("", max_length=500),
    file: UploadFile = File(...),
) -> dict[str, str | None]:
    """Проверяет поля локальной очереди и передаёт обработчику только файл и защищённую сессию."""
    if agent_name not in {"main", "bank", "invest", "digital"}:
        raise HTTPException(400, "Invalid agent")
    monitor = request.app.state.monitor
    session_id = request.state.session_id
    if session_id != monitor.snapshot()["session_id"]:
        raise HTTPException(401, "Session changed")
    try:
        url, token = request.app.state.remote_client.upload_credentials()
        client = await run_in_threadpool(_prepare_upload_client, url, token)
    except SessionExpiredError as exc:
        raise HTTPException(401, "Session expired") from exc
    except EnrollmentError as exc:
        raise HTTPException(422, str(exc)) from exc
    except (ValueError, OSError, RuntimeError) as exc:
        raise HTTPException(422, "Проверь сертификаты и ключ подписи рабочей станции.") from exc

    jobs: DocumentJobs = request.app.state.jobs
    try:
        path = await temporary_files.save(file)
        if session_id != monitor.snapshot()["session_id"]:
            temporary_files.remove(path)
            raise HTTPException(401, "Session changed")
        job_id = jobs.submit(path, client)
    except temporary_files.SizeExceeded as exc:
        client.session.close()
        raise HTTPException(413, "File too large. Maximum size is 100MB.") from exc
    except BaseException:
        client.session.close()
        raise
    return {"job_id": job_id, "filename": file.filename}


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
