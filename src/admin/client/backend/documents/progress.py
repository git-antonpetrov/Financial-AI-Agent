"""Передаёт события обработки документов в формате SSE."""

import json
from collections.abc import AsyncIterator

from .jobs import DocumentJob, DocumentJobs


async def progress_events(jobs: DocumentJobs, job_id: str, job: DocumentJob) -> AsyncIterator[str]:
    """Освобождает запись после передачи результата клиенту."""
    while True:
        event = await job.events.get()
        terminal = event.get("status") in {"done", "completed", "error", "skipped"}
        if terminal:
            jobs.discard(job_id)
        yield f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
        if terminal:
            return
