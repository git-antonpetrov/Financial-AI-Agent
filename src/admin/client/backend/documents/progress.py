"""Передаёт события обработки документов в формате SSE."""

import asyncio
import json
from collections.abc import AsyncIterator

from ..session.monitor import SessionMonitor
from .jobs import DocumentJob


async def progress_events(monitor: SessionMonitor, job: DocumentJob) -> AsyncIterator[str]:
    """Воспроизводит доступную историю независимо для каждого окна до отзыва доступа."""
    after = 0
    while True:
        monitor.snapshot()
        if job.revoked:
            return
        if after < job.sequence:
            after = max(after, job.sequence - len(job.events))
            event = job.events[after - job.sequence]
            after += 1
            yield f"data: {json.dumps(event, ensure_ascii=False)}\n\n"
        elif job.finished_at is not None:
            return
        else:
            try:
                await asyncio.wait_for(job.updated.wait(), 10)
            except TimeoutError:
                yield ": keepalive\n\n"
