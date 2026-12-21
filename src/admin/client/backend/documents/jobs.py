"""Владеет очередями, пулом и временем жизни заданий одного приложения."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
from dataclasses import dataclass, field
from pathlib import Path
from time import monotonic

from . import temporary_files
from .pipeline import upload
from .upload import UploadClient


@dataclass
class DocumentJob:
    """Хранит события одного задания до их получения клиентом."""

    events: asyncio.Queue[dict] = field(default_factory=asyncio.Queue)
    finished_at: float | None = None

    def finish(self, event: dict) -> None:
        """Публикует итог и начинает отсчёт срока хранения."""
        self.finished_at = monotonic()
        self.events.put_nowait(event)


class DocumentJobs:
    """Меняет реестр только из цикла событий FastAPI."""

    def __init__(self) -> None:
        """Создаёт изолированное состояние приложения."""
        self._jobs: dict[str, DocumentJob] = {}
        self._executor = ThreadPoolExecutor(max_workers=32, thread_name_prefix="document")
        self._cleanup: asyncio.Task | None = None

    async def start(self) -> None:
        """Удаляет устаревшие файлы и запускает очистку заданий."""
        await asyncio.to_thread(temporary_files.cleanup)
        self._cleanup = asyncio.create_task(self._expire())

    async def close(self) -> None:
        """Останавливает очистку и прекращает приём заданий."""
        if self._cleanup:
            self._cleanup.cancel()
            with suppress(asyncio.CancelledError):
                await self._cleanup
        self._executor.shutdown(wait=False)

    async def _expire(self) -> None:
        """Удаляет невостребованные результаты через час после завершения."""
        while True:
            await asyncio.sleep(300)
            cutoff = monotonic() - 3600
            for key, job in list(self._jobs.items()):
                if job.finished_at is not None and job.finished_at < cutoff:
                    self.discard(key)

    def get(self, job_id: str) -> DocumentJob | None:
        """Возвращает состояние задания до окончания срока хранения."""
        return self._jobs.get(job_id)

    def discard(self, job_id: str) -> None:
        """Удаляет прочитанное или просроченное задание."""
        self._jobs.pop(job_id, None)

    def register(self, job_id: str) -> DocumentJob:
        """Регистрирует задание до начала передачи событий."""
        job = DocumentJob()
        self._jobs[job_id] = job
        return job

    def submit(self, path: Path, client: UploadClient) -> str:
        """Передаёт обработчику временный файл и выделенную сессию."""
        job_id = path.parent.name
        job = self.register(job_id)
        try:
            self._executor.submit(_run, asyncio.get_running_loop(), job, client, path)
        except BaseException:
            self.discard(job_id)
            temporary_files.remove(path)
            raise
        return job_id


def _run(loop: asyncio.AbstractEventLoop, job: DocumentJob, client: UploadClient, path: Path) -> None:
    """Отправляет события из рабочего потока и удаляет оригинал при любом исходе."""

    def progress(filename: str, status: str, message: str) -> None:
        """Публикует этап обработки в основном цикле."""
        event = {"status": status, "message": message, "filename": filename}
        loop.call_soon_threadsafe(job.events.put_nowait, event)

    try:
        with client.session:
            result = upload(client, path, path.parent.name, progress)
        event = {"status": "done", "message": "Pipeline finished.", "result": result}
    except Exception:
        event = {"status": "error", "message": "Не удалось передать документ."}
    finally:
        temporary_files.remove(path)
    with suppress(RuntimeError):
        loop.call_soon_threadsafe(job.finish, event)
