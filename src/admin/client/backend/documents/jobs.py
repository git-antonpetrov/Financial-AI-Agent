"""Владеет очередями, пулом и временем жизни заданий одного приложения."""

import asyncio
from collections import deque
from collections.abc import Callable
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
    """Сохраняет последние этапы и результат для повторного подключения окон."""

    changed: Callable[[str], None]
    events: deque[dict] = field(default_factory=lambda: deque(maxlen=64))
    updated: asyncio.Event = field(default_factory=asyncio.Event)
    sequence: int = 0
    revoked: bool = False
    finished_at: float | None = None

    def publish(self, event: dict) -> None:
        """Будит все окна без ожидания чтения события."""
        if self.revoked:
            return
        self.sequence += 1
        self.events.append(event)
        self.updated.set()
        self.updated = asyncio.Event()
        self.changed("jobs")

    def finish(self, event: dict) -> None:
        """Публикует итог и начинает отсчёт срока хранения."""
        self.finished_at = monotonic()
        self.publish(event)


class DocumentJobs:
    """Меняет реестр только из цикла событий FastAPI."""

    def __init__(self) -> None:
        """Создаёт изолированное состояние приложения."""
        self.changed: Callable[[str], None] = lambda reason: None
        self._stopped = False
        self._jobs: dict[str, DocumentJob] = {}
        self._executor = ThreadPoolExecutor(max_workers=32, thread_name_prefix="document")
        self._cleanup: asyncio.Task | None = None

    async def start(self) -> None:
        """Удаляет устаревшие файлы и запускает очистку заданий."""
        await asyncio.to_thread(temporary_files.cleanup)
        self._cleanup = asyncio.create_task(self._expire())

    async def close(self) -> None:
        """Останавливает очистку и прекращает приём заданий."""
        self.stop()
        if self._cleanup:
            self._cleanup.cancel()
            with suppress(asyncio.CancelledError):
                await self._cleanup
        await asyncio.to_thread(self._executor.shutdown, wait=True)

    def stop(self) -> None:
        """Отклоняет новые задания и закрывает потоки перед остановкой."""
        self._stopped = True
        self.revoke()

    def revoke(self) -> None:
        """Удаляет историю прежнего пользователя без прерывания обработки файлов."""
        for job in self._jobs.values():
            job.revoked = True
            job.updated.set()
        self._jobs.clear()

    def snapshot(self) -> list[dict]:
        """Возвращает статусы доступных заданий без имён и содержимого файлов."""
        return [
            {"job_id": key, "status": job.events[-1]["status"] if job.events else "pending"}
            for key, job in self._jobs.items()
        ]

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
        job = self._jobs.pop(job_id, None)
        if job:
            job.revoked = True
            job.updated.set()
            self.changed("jobs")

    def register(self, job_id: str) -> DocumentJob:
        """Регистрирует задание до начала передачи событий."""
        job = DocumentJob(self.changed)
        self._jobs[job_id] = job
        self.changed("jobs")
        return job

    def submit(self, path: Path, client: UploadClient) -> str:
        """Передаёт обработчику временный файл и выделенную сессию."""
        if self._stopped:
            temporary_files.remove(path)
            raise RuntimeError("Server stopping")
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
        loop.call_soon_threadsafe(job.publish, event)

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
