"""Владеет очередями, пулом и временем жизни заданий одного приложения."""

import asyncio
from collections.abc import Callable
from concurrent.futures import CancelledError, ThreadPoolExecutor
from contextlib import suppress
from pathlib import Path
from time import monotonic

import requests

from ..remote import documents
from ..remote.errors import RemoteClientError, SessionExpiredError
from . import temporary_files
from .pipeline import upload
from .queue.scheduler import Scheduler
from .queue.state import DocumentJob
from .upload import UploadClient

MAX_QUEUE_BYTES = 2 * 1024**3


class QueueFull(Exception):
    """Нет свободного места в очереди или в бюджете временного хранения."""


class JobCancelled(Exception):
    """Отмена до передачи не является ошибкой обработки."""


class DocumentJobs:
    """Меняет реестр только из цикла событий FastAPI."""

    def __init__(self, remote=None) -> None:
        """Создаёт изолированное состояние приложения."""
        self.changed: Callable[[str], None] = lambda reason: None
        self.remote = remote
        self.scheduler = Scheduler()
        self._tasks: set[asyncio.Task] = set()
        self.reservations: dict[str, int] = {}
        self._stopped = False
        self._jobs: dict[str, DocumentJob] = {}
        self._executor = ThreadPoolExecutor(max_workers=64, thread_name_prefix="document")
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
        await asyncio.gather(*self._tasks, return_exceptions=True)
        await asyncio.to_thread(self._executor.shutdown, wait=True)

    def stop(self) -> None:
        """Отклоняет новые задания и закрывает потоки перед остановкой."""
        self._stopped = True
        self.revoke()

    def revoke(self) -> None:
        """Удаляет историю прежнего пользователя и отменяет задания до отправки."""
        for job in self._jobs.values():
            job.cancelled.set()
            job.revoked = True
            job.updated.set()
        self._jobs.clear()
        self.scheduler.wake()

    def snapshot(self) -> list[dict]:
        """Возвращает статусы доступных заданий без имён и содержимого файлов."""
        return [{"job_id": key, "status": job.status} for key, job in self._jobs.items()]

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
            job.cancelled.set()
            job.revoked = True
            self.scheduler.cancel(job)
            job.updated.set()
            self.changed("jobs")

    def register(self, job_id: str) -> DocumentJob:
        """Регистрирует задание до начала передачи событий."""
        job = DocumentJob(self.changed)
        self._jobs[job_id] = job
        self.changed("jobs")
        return job

    def reserve(self, job_id: str) -> DocumentJob:
        """Ограничивает приём и число операций, ещё не подтверждённых сервером."""
        if (
            self._stopped
            or len(self.reservations) >= 128
            or sum(job.finished_at is None for job in self._jobs.values()) >= 128
        ):
            raise QueueFull
        self.reservations[job_id] = 0
        job = self.register(job_id)
        job.publish({"status": "receiving", "message": "Приём файла"})
        return job

    def account(self, job_id: str, size: int) -> None:
        """Учитывает одновременно multipart и оригинал, затем только сохранённый файл."""
        if sum(self.reservations.values()) - self.reservations[job_id] + size > MAX_QUEUE_BYTES:
            raise QueueFull
        self.reservations[job_id] = size

    def cancel(self, job: DocumentJob) -> None:
        """Отменяет только до отправки. После передачи сохраняет наблюдение за результатом."""
        if not job.transmitted and job.finished_at is None:
            job.cancelled.set()
            self.scheduler.cancel(job)

    def submit(self, path: Path, client: UploadClient, generation: int) -> None:
        """После регистрации передаёт владение файлом и сессией диспетчеру."""
        job = self._jobs[path.parent.name]
        job.publish({"status": "waiting", "message": "Ожидание обработки"})
        self.scheduler.enqueue(job)
        task = asyncio.create_task(self._execute(job, client, path, generation))
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    async def _execute(self, job: DocumentJob, client: UploadClient, path: Path, generation: int) -> None:
        loop = asyncio.get_running_loop()
        try:
            result = await loop.run_in_executor(self._executor, self._run, loop, job, client, path)
        except JobCancelled:
            job.finish({"status": "cancelled", "message": "Отменено"})
            return
        except ValueError as exc:
            message = str(exc) if "Сервер не поддерживает сохранение основания" in str(exc) else (
                "Не удалось передать документ. Повторно выбери тот же файл."
            )
            job.finish({"status": "error", "message": message})
            return
        except Exception:
            job.finish({"status": "error", "message": "Не удалось передать документ. Повторно выбери тот же файл."})
            return
        finally:
            self.reservations.pop(path.parent.name, None)
        if not job.revoked:
            await self._watch(job, result, generation)

    def _run(self, loop: asyncio.AbstractEventLoop, job: DocumentJob, client: UploadClient, path: Path) -> dict:
        def publish(status: str, message: str) -> None:
            loop.call_soon_threadsafe(job.publish, {"status": status, "message": message, "filename": path.name})

        def progress(_filename: str, status: str, message: str) -> None:
            publish(status, message)

        try:
            with client.session:
                while True:
                    self.scheduler.begin(job)
                    try:
                        kwargs = {
                            "transfer": lambda: self.scheduler.transfer(job, publish),
                            "retry_id": job.retry_id,
                            "new_upload": job.new_upload,
                            "cancelled": job.cancelled,
                        }
                        if job.origin is not None:
                            kwargs["origin"] = job.origin
                        return upload(
                            client,
                            path,
                            path.parent.name,
                            progress,
                            **kwargs,
                        )
                    except BlockingIOError:
                        if job.transmitted:
                            raise
                        publish("waiting", "Обработчик занят")
                        self.scheduler.busy(job)
        except CancelledError as exc:
            raise JobCancelled from exc
        finally:
            active_id = getattr(client, "active_upload_id", None)
            if isinstance(active_id, str):
                job.retry_id = active_id
            elif active_id is None:
                job.transmitted = False
            self.scheduler.release(job)
            temporary_files.remove(path)

    def _revision(self, revision: str, generation: int) -> dict:
        with documents.document_request(
            self.remote, "GET", f"/api/documents/registry/{revision}/status", expected_generation=generation
        ) as response:
            return response.json()

    async def _watch(self, job: DocumentJob, result: dict, generation: int) -> None:
        """Отслеживает обработку в реестре независимо от подписок и сетевого слота."""
        revision = result.get("revision_id")
        if not revision:
            job.finish({"status": "done", "message": "Передача завершена", "result": result})
            return
        job.publish({"status": "server_processing", "message": "Принято сервером", "result": result})
        for attempt in range(720):
            if job.revoked:
                return
            try:
                data = await asyncio.to_thread(self._revision, revision, generation)
                if not isinstance(data, dict) or not isinstance(data.get("status"), str):
                    break
                status = data["status"]
                result = {
                    **result,
                    "server_status": status,
                    "stage": data.get("stage"),
                    "publication_status": data.get("publication", data.get("publication_status")),
                }
                if status in ("completed", "failed", "needs_review", "cancelled"):
                    terminal_status, terminal_message = {
                        "completed": ("completed", "Обработка завершена"),
                        "failed": ("error", "Ошибка обработки"),
                        "needs_review": ("needs_review", "Нужно подтверждение"),
                        "cancelled": ("cancelled", "Отменено"),
                    }[status]
                    job.finish(
                        {
                            "status": terminal_status,
                            "message": terminal_message,
                            "result": result,
                        }
                    )
                    return
                if job.events[-1].get("result") != result:
                    job.publish({"status": "server_processing", "message": "Обработка на сервере", "result": result})
            except SessionExpiredError:
                break
            except requests.HTTPError as exc:
                if exc.response is not None and exc.response.status_code in (401, 403, 404):
                    break
            except (RemoteClientError, requests.RequestException, ValueError):
                pass
            if job.revoked:
                return
            with suppress(TimeoutError):
                await asyncio.wait_for(job.updated.wait(), 2 if attempt < 10 else 10)
        job.finish({"status": "unknown", "message": "Проверь статус в редакциях", "result": result})
