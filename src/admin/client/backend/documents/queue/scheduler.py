"""Разделяет допуск к локальному обработчику и к передаче документа."""

from collections import deque
from collections.abc import Callable, Iterator
from concurrent.futures import CancelledError
from contextlib import contextmanager
from threading import Condition

from ...workstation import settings
from ..limits import transfers
from .state import DocumentJob


class Scheduler:
    """Выдаёт места в порядке регистрации и готовности к передаче."""

    def __init__(self) -> None:
        """Отдельные очереди позволяют передавать результат без удержания обработчика."""
        self._changed = Condition()
        self._waiting: deque[DocumentJob] = deque()
        self._ready: deque[DocumentJob] = deque()
        self._processing: set[DocumentJob] = set()
        self._sending: set[DocumentJob] = set()

    def enqueue(self, job: DocumentJob) -> None:
        """Фиксирует порядок приёма до передачи работы пулу."""
        with self._changed:
            self._waiting.append(job)

    def wake(self) -> None:
        """Будит ожидающих после изменения параметров станции или отмены."""
        with self._changed:
            for queue in (self._waiting, self._ready):
                while queue and queue[0].cancelled.is_set():
                    queue.popleft()
            self._changed.notify_all()

    def cancel(self, job: DocumentJob) -> None:
        """Немедленно удаляет отменённое задание из очередей ожидания и будит остальных участников."""
        with self._changed:
            for queue in (self._waiting, self._ready):
                if job in queue:
                    queue.remove(job)
            self._changed.notify_all()

    def _acquire(self, job: DocumentJob, network: bool) -> None:
        """Выдаёт слот в порядке очереди, пропуская отменённые задания в её голове."""
        queue = self._ready if network else self._waiting
        active = self._sending if network else self._processing
        while not job.cancelled.is_set():
            while queue and queue[0].cancelled.is_set():
                queue.popleft()
            if not queue or job not in queue:
                raise CancelledError
            if queue[0] is job:
                profile = settings.load(settings.root_path())
                if network:
                    limit = transfers(profile)
                else:
                    limit = profile["limit"] if profile["location"] == "local" else 32
                if len(active) < limit:
                    queue.popleft()
                    active.add(job)
                    self._changed.notify_all()
                    return
            # Изменения из другой копии программы не сигнализируют в этот процесс.
            self._changed.wait(0.25)
        raise CancelledError

    def begin(self, job: DocumentJob) -> None:
        """Разрешает проверку формата и обработку, сохраняя межпроцессный контроль станции."""
        with self._changed:
            self._acquire(job, False)

    def busy(self, job: DocumentJob) -> None:
        """Повторяет допуск при внешней занятости станции, сохраняя приоритет задания."""
        with self._changed:
            self._processing.remove(job)
            self._waiting.appendleft(job)
            self._changed.wait(0.25)

    @contextmanager
    def transfer(self, job: DocumentJob, publish: Callable[[str, str], None]) -> Iterator[None]:
        """Отдаёт локальное место перед ожиданием независимого лимита передач."""
        with self._changed:
            self._processing.remove(job)
            self._ready.append(job)
            self._changed.notify_all()
            publish("waiting", "Ожидание передачи")
            self._acquire(job, True)
            job.transmitted = True
        try:
            publish("transferring", "Передача на сервер")
            yield
        finally:
            with self._changed:
                self._sending.remove(job)
                self._changed.notify_all()

    def release(self, job: DocumentJob) -> None:
        """Освобождает ресурсы при любом отказе или отмене до отправки."""
        with self._changed:
            self._processing.discard(job)
            for queue in (self._waiting, self._ready):
                if job in queue:
                    queue.remove(job)
            self._changed.notify_all()
