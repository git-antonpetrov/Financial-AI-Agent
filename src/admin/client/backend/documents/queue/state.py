"""Публикует изменения одного задания только в цикле событий IPC."""

import asyncio
import threading
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from time import monotonic

from src.admin.document_processing.contracts.upload import UploadOrigin


@dataclass(eq=False)
class DocumentJob:
    """Сохраняет последние этапы и результат для повторного подключения окон."""

    changed: Callable[[str], None]
    events: deque[dict] = field(default_factory=lambda: deque(maxlen=64))
    updated: asyncio.Event = field(default_factory=asyncio.Event)
    sequence: int = 0
    cancelled: threading.Event = field(default_factory=threading.Event)
    revoked: bool = False
    transmitted: bool = False
    digest: str = ""
    filename: str = ""
    retry_id: str | None = None
    new_upload: bool = False
    origin: UploadOrigin | None = None
    finished_at: float | None = None

    @property
    def status(self) -> str:
        """Возвращает публичный статус текущего этапа."""
        return self.events[-1]["status"] if self.events else "pending"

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
