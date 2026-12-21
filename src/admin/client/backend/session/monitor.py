"""Связывает снимки приложения и события без очереди на каждого подписчика."""

import asyncio
from collections import deque
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from uuid import uuid4

from ..documents.jobs import DocumentJobs
from ..remote.session import RemoteAdminClient


class SessionMonitor:
    """Публикует изменения только из основного цикла событий."""

    def __init__(self, client: RemoteAdminClient, jobs: DocumentJobs) -> None:
        """Открывает независимый журнал одного экземпляра приложения."""
        self.client = client
        self.jobs = jobs
        self.instance_id = uuid4().hex
        self.session_id = uuid4().hex
        self.sequence = 0
        self._identity = client.public_identity()
        self._verified: bool | None = None
        self._history: deque[dict] = deque(maxlen=32)
        self._changed = asyncio.Event()
        self._closed = False
        self._publish("startup")
        jobs.changed = self.publish

    def snapshot(self) -> dict:
        """Отзывает прежнюю историю при смене поколения даже во время удалённого выхода."""
        identity = self.client.public_identity()
        if identity != self._identity:
            self._identity = identity
            self.session_id = uuid4().hex
            self._verified = None
            self._history.clear()
            self.jobs.revoke()
            self._publish("session")
        return self._history[-1]

    @property
    def generation(self) -> int:
        """Возвращает внутреннее поколение последнего снимка без повторного чтения транспорта."""
        return self._identity[0]

    def publish(self, reason: str) -> None:
        """Обновляет снимок после локальной команды или изменения задания."""
        self.snapshot()
        self._publish(reason)

    def probe(self, session_id: str, verified: bool | None) -> None:
        """Принимает результат проверки только в исходном сеансе."""
        if self.snapshot()["session_id"] == session_id:
            self._verified = verified
            self._publish("mtls")

    def _publish(self, reason: str) -> None:
        """Добавляет снимок без реквизитов доступа, содержимого документов и путей."""
        _, authenticated, username, role = self._identity
        self.sequence += 1
        self._history.append({
            "instance_id": self.instance_id,
            "session_id": self.session_id,
            "sequence": self.sequence,
            "updated_at": datetime.now(timezone.utc).isoformat(),
            "authenticated": authenticated,
            "username": username,
            "role": role,
            "mtls_verified": self._verified,
            "reason": reason,
            "actions": ["logout", "probe"] if authenticated else ["login"],
            "jobs": self.jobs.snapshot(),
        })
        self._changed.set()
        self._changed = asyncio.Event()

    def close(self) -> None:
        """Освобождает подписки перед ожиданием завершения HTTP-соединений."""
        self._closed = True
        self._changed.set()

    async def events(self, instance_id: str, session_id: str, after: int) -> AsyncIterator[dict | None]:
        """Повторяет события с курсора или требует новый снимок после пропуска."""
        while not self._closed:
            self.snapshot()
            if (
                instance_id != self.instance_id or session_id != self.session_id
                or not self._history[0]["sequence"] - 1 <= after <= self.sequence
            ):
                yield {"reset": True}
                return
            if after < self.sequence:
                event = self._history[after - self.sequence]
                after = event["sequence"]
                yield event
                continue
            try:
                await asyncio.wait_for(self._changed.wait(), 10)
            except TimeoutError:
                yield None
