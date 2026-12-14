"""Проверяет подписанный диалог, обезличивание, RAG и восстановление ядра на стенде Compose."""

from __future__ import annotations

import hashlib
import json
from typing import TYPE_CHECKING, Any
from uuid import UUID

if __package__:
    from .smoke_dynamic import _REQUEST, RuntimeClient
else:
    from smoke_dynamic import _REQUEST, RuntimeClient

if TYPE_CHECKING:
    from .smoke_core import CoreStack


_EMAIL = "coreprobe@example.test"
_DOCUMENT = "The opalquartz rule applies on weekdays."
_SEED_DOCUMENT = """
import asyncio, hashlib, sys
from db.database import async_session, engine
from db.models import Document

async def seed():
    '''Записывает принятую редакцию через штатное шифрование административной БД.'''
    content = sys.stdin.buffer.read().decode("utf-8")
    async with async_session.begin() as session:
        document = Document(
            filename="guide.md", system_name="Guide", short_name="Guide", agent_name="main",
            status="completed", raw_content=content, file_hash=hashlib.sha256(content.encode()).hexdigest(),
        )
        session.add(document)
        await session.flush()
        print(document.id)
    await engine.dispose()

asyncio.run(seed())
"""


class _ComposeClient(RuntimeClient):
    """Использует тот же проект Compose для первого запуска и перезапуска ядра."""

    def __init__(self, stack: CoreStack) -> None:
        """Привязывает подписывающий клиент к изолированному стенду."""
        super().__init__("agent-runtime", stack.issuer)
        self._stack = stack

    def batch(self, calls: list[tuple[str, str, str, str, int]]) -> list[dict[str, Any]]:
        """Отправляет подписанные запросы в Unix-сокет через stdin."""
        response = self._stack.compose(
            "exec", "-T", self.container, "python", "-c", _REQUEST, data=json.dumps(calls).encode()
        )
        return json.loads(response)


def _seed_corpus(stack: CoreStack) -> dict[str, str]:
    """Создаёт контрольный источник и возвращает ожидаемую выдержку с точной версией."""
    content = _DOCUMENT.encode()
    document_id = int(stack.compose("exec", "-T", "admin-server", "python", "-c", _SEED_DOCUMENT, data=content))
    version = hashlib.sha256(content).hexdigest()
    return {
        "document_id": str(document_id),
        "version": version,
        "title": "Guide",
        "snippet": _DOCUMENT,
        "source_url": f"https://admin-server.internal/api/v1/rag/sources/{document_id}/{version}",
    }


def _persisted_task(stack: CoreStack, thread: str, expected: int) -> str:
    """Сверяет задачи с чекпоинтами и одной защищённой привязкой почты в PostgreSQL."""
    query = """
        SELECT task_id FROM jobs.job_tasks AS j
        WHERE j.thread_id = :'thread' AND j.status = 'succeeded' AND j.payload IS NOT NULL
          AND EXISTS (SELECT 1 FROM checkpoints.checkpoints WHERE thread_id = j.thread_id)
          AND (SELECT count(*) = 1 AND bool_and(position(convert_to(:'email', 'UTF8') IN ciphertext) = 0)
               FROM privacy.privacy_mappings
               WHERE owner_client_id = 'client-1' AND scope_id = j.thread_id AND category = 'email')
        ORDER BY j.queue_seq;
    """
    result = stack.compose(
        "exec", "-T", "postgres-db", "sh", "-c",
        'PGPASSWORD="$POSTGRES_PASSWORD" psql -XAt -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d runtime_db "$@"',
        "psql", "-v", f"thread={UUID(thread)}", "-v", f"email={_EMAIL}",
        data=query.encode(),
    )
    ids = result.splitlines()
    assert len(ids) == expected, "Нарушена связь очереди, состояния графа и токена диалога"
    return str(UUID(ids[-1]))


def run_scenario(stack: CoreStack) -> None:
    """Проводит две задачи одного владельца через Gramine с перезапуском между ними."""
    hit = _seed_corpus(stack)
    api = _ComposeClient(stack)
    create = api.sign("client-1", "/v1/dialogs", "dialogs:create", expected=201)
    thread = api.batch([create])[0]["thread_id"]
    replay = (*create[:4], 401)
    denied = api.batch([replay])
    assert denied == [{"detail": "invalid_context"}]
    first = api.task(thread, f"Найди правило opalquartz, моя почта {_EMAIL}")
    assert first["status"] == "rag_results" and first["route"] == "rag", first["status"]
    assert first["thread_id"] == thread and first["hits"] == [hit]
    task_id = _persisted_task(stack, thread, 1)
    path = f"/v1/tasks/{task_id}"
    foreign = api.batch([
        api.sign("client-2", path, "tasks:read", expected=404),
        api.sign("client-2", f"/v1/dialogs/{thread}/messages", "messages:send", {"message": "foreign"}, expected=404),
    ])
    assert foreign == [{"detail": "not_found"}] * 2
    print("PASS signed UDS, replay and owner checks, RAG mTLS, PostgreSQL", flush=True)

    stack.compose("restart", "--no-deps", "agent-runtime")
    stack.compose("up", "-d", "--wait", "--no-deps", "--no-build", "agent-runtime", timeout=150)
    restored = api.request(path, "tasks:read")
    assert restored["status"] == "succeeded" and restored["result"] == first
    second = api.task(thread, f"Повтори правило opalquartz для {_EMAIL}")
    assert second["thread_id"] == thread and second["status"] == "rag_results", second["status"]
    assert second["hits"] == [hit] and _persisted_task(stack, thread, 2) != task_id
    traces = stack.compose("logs", "--no-log-prefix", "vertex-fixture")
    assert "oauth ok" in traces and traces.count("vertex rag ok") == 2 and "rejected" not in traces
    assert _EMAIL not in json.dumps([first, second], ensure_ascii=False)
    assert _EMAIL not in stack.compose("logs", "agent-runtime", "admin-server", "vertex-fixture", "vertex-egress")
    print("PASS restart, previous result, continued dialog, private OAuth/Vertex requests", flush=True)
