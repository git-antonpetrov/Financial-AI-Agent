"""Проверяет подписанный диалог, обезличивание, RAG и восстановление ядра на стенде Compose."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any
from uuid import UUID, uuid4

from tests.smoke.smoke_dynamic import _REQUEST, RuntimeClient

if TYPE_CHECKING:
    from tests.smoke.smoke_core import CoreStack


_EMAIL = "coreprobe@example.test"
_DOCUMENT = "Памятка. Правило opalquartz действует по будням."
_SEED_DOCUMENT = """
import hashlib, io, os, sys, psycopg2
from uuid import uuid4
from src.admin.servers.shared.documents.registry import Artifact, Registry
from src.admin.document_processing import Block, Result, Stage

doc, revision = sys.argv[1:]
content = sys.stdin.buffer.read()
block = Block(block_id="1", source_address="/1", reading_order=0, raw_text=content.decode())
db = psycopg2.connect(host=os.environ["DB_HOST"], dbname=os.environ["POSTGRES_DB"],
                      user=os.environ["POSTGRES_USER"], password=os.environ["POSTGRES_PASSWORD"],
                      sslmode="verify-full", sslrootcert="/certs/ca.crt")
if os.environ["POSTGRES_USER"] == "admin_app":
    from src.admin.servers.app.security import resolve_encryption_key
    registry = Registry(db, resolve_encryption_key())
    rid, digest = str(uuid4()), hashlib.sha256(content).hexdigest()
    registry.create_revision(doc, revision, digest, "guide.txt", "txt", f"v2/{doc}/original/{digest}", len(content))
    artifacts = [
        Artifact(kind, f"v2/{doc}/{revision}/{rid}/{kind}/{digest}", digest, len(content))
        for kind in ("artifact", "extracted", "ocr", "corrected", "structure", "quality")
    ]
    registry.save_result(revision, rid, artifacts, [block], Result(stages=(Stage(name="extract", status="completed"),)))
else:
    from src.admin.servers.rag.engine.validity import stage_stream
    from src.admin.servers.shared.security.encryption import resolve_encryption_key
    registry = Registry(db, resolve_encryption_key(os.environ["DATA_ENCRYPTION_KEY"]))
    generation, _ = registry.start_index(revision)
    stage_stream(registry, generation, io.BytesIO(block.model_dump_json().encode() + b"\\n"))
    registry.finish_index(generation, True)
    print(generation)
db.close()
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


def _seed_corpus(stack: CoreStack) -> str:
    """Публикует контрольный фрагмент с разделением ролей реестра и без эмбеддингов."""
    doc, revision = str(uuid4()), str(uuid4())
    command = ("python", "-c", _SEED_DOCUMENT, doc, revision)
    stack.compose("exec", "-T", "app-server", *command, data=_DOCUMENT.encode())
    generation = stack.compose("exec", "-T", "vector-worker", *command, data=_DOCUMENT.encode())
    return f"https://admin-server.internal/api/v1/rag/sources/{revision}/{UUID(generation)}.0.current"


def _assert_source(result: dict, url: str) -> None:
    """Сверяет цитату, применимое поколение и источник при частичной доступности поиска."""
    knowledge = result["knowledge_data"]
    assert any(
        fact["origin"] == "rag" and fact["source_url"] == url and _DOCUMENT in fact["quote"]
        for fact in knowledge["facts"]
    )
    assert knowledge["gaps"] and not knowledge["sufficient"]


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


def _check_missing_document(stack: CoreStack, api: _ComposeClient) -> None:
    """Проверяет создание одной тематической заявки без передачи текста диалога в административную БД."""
    thread = api.request("/v1/dialogs", "dialogs:create")["thread_id"]
    message = f"Найди opalquartz 115-ФЗ, моя почта {_EMAIL}"
    for _ in range(2):
        result = api.task(thread, message)
        assert result["status"] == "rag_error" and result["route"] == "rag", result
        assert result["knowledge_data"]["gaps"] == ["rag.empty", "web.unavailable"]
    query = """
import asyncio, json
from sqlalchemy import select
from src.admin.servers.app.db.database import async_session, engine
from src.admin.servers.shared.db.models import AgentRequest

async def read_requests():
    '''Считывает только реквизиты заявок из одноразовой базы.'''
    async with async_session() as session:
        rows = await session.scalars(select(AgentRequest))
        print(json.dumps([[
            row.agent_name, row.status, row.document_name_ru, row.document_name_en,
            row.justification_ru, row.justification_en,
        ] for row in rows]))
    await engine.dispose()

asyncio.run(read_requests())
"""
    data = stack.compose("exec", "-T", "app-server", "python", "-c", query)
    request, = json.loads(data)
    assert request[:2] == ["main", "pending"] and "115-ФЗ" in request[2]
    text = " ".join(request)
    assert all(value not in text for value in ("opalquartz", _EMAIL, "[EMAIL_", thread))
    print("PASS authenticated RAG request, deduplication and privacy", flush=True)


def run_scenario(stack: CoreStack) -> None:
    """Проверяет пополнение пустого корпуса и поиск документа до и после перезапуска ядра."""
    api = _ComposeClient(stack)
    _check_missing_document(stack, api)
    hit = _seed_corpus(stack)
    create = api.sign("client-1", "/v1/dialogs", "dialogs:create", expected=201)
    thread = api.batch([create])[0]["thread_id"]
    replay = (*create[:4], 401)
    denied = api.batch([replay])
    assert denied == [{"detail": "invalid_context"}]
    first = api.task(thread, f"Найди правило opalquartz, моя почта {_EMAIL}")
    assert first["status"] == "rag_results" and first["route"] == "rag", first["status"]
    assert first["thread_id"] == thread
    _assert_source(first, hit)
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
    _assert_source(second, hit)
    assert _persisted_task(stack, thread, 2) != task_id
    traces = stack.compose("logs", "--no-log-prefix", "vertex-fixture")
    assert "oauth ok" in traces and traces.count("vertex rag ok") == 4 and "rejected" not in traces
    assert traces.count("vertex plan ok") == 4
    assert _EMAIL not in json.dumps([first, second], ensure_ascii=False)
    assert _EMAIL not in stack.compose("logs", "agent-runtime", "app-server", "rag-api", "vertex-fixture", "vertex-egress")
    print("PASS restart, previous result, continued dialog, private OAuth/Vertex requests", flush=True)
