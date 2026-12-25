"""Проверяет DDL и права двух сервисов на изолированном PostgreSQL."""

from collections.abc import Callable, Iterator
from contextlib import ExitStack, closing
from hashlib import sha256
import os
from pathlib import Path
from uuid import uuid4

from cryptography.exceptions import InvalidTag
import psycopg2
import pytest

from src.admin.servers.shared.documents.registry import Artifact, Registry, ReviewConflictError, StaleGenerationError
from src.admin.document_processing.contracts import Block, Result, Stage
from tests.helpers.pg_support import _connection


@pytest.fixture
def registry_sessions():
    """Применяет миграцию дважды в одноразовой БД и включает реальные ограничения ролей."""
    database = "registry_" + uuid4().hex
    names = ("admin_app", "vector_app", "runtime_app", "document_app", "rag_api_app")
    roles = {name: name + uuid4().hex for name in names}
    ddl = Path("src/infra/storage/postgres/document_registry.sql").read_text("utf-8")
    with closing(_connection()) as owner, owner.cursor() as cur:
        cur.execute(f"CREATE DATABASE {database}")
        try:
            for name, role in roles.items():
                cur.execute(f"CREATE ROLE {role}")
                ddl = ddl.replace(name, role)
            with ExitStack() as stack:
                sessions = []
                for role in roles.values():
                    db = psycopg2.connect(os.environ["TEST_POSTGRES_DSN"], dbname=database)
                    stack.callback(db.close)
                    with db, db.cursor() as migration:
                        if not sessions:
                            migration.execute("SET LOCAL search_path=pg_catalog")
                            migration.execute(ddl)
                            migration.execute(ddl)
                        migration.execute(f"SET ROLE {role}")
                    sessions.append(db)
                with pytest.raises(psycopg2.errors.InsufficientPrivilege), sessions[2], sessions[2].cursor() as query:
                    query.execute("SELECT * FROM document_registry.documents")
                key = os.urandom(32)
                yield sessions, key, roles, database
        finally:
            cur.execute(f"DROP DATABASE {database}")
            for role in roles.values():
                cur.execute(f"DROP ROLE IF EXISTS {role}")


@pytest.fixture
def registries(registry_sessions) -> tuple[Registry, Registry]:
    """Предоставляет роли оригинала и индексатора."""
    sessions, key, _, _ = registry_sessions
    return Registry(sessions[0], key), Registry(sessions[1], key)


def _register(
    admin: Registry,
    doc: str,
    rev: str,
    filename: str = "источник.txt",
    *,
    ensure_original: Callable[[], None] | None = None,
) -> None:
    """Создаёт тестовый оригинал с ключом его документа."""
    digest = sha256(b"test").hexdigest()
    admin.create_revision(
        doc, rev, digest, filename, "txt", f"v2/{doc}/original/{digest}", 4, ensure_original=ensure_original
    )


def _save(
    admin: Registry, doc: str, rev: str, *, failed: bool = False, broken: bool = False,
    review_source: tuple[str, str] | None = None,
) -> str:
    """Сохраняет результат вместе с отказом обработки или обрывом потока при необходимости."""
    rid = str(uuid4())
    digest = sha256(b"result").hexdigest()
    objects = [
        Artifact(kind, f"v2/{doc}/{rev}/{rid}/{kind}/{digest}", digest, 6)
        for kind in ("artifact", "extracted", "ocr", "corrected", "structure", "quality")
    ]

    def blocks() -> Iterator[Block]:
        """Имитирует сбой потребителя после успешной записи первого блока."""
        yield Block(block_id="b", source_address="/1", reading_order=0, raw_text="пример", quality_flags=("check",))
        if broken:
            raise RuntimeError("обрыв потока")

    status = "failed" if failed else "completed"
    admin.save_result(
        rev, rid, objects, blocks(), Result(stages=(Stage(name="extract", status=status),)),
        review_source=review_source,
    )
    return rid


@pytest.mark.parametrize("cancelled", [False, True])
def test_review_transaction(registries: tuple[Registry, Registry], cancelled: bool) -> None:
    """Проверяет атомарность регистрации результата и постановки на индексацию после проверки."""
    admin, worker = registries
    doc, rev, upload = (str(uuid4()) for _ in range(3))
    _register(admin, doc, rev)
    source = _save(admin, doc, rev, failed=True)
    with admin.db, admin.db.cursor() as cur:
        cur.execute(
            """INSERT INTO document_registry.uploads
               (upload_id, receipt_id, owner_hash, encrypted_manifest, document_id,
                revision_id, result_id, status, queued_at)
               VALUES (%s,%s,'owner','test',%s,%s,%s,'needs_review',now())""",
            (upload, str(uuid4()), doc, rev, source),
        )
        if cancelled:
            cur.execute("UPDATE document_registry.uploads SET status='cancelled' WHERE upload_id=%s", (upload,))
    if cancelled:
        with pytest.raises(ReviewConflictError):
            _save(admin, doc, rev, review_source=(upload, source))
        with pytest.raises(ValueError, match="Нет готового результата"):
            worker.start_index(rev)
        expected = ("cancelled", source)
    else:
        result = _save(admin, doc, rev, review_source=(upload, source))
        assert worker.start_index(rev)[1] == result
        expected = ("queued", result)
    with admin.db, admin.db.cursor() as cur:
        cur.execute("SELECT status, result_id FROM document_registry.uploads WHERE upload_id=%s", (upload,))
        assert cur.fetchone() == expected


def test_registry_lifecycle(registries: tuple[Registry, Registry]) -> None:
    """Проверяет сохранность оригинала, откат незаконченной обработки и смену поколений."""
    admin, worker = registries
    doc, rev = str(uuid4()), str(uuid4())
    calls: list[str] = []
    _register(admin, doc, rev, ensure_original=lambda: calls.append("first"))
    _register(admin, doc, rev, ensure_original=lambda: calls.append("retry"))
    with pytest.raises(ValueError, match="другим оригиналом"):
        _register(admin, doc, rev, "другое.txt", ensure_original=lambda: calls.append("conflict"))
    assert calls == ["first", "retry"]
    assert worker.original(rev).filename == "источник.txt"
    with pytest.raises(InvalidTag):
        Registry(admin.db, os.urandom(32)).original(rev)
    with pytest.raises(RuntimeError, match="обрыв потока"):
        _save(admin, doc, rev, broken=True)
    _save(admin, doc, rev, failed=True)
    with pytest.raises(ValueError):
        worker.start_index(rev)
    rid = _save(admin, doc, rev)
    assert len(worker.artifacts(rev, rid)) == 6
    assert not worker.artifacts(str(uuid4()), rid)
    old, result = worker.start_index(rev)
    assert result == rid
    assert worker.published(rev) is None
    worker.finish_index(old, True)
    worker.finish_index(old, True)
    bad, _ = worker.start_index(rev)
    worker.finish_index(bad, False)
    assert admin.published(rev) == old
    stale, _ = worker.start_index(rev)
    new_result = _save(admin, doc, rev)
    with pytest.raises(StaleGenerationError, match="устарело"):
        worker.finish_index(stale, True)
    earlier, _ = worker.start_index(rev)
    newer, result = worker.start_index(rev)
    assert result == new_result
    worker.finish_index(newer, True)
    with pytest.raises(StaleGenerationError, match="устарело"):
        worker.finish_index(earlier, True)
    assert worker.published(rev) == newer
    assert worker.original(rev).sha256 == sha256(b"test").hexdigest()


def test_registry_privileges(registries: tuple[Registry, Registry]) -> None:
    """Не даёт индексатору и администратору менять редакции, а административной роли публиковать в обход индексации."""
    admin, worker = registries
    for registry, statement in (
        (worker, "SELECT encrypted_report FROM document_registry.processing_results"),
        (worker, "DELETE FROM document_registry.artifacts"),
        (worker, "UPDATE document_registry.revisions SET actual_format='pdf'"),
        (admin, "UPDATE document_registry.revisions SET actual_format='pdf'"),
        (admin, "DELETE FROM document_registry.documents"),
        (admin, "UPDATE document_registry.index_generations SET status='ready'"),
    ):
        with pytest.raises(psycopg2.errors.InsufficientPrivilege), registry.db, registry.db.cursor() as cur:
            cur.execute(statement)
