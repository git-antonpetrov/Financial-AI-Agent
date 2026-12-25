"""Проверяет основания загрузки, заявки, дедупликацию и фильтры реестра в PostgreSQL."""

import asyncio
from base64 import b64encode
from contextlib import closing
from datetime import UTC, datetime, timedelta
from hashlib import sha256
from io import BytesIO
import os
from uuid import uuid4

import psycopg2
from psycopg2.extensions import parse_dsn
import pytest
from sqlalchemy import URL
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from src.admin.document_processing import Block, Document, Result, Stage, write_artifact
from src.admin.document_processing.contracts.upload import PIPELINE_VERSION, Manifest, Request, UploadOrigin
from src.admin.servers.app.db import crud
from src.admin.servers.app.routers.document_registry import _clean_text
from src.admin.servers.app.services.document_admin import OriginFilter, details, overview, restart
from src.admin.servers.shared.documents.uploads import (
    UploadActor,
    UploadConflict,
    UploadForbidden,
    UploadQueue,
    UploadUnauthorized,
)
from tests.document_processing.test_document_registry import registries, registry_sessions  # noqa: F401
from tests.document_processing.test_upload_queue import _materialize_pending, queue  # noqa: F401


def _init_agent_requests_table(database: str, admin_role: str) -> None:
    """Создаёт public.agent_requests с полями версионирования и даёт доступ admin_app."""
    with closing(psycopg2.connect(os.environ["TEST_POSTGRES_DSN"], dbname=database)) as conn:
        with conn, conn.cursor() as cur:
            cur.execute(
                """CREATE TABLE IF NOT EXISTS public.agent_requests (
                       id serial PRIMARY KEY,
                       agent_name text NOT NULL,
                       document_name_ru text NOT NULL,
                       document_name_en text NOT NULL,
                       justification_ru text NOT NULL,
                       justification_en text NOT NULL,
                       status text NOT NULL DEFAULT 'pending',
                       version integer NOT NULL DEFAULT 1,
                       approved_by text,
                       approved_at timestamptz,
                       rejected_by text,
                       rejected_at timestamptz,
                       updated_at timestamptz DEFAULT now(),
                       created_at timestamptz DEFAULT now()
                   )"""
            )
            cur.execute(f"GRANT SELECT, INSERT, UPDATE ON public.agent_requests TO {admin_role}")
            cur.execute(f"GRANT USAGE, SELECT ON SEQUENCE public.agent_requests_id_seq TO {admin_role}")


def _insert_agent_request(
    database: str,
    *,
    agent_name: str,
    doc_ru: str,
    doc_en: str,
    just_ru: str,
    just_en: str,
    status: str = "pending",
    version: int = 1,
    approved_by: str | None = None,
    approved_at: datetime | None = None,
) -> int:
    """Вставляет тестовую заявку агента и возвращает её идентификатор."""
    with closing(psycopg2.connect(os.environ["TEST_POSTGRES_DSN"], dbname=database)) as conn:
        with conn, conn.cursor() as cur:
            cur.execute(
                """INSERT INTO public.agent_requests
                   (agent_name, document_name_ru, document_name_en, justification_ru, justification_en,
                    status, version, approved_by, approved_at)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                   RETURNING id""",
                (agent_name, doc_ru, doc_en, just_ru, just_en, status, version, approved_by, approved_at),
            )
            return int(cur.fetchone()[0])


def _auth_actor(username: str = "operator") -> UploadActor:
    """Возвращает аутентифицированного пользователя с полными правами загрузки."""
    return UploadActor(username, is_authenticated=True, can_write_documents=True, can_read_requests=True)


def _upload_raw(
    queue: UploadQueue,  # noqa: F811
    data: bytes,
    *,
    filename: str = "doc.txt",
    origin: UploadOrigin | None = None,
    owner: str = "cert-1",
    uploaded_by: str = "operator",
    upload_id: str | None = None,
):
    """Выполняет полный цикл begin -> chunk -> finish для RAW-файла."""
    uid = upload_id or str(uuid4())
    actor = _auth_actor(uploaded_by)
    manifest = Manifest(
        upload_id=uid,
        schema_version=2,
        processing_state="RAW",
        filename=filename,
        actual_format="txt",
        original_sha256=sha256(data).hexdigest(),
        original_size=len(data),
        origin=origin,
    )
    queue.handle(owner, Request(operation="begin", upload_id=uid, manifest=manifest), uploaded_by=uploaded_by, actor=actor)
    queue.handle(
        owner,
        Request(operation="chunk", upload_id=uid, kind="original", offset=0, data=b64encode(data).decode()),
        uploaded_by=uploaded_by,
        actor=actor,
    )
    return queue.handle(owner, Request(operation="finish", upload_id=uid), uploaded_by=uploaded_by, actor=actor), manifest


def test_document_origins_role_isolation(registry_sessions) -> None:  # noqa: F811
    """Гарантирует, что только admin_app имеет доступ к document_registry.document_origins."""
    sessions, _, _, _ = registry_sessions
    # Порядок в registry_sessions: admin_app, vector_app, runtime_app, document_app, rag_api_app
    with sessions[0], sessions[0].cursor() as cur:
        cur.execute("SELECT count(*) FROM document_registry.document_origins")
        assert cur.fetchone() == (0,)
    for idx in (1, 2, 3, 4):
        with pytest.raises(psycopg2.errors.InsufficientPrivilege), sessions[idx], sessions[idx].cursor() as cur:
            cur.execute("SELECT * FROM document_registry.document_origins")


def test_manual_agent_dedup_conflicts_and_filters(
    queue: UploadQueue, registry_sessions  # noqa: F811
) -> None:
    """Проверяет ручные/машинные основания, длинные тексты >500, дедупликацию, 6 фильтров и RBAC."""
    _, _, roles, database = registry_sessions
    _init_agent_requests_table(database, roles["admin_app"])

    long_ru = "Обоснование на русском. " * 40  # > 900 символов
    long_en = "English justification text. " * 40  # > 1000 символов
    assert len(long_ru) > 500 and len(long_en) > 500

    approved_at = datetime(2026, 3, 10, 12, 0, tzinfo=UTC)
    req_bank = _insert_agent_request(
        database,
        agent_name="bank",
        doc_ru="Положение Банка России",
        doc_en="CBR Regulation",
        just_ru=long_ru,
        just_en=long_en,
        status="approved",
        version=2,
        approved_by="admin",
        approved_at=approved_at,
    )
    req_invest = _insert_agent_request(
        database,
        agent_name="invest",
        doc_ru="Правила торгов",
        doc_en="Trading Rules",
        just_ru="Нужно для инвестиционного агента",
        just_en="Required for investment agent",
        status="approved",
        version=2,
        approved_by="admin",
        approved_at=approved_at,
    )
    req_pending = _insert_agent_request(
        database,
        agent_name="digital",
        doc_ru="Черновик",
        doc_en="Draft",
        just_ru="Ожидает одобрения",
        just_en="Pending approval",
        status="pending",
    )

    # 1. Чужая/несуществующая и неодобренная заявки отклоняются на begin.
    with pytest.raises(UploadConflict, match="не найдена"):
        _upload_raw(
            queue,
            b"bad-missing",
            origin=UploadOrigin(source_type="agent_request", request_ids=(99999,)),
        )
    with pytest.raises(UploadConflict, match="не одобрена"):
        _upload_raw(
            queue,
            b"bad-pending",
            origin=UploadOrigin(source_type="agent_request", request_ids=(req_pending,)),
        )

    # 2. Историческая редакция без записей в document_origins.
    legacy_receipt, _ = _upload_raw(queue, b"legacy-file", filename="legacy.txt", origin=None, uploaded_by="legacy")
    assert legacy_receipt.origin_ids is None

    # 3. Ручная загрузка без текста (has_justification=False) и с текстом (has_justification=True).
    manual_empty_receipt, _ = _upload_raw(
        queue,
        b"manual-no-text",
        filename="manual_empty.txt",
        origin=UploadOrigin(source_type="manual"),
        uploaded_by="operator",
    )
    assert manual_empty_receipt.origin_ids and len(manual_empty_receipt.origin_ids) == 1

    manual_text_receipt, manual_manifest = _upload_raw(
        queue,
        b"manual-with-text",
        filename="manual_text.txt",
        origin=UploadOrigin(
            source_type="manual",
            reason="Актуализация тарифов",
            reason_language="ru",
            operator_comment="Проверено юристом",
        ),
        uploaded_by="admin",
    )
    assert manual_text_receipt.origin_ids and len(manual_text_receipt.origin_ids) == 1

    # Повтор того же upload_id с тем же манифестом идемпотентен и возвращает те же origin_ids.
    repeat_finish = queue.handle(
        "cert-1",
        Request(operation="finish", upload_id=manual_manifest.upload_id),
        uploaded_by="admin",
        actor=_auth_actor("admin"),
    )
    assert repeat_finish.origin_ids == manual_text_receipt.origin_ids

    # Повтор того же upload_id с другим origin вызывает 409 (UploadConflict).
    changed_manifest = manual_manifest.model_copy(
        update={"origin": UploadOrigin(source_type="manual", reason="Другая причина", reason_language="ru")}
    )
    with pytest.raises(UploadConflict):
        queue.handle(
            "cert-1",
            Request(operation="begin", upload_id=manual_manifest.upload_id, manifest=changed_manifest),
            uploaded_by="admin",
            actor=_auth_actor("admin"),
        )

    # 4. Машинная загрузка с 2 заявками и длинными текстами RU/EN > 500 символов.
    agent_receipt, _ = _upload_raw(
        queue,
        b"shared-normative-bytes",
        filename="normative.txt",
        origin=UploadOrigin(
            source_type="agent_request",
            request_ids=(req_bank, req_invest),
            operator_comment="Обе заявки закрыты одним файлом",
        ),
        uploaded_by="operator",
    )
    assert agent_receipt.origin_ids and len(agent_receipt.origin_ids) == 2

    # Сохраняем реальный артефакт обработки у agent_receipt.revision_id.
    doc_header = Document(
        document_id=agent_receipt.document_id,
        filename="normative.txt",
        actual_format="txt",
        original_sha256=sha256(b"shared-normative-bytes").hexdigest(),
    )
    artifact_stream = BytesIO()
    write_artifact(
        artifact_stream,
        BytesIO(b"shared-normative-bytes"),
        doc_header,
        [Block(block_id="b1", source_address="/0", reading_order=0, raw_text="нормы", corrected_text="нормы")],
        Result(stages=(Stage(name="extract", status="completed"),)),
    )
    artifact_stream.seek(0)
    rid = queue.store.save(agent_receipt.revision_id, artifact_stream)
    sessions, key, _, _ = registry_sessions
    from src.admin.servers.shared.documents.registry import Registry

    vector_registry = Registry(sessions[1], key)
    generation, _ = vector_registry.start_index(agent_receipt.revision_id)
    vector_registry.finish_index(generation, True)

    # 5. Дедупликация содержимого: другой upload_id с теми же байтами привязывается к той же revision_id
    # и добавляет ручное основание, не сбрасывая существующий результат.
    dedup_receipt, _ = _upload_raw(
        queue,
        b"shared-normative-bytes",
        filename="normative_copy.txt",
        origin=UploadOrigin(source_type="manual", reason="Дополнительная привязка", reason_language="ru"),
        uploaded_by="admin",
    )
    assert dedup_receipt.revision_id == agent_receipt.revision_id
    assert dedup_receipt.document_id == agent_receipt.document_id
    assert dedup_receipt.status == "completed"
    assert dedup_receipt.result_id == rid
    assert dedup_receipt.origin_ids and len(dedup_receipt.origin_ids) == 1

    # 6. Проверяем карточку редакции (details): 3 основания (2 agent_request + 1 manual),
    # тексты > 500 не обрезаны, пагинация origins_limit/origins_offset работает.
    admin_registry = queue.store.registry
    page_all = overview(admin_registry, None, 50, 0)
    # Редакция с 2 uploads возвращается ровно 1 раз!
    rev_ids = [item["revision_id"] for item in page_all["items"]]
    assert len(rev_ids) == len(set(rev_ids)) == 4
    assert page_all["total"] == 4

    card_item = overview(admin_registry, agent_receipt.revision_id, 1, 0, preview=True)["items"][0]
    full_card = details(queue.store, agent_receipt.revision_id, dict(card_item), can_read_requests=True)
    assert full_card["origins_total"] == 3
    assert len(full_card["origins"]) == 3
    bank_origin = next(o for o in full_card["origins"] if o["request_id"] == req_bank)
    assert bank_origin["justification_ru"] == long_ru
    assert bank_origin["justification_en"] == long_en
    assert bank_origin["agent_name"] == "bank"
    assert bank_origin["approved_by"] == "admin"
    assert bank_origin["operator_comment"] == "Обе заявки закрыты одним файлом"

    # Пагинация оснований
    paged_card = details(
        queue.store,
        agent_receipt.revision_id,
        dict(card_item),
        can_read_requests=True,
        origins_limit=1,
        origins_offset=1,
    )
    assert paged_card["origins_total"] == 3
    assert len(paged_card["origins"]) == 1

    # RBAC: без REQUESTS_READ видны только manual-основания.
    restricted_card = details(
        queue.store, agent_receipt.revision_id, dict(card_item), can_read_requests=False
    )
    assert restricted_card["origins_total"] == 1
    assert [o["source_type"] for o in restricted_card["origins"]] == ["manual"]

    # Историческая редакция без оснований
    legacy_item = overview(admin_registry, legacy_receipt.revision_id, 1, 0, preview=True)["items"][0]
    legacy_card = details(queue.store, legacy_receipt.revision_id, dict(legacy_item))
    assert legacy_card["origins"] == []
    assert legacy_card["origins_total"] == 0

    # 7. Все 6 фильтров и их комбинация на одной связи (EXISTS).
    unknown_page = overview(admin_registry, None, 50, 0, filters=OriginFilter(source_type="unknown"))
    assert unknown_page["total"] == 1
    assert unknown_page["items"][0]["revision_id"] == legacy_receipt.revision_id

    # Комбинация source_type=manual + uploaded_by=operator на shared-редакции НЕ должна матчиться,
    # потому что manual-связь на ней сделал admin, а operator делал только agent_request!
    cross_mismatch = overview(
        admin_registry,
        None,
        50,
        0,
        filters=OriginFilter(source_type="manual", uploaded_by="operator", has_justification=True),
    )
    assert cross_mismatch["total"] == 0

    # А manual + has_justification=False + uploaded_by=operator находит manual_empty_receipt.
    manual_empty_page = overview(
        admin_registry,
        None,
        50,
        0,
        filters=OriginFilter(source_type="manual", uploaded_by="operator", has_justification=False),
    )
    assert manual_empty_page["total"] == 1
    assert manual_empty_page["items"][0]["revision_id"] == manual_empty_receipt.revision_id

    # Фильтр по request_id и agent_name
    req_page = overview(
        admin_registry,
        None,
        50,
        0,
        filters=OriginFilter(source_type="agent_request", agent_name="bank", request_id=req_bank),
        can_read_requests=True,
    )
    assert req_page["total"] == 1
    assert req_page["items"][0]["revision_id"] == agent_receipt.revision_id

    # Тот же фильтр без REQUESTS_READ не раскрывает agent_request-редакцию!
    req_hidden = overview(
        admin_registry,
        None,
        50,
        0,
        filters=OriginFilter(source_type="agent_request", agent_name="bank", request_id=req_bank),
        can_read_requests=False,
    )
    assert req_hidden["total"] == 0
    assert req_hidden["items"] == []

    # Границы полуоткрытого интервала [uploaded_from, uploaded_to)
    t1 = datetime(2026, 4, 1, 10, 0, tzinfo=UTC)
    t2 = t1 + timedelta(hours=1)
    with closing(psycopg2.connect(os.environ["TEST_POSTGRES_DSN"], dbname=database)) as owner_conn:
        with owner_conn, owner_conn.cursor() as cur:
            cur.execute(
                "UPDATE document_registry.document_origins SET uploaded_at=%s WHERE revision_id=%s",
                (t1, manual_text_receipt.revision_id),
            )
            cur.execute(
                "UPDATE document_registry.document_origins SET uploaded_at=%s WHERE revision_id=%s",
                (t2, manual_empty_receipt.revision_id),
            )
    interval_page = overview(
        admin_registry,
        None,
        50,
        0,
        filters=OriginFilter(uploaded_from=t1, uploaded_to=t2),
    )
    # t1 включается, t2 исключается!
    assert interval_page["total"] == 1
    assert interval_page["items"][0]["revision_id"] == manual_text_receipt.revision_id

    # 8. Ошибка индексации и reindex/reprocess сохраняют существующие связи document_origins.
    with closing(psycopg2.connect(os.environ["TEST_POSTGRES_DSN"], dbname=database)) as owner_conn:
        with owner_conn, owner_conn.cursor() as cur:
            cur.execute(
                "UPDATE document_registry.uploads SET status='failed' WHERE revision_id=%s",
                (agent_receipt.revision_id,),
            )
    assert restart(queue.db, agent_receipt.revision_id, reindex=True) == "queued"
    after_reindex = details(queue.store, agent_receipt.revision_id, dict(card_item), can_read_requests=True)
    assert after_reindex["origins_total"] == 3


def test_request_version_conflict_between_begin_and_finish(
    queue: UploadQueue, registry_sessions  # noqa: F811
) -> None:
    """Отклоняет finish с 409 (UploadConflict), если версия или статус заявки изменились после begin."""
    _, _, roles, database = registry_sessions
    _init_agent_requests_table(database, roles["admin_app"])
    req_id = _insert_agent_request(
        database,
        agent_name="bank",
        doc_ru="Инструкция",
        doc_en="Instruction",
        just_ru="Основание",
        just_en="Justification",
        status="approved",
        version=2,
        approved_by="admin",
        approved_at=datetime.now(UTC),
    )
    data = b"version-check-bytes"
    uid = str(uuid4())
    manifest = Manifest(
        upload_id=uid,
        schema_version=2,
        processing_state="RAW",
        filename="inst.txt",
        actual_format="txt",
        original_sha256=sha256(data).hexdigest(),
        original_size=len(data),
        origin=UploadOrigin(source_type="agent_request", request_ids=(req_id,)),
    )
    queue.handle(
        "cert-1",
        Request(operation="begin", upload_id=uid, manifest=manifest),
        uploaded_by="operator",
        actor=_auth_actor("operator"),
    )
    queue.handle(
        "cert-1",
        Request(operation="chunk", upload_id=uid, kind="original", offset=0, data=b64encode(data).decode()),
        uploaded_by="operator",
        actor=_auth_actor("operator"),
    )
    # Имитируем изменение версии заявки до finish.
    with closing(psycopg2.connect(os.environ["TEST_POSTGRES_DSN"], dbname=database)) as owner_conn:
        with owner_conn, owner_conn.cursor() as cur:
            cur.execute("UPDATE public.agent_requests SET version = version + 1 WHERE id=%s", (req_id,))
    with pytest.raises(UploadConflict, match="изменились"):
        queue.handle(
            "cert-1",
            Request(operation="finish", upload_id=uid),
            uploaded_by="operator",
            actor=_auth_actor("operator"),
        )


def test_agent_request_approve_reject_race_and_idempotency(registry_sessions) -> None:  # noqa: F811
    """Проверяет блокировку FOR UPDATE, идемпотентность и запрет перезаписи противоположного статуса."""
    _, _, roles, database = registry_sessions
    _init_agent_requests_table(database, roles["admin_app"])
    req_id = _insert_agent_request(
        database,
        agent_name="bank",
        doc_ru="Акт",
        doc_en="Act",
        just_ru="Нужен",
        just_en="Needed",
        status="pending",
    )

    dsn = parse_dsn(os.environ["TEST_POSTGRES_DSN"])
    async_url = URL.create(
        "postgresql+asyncpg",
        username=dsn.get("user"),
        password=dsn.get("password"),
        host=dsn.get("host"),
        port=int(dsn["port"]) if "port" in dsn else None,
        database=database,
    )

    async def run() -> None:
        engine = create_async_engine(async_url)
        session_factory = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        try:
            async def act(target_status: str, actor: str):
                async with session_factory() as db:
                    return await crud.update_agent_request_status(db, [req_id, 999999], target_status, actor=actor)

            left, right = await asyncio.gather(act("approved", "admin"), act("rejected", "operator"))
            # Ровно одна из конкурирующих операций изменила заявку, вторая получила ошибку конфликта статуса.
            first_results = [left[0], right[0]]
            changed = [r for r in first_results if r["changed"]]
            failed = [r for r in first_results if r["error"] is not None]
            assert len(changed) == 1
            assert len(failed) == 1
            assert changed[0]["version"] == 2
            winning_status = changed[0]["status"]
            assert failed[0]["status"] == winning_status
            assert left[1]["status"] == "not_found" and left[1]["error"] is not None

            # Повтор победившего статуса идемпотентен: changed=False, error=None, version=2.
            async with session_factory() as db:
                repeat = await crud.update_agent_request_status(db, [req_id], winning_status, actor="admin")
            assert repeat == [
                {
                    "request_id": req_id,
                    "status": winning_status,
                    "changed": False,
                    "version": 2,
                    "error": None,
                    "error_code": None,
                }
            ]
        finally:
            await engine.dispose()

    asyncio.run(run())


def test_finish_rbac_in_upload_queue(queue: UploadQueue, registry_sessions) -> None:  # noqa: F811
    """Проверяет строгий RBAC на finish для agent_request и флаг last_origins_created."""
    _, _, roles, database = registry_sessions
    _init_agent_requests_table(database, roles["admin_app"])
    req_id = _insert_agent_request(
        database,
        agent_name="bank",
        doc_ru="Приказ",
        doc_en="Order",
        just_ru="Нужно банку",
        just_en="Needed for bank",
        status="approved",
        version=2,
        approved_by="admin",
        approved_at=datetime.now(UTC),
    )
    data = b"rbac-finish-bytes"
    uid = str(uuid4())
    manifest = Manifest(
        upload_id=uid,
        schema_version=2,
        processing_state="RAW",
        filename="order.txt",
        actual_format="txt",
        original_sha256=sha256(data).hexdigest(),
        original_size=len(data),
        origin=UploadOrigin(source_type="agent_request", request_ids=(req_id,)),
    )
    op_actor = UploadActor("operator", is_authenticated=True, can_write_documents=True, can_read_requests=True)
    cert_only = UploadActor("superadmin-workstation", is_authenticated=False)
    no_req_read = UploadActor("operator", is_authenticated=True, can_write_documents=True, can_read_requests=False)

    queue.handle("cert-1", Request(operation="begin", upload_id=uid, manifest=manifest), actor=op_actor)
    queue.handle(
        "cert-1",
        Request(operation="chunk", upload_id=uid, kind="original", offset=0, data=b64encode(data).decode()),
        actor=op_actor,
    )
    with pytest.raises(UploadUnauthorized):
        queue.handle("cert-1", Request(operation="finish", upload_id=uid), actor=cert_only)
    with pytest.raises(UploadForbidden):
        queue.handle("cert-1", Request(operation="finish", upload_id=uid), actor=no_req_read)

    first = queue.handle("cert-1", Request(operation="finish", upload_id=uid), actor=op_actor)
    assert first.origin_ids and len(first.origin_ids) == 1
    assert queue.last_origins_created is True
    assert queue.last_uploaded_by == "operator"

    second = queue.handle("cert-1", Request(operation="finish", upload_id=uid), actor=op_actor)
    assert second.origin_ids == first.origin_ids
    assert queue.last_origins_created is False


@pytest.mark.parametrize("processed", [False, True])
def test_finish_retry_after_partial_db_failure(
    queue: UploadQueue, registry_sessions, processed: bool, monkeypatch  # noqa: F811
) -> None:
    """Повтор finish после сбоя коммита self.db (после store.register) завершается без 409."""
    data = b"partial-failure-bytes-" + (b"p" if processed else b"r")
    uid = str(uuid4())
    doc_id = str(uuid4()) if processed else None
    artifact_bytes = b""
    manifest_kwargs: dict = {}
    if processed:
        header = Document(
            document_id=doc_id,
            filename="partial.txt",
            actual_format="txt",
            original_sha256=sha256(data).hexdigest(),
        )
        res_obj = Result(stages=(Stage(name="extract", status="completed"),))
        buf = BytesIO()
        write_artifact(
            buf,
            BytesIO(data),
            header,
            [Block(block_id="b1", source_address="/0", reading_order=0, raw_text="текст", corrected_text="текст")],
            res_obj,
        )
        artifact_bytes = buf.getvalue()
        manifest_kwargs = {
            "document_id": doc_id,
            "pipeline_version": PIPELINE_VERSION,
            "quality_report": res_obj,
            "artifact_size": len(artifact_bytes),
            "artifact_sha256": sha256(artifact_bytes).hexdigest(),
        }
    manifest = Manifest(
        upload_id=uid,
        schema_version=2,
        processing_state="PROCESSED" if processed else "RAW",
        filename="partial.txt",
        actual_format="txt",
        original_sha256=sha256(data).hexdigest(),
        original_size=len(data),
        origin=UploadOrigin(source_type="manual", reason="После сбоя", reason_language="ru"),
        **manifest_kwargs,
    )
    queue.handle(
        "cert-1",
        Request(operation="begin", upload_id=uid, manifest=manifest),
        uploaded_by="admin",
        actor=_auth_actor("admin"),
    )
    queue.handle(
        "cert-1",
        Request(operation="chunk", upload_id=uid, kind="original", offset=0, data=b64encode(data).decode()),
        uploaded_by="admin",
        actor=_auth_actor("admin"),
    )
    if processed:
        queue.handle(
            "cert-1",
            Request(operation="chunk", upload_id=uid, kind="artifact", offset=0, data=b64encode(artifact_bytes).decode()),
            uploaded_by="admin",
            actor=_auth_actor("admin"),
        )

    # Имитируем отказ сразу после store.register() внутри _record_origins (до коммита self.db).
    original_record = queue._record_origins
    boom = {"triggered": False}

    def fail_once(*args, **kwargs):
        if not boom["triggered"]:
            boom["triggered"] = True
            raise RuntimeError("simulated db failure after store.register")
        return original_record(*args, **kwargs)

    monkeypatch.setattr(queue, "_record_origins", fail_once)
    with pytest.raises(RuntimeError, match="simulated db failure"):
        queue.handle("cert-1", Request(operation="finish", upload_id=uid), uploaded_by="admin", actor=_auth_actor("admin"))

    # Повторный finish для того же upload_id должен успешно восстановиться без 409.
    receipt = queue.handle(
        "cert-1",
        Request(operation="finish", upload_id=uid),
        uploaded_by="admin",
        actor=_auth_actor("admin"),
    )
    assert receipt.status == "queued"
    assert receipt.origin_ids and len(receipt.origin_ids) == 1
    if processed:
        assert receipt.document_id == doc_id
        assert receipt.route == "metadata"


def test_dedup_processed_rebinds_document_id_without_materialize_crash(
    queue: UploadQueue, registry_sessions  # noqa: F811
) -> None:
    """Дедупликация PROCESSED с новым document_id принимает текст и сохраняет его без падения materialize."""
    data = b"dedup-processed-bytes"
    # 1. Первая загрузка RAW зарегистрировала редакцию, но упала до получения результата.
    first_receipt, _ = _upload_raw(
        queue,
        data,
        filename="orig.txt",
        origin=UploadOrigin(source_type="manual", reason="Первая", reason_language="ru"),
        uploaded_by="admin",
    )
    with queue.db, queue.db.cursor() as cur:
        cur.execute("UPDATE document_registry.uploads SET status='failed' WHERE upload_id=%s", (first_receipt.upload_id,))

    # 2. Вторая загрузка PROCESSED с новым document_id и тем же содержимым.
    new_doc_id = str(uuid4())
    header = Document(
        document_id=new_doc_id,
        filename="orig.txt",
        actual_format="txt",
        original_sha256=sha256(data).hexdigest(),
    )
    res_obj = Result(stages=(Stage(name="extract", status="completed"),))
    buf = BytesIO()
    write_artifact(
        buf,
        BytesIO(data),
        header,
        [Block(block_id="b1", source_address="/0", reading_order=0, raw_text="текст", corrected_text="текст")],
        res_obj,
    )
    artifact_bytes = buf.getvalue()
    uid2 = str(uuid4())
    manifest2 = Manifest(
        upload_id=uid2,
        schema_version=2,
        processing_state="PROCESSED",
        filename="orig.txt",
        actual_format="txt",
        original_sha256=sha256(data).hexdigest(),
        original_size=len(data),
        document_id=new_doc_id,
        pipeline_version=PIPELINE_VERSION,
        quality_report=res_obj,
        artifact_size=len(artifact_bytes),
        artifact_sha256=sha256(artifact_bytes).hexdigest(),
        origin=UploadOrigin(source_type="manual", reason="Вторая", reason_language="ru"),
    )
    queue.handle(
        "cert-1",
        Request(operation="begin", upload_id=uid2, manifest=manifest2),
        uploaded_by="operator",
        actor=_auth_actor("operator"),
    )
    queue.handle(
        "cert-1",
        Request(operation="chunk", upload_id=uid2, kind="original", offset=0, data=b64encode(data).decode()),
        uploaded_by="operator",
        actor=_auth_actor("operator"),
    )
    queue.handle(
        "cert-1",
        Request(operation="chunk", upload_id=uid2, kind="artifact", offset=0, data=b64encode(artifact_bytes).decode()),
        uploaded_by="operator",
        actor=_auth_actor("operator"),
    )
    receipt2 = queue.handle(
        "cert-1",
        Request(operation="finish", upload_id=uid2),
        uploaded_by="operator",
        actor=_auth_actor("operator"),
    )
    assert receipt2.revision_id == first_receipt.revision_id
    assert receipt2.document_id == first_receipt.document_id != new_doc_id
    assert receipt2.status == "queued"
    assert receipt2.route == "metadata"
    assert receipt2.reason is None
    assert receipt2.result_id is not None
    with queue.db, queue.db.cursor() as cur:
        cur.execute(
            "SELECT pending_result, status FROM document_registry.uploads WHERE upload_id=%s",
            (receipt2.upload_id,),
        )
        pending, status = cur.fetchone()
        assert status == "queued" and str(pending) == receipt2.result_id
        cur.execute(
            """SELECT count(*) FROM document_registry.upload_chunks
               WHERE upload_id=%s AND kind='artifact' AND encrypted_data IS NOT NULL""",
            (receipt2.upload_id,),
        )
        assert cur.fetchone()[0] > 0
    _materialize_pending(queue, registry_sessions, receipt2)
    texts: list[str] = []
    headers: list[str] = []
    queue.store.read(
        receipt2.revision_id,
        receipt2.result_id,
        lambda block: texts.append(block.raw_text),
        on_header=lambda saved: headers.append(saved.document_id),
    )
    assert texts == ["текст"]
    assert headers == [first_receipt.document_id]
    with queue.db, queue.db.cursor() as cur:
        cur.execute(
            "SELECT pending_result, result_id FROM document_registry.uploads WHERE upload_id=%s",
            (receipt2.upload_id,),
        )
        pending, saved = cur.fetchone()
        assert pending is None and str(saved) == receipt2.result_id
        cur.execute(
            """SELECT count(*) FROM document_registry.processing_results
               WHERE revision_id=%s AND successful""",
            (receipt2.revision_id,),
        )
        assert cur.fetchone()[0] == 1


def test_dedup_active_upload_failure_does_not_mask_status(
    queue: UploadQueue, registry_sessions  # noqa: F811
) -> None:
    """Падение активной загрузки-владельца отражается в overview как failed, а не completed."""
    data = b"active-then-failed-bytes"
    first_receipt, _ = _upload_raw(
        queue,
        data,
        filename="act.txt",
        origin=UploadOrigin(source_type="manual", reason="Первая", reason_language="ru"),
        uploaded_by="admin",
    )
    assert first_receipt.status == "queued"

    # Вторая загрузка дедуплицируется на активную первую и отражает её реальный статус, а не ложный completed.
    second_receipt, _ = _upload_raw(
        queue,
        data,
        filename="act.txt",
        origin=UploadOrigin(source_type="manual", reason="Вторая", reason_language="ru"),
        uploaded_by="operator",
    )
    assert second_receipt.revision_id == first_receipt.revision_id
    assert second_receipt.status == "queued"
    assert second_receipt.result_id is None
    with queue.db, queue.db.cursor() as cur:
        cur.execute("SELECT status, result_id FROM document_registry.uploads WHERE upload_id=%s", (second_receipt.upload_id,))
        assert cur.fetchone() == ("cancelled", None)

    # Первая загрузка падает в failed.
    with queue.db, queue.db.cursor() as cur:
        cur.execute("UPDATE document_registry.uploads SET status='failed' WHERE upload_id=%s", (first_receipt.upload_id,))

    item = overview(queue.store.registry, first_receipt.revision_id, 1, 0)["items"][0]
    assert item["status"] == "failed"


def test_manual_comment_only_has_justification_false_and_whitespace_filters(
    queue: UploadQueue, registry_sessions  # noqa: F811
) -> None:
    """Комментарий оператора без reason даёт has_justification=False; пробельные фильтры не ломают поиск."""
    receipt, _ = _upload_raw(
        queue,
        b"comment-only-bytes",
        filename="note.txt",
        origin=UploadOrigin(source_type="manual", operator_comment="Только комментарий оператора"),
        uploaded_by="operator",
    )
    assert receipt.origin_ids and len(receipt.origin_ids) == 1
    card_item = overview(queue.store.registry, receipt.revision_id, 1, 0, preview=True)["items"][0]
    card = details(queue.store, receipt.revision_id, dict(card_item))
    assert card["origins_total"] == 1
    assert card["origins"][0]["has_justification"] is False
    assert card["origins"][0]["operator_comment"] == "Только комментарий оператора"

    assert _clean_text("   ") is None
    assert _clean_text("  operator ") == "operator"
    filtered = overview(
        queue.store.registry,
        None,
        50,
        0,
        filters=OriginFilter(agent_name=_clean_text("   "), uploaded_by=_clean_text("  operator ")),
    )
    assert filtered["total"] == 1
    assert filtered["items"][0]["revision_id"] == receipt.revision_id


def test_overview_orders_by_latest_upload_activity(
    queue: UploadQueue, registry_sessions  # noqa: F811
) -> None:
    """Повторная загрузка того же оригинала поднимает существующую редакцию в overview."""
    _, _, _, database = registry_sessions
    origin = UploadOrigin(source_type="manual", reason="Первичная загрузка", reason_language="ru")
    receipt_a, _ = _upload_raw(
        queue, b"history-order-a", filename="a.txt", origin=origin, uploaded_by="operator"
    )
    receipt_b, _ = _upload_raw(
        queue, b"history-order-b", filename="b.txt", origin=origin, uploaded_by="operator"
    )
    assert receipt_a.revision_id != receipt_b.revision_id

    with closing(psycopg2.connect(os.environ["TEST_POSTGRES_DSN"], dbname=database)) as owner_conn:
        with owner_conn, owner_conn.cursor() as cur:
            cur.execute(
                "SELECT created_at FROM document_registry.revisions WHERE revision_id=%s",
                (receipt_a.revision_id,),
            )
            created_a = cur.fetchone()[0]

    repeat_a, _ = _upload_raw(
        queue,
        b"history-order-a",
        filename="a-copy.txt",
        origin=UploadOrigin(source_type="manual", reason="Повторная загрузка", reason_language="ru"),
        uploaded_by="admin",
    )
    assert repeat_a.revision_id == receipt_a.revision_id

    with closing(psycopg2.connect(os.environ["TEST_POSTGRES_DSN"], dbname=database)) as owner_conn:
        with owner_conn, owner_conn.cursor() as cur:
            cur.execute(
                "SELECT created_at FROM document_registry.revisions WHERE revision_id=%s",
                (receipt_a.revision_id,),
            )
            assert cur.fetchone()[0] == created_a
            cur.execute(
                "SELECT count(*) FROM document_registry.document_origins WHERE revision_id=%s",
                (receipt_a.revision_id,),
            )
            assert cur.fetchone()[0] == 2

    admin_registry = queue.store.registry
    page = overview(admin_registry, None, 50, 0)
    assert page["total"] == 2
    assert [item["revision_id"] for item in page["items"]] == [
        receipt_a.revision_id,
        receipt_b.revision_id,
    ]

    first = overview(admin_registry, None, 1, 0)
    second = overview(admin_registry, None, 1, 1)
    assert first["total"] == second["total"] == 2
    assert first["items"][0]["revision_id"] == receipt_a.revision_id
    assert second["items"][0]["revision_id"] == receipt_b.revision_id

    filtered = overview(
        admin_registry,
        None,
        50,
        0,
        filters=OriginFilter(source_type="manual"),
    )
    assert filtered["total"] == 2
    assert [item["revision_id"] for item in filtered["items"]] == [
        receipt_a.revision_id,
        receipt_b.revision_id,
    ]
