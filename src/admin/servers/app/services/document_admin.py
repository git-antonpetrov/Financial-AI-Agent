"""Предоставляет администраторам представление реестра и повторные задания на тех же местах."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json

from psycopg2.extras import RealDictCursor

from src.admin.document_processing import Block

from src.admin.servers.shared.documents.registry import Registry, index_text
from src.admin.servers.shared.documents.store import DocumentStore
from src.admin.servers.shared.legal import validity as legal


_MOSCOW = timezone(timedelta(hours=3))


@dataclass(frozen=True)
class OriginFilter:
    """Хранит серверные фильтры реестра по основаниям загрузки."""

    source_type: str | None = None
    agent_name: str | None = None
    request_id: int | None = None
    has_justification: bool | None = None
    uploaded_by: str | None = None
    uploaded_from: datetime | None = None
    uploaded_to: datetime | None = None

    def active(self) -> bool:
        """Возвращает True, если задан хотя бы один фильтр по основаниям."""
        return any(
            value is not None
            for value in (
                self.source_type,
                self.agent_name,
                self.request_id,
                self.has_justification,
                self.uploaded_by,
                self.uploaded_from,
                self.uploaded_to,
            )
        )


def _origin_filter_clause(
    filters: OriginFilter | None, can_read_requests: bool
) -> tuple[str, list[object]]:
    """Строит параметризованное условие EXISTS/NOT EXISTS по основаниям редакции."""
    if filters is None or not filters.active():
        return "", []
    if filters.source_type == "unknown":
        if any(
            value is not None
            for value in (
                filters.agent_name,
                filters.request_id,
                filters.uploaded_by,
                filters.uploaded_from,
                filters.uploaded_to,
            )
        ) or filters.has_justification is True:
            return " AND FALSE", []
        visibility = "" if can_read_requests else " AND o.source_type <> 'agent_request'"
        return (
            f" AND NOT EXISTS (SELECT 1 FROM document_registry.document_origins o "
            f"WHERE o.revision_id = r.revision_id{visibility})",
            [],
        )
    parts: list[str] = ["o.revision_id = r.revision_id"]
    params: list[object] = []
    if not can_read_requests:
        parts.append("o.source_type <> 'agent_request'")
    if filters.source_type is not None:
        parts.append("o.source_type = %s")
        params.append(filters.source_type)
    if filters.agent_name is not None:
        parts.append("o.agent_name = %s")
        params.append(filters.agent_name)
    if filters.request_id is not None:
        parts.append("o.request_id = %s")
        params.append(filters.request_id)
    if filters.has_justification is not None:
        parts.append("o.has_justification = %s")
        params.append(filters.has_justification)
    if filters.uploaded_by is not None:
        parts.append("o.uploaded_by = %s")
        params.append(filters.uploaded_by)
    if filters.uploaded_from is not None:
        parts.append("o.uploaded_at >= %s")
        params.append(filters.uploaded_from)
    if filters.uploaded_to is not None:
        parts.append("o.uploaded_at < %s")
        params.append(filters.uploaded_to)
    return " AND EXISTS (SELECT 1 FROM document_registry.document_origins o WHERE " + " AND ".join(parts) + ")", params


def overview(
    registry: Registry,
    revision: str | None,
    limit: int,
    offset: int,
    *,
    preview: bool = False,
    filters: OriginFilter | None = None,
    can_read_requests: bool = True,
) -> dict:
    """Разделяет состояние очереди, опубликованное поколение и применимость на сегодня."""
    filter_sql, filter_params = _origin_filter_clause(filters, can_read_requests)
    base_where = "WHERE (%s IS NULL OR r.revision_id=%s)" + filter_sql
    where_params: list[object] = [revision, revision, *filter_params]
    with registry.db, registry.db.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        cur.execute(
            f"SELECT count(*) AS total FROM document_registry.revisions r {base_where}",
            where_params,
        )
        total = cur.fetchone()["total"]
        cur.execute(
            f"""SELECT r.revision_id,u.status,u.progress,u.index_result,p.generation_id,
                      l.act_id,sp.informational
               FROM document_registry.revisions r
               LEFT JOIN LATERAL (
                   SELECT u.status, u.progress, u.index_result
                   FROM document_registry.uploads u
                   WHERE u.revision_id = r.revision_id
                   ORDER BY
                       CASE
                           WHEN u.status = 'running' THEN 0
                           WHEN u.status = 'queued' THEN 1
                           WHEN u.status = 'completed' AND (
                               u.result_id IS NOT NULL
                               OR EXISTS (
                                   SELECT 1 FROM document_registry.processing_results pr
                                   WHERE pr.revision_id = r.revision_id AND pr.successful
                               )
                           ) THEN 2
                           WHEN u.status = 'failed' THEN 3
                           WHEN u.status = 'completed' THEN 4
                           ELSE 5
                       END,
                       u.queued_at DESC NULLS LAST,
                       u.upload_id DESC
                   LIMIT 1
               ) u ON true
               LEFT JOIN LATERAL (
                   SELECT g.generation_id FROM document_registry.index_generations g
                   JOIN document_registry.publications USING(generation_id,revision_id)
                   WHERE g.revision_id=r.revision_id AND g.status='ready' ORDER BY g.ordinal DESC LIMIT 1
               ) p ON true
               LEFT JOIN document_registry.legal_records l ON l.generation_id=p.generation_id
               LEFT JOIN document_registry.source_profiles sp ON sp.generation_id=p.generation_id
               {base_where}
               ORDER BY r.created_at DESC,r.revision_id LIMIT %s OFFSET %s""",
            [*where_params, limit, offset],
        )
        rows = cur.fetchall()
        active = set()
        ids = [row["generation_id"] for row in rows if row["act_id"]]
        if ids:
            cur.execute(
                "SELECT DISTINCT ready_id FROM (" + legal._APPLICABLE + " AND p.ready_id=ANY(%(ids)s::uuid[])) a",
                {"day": datetime.now(_MOSCOW).date(), "ids": ids},
            )
            active = {row["ready_id"] for row in cur}
    items = []
    for row in rows:
        rev = str(row["revision_id"])
        status = row["status"] or "registered"
        stage = status
        if status == "running":
            stage = "indexing" if row["index_result"] else row["progress"] or "validation"
        elif status == "completed":
            stage = "publication"
        generation = row["generation_id"]
        action = "unknown"
        if row["act_id"]:
            action = "applicable" if generation in active else "not_applicable"
        elif row["informational"]:
            action = "informational"
        items.append(dict(
            revision_id=rev, filename=registry.original(rev).filename, status=status, stage=stage,
            publication="published" if generation else "unpublished", legal_status=action,
        ))
        if preview:
            items[-1]["_generation"] = generation
    return {"total": total, "items": items}


def _read_origins(
    cur: RealDictCursor,
    registry: Registry,
    revision: str,
    *,
    can_read_requests: bool,
    limit: int,
    offset: int,
) -> tuple[list[dict], int]:
    """Читает и расшифровывает страницу оснований редакции с учётом прав RBAC."""
    visibility = "" if can_read_requests else " AND o.source_type <> 'agent_request'"
    cur.execute(
        f"""SELECT count(*) AS total
            FROM document_registry.document_origins o
            WHERE o.revision_id=%s{visibility}""",
        (revision,),
    )
    origins_total = int(cur.fetchone()["total"])
    cur.execute(
        f"""SELECT o.origin_id, o.upload_id, o.source_type, o.request_id, o.agent_name,
                   o.has_justification, o.encrypted_payload, o.uploaded_by, o.uploaded_at,
                   o.request_version, o.request_status_snapshot,
                   o.request_approved_by, o.request_approved_at
            FROM document_registry.document_origins o
            WHERE o.revision_id=%s{visibility}
            ORDER BY o.uploaded_at DESC, o.origin_id ASC
            LIMIT %s OFFSET %s""",
        (revision, limit, offset),
    )
    origins: list[dict] = []
    for row in cur.fetchall():
        origin_id = str(row["origin_id"])
        upload_id = str(row["upload_id"])
        raw = bytes(row["encrypted_payload"])
        aad = f"origin:{origin_id}:{revision}:{upload_id}".encode("utf-8")
        payload = json.loads(registry.cipher.decrypt(raw[:12], raw[12:], aad).decode("utf-8"))
        origins.append(
            {
                "origin_id": origin_id,
                "upload_id": upload_id,
                "source_type": row["source_type"],
                "request_id": row["request_id"],
                "request_status": row["request_status_snapshot"],
                "request_version": row["request_version"],
                "agent_name": row["agent_name"],
                "justification_ru": payload.get("justification_ru"),
                "justification_en": payload.get("justification_en"),
                "manual_reason": payload.get("manual_reason"),
                "manual_language": payload.get("manual_language"),
                "operator_comment": payload.get("operator_comment"),
                "document_name_ru": payload.get("document_name_ru"),
                "document_name_en": payload.get("document_name_en"),
                "has_justification": bool(row["has_justification"]),
                "uploaded_by": row["uploaded_by"],
                "uploaded_at": row["uploaded_at"],
                "approved_by": row["request_approved_by"],
                "approved_at": row["request_approved_at"],
            }
        )
    return origins, origins_total


def details(
    store: DocumentStore,
    revision: str,
    item: dict,
    *,
    can_read_requests: bool = True,
    origins_limit: int = 20,
    origins_offset: int = 0,
) -> dict:
    """Ограничивает предпросмотр, сохраняя возможность скачать весь оригинал."""
    item.update(
        text="",
        structure=[],
        categories=[],
        requisites={},
        revisions=[],
        relations=[],
        quality={},
        issues=[],
        origins=[],
        origins_total=0,
    )
    db = store.registry.db
    published = item.pop("_generation")
    with db, db.cursor(cursor_factory=RealDictCursor) as cur:
        origins, origins_total = _read_origins(
            cur,
            store.registry,
            revision,
            can_read_requests=can_read_requests,
            limit=origins_limit,
            offset=origins_offset,
        )
        item["origins"] = origins
        item["origins_total"] = origins_total
        cur.execute(
            """SELECT r.result_id FROM document_registry.processing_results r
               WHERE r.revision_id=%s AND r.successful
                 AND (%s IS NULL OR r.result_id=(
                     SELECT result_id FROM document_registry.index_generations WHERE generation_id=%s))
               ORDER BY r.ordinal DESC LIMIT 1""", (revision, published, published),
        )
        result = cur.fetchone()
        cur.execute(
            """SELECT g.generation_id,l.act_id,a.jurisdiction,a.kind,a.issuer,a.number,a.act_date,
                      l.adopted,l.published,l.edition,l.valid_from,l.valid_to,l.repealed,l.issues
               FROM document_registry.index_generations g JOIN document_registry.legal_records l USING(generation_id)
               LEFT JOIN document_registry.acts a USING(act_id)
               WHERE g.revision_id=%s AND g.result_id=%s AND (%s IS NULL OR g.generation_id=%s)
               ORDER BY g.ordinal DESC LIMIT 1""",
            (revision, result["result_id"] if result else None, published, published),
        )
        info = cur.fetchone()
        if info:
            generation = info.pop("generation_id")
            act = info.pop("act_id")
            item["issues"] = info.pop("issues")
            item["requisites"] = dict(info)
            cur.execute(
                """SELECT name FROM document_registry.source_categories JOIN document_registry.categories
                   USING(category_id) WHERE generation_id=%s ORDER BY name""", (generation,),
            )
            item["categories"] = [row["name"] for row in cur]
            cur.execute(
                """SELECT e.kind,e.provision,e.starts,e.ends,e.ambiguous,a.number,a.act_date
                   FROM document_registry.legal_effects e LEFT JOIN document_registry.acts a ON a.act_id=e.target_id
                   WHERE e.generation_id=%s ORDER BY e.block_id LIMIT 100""", (generation,),
            )
            item["relations"] = [dict(row) for row in cur]
        else:
            act = None
        cur.execute(
            """SELECT r.revision_id,r.created_at,l.edition,l.valid_from,l.valid_to
               FROM document_registry.revisions r LEFT JOIN LATERAL (
                   SELECT g.generation_id FROM document_registry.index_generations g
                   LEFT JOIN document_registry.publications p USING(generation_id,revision_id)
                   WHERE g.revision_id=r.revision_id
                     AND (r.revision_id<>%s OR %s IS NULL OR g.generation_id=%s)
                   ORDER BY (p.generation_id IS NOT NULL) DESC,g.ordinal DESC LIMIT 1
               ) selected ON true
               LEFT JOIN document_registry.legal_records l USING(generation_id)
               WHERE r.document_id=(SELECT document_id FROM document_registry.revisions WHERE revision_id=%s)
                  OR l.act_id=%s ORDER BY r.revision_id LIMIT 100""", (revision, published, published, revision, act),
        )
        item["revisions"] = [dict(row) for row in cur]
    if result:
        def consume(block: Block) -> None:
            if len(item["structure"]) < 300:
                item["structure"].append(block.model_dump(include={
                    "block_type", "block_id", "parent_id", "page_number", "source_address", "quality_flags",
                }))
            else:
                item["truncated"] = True
            if len(item["text"]) < 100000:
                part = item["text"] + index_text(block) + "\n"
                item["text"] = part[:100000]
                if len(part) > 100000:
                    item["truncated"] = True

        report = store.read(revision, str(result["result_id"]), consume)
        item["quality"] = report.model_dump(mode="json")
        item["issues"].extend(report.warnings)
    return item


def restart(db, revision: str, reindex: bool) -> str:
    """Сериализует повтор с обработчиком, сохраняя связи оснований и не сбрасывая активную аренду."""
    with db, db.cursor() as cur:
        cur.execute(
            """SELECT upload_id, status FROM document_registry.uploads
               WHERE revision_id=%s
               ORDER BY queued_at DESC NULLS LAST, upload_id DESC
               FOR UPDATE""",
            (revision,),
        )
        rows = cur.fetchall()
        if not rows:
            raise LookupError
        if any(row[1] not in ("failed", "completed") for row in rows):
            raise ValueError
        target_upload = rows[0][0]
        result = None
        if reindex:
            cur.execute(
                """SELECT result_id FROM document_registry.processing_results
                   WHERE revision_id=%s AND successful ORDER BY ordinal DESC LIMIT 1""", (revision,),
            )
            saved = cur.fetchone()
            if not saved:
                raise ValueError
            result = saved[0]
        cur.execute(
            """UPDATE document_registry.uploads SET status='queued',queued_at=clock_timestamp(),
                      index_result=NULL,result_id=%s,pending_result=NULL,attempts=0,retry_at=NULL,progress=NULL
               WHERE upload_id=%s""",
            (result, target_upload),
        )
        return "queued"
