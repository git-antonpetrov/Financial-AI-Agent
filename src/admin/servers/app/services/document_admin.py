"""Предоставляет администраторам представление реестра и повторные задания на тех же местах."""

from datetime import datetime, timedelta, timezone

from psycopg2.extras import RealDictCursor

from src.admin.document_processing import Block

from src.admin.servers.shared.documents.registry import Registry, index_text
from src.admin.servers.shared.documents.store import DocumentStore
from src.admin.servers.shared.legal import validity as legal


_MOSCOW = timezone(timedelta(hours=3))


def overview(registry: Registry, revision: str | None, limit: int, offset: int, *, preview: bool = False) -> dict:
    """Разделяет состояние очереди, опубликованное поколение и применимость на сегодня."""
    with registry.db, registry.db.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        cur.execute("SELECT count(*) AS total FROM document_registry.revisions")
        total = cur.fetchone()["total"]
        cur.execute(
            """SELECT r.revision_id,u.status,u.progress,u.index_result,p.generation_id,
                      l.act_id,sp.informational
               FROM document_registry.revisions r LEFT JOIN document_registry.uploads u USING(revision_id)
               LEFT JOIN LATERAL (
                   SELECT g.generation_id FROM document_registry.index_generations g
                   JOIN document_registry.publications USING(generation_id,revision_id)
                   WHERE g.revision_id=r.revision_id AND g.status='ready' ORDER BY g.ordinal DESC LIMIT 1
               ) p ON true
               LEFT JOIN document_registry.legal_records l ON l.generation_id=p.generation_id
               LEFT JOIN document_registry.source_profiles sp ON sp.generation_id=p.generation_id
               WHERE (%s IS NULL OR r.revision_id=%s)
               ORDER BY r.created_at DESC,r.revision_id LIMIT %s OFFSET %s""",
            (revision, revision, limit, offset),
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


def details(store: DocumentStore, revision: str, item: dict) -> dict:
    """Ограничивает предпросмотр, сохраняя возможность скачать весь оригинал."""
    item.update(text="", structure=[], categories=[], requisites={}, revisions=[], relations=[], quality={}, issues=[])
    db = store.registry.db
    published = item.pop("_generation")
    with db, db.cursor(cursor_factory=RealDictCursor) as cur:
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
    """Сериализует повтор с обработчиком и не сбрасывает аренду уже активной задачи."""
    with db, db.cursor() as cur:
        cur.execute(
            "SELECT status FROM document_registry.uploads WHERE revision_id=%s FOR UPDATE", (revision,),
        )
        row = cur.fetchone()
        if not row:
            raise LookupError
        if row[0] not in ("failed", "completed"):
            raise ValueError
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
               WHERE revision_id=%s""", (result, revision),
        )
        return "queued"
