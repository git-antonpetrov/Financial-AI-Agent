"""Предоставляет администраторам представление реестра и повторные задания на тех же местах."""

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
from tempfile import TemporaryFile

from psycopg2.errors import LockNotAvailable
from psycopg2.extras import RealDictCursor

from src.admin.document_processing import Block, Document, Result, write_artifact
from src.admin.document_processing.contracts import MIN_CONFIDENCE, Correction
from src.admin.document_processing.contracts.stages import GAP_MARKER
from src.admin.document_processing.correction import guard

from src.admin.servers.shared.documents.pdf_publication import review_previews
from src.admin.servers.shared.documents.registry import (
    Registry,
    ReviewConflictError,
    index_text,
    lock_revision,
    try_lock_revision,
)
from src.admin.servers.shared.documents.store import DocumentStore
from src.admin.servers.shared.legal.predicates import APPLICABLE_SQL


_MOSCOW = timezone(timedelta(hours=3))
_REVIEW_WARNING_FLAGS = frozenset({"correction_uncertain", "ocr_uncertain"})
_REVIEW_PENDING_STAGES = frozenset({"paddle", "deepseek", "qwen", "ocr"})
_SENTENCE_ENDINGS = frozenset(".!?;")
_MAX_REVIEW_FRAGMENT_LEN = 260
_CATALOG_STATUSES = frozenset({"applicable", "not_applicable", "informational", "unknown"})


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
    """Разделяет состояние очереди, опубликованное поколение и применимость на сегодня.

    Страницу сортирует по убыванию последней загрузки или активности редакции.
    """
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
                           WHEN u.status = 'needs_review' THEN 2
                           WHEN u.status = 'completed' AND (
                               u.result_id IS NOT NULL
                               OR EXISTS (
                                   SELECT 1 FROM document_registry.processing_results pr
                                   WHERE pr.revision_id = r.revision_id AND pr.successful
                               )
                           ) THEN 3
                           WHEN u.status = 'failed' THEN 4
                           WHEN u.status = 'cancelled' THEN 5
                           WHEN u.status = 'completed' THEN 6
                           ELSE 7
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
               LEFT JOIN LATERAL (
                   SELECT MAX(origin.uploaded_at) AS last_uploaded_at
                   FROM document_registry.document_origins origin
                   WHERE origin.revision_id = r.revision_id
               ) origin_activity ON true
               LEFT JOIN LATERAL (
                   SELECT MAX(upload.queued_at) AS last_queued_at
                   FROM document_registry.uploads upload
                   WHERE upload.revision_id = r.revision_id AND upload.queued_at IS NOT NULL
               ) upload_activity ON true
               {base_where}
               ORDER BY GREATEST(
                   r.created_at,
                   COALESCE(origin_activity.last_uploaded_at, r.created_at),
                   COALESCE(upload_activity.last_queued_at, r.created_at)
               ) DESC, r.revision_id LIMIT %s OFFSET %s""",
            [*where_params, limit, offset],
        )
        rows = cur.fetchall()
        ids = [row["generation_id"] for row in rows if row["act_id"]]
        active = _active_generations(cur, ids)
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
        action = _legal_status(row["act_id"], generation, row["informational"], active)
        items.append(dict(
            revision_id=rev, filename=registry.original(rev).filename, status=status, stage=stage,
            publication="published" if generation else "unpublished", legal_status=action,
        ))
        if preview:
            items[-1]["_generation"] = generation
    return {"total": total, "items": items}


def _legal_status(act_id: object, generation: object, informational: object, active: set) -> str:
    """Возвращает применимость поколения по акту, APPLICABLE_SQL и информационному профилю."""
    if act_id:
        return "applicable" if generation in active else "not_applicable"
    if informational:
        return "informational"
    return "unknown"


def _active_generations(cur: RealDictCursor, generation_ids: list) -> set:
    """Находит поколения с применимым фрагментом на текущую дату по Москве."""
    if not generation_ids:
        return set()
    cur.execute(
        "SELECT DISTINCT ready_id FROM (" + APPLICABLE_SQL + " AND p.ready_id=ANY(%(ids)s::uuid[])) a",
        {"day": datetime.now(_MOSCOW).date(), "ids": generation_ids},
    )
    return {row["ready_id"] for row in cur}


def catalog(
    registry: Registry,
    limit: int,
    offset: int,
    status: str = "",
    query: str = "",
) -> dict:
    """Возвращает страницу опубликованных редакций без текста документа.

    В каталог входят только редакции с ready-поколением в ``publications``.
    Фильтр ``status`` сравнивает ``legal_status``. Поиск без учёта регистра
    смотрит расшифрованное имя файла, SHA-256 оригинала и имя либо код категории
    опубликованного поколения.
    """
    if status and status not in _CATALOG_STATUSES:
        raise ValueError("Недопустимый статус каталога")
    needle = query.strip().casefold()
    with registry.db, registry.db.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        cur.execute(
            """SELECT r.revision_id, r.document_id, r.encrypted_filename, r.created_at, a.sha256,
                      p.generation_id, p.published_at, l.act_id, sp.informational
               FROM document_registry.revisions r
               JOIN document_registry.artifacts a
                 ON a.revision_id = r.revision_id AND a.kind = 'original'
               JOIN LATERAL (
                   SELECT g.generation_id, pub.published_at
                   FROM document_registry.index_generations g
                   JOIN document_registry.publications pub USING (generation_id, revision_id)
                   WHERE g.revision_id = r.revision_id AND g.status = 'ready'
                   ORDER BY g.ordinal DESC
                   LIMIT 1
               ) p ON true
               LEFT JOIN document_registry.legal_records l ON l.generation_id = p.generation_id
               LEFT JOIN document_registry.source_profiles sp ON sp.generation_id = p.generation_id"""
        )
        rows = cur.fetchall()
        generation_ids = [row["generation_id"] for row in rows if row["act_id"]]
        active = _active_generations(cur, generation_ids)
        categories: dict[object, list[str]] = {}
        published_ids = [row["generation_id"] for row in rows]
        if published_ids:
            cur.execute(
                """SELECT sc.generation_id, c.code, c.name
                   FROM document_registry.source_categories sc
                   JOIN document_registry.categories c USING (category_id)
                   WHERE sc.generation_id = ANY(%s::uuid[])""",
                (published_ids,),
            )
            for item in cur:
                labels = categories.setdefault(item["generation_id"], [])
                if item["code"]:
                    labels.append(item["code"])
                if item["name"]:
                    labels.append(item["name"])
    matched = []
    for row in rows:
        legal_status = _legal_status(row["act_id"], row["generation_id"], row["informational"], active)
        if status and legal_status != status:
            continue
        revision_id = str(row["revision_id"])
        document_id = str(row["document_id"])
        filename = registry.decrypt_filename(document_id, revision_id, row["encrypted_filename"])
        file_hash = row["sha256"]
        labels = categories.get(row["generation_id"], [])
        if needle and not any(
            needle in value.casefold()
            for value in (filename, file_hash, *labels)
            if isinstance(value, str)
        ):
            continue
        matched.append(
            dict(
                revision_id=revision_id,
                document_id=document_id,
                filename=filename[:512],
                file_hash=file_hash,
                created_at=row["created_at"],
                published_at=row["published_at"],
                publication="published",
                legal_status=legal_status,
            )
        )
    matched.sort(key=lambda item: (item["published_at"], item["revision_id"]), reverse=True)
    return {"total": len(matched), "items": matched[offset:offset + limit]}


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


def _block_text(block: Block) -> str:
    """Возвращает актуальный текст блока, к которому привязаны смещения фрагментов."""
    if block.corrected_text is not None:
        return block.corrected_text
    if block.normalized_text is not None:
        return block.normalized_text
    return block.raw_text


def _sentence_span(
    text: str,
    start: int,
    end: int,
    *,
    max_len: int = _MAX_REVIEW_FRAGMENT_LEN,
) -> tuple[int, int]:
    """Выделяет одно предложение или короткое окно по границам слов вокруг спорного участка."""
    length = len(text)
    if length == 0:
        return 0, 0
    start = max(0, min(start, length))
    end = max(start, min(end, length))

    left = start
    while left > 0:
        ch = text[left - 1]
        if ch == "\n":
            break
        if ch in _SENTENCE_ENDINGS and (left == length or text[left].isspace()):
            break
        left -= 1
    while left < start and text[left].isspace():
        left += 1

    right = end
    while right < length:
        ch = text[right]
        if ch == "\n":
            break
        if ch in _SENTENCE_ENDINGS:
            right += 1
            break
        right += 1
    while right > end and text[right - 1].isspace():
        right -= 1

    if right - left > max_len:
        half = max(40, (max_len - (end - start)) // 2)
        win_left = max(left, start - half)
        win_right = min(right, end + half)
        if win_left > left:
            while win_left < start and not text[win_left - 1].isspace():
                win_left += 1
        if win_right < right:
            while win_right > end and not text[win_right].isspace():
                win_right -= 1
        while win_left < start and text[win_left].isspace():
            win_left += 1
        while win_right > end and text[win_right - 1].isspace():
            win_right -= 1
        left, right = win_left, win_right

    return left, right


def _raw_fragment(
    raw_text: str,
    target_text: str,
    span_start: int,
    span_end: int,
    needle: str | None = None,
) -> str:
    """Находит короткий соответствующий фрагмент в исходном raw_text блока."""
    if raw_text == target_text:
        return target_text[span_start:span_end]
    if needle:
        pos = raw_text.find(needle)
        if pos >= 0:
            raw_start, raw_end = _sentence_span(raw_text, pos, pos + len(needle))
            return raw_text[raw_start:raw_end]
    suggested = target_text[span_start:span_end]
    if suggested and suggested in raw_text:
        return suggested
    if not raw_text:
        return ""
    total = max(1, len(target_text))
    approx_start = int((span_start / total) * len(raw_text))
    approx_end = max(approx_start + 1, int((span_end / total) * len(raw_text)))
    raw_start, raw_end = _sentence_span(raw_text, approx_start, min(len(raw_text), approx_end))
    return raw_text[raw_start:raw_end]


def _merge_spans(
    spans: list[tuple[int, int, str, str | None]],
) -> list[tuple[int, int, str, str | None]]:
    """Объединяет пересекающиеся фрагменты одного блока, сохраняя порядок смещений."""
    if not spans:
        return []
    ordered = sorted(spans, key=lambda entry: (entry[0], entry[1]))
    merged: list[tuple[int, int, str, str | None]] = [ordered[0]]
    for start, end, reason, needle in ordered[1:]:
        prev_start, prev_end, prev_reason, prev_needle = merged[-1]
        if start <= prev_end:
            combined_reason = "ocr_uncertain" if "ocr_uncertain" in (prev_reason, reason) else prev_reason
            merged[-1] = (prev_start, max(prev_end, end), combined_reason, prev_needle or needle)
        else:
            merged.append((start, end, reason, needle))
    return merged


def _reading_span(block: Block, start: int, end: int) -> tuple[int, int] | None:
    """Переносит границы чтения из оригинала через нормализацию и журнал замен."""
    raw = block.raw_text
    if block.normalized_text is not None and block.normalized_text != raw:
        prefix = guard.normalize(raw[:start])
        reading = guard.normalize(raw[start:end])
        if not block.normalized_text.startswith(prefix + reading):
            return None
        start, end = len(prefix), len(prefix) + len(reading)
    for change in block.corrections:
        if not change.accepted or change.offset >= end:
            continue
        old_end = change.offset + len(change.original)
        delta = len(change.replacement) - len(change.original)
        if old_end <= start:
            start += delta
        else:
            start = min(start, change.offset)
        end = max(end, old_end) + delta
    return (start, end) if start < end else None


def _extract_review_items(block: Block) -> list[dict]:
    """Извлекает короткие спорные фрагменты блока с точными границами замены."""
    target_text = _block_text(block)
    if not target_text.strip():
        return []
    verified = "operator_verified" in block.quality_flags
    has_correction_flag = "correction_uncertain" in block.quality_flags
    has_ocr_flag = "ocr_uncertain" in block.quality_flags
    if verified and not has_correction_flag and not has_ocr_flag:
        return []
    if "ocr_gap" in block.quality_flags:
        return [{
            "item_id": f"{block.block_id}:0:{len(target_text)}",
            "block_id": block.block_id,
            "page_number": block.page_number,
            "reason": "ocr_gap",
            "recognized_text": "",
            "suggested_text": "",
            "span_start": 0,
            "span_end": len(target_text),
        }]

    spans: list[tuple[int, int, str, str | None]] = []

    raw_fragments: dict[int, str] = {}
    cursor = 0
    for reading in block.readings:
        pos = block.raw_text.find(reading.text, cursor)
        if pos < 0:
            # Неоднозначное сопоставление не должно подтверждать другой участок блока.
            return []
        cursor = pos + len(reading.text)
        if not reading.uncertain and (verified or reading.confidence >= MIN_CONFIDENCE):
            continue
        location = _reading_span(block, pos, cursor)
        if location is None:
            return []
        start, end = _sentence_span(target_text, *location)
        raw_start, raw_end = _sentence_span(block.raw_text, pos, cursor)
        raw_fragments[start] = block.raw_text[raw_start:raw_end]
        spans.append((start, end, "ocr_uncertain", reading.text))
    if has_ocr_flag and not spans:
        if block.readings or "\n" in target_text or len(target_text) > _MAX_REVIEW_FRAGMENT_LEN:
            return []
        spans.append((0, len(target_text), "ocr_uncertain", None))

    correction_hits: list[tuple[int, int, str | None]] = []
    if not verified:
        for match in guard._MIXED.finditer(target_text):
            correction_hits.append((match.start(), match.end(), match[0]))
        for match in guard._WORD.finditer(target_text):
            if guard._candidates(match[0]):
                correction_hits.append((match.start(), match.end(), match[0]))
    for change in block.corrections:
        if not change.accepted and change.offset < len(target_text):
            end = min(len(target_text), change.offset + max(1, len(change.original)))
            correction_hits.append((change.offset, end, change.original))

    if correction_hits:
        for start, end, needle in correction_hits:
            s, e = _sentence_span(target_text, start, end)
            spans.append((s, e, "correction_uncertain", needle))
    elif has_correction_flag:
        s, e = _sentence_span(target_text, 0, min(len(target_text), 1))
        spans.append((s, e, "correction_uncertain", None))

    result_items: list[dict] = []
    for span_start, span_end, reason, needle in _merge_spans(spans):
        result_items.append(
            {
                "item_id": f"{block.block_id}:{span_start}:{span_end}",
                "block_id": block.block_id,
                "page_number": block.page_number,
                "reason": reason,
                "recognized_text": raw_fragments.get(span_start)
                or _raw_fragment(block.raw_text, target_text, span_start, span_end, needle),
                "suggested_text": target_text[span_start:span_end],
                "span_start": span_start,
                "span_end": span_end,
            }
        )
    return result_items


def details(
    store: DocumentStore,
    revision: str,
    item: dict,
    *,
    can_read_requests: bool = True,
    origins_limit: int = 20,
    origins_offset: int = 0,
) -> dict:
    """Собирает карточку редакции: итоговый текст, основания и юридические поля.

    При статусе needs_review дополнительно возвращает спорные фрагменты и
    идентификатор проверяемого результата для confirm-review.
    """
    item.update(
        text="",
        categories=[],
        requisites={},
        revisions=[],
        relations=[],
        issues=[],
        origins=[],
        origins_total=0,
    )
    db = store.registry.db
    published = item.pop("_generation")
    is_review = item.get("status") == "needs_review"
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
        if is_review:
            cur.execute(
                """SELECT r.result_id, r.successful FROM document_registry.processing_results r
                   JOIN document_registry.uploads u USING(revision_id, result_id)
                   WHERE r.revision_id=%s AND u.status='needs_review'
                   ORDER BY u.queued_at DESC NULLS LAST, u.upload_id DESC LIMIT 1""",
                (revision,),
            )
            result = cur.fetchone()
        else:
            cur.execute(
                """SELECT r.result_id, r.successful FROM document_registry.processing_results r
                   WHERE r.revision_id=%s AND r.successful
                     AND (%s IS NULL OR r.result_id=(
                         SELECT result_id FROM document_registry.index_generations WHERE generation_id=%s))
                   ORDER BY r.ordinal DESC LIMIT 1""",
                (revision, published, published),
            )
            result = cur.fetchone()
            if result is None and published is None:
                cur.execute(
                    """SELECT r.result_id, r.successful FROM document_registry.processing_results r
                       WHERE r.revision_id=%s
                       ORDER BY r.ordinal DESC LIMIT 1""",
                    (revision,),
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
        if is_review:
            item["review_result_id"] = str(result["result_id"])
            item["review_items"] = []

        regions: dict[str, tuple[int, float, float, float, float]] = {}
        pdf = False

        def remember_format(header: Document) -> None:
            """Запоминает, что оригинал PDF, чтобы собрать превью спорных областей."""
            nonlocal pdf
            pdf = header.actual_format == "pdf"

        def consume(block: Block) -> None:
            """Собирает итоговый текст и, при проверке, спорные фрагменты блока."""
            if len(item["text"]) >= 100000:
                item["truncated"] = True
            else:
                piece = index_text(block)
                if piece:
                    part = item["text"] + piece + "\n"
                    item["text"] = part[:100000]
                    if len(part) > 100000:
                        item["truncated"] = True
            if not is_review:
                return
            fragments = _extract_review_items(block)
            box = block.bounding_box
            if pdf and fragments and box and len(regions) < 256:
                key = str(len(item["review_items"]))
                regions[key] = (block.page_number, box.left, box.top, box.right, box.bottom)
            item["review_items"].extend(fragments)

        store.read(
            revision,
            str(result["result_id"]),
            consume,
            on_header=remember_format if is_review else None,
        )
        if regions:
            with store.original(revision) as original:
                previews = review_previews(original, regions)
            images = {item["review_items"][int(i)]["block_id"]: image for i, image in previews.items()}
            budget = 4 << 20
            for fragment in item["review_items"]:
                image = images.get(fragment["block_id"])
                if image and len(image) <= budget:
                    budget -= len(image)
                    fragment["preview_png"] = image
    return item


def _apply_block_review(block: Block, edits: list[dict]) -> Block:
    """Применяет подтверждённые оператором фрагменты справа налево и отмечает блок проверенным."""
    current_text = _block_text(block)
    ordered = sorted(edits, key=lambda entry: (int(entry["span_start"]), int(entry["span_end"])))
    prev_end = -1
    for entry in ordered:
        start = int(entry["span_start"])
        end = int(entry["span_end"])
        if start < 0 or end < start or end > len(current_text):
            raise ValueError(f"Границы фрагмента выходят за пределы блока {block.block_id}.")
        if start < prev_end:
            raise ValueError(f"Пересекающиеся фрагменты в блоке {block.block_id}.")
        prev_end = end

    new_corrections = list(block.corrections)
    updated_text = current_text
    for entry in reversed(ordered):
        start = int(entry["span_start"])
        end = int(entry["span_end"])
        replacement = str(entry["text"])
        if "ocr_gap" in block.quality_flags and GAP_MARKER in replacement:
            raise ValueError("Введи текст области или оставь поле пустым.")
        original = updated_text[start:end]
        if replacement != original:
            new_corrections.append(
                Correction(
                    offset=start,
                    original=original,
                    replacement=replacement,
                    method="operator_review",
                    accepted=True,
                )
            )
            updated_text = updated_text[:start] + replacement + updated_text[end:]

    is_empty_ocr_gap = "ocr_gap" in block.quality_flags and not updated_text.strip()
    flags = [flag for flag in block.quality_flags if flag not in _REVIEW_WARNING_FLAGS]
    if is_empty_ocr_gap:
        flags = [flag for flag in flags if flag != "ocr_gap"]
    if "operator_verified" not in flags:
        flags.append("operator_verified")
    readings = tuple(reading.model_copy(update={"uncertain": False}) for reading in block.readings)
    updates: dict[str, object] = {
        "corrected_text": "" if is_empty_ocr_gap else updated_text,
        "corrections": () if is_empty_ocr_gap else tuple(new_corrections),
        "quality_flags": tuple(flags),
        "readings": readings,
    }
    if is_empty_ocr_gap:
        updates["raw_text"] = ""
        updates["normalized_text"] = None
    return block.model_copy(update=updates)


def confirm_review(store: DocumentStore, revision: str, items: list[dict], review_result_id: str) -> str:
    """Применяет подтверждённые оператором правки, строго сохраняет результат и ставит его в индексацию."""
    db = store.registry.db
    with db, db.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT 1 FROM document_registry.revisions WHERE revision_id=%s", (revision,))
        if cur.fetchone() is None:
            raise LookupError("Редакция не найдена.")
        cur.execute(
            """SELECT upload_id, status, result_id FROM document_registry.uploads
               WHERE revision_id=%s
               ORDER BY queued_at DESC NULLS LAST, upload_id DESC""",
            (revision,),
        )
        uploads = cur.fetchall()
        if not uploads:
            raise LookupError("Задание редакции не найдено.")
        if any(row["status"] in ("queued", "running") for row in uploads):
            raise ReviewConflictError("Редакция уже находится в очереди или в обработке.")
        review_row = next((row for row in uploads if row["status"] == "needs_review"), None)
        if review_row is None:
            raise ReviewConflictError("Редакция не ожидает подтверждения оператора.")
        target_upload = str(review_row["upload_id"])
        source_result_id = str(review_row["result_id"]) if review_row["result_id"] else None
        if source_result_id != review_result_id:
            raise ReviewConflictError("Результат изменился. Обнови карточку редакции.")

    header, blocks, report = store.read_bundle(revision, source_result_id)
    expected = {
        (item["block_id"], item["span_start"], item["span_end"])
        for block in blocks
        for item in _extract_review_items(block)
    }
    by_block: dict[str, list[dict]] = {}
    for entry in items:
        key = (entry["block_id"], entry["span_start"], entry["span_end"])
        if key not in expected:
            raise ValueError("Недопустимый или повторный фрагмент.")
        expected.remove(key)
        by_block.setdefault(entry["block_id"], []).append(entry)
    if expected or not items:
        raise ValueError("Подтверди все спорные фрагменты.")

    updated_blocks = [
        _apply_block_review(block, by_block[block.block_id]) if block.block_id in by_block else block
        for block in blocks
    ]
    updated_pages = tuple(
        page.model_copy(
            update={
                "problem_areas": tuple(
                    area for area in page.problem_areas if area.reason not in _REVIEW_WARNING_FLAGS
                ),
                "retries": tuple(
                    retry.model_copy(update={"warning": None})
                    if retry.warning in _REVIEW_WARNING_FLAGS
                    else retry
                    for retry in page.retries
                ),
            }
        )
        for page in header.pages
    )
    updated_header = header.model_copy(
        update={
            "pages": updated_pages,
            "warnings": tuple(w for w in header.warnings if w not in _REVIEW_WARNING_FLAGS),
        }
    )
    updated_stages = tuple(
        stage.model_copy(
            update={
                "status": "completed"
                if stage.status == "pending" and stage.name in _REVIEW_PENDING_STAGES
                else stage.status,
                "warnings": tuple(w for w in stage.warnings if w not in _REVIEW_WARNING_FLAGS),
            }
        )
        for stage in report.stages
    )
    updated_report = Result(
        stages=updated_stages,
        warnings=tuple(w for w in report.warnings if w not in _REVIEW_WARNING_FLAGS),
    )

    with TemporaryFile() as output:
        with store.original(revision) as original:
            write_artifact(output, original, updated_header, updated_blocks, updated_report)
        output.seek(0)
        return store.save(revision, output, review_source=(target_upload, source_result_id))


def cancel_revision(db, revision: str) -> str:
    """Отменяет задание в очереди или на проверке до начала обработки."""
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
        if any(row[1] == "running" for row in rows):
            raise ReviewConflictError("Редакция уже обрабатывается и не может быть отменена.")
        cancellable = [row[0] for row in rows if row[1] in ("queued", "needs_review")]
        if not cancellable:
            raise ValueError
        cur.execute(
            """UPDATE document_registry.uploads
               SET status='cancelled', slot=NULL, lease_token=NULL, lease_until=NULL,
                   index_result=NULL, pending_result=NULL, retry_at=NULL, progress=NULL,
                   force_reindex=FALSE
               WHERE upload_id = ANY(%s::uuid[])""",
            (cancellable,),
        )
        cur.execute(
            """UPDATE document_registry.upload_chunks SET encrypted_data=NULL
               WHERE upload_id = ANY(%s::uuid[])""",
            (cancellable,),
        )
        return "cancelled"


_REVISION_UPLOADS_SQL = """SELECT upload_id, status FROM document_registry.uploads
               WHERE revision_id=%s
               ORDER BY queued_at DESC NULLS LAST, upload_id DESC
               FOR UPDATE"""


def _wait_revision_uploads(db, revision: str) -> None:
    """Ждёт освобождения строк загрузок редакции в том же порядке, что restart и cancel."""
    with db, db.cursor() as cur:
        cur.execute(_REVISION_UPLOADS_SQL, (revision,))
        cur.fetchall()


def _restart_locked(db, revision: str, reindex: bool) -> str:
    """Выполняет повтор после сериализации с реестром и строками загрузок редакции."""
    with db, db.cursor() as cur:
        # Если advisory lock уже занят первой регистрацией, ждёт его без строк uploads.
        # Иначе берёт строки через NOWAIT: finish может держать upload до store.register().
        if try_lock_revision(cur, revision):
            cur.execute(_REVISION_UPLOADS_SQL + " NOWAIT", (revision,))
        else:
            lock_revision(cur, revision)
            cur.execute(_REVISION_UPLOADS_SQL, (revision,))
        rows = cur.fetchall()
        if not rows:
            raise LookupError
        if any(row[1] not in ("failed", "completed", "cancelled") for row in rows):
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
                      index_result=NULL,result_id=%s,pending_result=NULL,attempts=0,retry_at=NULL,progress=NULL,
                      force_reindex=%s
               WHERE upload_id=%s""",
            (result, bool(reindex), target_upload),
        )
        return "queued"


def restart(db, revision: str, reindex: bool) -> str:
    """Сериализует повтор с обработчиком и дедупликацией, сохраняя связи оснований и не сбрасывая аренду."""
    while True:
        try:
            return _restart_locked(db, revision, reindex)
        except LockNotAvailable:
            # Снимает advisory lock вместе с транзакцией и ждёт строку, которую держит finish.
            _wait_revision_uploads(db, revision)
