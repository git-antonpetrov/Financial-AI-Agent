"""Связывает правовое действие акта с проверенным поколением поисковых данных."""

from collections.abc import Iterable
from dataclasses import astuple, dataclass
from datetime import date
from hashlib import sha256
import json
from tempfile import TemporaryFile
from typing import BinaryIO
from uuid import uuid5, NAMESPACE_URL

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg2.extensions import connection
from psycopg2.extras import execute_values

from src.admin.document_processing import Block

from src.admin.servers.rag.engine import categories, structure
from src.admin.servers.rag.engine.lexical import Index
from src.admin.servers.shared.documents.registry import Registry, index_text
from src.admin.servers.shared.legal.extract import Key, Legal, extract


@dataclass(frozen=True)
class Hit:
    """Описывает привязанный к редакции фрагмент для подписанного ответа."""

    act_id: str
    revision_id: str
    generation_id: str
    alias: str
    text: str
    position: int
    path: str = ""
    page: int | None = None
    locator: str = ""
    revision_date: date | None = None


def _id(key: Key) -> str:
    """Получает один UUID независимо от порядка регистрации основания и адресата."""
    return str(uuid5(NAMESPACE_URL, "urn:faa:act:" + json.dumps(astuple(key), default=str)))


def stage(registry: Registry, generation: str, blocks: Iterable[Block]) -> list[structure.Chunk]:
    """Принимает поток блоков для построения обоих индексов."""
    with TemporaryFile() as stream:
        for block in blocks:
            stream.write(block.model_dump_json().encode() + b"\n")
        return stage_stream(registry, generation, stream)


def stage_stream(registry: Registry, generation: str, stream: BinaryIO) -> list[structure.Chunk]:
    """Фиксирует факты до внешней индексации. Неудавшееся поколение не выдаёт фрагменты."""
    stream.seek(0)
    lines = []
    for block in map(Block.model_validate_json, stream):
        if block.table:
            # Подпись блока может не содержать ни одного значения из сетки.
            categories.validate_public("\n".join(cell.text for cell in block.table.cells))
        digest = sha256(block.block_id.encode()).hexdigest()
        lines.extend(
            (f"{digest}:{n}", line.strip()) for n, line in enumerate(index_text(block).splitlines()) if line.strip()
        )
    law = None if categories.is_reference(lines) else extract(lines)
    if not law:
        law = Legal(None, "", None, None, None, None, None, None, False, {}, (), ("unknown_identity",))
    profile = categories.classify(lines, law)
    chunks = structure.build(stream, law.provisions)
    for chunk in chunks:
        categories.validate_public(chunk.search)
    keys = {key for key in (law.key, *(change.target for change in law.changes)) if key}
    with registry.db, registry.db.cursor() as cur:
        for key in sorted(keys, key=_id):
            cur.execute(
                """INSERT INTO document_registry.acts(act_id,jurisdiction,kind,issuer,number,act_date)
                        VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT (act_id) DO NOTHING""",
                (_id(key), *astuple(key)),
            )
        cur.execute(
            """INSERT INTO document_registry.legal_records
                    (generation_id,act_id,alias,adopted,published,edition,valid_from,valid_to,repealed,consolidated,issues)
                    VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
            (
                generation,
                _id(law.key) if law.key else None,
                profile.title if profile.informational else law.alias,
                law.adopted,
                law.published,
                law.edition,
                law.start,
                law.end,
                law.repealed,
                law.consolidated,
                [] if profile.informational else list(law.issues),
            ),
        )
        categories.save(cur, registry, generation, profile)
        for change in law.changes:
            cur.execute(
                """INSERT INTO document_registry.legal_effects
                        (generation_id,block_id,kind,target_id,provision,starts,ends,ambiguous,encrypted_fragment)
                        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)""",
                (
                    generation,
                    change.block_id,
                    change.kind,
                    _id(change.target) if change.target else None,
                    change.provision,
                    change.start,
                    change.end,
                    change.ambiguous,
                    registry._seal(change.fragment, f"basis:{generation}:{change.block_id}"),
                ),
            )
        index = Index(registry.search_key)
        issuer = " ".join(filter(None, (profile.publisher, profile.organization)))
        execute_values(
            cur,
            """INSERT INTO document_registry.legal_fragments
                (generation_id,position,block_id,provision,encrypted_text,terms,facets,encrypted_context) VALUES %s""",
            (
                (
                    generation,
                    n,
                    chunk.source_id,
                    law.provisions.get(chunk.source_id),
                    registry._seal(chunk.text, f"legal:{generation}:{n}"),
                    index.vector(chunk.path, issuer, chunk.text),
                    index.facets(law.key, chunk.path),
                    registry._seal(
                        json.dumps(
                            [chunk.path, chunk.locator, chunk.links, chunk.block.page_number], ensure_ascii=False
                        ),
                        f"context:{generation}:{n}",
                    ),
                )
                for n, chunk in enumerate(chunks)
            ),
            template="(%s,%s,%s,%s,%s,%s::tsvector,%s::text[],%s)",
        )
        cur.execute("""SELECT count(*) FROM document_registry.legal_fragments WHERE generation_id=%s""", (generation,))
        if not chunks or cur.fetchone()[0] != len(chunks):
            raise ValueError("Неполный полнотекстовый индекс")
    return chunks


# Сначала определяется последняя вступившая в силу редакция, включая ещё не опубликованные.
# Только затем проверяются окончание действия и пригодность к выдаче.
_PUBLISHED = """
WITH facts AS (
    SELECT DISTINCT ON (g.revision_id) g.revision_id,g.ordinal,l.*,a.sha256,
           coalesce(l.edition,k.act_date) AS edition_date
    FROM document_registry.legal_records l
    JOIN document_registry.index_generations g USING(generation_id)
    LEFT JOIN document_registry.acts k USING(act_id)
    LEFT JOIN document_registry.publications confirmed USING(generation_id)
    JOIN document_registry.artifacts a ON a.revision_id=g.revision_id AND a.kind='original'
    ORDER BY g.revision_id,(confirmed.generation_id IS NOT NULL) DESC,g.ordinal DESC
), ranked AS (
    SELECT *,dense_rank() OVER (
        PARTITION BY act_id ORDER BY valid_from DESC,edition_date DESC
    ) AS priority FROM facts WHERE valid_from<=%(day)s AND act_id IS NOT NULL
), candidates AS (
    SELECT * FROM ranked WHERE priority=1
), selected AS (
    SELECT s.* FROM candidates s WHERE NOT EXISTS (
        SELECT 1 FROM candidates x WHERE x.act_id=s.act_id AND x.sha256<>s.sha256
    )
), effects AS (
    SELECT e.*,s.act_id AS basis FROM document_registry.legal_effects e
    JOIN ranked s USING(generation_id)
    WHERE NOT e.ambiguous AND e.target_id IS NOT NULL AND e.starts IS NOT NULL
      AND (s.priority=1 OR (e.kind IN ('repeal','partial_repeal','amend','replace') AND EXISTS (
          SELECT FROM selected later WHERE later.act_id=s.act_id AND later.valid_from>e.starts
      )))
      AND NOT EXISTS (SELECT FROM ranked x WHERE x.act_id=s.act_id AND x.priority=s.priority AND x.sha256<>s.sha256)
), published AS (
    SELECT DISTINCT ON (s.act_id) s.*, p.generation_id AS ready_id
    FROM selected s
    JOIN document_registry.publications p USING(revision_id,generation_id)
    JOIN document_registry.index_generations g ON g.generation_id=p.generation_id AND g.status='ready'
    WHERE (s.repealed IS NULL OR s.repealed>%(day)s)
      AND (s.valid_to IS NULL OR s.valid_to>%(day)s OR EXISTS (
        SELECT FROM effects e WHERE e.target_id=s.act_id AND e.kind='extend'
        AND e.provision IS NULL AND e.starts<=s.valid_to AND e.ends>%(day)s))
    ORDER BY s.act_id,g.ordinal DESC
), available AS (
    SELECT act_id,revision_id,ready_id,alias,generation_id,valid_from,edition_date FROM published
    UNION ALL
    SELECT NULL,s.revision_id,s.generation_id,s.alias,s.generation_id,NULL,s.edition_date
    FROM facts s
    JOIN document_registry.source_profiles c USING(generation_id)
    JOIN document_registry.publications pub USING(revision_id,generation_id)
    JOIN document_registry.index_generations g USING(revision_id,generation_id)
    WHERE c.informational AND s.act_id IS NULL AND g.status='ready'
)
"""
_APPLICABLE = (
    _PUBLISHED
    + """
SELECT coalesce(p.act_id,p.revision_id),p.revision_id,p.ready_id,p.alias,f.position,f.encrypted_text,
       f.encrypted_context,p.edition_date
FROM available p JOIN document_registry.legal_fragments f ON f.generation_id=p.ready_id
WHERE NOT EXISTS (
    SELECT FROM effects e WHERE e.target_id=p.act_id
    AND (e.provision IS NULL OR f.provision=e.provision OR starts_with(f.provision,e.provision||' '))
    AND ((e.kind IN ('repeal','partial_repeal','suspend','replace') AND e.starts<=%(day)s
           AND (e.ends IS NULL OR %(day)s<e.ends))
         OR (e.kind='commence' AND e.generation_id=p.generation_id AND (
            %(day)s<e.starts OR (e.ends<=%(day)s AND NOT EXISTS (
                SELECT FROM effects x WHERE x.kind='extend' AND x.target_id=e.target_id
                AND x.provision=e.provision AND x.starts<=e.ends AND x.ends>%(day)s
            ))))
         OR (e.kind='amend' AND e.provision IS NOT NULL AND e.starts<=%(day)s AND e.starts>p.valid_from))
)
"""
)


def _decrypt(key: bytes, generation: str, position: int, data: memoryview, kind: str = "legal") -> str:
    """Проверяет принадлежность текста позиции внутри поколения."""
    blob = bytes(data)
    return AESGCM(key).decrypt(blob[:12], blob[12:], f"{kind}:{generation}:{position}".encode()).decode()


_SCOPE = """
    AND (%(category)s IS NULL OR EXISTS (
        SELECT FROM document_registry.source_categories sc
        JOIN document_registry.categories c USING(category_id)
        WHERE sc.generation_id=p.ready_id AND c.code=%(category)s
    ))
"""


def generations(db: connection, as_of: date, category: str | None) -> list[str]:
    """Определяет допуск до ANN только по метаданным, без перебора фрагментов и без усечения списка."""
    with db, db.cursor() as cur:
        cur.execute(
            _PUBLISHED
            + """
            SELECT p.ready_id FROM available p
            WHERE NOT EXISTS (
                SELECT FROM effects e WHERE e.target_id=p.act_id AND e.provision IS NULL
                AND e.kind IN ('repeal','partial_repeal','suspend','replace')
                AND e.starts<=%(day)s AND (e.ends IS NULL OR %(day)s<e.ends)
            )
            """
            + _SCOPE,
            dict(day=as_of, category=category),
        )
        return [str(row[0]) for row in cur]


def _hit(key: bytes, row: tuple) -> Hit:
    """Восстанавливает адрес и страницу, включая прежние поколения без поля страницы."""
    act, rev, gen, alias, pos, data, context, edition = row
    path, locator, page = "", "", None
    if context:
        path, locator, _, *extra = json.loads(_decrypt(key, str(gen), pos, context, "context"))
        page = extra[0] if extra else None
    return Hit(
        str(act), str(rev), str(gen), alias, _decrypt(key, str(gen), pos, data), pos, path, page, locator, edition
    )


def search(db: connection, key: bytes, query: str, as_of: date, *, category: str | None = None) -> list[Hit] | None:
    """Ищет по обязательным реквизитам и позиционному индексу только действующих фрагментов."""
    facets, terms, proximity = Index(key).query(query)
    with db, db.cursor() as cur:
        cur.execute("SELECT EXISTS(SELECT 1 FROM document_registry.revisions)")
        if not cur.fetchone()[0]:
            return None
        if not facets and not terms:
            return []
        sql = _APPLICABLE + _SCOPE
        if facets:
            sql += " AND f.facets @> %(facets)s::text[]"
        if terms:
            sql += """
                AND f.terms @@ %(terms)s::tsquery
                ORDER BY ts_rank_cd(f.terms,%(proximity)s::tsquery,32) DESC,
                         ts_rank_cd(f.terms,%(terms)s::tsquery,32) DESC,
            """
        else:
            sql += " ORDER BY "
        cur.execute(
            sql + " p.ready_id,f.position LIMIT 64",
            dict(day=as_of, terms=terms, proximity=proximity, facets=facets, category=category),
        )
        return [_hit(key, row) for row in cur]


def candidates(
    db: connection,
    key: bytes,
    query: str,
    as_of: date,
    positions: list[tuple[str, int]],
    *,
    category: str | None = None,
) -> list[Hit]:
    """Подтверждает позиции векторного поиска с сохранением порядка и проверкой ссылок."""
    if not positions:
        return []
    generations, numbers = zip(*dict.fromkeys(positions))
    facets, _, _ = Index(key).query(query)
    with db, db.cursor() as cur:
        cur.execute(
            "SELECT x.* FROM ("
            + _APPLICABLE
            + _SCOPE
            + (" AND f.facets @> %(facets)s::text[]" if facets else "")
            + """) x
                JOIN unnest(%(gens)s::uuid[],%(numbers)s::bigint[]) WITH ORDINALITY AS u(gen,pos,rank)
                    ON u.gen=x.ready_id AND u.pos=x.position
                ORDER BY u.rank""",
            dict(day=as_of, gens=list(generations), numbers=list(numbers), facets=facets, category=category),
        )
        return [_hit(key, row) for row in cur]


def related(
    db: connection, key: bytes, revision: str, generation: str, day: date, position: int, operation: str,
) -> list[tuple[Hit, date]]:
    """Перепроверяет опорный фрагмент и каждую связь на дату её применения."""
    with db, db.cursor() as cur:
        params = dict(day=day, rev=revision, gen=generation, pos=position)
        anchor = " AND p.revision_id=%(rev)s AND p.ready_id=%(gen)s"
        cur.execute(_APPLICABLE + anchor + " AND f.position=%(pos)s", params)
        row = cur.fetchone()
        if not row:
            return []
        if operation == "rag_relations":
            context = row[6]
            if not context:
                return []
            links = json.loads(_decrypt(key, generation, position, context, "context"))[2]
            cur.execute(
                _APPLICABLE + anchor + " AND f.position=ANY(%(links)s) ORDER BY f.position LIMIT 5",
                dict(params, links=[link for link in links[:256] if link != position]),
            )
            return [(_hit(key, item), day) for item in cur]
        cur.execute(
            _PUBLISHED + """
            SELECT DISTINCT s.valid_from FROM facts s
            JOIN document_registry.publications pub USING(revision_id,generation_id)
            WHERE s.act_id=%(act)s AND s.valid_from<=%(day)s
            ORDER BY s.valid_from DESC LIMIT 5""",
            dict(day=day, act=row[0]),
        )
        editions = []
        for (start,) in cur.fetchall():
            cur.execute(
                _APPLICABLE + " AND p.act_id=%(act)s AND p.valid_from=%(day)s ORDER BY f.position LIMIT 1",
                dict(day=start, act=row[0]),
            )
            if item := cur.fetchone():
                editions.append((_hit(key, item), start))
        return editions


def read(
    db: connection,
    key: bytes,
    revision_id: str,
    generation_id: str,
    as_of: date,
    position: int | None = None,
    *,
    offset: int = 0,
) -> str | None:
    """Проверяет каждую связь на дату запроса и сохраняет точный адрес каждого отрывка."""
    marker = "[Выдержка из источника]\n"
    remaining = 1024 * 1024 - len(marker.encode())
    lines: dict[int, str] = {}
    anchor = position or 0
    with db, db.cursor() as cur:
        if position is None:
            return _whole_source(db, key, revision_id, generation_id, as_of)
        frontier = [anchor]
        for depth in range(2 if offset else 3):
            # Два перехода позволяют прочитать сноску таблицы, указанной в найденном пункте.
            cur.execute(
                _APPLICABLE
                + """
                AND p.revision_id=%(rev)s AND p.ready_id=%(gen)s AND f.position=ANY(%(positions)s)
                ORDER BY array_position(%(positions)s::bigint[],f.position)
                """,
                dict(day=as_of, rev=revision_id, gen=generation_id, positions=frontier),
            )
            linked = {}
            for _, _, gen, alias, pos, data, context, _ in cur:
                text = _decrypt(key, str(gen), pos, data)
                if context:
                    path, locator, links, *_ = json.loads(_decrypt(key, str(gen), pos, context, "context"))
                    address = " / ".join(filter(None, [alias, path, locator]))
                    url = f"/api/v1/rag/sources/{revision_id}/{gen}.{pos}.{as_of}"
                    text = f"[{address} · {url}]\n{text}"
                    linked.update(dict.fromkeys(links))
                size = len(text.encode()) + 1
                if size > remaining:
                    if not lines:
                        return marker + text.encode()[:remaining].decode(errors="ignore")
                    break
                remaining -= size
                lines[pos] = text
            if depth == 0:
                if anchor not in lines:
                    return None
                if offset:
                    lines.clear()
                    remaining = 1024 * 1024 - len(marker.encode())
                    frontier = list(range(anchor + offset, anchor + offset + 32))
                    continue
                linked.update(dict.fromkeys(range(max(0, anchor - 2), anchor + 3)))
            frontier = [i for i in linked if i not in lines][:256]
            if not frontier:
                break
    return marker + "\n".join(lines[i] for i in sorted(lines)) if lines else None


def _whole_source(db: connection, key: bytes, revision: str, generation: str, day: date) -> str | None:
    """Сохраняет чтение прежних ссылок без позиции в пределах одного МиБ."""
    marker = "[Выдержка из источника]\n"
    remaining = 1024 * 1024 - len(marker.encode())
    lines = []
    with db.cursor(name="legal_source") as cur:
        cur.itersize = 16
        cur.execute(
            _APPLICABLE + " AND p.revision_id=%(rev)s AND p.ready_id=%(gen)s ORDER BY f.position",
            dict(day=day, rev=revision, gen=generation),
        )
        for _, _, gen, _, pos, data, _, _ in cur:
            text = _decrypt(key, str(gen), pos, data)
            encoded = text.encode()
            if len(encoded) > remaining:
                if not lines:
                    return marker + encoded[:remaining].decode(errors="ignore")
                break
            lines.append(text)
            remaining -= len(encoded) + 1
        else:
            marker = ""
    return marker + "\n".join(lines) if lines else None
