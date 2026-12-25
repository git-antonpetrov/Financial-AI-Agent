"""Хранит чистые SQL-предикаты применимости правовых редакций и фрагментов без зависимостей от движка RAG."""

# Сначала определяется последняя вступившая в силу редакция, включая ещё не опубликованные.
# Только затем проверяются окончание действия и пригодность к выдаче.
PUBLISHED_SQL = """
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

APPLICABLE_SQL = (
    PUBLISHED_SQL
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

__all__ = ["APPLICABLE_SQL", "PUBLISHED_SQL"]
