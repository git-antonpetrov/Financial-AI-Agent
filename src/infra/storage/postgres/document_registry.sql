-- Реестр не использует идентификаторы, статусы и журнал отмен старого корпуса.
CREATE SCHEMA IF NOT EXISTS document_registry;
REVOKE ALL ON SCHEMA document_registry FROM PUBLIC, admin_app, vector_app, runtime_app, document_app, rag_api_app;
GRANT USAGE ON SCHEMA document_registry TO admin_app, vector_app, document_app, rag_api_app;

CREATE TABLE IF NOT EXISTS document_registry.documents (
    document_id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS document_registry.revisions (
    revision_id uuid PRIMARY KEY,
    document_id uuid NOT NULL REFERENCES document_registry.documents,
    encrypted_filename bytea NOT NULL,
    actual_format text NOT NULL CHECK (actual_format ~ '^[a-z0-9]+$'),
    created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS document_registry.processing_jobs (
    job_id uuid PRIMARY KEY,
    revision_id uuid NOT NULL REFERENCES document_registry.revisions,
    status text NOT NULL CHECK (status IN ('queued', 'running', 'failed', 'completed')),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (revision_id, job_id)
);
CREATE TABLE IF NOT EXISTS document_registry.processing_results (
    result_id uuid PRIMARY KEY,
    revision_id uuid NOT NULL,
    job_id uuid NOT NULL,
    ordinal bigint GENERATED ALWAYS AS IDENTITY,
    successful boolean NOT NULL,
    encrypted_report bytea NOT NULL,
    UNIQUE (revision_id, result_id),
    FOREIGN KEY (revision_id, job_id) REFERENCES document_registry.processing_jobs (revision_id, job_id)
);
CREATE INDEX IF NOT EXISTS results_by_revision ON document_registry.processing_results
    (revision_id, ordinal DESC) WHERE successful;
CREATE TABLE IF NOT EXISTS document_registry.artifacts (
    revision_id uuid NOT NULL REFERENCES document_registry.revisions,
    result_id uuid,
    kind text NOT NULL CHECK (kind IN ('original','artifact','extracted','ocr','corrected','structure','quality')),
    object_key text NOT NULL CHECK (length(object_key) > 0),
    sha256 text NOT NULL CHECK (sha256 ~ '^[a-f0-9]{64}$'),
    size bigint NOT NULL CHECK (size >= 0),
    CHECK ((kind = 'original') = (result_id IS NULL)),
    FOREIGN KEY (revision_id, result_id) REFERENCES document_registry.processing_results (revision_id, result_id),
    UNIQUE NULLS NOT DISTINCT (revision_id, result_id, kind)
);
CREATE TABLE IF NOT EXISTS document_registry.sections (
    result_id uuid NOT NULL REFERENCES document_registry.processing_results,
    section_id text NOT NULL CHECK (section_id ~ '^[a-f0-9]{64}$'),
    PRIMARY KEY (result_id, section_id)
);
CREATE TABLE IF NOT EXISTS document_registry.chunks (
    result_id uuid NOT NULL,
    chunk_id text NOT NULL CHECK (chunk_id ~ '^[a-f0-9]{64}$'),
    section_id text NOT NULL,
    page_start int CHECK (page_start > 0),
    page_end int CHECK (page_end >= page_start),
    CHECK ((page_start IS NULL) = (page_end IS NULL)),
    reading_order bigint NOT NULL CHECK (reading_order >= 0),
    PRIMARY KEY (result_id, chunk_id),
    UNIQUE (result_id, reading_order),
    FOREIGN KEY (result_id, section_id) REFERENCES document_registry.sections
);
CREATE TABLE IF NOT EXISTS document_registry.relations (
    revision_id uuid NOT NULL REFERENCES document_registry.revisions,
    target_id uuid NOT NULL REFERENCES document_registry.documents,
    kind text NOT NULL,
    PRIMARY KEY (revision_id, target_id, kind)
);
CREATE TABLE IF NOT EXISTS document_registry.categories (
    category_id uuid PRIMARY KEY,
    name text NOT NULL UNIQUE
);
CREATE TABLE IF NOT EXISTS document_registry.document_categories (
    document_id uuid NOT NULL REFERENCES document_registry.documents,
    category_id uuid NOT NULL REFERENCES document_registry.categories,
    PRIMARY KEY (document_id, category_id)
);
CREATE TABLE IF NOT EXISTS document_registry.corrections (
    result_id uuid NOT NULL REFERENCES document_registry.processing_results,
    block_hash text NOT NULL,
    encrypted_history bytea NOT NULL,
    PRIMARY KEY (result_id, block_hash)
);
CREATE TABLE IF NOT EXISTS document_registry.quality_issues (
    result_id uuid NOT NULL REFERENCES document_registry.processing_results,
    block_hash text NOT NULL,
    encrypted_flags bytea NOT NULL,
    PRIMARY KEY (result_id, block_hash)
);
CREATE TABLE IF NOT EXISTS document_registry.index_generations (
    generation_id uuid PRIMARY KEY,
    revision_id uuid NOT NULL,
    result_id uuid NOT NULL,
    ordinal bigint GENERATED ALWAYS AS IDENTITY,
    status text NOT NULL DEFAULT 'building' CHECK (status IN ('building','ready','failed')),
    UNIQUE (revision_id, generation_id),
    FOREIGN KEY (revision_id, result_id) REFERENCES document_registry.processing_results (revision_id, result_id)
);
CREATE TABLE IF NOT EXISTS document_registry.publications (
    generation_id uuid PRIMARY KEY,
    revision_id uuid NOT NULL,
    published_at timestamptz NOT NULL DEFAULT now(),
    FOREIGN KEY (revision_id, generation_id) REFERENCES document_registry.index_generations (revision_id, generation_id)
);

-- Сеанс приёмки создаётся до регистрации оригинала. Очередь использует ту же запись.
CREATE TABLE IF NOT EXISTS document_registry.uploads (
    upload_id uuid PRIMARY KEY,
    receipt_id uuid NOT NULL UNIQUE,
    owner_hash text NOT NULL,
    encrypted_manifest bytea NOT NULL,
    document_id uuid NOT NULL,
    revision_id uuid NOT NULL,
    result_id uuid,
    original_offset bigint NOT NULL DEFAULT 0 CHECK (original_offset >= 0),
    artifact_offset bigint NOT NULL DEFAULT 0 CHECK (artifact_offset >= 0),
    status text NOT NULL DEFAULT 'uploading'
        CHECK (status IN ('uploading','queued','running','needs_review','completed','failed','cancelled')),
    queued_at timestamptz,
    lease_until timestamptz,
    lease_token uuid,
    force_reindex boolean NOT NULL DEFAULT false,
    CHECK ((status = 'uploading') = (queued_at IS NULL)),
    CHECK ((status = 'running') = (lease_until IS NOT NULL)),
    CHECK ((status = 'running') = (lease_token IS NOT NULL)),
    FOREIGN KEY (revision_id, result_id) REFERENCES document_registry.processing_results (revision_id, result_id)
);
CREATE INDEX IF NOT EXISTS pending_uploads ON document_registry.uploads(queued_at, upload_id)
    WHERE status IN ('queued', 'running');
CREATE TABLE IF NOT EXISTS document_registry.upload_chunks (
    upload_id uuid NOT NULL REFERENCES document_registry.uploads,
    kind text NOT NULL CHECK (kind IN ('original','artifact')),
    byte_offset bigint NOT NULL CHECK (byte_offset >= 0),
    sha256 text NOT NULL CHECK (sha256 ~ '^[a-f0-9]{64}$'),
    encrypted_data bytea,
    PRIMARY KEY (upload_id, kind, byte_offset)
);

CREATE TABLE IF NOT EXISTS document_registry.acts (
    act_id uuid PRIMARY KEY,
    jurisdiction text NOT NULL,
    kind text NOT NULL,
    issuer text NOT NULL,
    number text NOT NULL,
    act_date date NOT NULL,
    UNIQUE (jurisdiction,kind,issuer,number,act_date)
);
CREATE TABLE IF NOT EXISTS document_registry.legal_records (
    generation_id uuid PRIMARY KEY REFERENCES document_registry.index_generations,
    act_id uuid REFERENCES document_registry.acts,
    alias text NOT NULL,
    adopted date, published date, edition date, valid_from date, valid_to date, repealed date,
    consolidated boolean NOT NULL,
    checked_at timestamptz NOT NULL DEFAULT now(),
    issues text[] NOT NULL
);
CREATE TABLE IF NOT EXISTS document_registry.legal_effects (
    generation_id uuid NOT NULL REFERENCES document_registry.legal_records,
    block_id text NOT NULL,
    kind text NOT NULL,
    target_id uuid REFERENCES document_registry.acts,
    provision text,
    starts date, ends date,
    ambiguous boolean NOT NULL,
    encrypted_fragment bytea NOT NULL
);
CREATE INDEX IF NOT EXISTS legal_targets ON document_registry.legal_effects(target_id,starts);
CREATE TABLE IF NOT EXISTS document_registry.legal_fragments (
    generation_id uuid NOT NULL REFERENCES document_registry.legal_records,
    position bigint NOT NULL,
    block_id text NOT NULL,
    provision text,
    encrypted_text bytea NOT NULL,
    terms tsvector NOT NULL,
    PRIMARY KEY (generation_id,position)
);
CREATE INDEX IF NOT EXISTS legal_terms ON document_registry.legal_fragments USING gin(terms);
ALTER TABLE document_registry.legal_fragments ADD COLUMN IF NOT EXISTS encrypted_context bytea;
ALTER TABLE document_registry.legal_fragments ADD COLUMN IF NOT EXISTS facets text[] NOT NULL DEFAULT '{}';
CREATE INDEX IF NOT EXISTS legal_facets ON document_registry.legal_fragments USING gin(facets);
CREATE TABLE IF NOT EXISTS document_registry.search_epoch (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    epoch uuid NOT NULL DEFAULT gen_random_uuid()
);
INSERT INTO document_registry.search_epoch DEFAULT VALUES ON CONFLICT DO NOTHING;
CREATE OR REPLACE FUNCTION document_registry.invalidate_search() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
BEGIN
    UPDATE document_registry.search_epoch SET epoch=gen_random_uuid();
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION document_registry.invalidate_search() FROM PUBLIC;
CREATE OR REPLACE TRIGGER publication_epoch AFTER INSERT OR UPDATE OR DELETE ON document_registry.publications
    FOR EACH STATEMENT EXECUTE FUNCTION document_registry.invalidate_search();
CREATE OR REPLACE TRIGGER legal_epoch AFTER INSERT OR UPDATE OR DELETE ON document_registry.legal_records
    FOR EACH STATEMENT EXECUTE FUNCTION document_registry.invalidate_search();

ALTER TABLE document_registry.categories
    ADD COLUMN IF NOT EXISTS section text,
    ADD COLUMN IF NOT EXISTS code text UNIQUE;
INSERT INTO document_registry.categories (category_id, code, section, name)
SELECT gen_random_uuid(), code, section, name FROM (VALUES
    ('laws', 'Законодательство', 'Федеральные законы'),
    ('codes', 'Законодательство', 'Кодексы'),
    ('bylaws', 'Законодательство', 'Подзаконные акты'),
    ('cbr', 'Регулирование', 'Банк России'),
    ('fms', 'Регулирование', 'Росфинмониторинг'),
    ('fts', 'Регулирование', 'ФНС'),
    ('memos', 'Официальные разъяснения', 'Памятки'),
    ('answers', 'Официальные разъяснения', 'Ответы'),
    ('guidance', 'Официальные разъяснения', 'Методические рекомендации'),
    ('banking', 'Процедуры', 'Банковские'),
    ('investment', 'Процедуры', 'Инвестиционные'),
    ('digital_ruble', 'Процедуры', 'Цифровой рубль'),
    ('tax', 'Процедуры', 'Налоговые'),
    ('banks', 'Финансовые организации', 'Банки'),
    ('brokers', 'Финансовые организации', 'Брокеры'),
    ('exchanges', 'Финансовые организации', 'Биржи'),
    ('forms', 'Формы и методические материалы', 'Формы'),
    ('samples', 'Формы и методические материалы', 'Образцы'),
    ('instructions', 'Формы и методические материалы', 'Инструкции'),
    ('methods', 'Формы и методические материалы', 'Методики')
) AS catalog(code,section,name)
ON CONFLICT (name) DO UPDATE SET section=EXCLUDED.section, code=EXCLUDED.code;

CREATE TABLE IF NOT EXISTS document_registry.source_profiles (
    generation_id uuid PRIMARY KEY REFERENCES document_registry.legal_records,
    informational boolean NOT NULL,
    encrypted_profile bytea NOT NULL
);
CREATE TABLE IF NOT EXISTS document_registry.source_categories (
    generation_id uuid NOT NULL REFERENCES document_registry.source_profiles,
    category_id uuid NOT NULL REFERENCES document_registry.categories,
    PRIMARY KEY (generation_id, category_id)
);
CREATE TABLE IF NOT EXISTS document_registry.worker_settings (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    file_limit integer NOT NULL DEFAULT 1 CHECK (file_limit BETWEEN 1 AND 32)
);
INSERT INTO document_registry.worker_settings DEFAULT VALUES ON CONFLICT DO NOTHING;
ALTER TABLE document_registry.uploads
    DROP CONSTRAINT IF EXISTS uploads_document_id_key,
    DROP CONSTRAINT IF EXISTS uploads_revision_id_key,
    ADD COLUMN IF NOT EXISTS progress text,
    ADD COLUMN IF NOT EXISTS slot integer CHECK (slot BETWEEN 1 AND 32),
    ADD COLUMN IF NOT EXISTS index_result uuid,
    ADD COLUMN IF NOT EXISTS pending_result uuid,
    ADD COLUMN IF NOT EXISTS attempts integer NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS retry_at timestamptz,
    ADD COLUMN IF NOT EXISTS uploaded_by text,
    ADD COLUMN IF NOT EXISTS request_snapshots bytea,
    ADD COLUMN IF NOT EXISTS force_reindex boolean NOT NULL DEFAULT false;
ALTER TABLE document_registry.uploads
    DROP CONSTRAINT IF EXISTS uploads_status_check,
    ADD CONSTRAINT uploads_status_check
        CHECK (status IN ('uploading','queued','running','needs_review','completed','failed','cancelled'));
CREATE UNIQUE INDEX IF NOT EXISTS reserved_document_slot ON document_registry.uploads(slot)
    WHERE slot IS NOT NULL AND status='running';

CREATE TABLE IF NOT EXISTS document_registry.document_origins (
    origin_id uuid PRIMARY KEY,
    revision_id uuid NOT NULL REFERENCES document_registry.revisions,
    upload_id uuid NOT NULL REFERENCES document_registry.uploads,
    source_type text NOT NULL CHECK (source_type IN ('manual', 'agent_request')),
    request_id integer,
    agent_name text,
    has_justification boolean NOT NULL DEFAULT false,
    encrypted_payload bytea NOT NULL,
    uploaded_by text NOT NULL,
    uploaded_at timestamptz NOT NULL DEFAULT now(),
    request_version integer,
    request_status_snapshot text,
    request_approved_by text,
    request_approved_at timestamptz,
    CHECK ((source_type = 'agent_request') = (request_id IS NOT NULL)),
    CHECK ((source_type = 'agent_request') = (agent_name IS NOT NULL)),
    CHECK (request_id IS NULL OR request_id > 0),
    CHECK (
        source_type <> 'manual' OR (
            request_version IS NULL
            AND request_status_snapshot IS NULL
            AND request_approved_by IS NULL
            AND request_approved_at IS NULL
        )
    ),
    UNIQUE NULLS NOT DISTINCT (upload_id, source_type, request_id)
);
CREATE INDEX IF NOT EXISTS document_origins_revision_idx
    ON document_registry.document_origins(revision_id, uploaded_at DESC, origin_id);
CREATE INDEX IF NOT EXISTS document_origins_request_idx
    ON document_registry.document_origins(request_id) WHERE request_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS document_origins_filter_idx
    ON document_registry.document_origins(source_type, agent_name, has_justification, uploaded_by, uploaded_at);

REVOKE ALL ON ALL TABLES IN SCHEMA document_registry FROM PUBLIC, admin_app, vector_app, runtime_app, document_app, rag_api_app;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA document_registry FROM PUBLIC, admin_app, vector_app, runtime_app, rag_api_app;
GRANT SELECT ON document_registry.search_epoch, document_registry.revisions, document_registry.artifacts,
    document_registry.index_generations, document_registry.publications, document_registry.acts,
    document_registry.legal_records, document_registry.legal_effects, document_registry.legal_fragments,
    document_registry.categories, document_registry.source_profiles, document_registry.source_categories TO rag_api_app;
GRANT SELECT ON document_registry.revisions, document_registry.artifacts,
    document_registry.index_generations, document_registry.publications TO admin_app, vector_app;
GRANT SELECT (revision_id, result_id, ordinal, successful) ON document_registry.processing_results TO vector_app;
GRANT SELECT ON document_registry.documents, document_registry.processing_results,
    document_registry.sections, document_registry.chunks TO admin_app;
GRANT INSERT ON document_registry.documents, document_registry.revisions, document_registry.artifacts,
    document_registry.processing_jobs, document_registry.processing_results, document_registry.sections,
    document_registry.chunks, document_registry.corrections, document_registry.quality_issues TO admin_app;
GRANT INSERT (generation_id, revision_id, result_id), UPDATE (status)
    ON document_registry.index_generations TO vector_app;
GRANT INSERT (generation_id, revision_id) ON document_registry.publications TO vector_app;
GRANT SELECT, INSERT, UPDATE (
    document_id, revision_id, original_offset, artifact_offset, status, queued_at,
    result_id, lease_until, lease_token, uploaded_by, request_snapshots
) ON document_registry.uploads TO admin_app;
GRANT SELECT, INSERT ON document_registry.document_origins TO admin_app;
GRANT SELECT, INSERT, UPDATE (encrypted_data) ON document_registry.upload_chunks TO admin_app;
GRANT SELECT ON document_registry.worker_settings TO vector_app, document_app;
GRANT SELECT, UPDATE (file_limit) ON document_registry.worker_settings TO admin_app;
GRANT UPDATE (progress,index_result,attempts,retry_at,slot,force_reindex) ON document_registry.uploads TO admin_app;
GRANT UPDATE (progress) ON document_registry.uploads TO document_app;
GRANT SELECT ON document_registry.search_epoch TO admin_app;
GRANT SELECT ON document_registry.acts, document_registry.legal_records, document_registry.legal_effects,
    document_registry.legal_fragments TO admin_app;
GRANT SELECT,INSERT ON document_registry.acts, document_registry.legal_records, document_registry.legal_effects,
    document_registry.legal_fragments TO vector_app;
GRANT SELECT ON document_registry.categories, document_registry.source_profiles,
    document_registry.source_categories TO admin_app, vector_app;
GRANT INSERT ON document_registry.source_profiles, document_registry.source_categories TO vector_app;
GRANT SELECT (upload_id,revision_id,result_id,index_result,status,queued_at,slot,lease_token,lease_until,attempts,retry_at,force_reindex),
    UPDATE (slot,lease_token,lease_until,status,attempts,retry_at,force_reindex)
    ON document_registry.uploads TO vector_app, document_app;
GRANT UPDATE (pending_result) ON document_registry.uploads TO admin_app;
GRANT SELECT (pending_result) ON document_registry.uploads TO vector_app;
GRANT SELECT (pending_result,owner_hash,encrypted_manifest,document_id),
    UPDATE (index_result,pending_result,result_id) ON document_registry.uploads TO document_app;
GRANT SELECT (upload_id,kind,byte_offset,encrypted_data), UPDATE (encrypted_data)
    ON document_registry.upload_chunks TO document_app;
GRANT SELECT ON document_registry.revisions, document_registry.artifacts,
    document_registry.processing_results TO document_app;
GRANT INSERT ON document_registry.artifacts, document_registry.processing_jobs,
    document_registry.processing_results, document_registry.sections,
    document_registry.chunks, document_registry.corrections, document_registry.quality_issues TO document_app;
