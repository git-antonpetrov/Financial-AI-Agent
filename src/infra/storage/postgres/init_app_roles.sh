#!/bin/sh
# Согласует базы и права до открытия TCP. DDL каждой базы выполняется в своей транзакции.
set -eu
export PGPASSWORD="${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is required}"
: "${ADMIN_DB_PASSWORD:?ADMIN_DB_PASSWORD is required}"
: "${VECTOR_DB_PASSWORD:?VECTOR_DB_PASSWORD is required}"
: "${DOCUMENT_DB_PASSWORD:?DOCUMENT_DB_PASSWORD is required}"
: "${RAG_API_DB_PASSWORD:?RAG_API_DB_PASSWORD is required}"
: "${RUNTIME_DB_PASSWORD:?RUNTIME_DB_PASSWORD is required}"
psql -X -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<'SQL'
\getenv previous_db POSTGRES_PREVIOUS_DB
-- На новом томе entrypoint создаёт admin_db. На старом меняем имя с сохранением OID.
SELECT count(*) = 1 AND bool_and(datdba = current_user::regrole) AS valid_source
FROM pg_database WHERE datname IN ('admin_db', :'previous_db') \gset
\if :valid_source
SELECT format('ALTER DATABASE %I RENAME TO admin_db', datname)
FROM pg_database WHERE datname = :'previous_db' \gexec
\else
DO $$ BEGIN RAISE EXCEPTION 'Проверь исходную и целевую административные базы и владельца'; END $$;
\endif
SELECT 'CREATE DATABASE runtime_db' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname='runtime_db') \gexec

\connect admin_db
BEGIN;
SET LOCAL search_path = pg_catalog;
SET LOCAL password_encryption = 'scram-sha-256';
SET LOCAL log_statement = 'none';
SET LOCAL log_min_error_statement = 'panic';
\getenv runtime_password RUNTIME_DB_PASSWORD
SELECT 'CREATE ROLE runtime_app' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='runtime_app') \gexec
ALTER ROLE runtime_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
    PASSWORD :'runtime_password';
\getenv admin_password ADMIN_DB_PASSWORD
\getenv vector_password VECTOR_DB_PASSWORD
\getenv document_password DOCUMENT_DB_PASSWORD
\getenv rag_api_password RAG_API_DB_PASSWORD
SELECT 'CREATE ROLE document_app' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='document_app') \gexec
ALTER ROLE document_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
    PASSWORD :'document_password';
SELECT 'CREATE ROLE rag_api_app' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='rag_api_app') \gexec
ALTER ROLE rag_api_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
    PASSWORD :'rag_api_password';
SELECT 'CREATE ROLE admin_app' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='admin_app') \gexec
SELECT 'CREATE ROLE vector_app' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname='vector_app') \gexec
ALTER ROLE admin_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
    PASSWORD :'admin_password';
ALTER ROLE vector_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
    PASSWORD :'vector_password';
-- Старые учебные БД и данные сохраняются для отдельной архивной процедуры.
SELECT format('ALTER ROLE %I NOLOGIN', rolname)
FROM pg_roles WHERE rolname IN ('bank_app','invest_app','digital_app') \gexec
DO $$
BEGIN
    IF EXISTS (SELECT FROM pg_auth_members WHERE member IN ('admin_app'::regrole, 'vector_app'::regrole, 'document_app'::regrole, 'rag_api_app'::regrole, 'runtime_app'::regrole)) THEN
        RAISE EXCEPTION 'Прикладные роли должны быть независимы';
    END IF;
    IF EXISTS (SELECT FROM pg_database WHERE datname = current_database()
               AND datdba IN ('admin_app'::regrole, 'vector_app'::regrole, 'document_app'::regrole, 'rag_api_app'::regrole, 'runtime_app'::regrole)) THEN
        RAISE EXCEPTION 'Прикладная роль не может владеть базой';
    END IF;
END
$$;
REVOKE ALL ON DATABASE :"DBNAME" FROM PUBLIC, admin_app, vector_app, runtime_app, rag_api_app;
GRANT CONNECT ON DATABASE :"DBNAME" TO admin_app, vector_app, rag_api_app;
REVOKE ALL ON DATABASE :"DBNAME" FROM document_app;
GRANT CONNECT ON DATABASE :"DBNAME" TO document_app;
REVOKE ALL ON SCHEMA public FROM document_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC, admin_app, vector_app, runtime_app, rag_api_app;
GRANT USAGE, CREATE ON SCHEMA public TO admin_app;
GRANT USAGE ON SCHEMA public TO vector_app, rag_api_app;
-- ALTER TABLE переносит и привязанные к столбцам последовательности SERIAL.
SELECT format('ALTER TABLE public.%I OWNER TO admin_app', relname)
FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind IN ('r','p')
    AND relname IN ('documents','agent_requests','audit_logs','system_settings')
    AND relowner <> 'admin_app'::regrole \gexec
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, vector_app, rag_api_app;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, vector_app, rag_api_app;
-- При первом старте admin-server применяет эти же права сразу после создания таблицы.
SELECT 'GRANT SELECT (file_hash, agent_name, status, short_name), UPDATE (status, message)
        ON public.documents TO vector_app' WHERE to_regclass('public.documents') IS NOT NULL \gexec
SELECT 'GRANT SELECT (id, agent_name) ON public.documents TO rag_api_app'
WHERE to_regclass('public.documents') IS NOT NULL \gexec
SELECT 'GRANT SELECT, INSERT ON public.agent_requests TO rag_api_app'
WHERE to_regclass('public.agent_requests') IS NOT NULL \gexec
SELECT 'GRANT INSERT ON public.audit_logs TO rag_api_app'
WHERE to_regclass('public.audit_logs') IS NOT NULL \gexec
SELECT format('GRANT USAGE, SELECT ON SEQUENCE %s TO rag_api_app', seq)
FROM (
    SELECT pg_get_serial_sequence('public.agent_requests', 'id') AS seq
    WHERE to_regclass('public.agent_requests') IS NOT NULL
    UNION ALL
    SELECT pg_get_serial_sequence('public.audit_logs', 'id') AS seq
    WHERE to_regclass('public.audit_logs') IS NOT NULL
) AS seqs WHERE seq IS NOT NULL \gexec
\i /docker-entrypoint-initdb.d/document_registry.sql.inc
COMMIT;

\connect runtime_db
BEGIN;
SET LOCAL search_path = pg_catalog;
DO $$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_database WHERE datname=current_database() AND datdba=current_user::regrole)
       OR EXISTS (SELECT FROM pg_namespace WHERE nspname NOT LIKE 'pg_%'
                  AND nspname NOT IN ('information_schema', 'public')
                  AND (nspowner <> current_user::regrole OR to_regclass('security.schema_migrations') IS NULL))
       OR EXISTS (SELECT FROM pg_class WHERE relnamespace='public'::regnamespace) THEN
        RAISE EXCEPTION 'База runtime_db уже используется либо принадлежит другой роли';
    END IF;
END
$$;
REVOKE ALL ON DATABASE runtime_db FROM PUBLIC, admin_app, vector_app, document_app, rag_api_app, runtime_app;
GRANT CONNECT ON DATABASE runtime_db TO runtime_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC, admin_app, vector_app, rag_api_app, runtime_app;
CREATE SCHEMA IF NOT EXISTS conversations;
CREATE SCHEMA IF NOT EXISTS checkpoints;
CREATE SCHEMA IF NOT EXISTS jobs;
CREATE SCHEMA IF NOT EXISTS privacy;
CREATE SCHEMA IF NOT EXISTS operations;
CREATE SCHEMA IF NOT EXISTS confirmations;
CREATE SCHEMA IF NOT EXISTS connectors;
CREATE SCHEMA IF NOT EXISTS analytics;
CREATE SCHEMA IF NOT EXISTS security;
ALTER ROLE runtime_app IN DATABASE runtime_db SET search_path TO
    conversations, checkpoints, jobs, privacy, operations, confirmations, connectors, analytics, security;
CREATE TABLE IF NOT EXISTS security.schema_migrations (version int PRIMARY KEY);
DO $$
BEGIN
    IF EXISTS (SELECT FROM security.schema_migrations WHERE version NOT IN (1, 2))
       OR (SELECT count(*) <> coalesce(max(version), 0) FROM security.schema_migrations) THEN
        RAISE EXCEPTION 'Несовместимая версия схемы runtime_db';
    END IF;
END
$$;
SELECT NOT EXISTS (SELECT FROM security.schema_migrations WHERE version = 1) AS apply_initial \gset
\if :apply_initial
\i /runtime-migrations/001_initial.sql
INSERT INTO security.schema_migrations(version) VALUES (1);
\endif
SELECT NOT EXISTS (SELECT FROM security.schema_migrations WHERE version = 2) AS apply_domains \gset
\if :apply_domains
\i /runtime-migrations/002_domains.sql
INSERT INTO security.schema_migrations(version) VALUES (2);
\endif

REVOKE ALL ON SCHEMA
    conversations, checkpoints, jobs, privacy, operations, confirmations, connectors, analytics, security
    FROM PUBLIC, admin_app, vector_app, rag_api_app, runtime_app;
GRANT USAGE ON SCHEMA
    conversations, checkpoints, jobs, privacy, operations, confirmations, connectors, analytics, security
    TO runtime_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA
    conversations, checkpoints, jobs, privacy, operations, confirmations, connectors, analytics, security
    TO runtime_app;
REVOKE INSERT, UPDATE, DELETE ON security.schema_migrations FROM runtime_app;
REVOKE UPDATE, DELETE ON security.sqlite_imports FROM runtime_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA
    conversations, checkpoints, jobs, privacy, operations, confirmations, connectors, analytics, security
    TO runtime_app;
-- Импорт восстанавливает исходные идентификаторы и синхронизирует счётчики.
SELECT format('GRANT UPDATE ON SEQUENCE %s TO runtime_app', pg_get_serial_sequence(tbl, col))
FROM (VALUES ('operations.bank_operations', 'seq'), ('analytics.analytics_snapshots', 'id')) AS ids(tbl, col) \gexec
COMMIT;
SQL
unset PGPASSWORD
: > /var/run/postgresql/.app_roles_ready
