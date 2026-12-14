#!/bin/sh
# Согласует отдельные роли API и индексатора в одной транзакции при каждом старте.
set -eu
export PGPASSWORD="${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is required}"
: "${ADMIN_DB_PASSWORD:?ADMIN_DB_PASSWORD is required}"
: "${VECTOR_DB_PASSWORD:?VECTOR_DB_PASSWORD is required}"
psql -X -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
BEGIN;
SET LOCAL search_path = pg_catalog;
SET LOCAL password_encryption = 'scram-sha-256';
SET LOCAL log_statement = 'none';
SET LOCAL log_min_error_statement = 'panic';
\getenv admin_password ADMIN_DB_PASSWORD
\getenv vector_password VECTOR_DB_PASSWORD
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
    IF EXISTS (SELECT FROM pg_auth_members WHERE member IN ('admin_app'::regrole, 'vector_app'::regrole)) THEN
        RAISE EXCEPTION 'Прикладные роли должны быть независимы';
    END IF;
    IF EXISTS (SELECT FROM pg_database WHERE datname = current_database()
               AND datdba IN ('admin_app'::regrole, 'vector_app'::regrole)) THEN
        RAISE EXCEPTION 'Прикладная роль не может владеть базой';
    END IF;
END
$$;
REVOKE ALL ON DATABASE :"DBNAME" FROM PUBLIC, admin_app, vector_app;
GRANT CONNECT ON DATABASE :"DBNAME" TO admin_app, vector_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC, admin_app, vector_app;
GRANT USAGE, CREATE ON SCHEMA public TO admin_app;
GRANT USAGE ON SCHEMA public TO vector_app;
-- ALTER TABLE переносит и привязанные к столбцам последовательности SERIAL.
SELECT format('ALTER TABLE public.%I OWNER TO admin_app', relname)
FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind IN ('r','p')
    AND relname IN ('documents','agent_requests','agents','agent_keys','audit_logs','system_settings')
    AND relowner <> 'admin_app'::regrole \gexec
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, vector_app;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, vector_app;
-- При первом старте admin-server применяет эти же права сразу после создания таблицы.
SELECT 'GRANT SELECT (file_hash, agent_name, status, short_name), UPDATE (status, message)
        ON public.documents TO vector_app' WHERE to_regclass('public.documents') IS NOT NULL \gexec
COMMIT;
SQL
unset PGPASSWORD
: > /var/run/postgresql/.app_roles_ready
