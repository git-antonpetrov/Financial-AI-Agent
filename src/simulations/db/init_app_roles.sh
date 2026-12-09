#!/bin/sh
# Создаёт отдельные учётные записи приложений и не оставляет им права суперпользователя.
set -eu

POSTGRES_USER="${POSTGRES_USER:-postgres}"
if [ -z "${PGPASSWORD:-}" ]; then
    if [ -n "${POSTGRES_PASSWORD_FILE:-}" ] && [ ! -d "${POSTGRES_PASSWORD_FILE}" ] && [ -r "${POSTGRES_PASSWORD_FILE}" ]; then
        PGPASSWORD="$(cat "${POSTGRES_PASSWORD_FILE}")"
    elif [ -n "${POSTGRES_PASSWORD:-}" ]; then
        PGPASSWORD="${POSTGRES_PASSWORD}"
    fi
fi
: "${PGPASSWORD:?PGPASSWORD, POSTGRES_PASSWORD, or POSTGRES_PASSWORD_FILE is required}"
export PGPASSWORD

: "${BANK_DB_PASSWORD:?BANK_DB_PASSWORD is required}"
: "${INVEST_DB_PASSWORD:?INVEST_DB_PASSWORD is required}"
: "${DIGITAL_DB_PASSWORD:?DIGITAL_DB_PASSWORD is required}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres <<EOSQL
DO \$\$
BEGIN
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'bank_app') THEN
        CREATE ROLE bank_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '${BANK_DB_PASSWORD}';
    ELSE
        ALTER ROLE bank_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '${BANK_DB_PASSWORD}';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'invest_app') THEN
        CREATE ROLE invest_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '${INVEST_DB_PASSWORD}';
    ELSE
        ALTER ROLE invest_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '${INVEST_DB_PASSWORD}';
    END IF;
    IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'digital_app') THEN
        CREATE ROLE digital_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '${DIGITAL_DB_PASSWORD}';
    ELSE
        ALTER ROLE digital_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '${DIGITAL_DB_PASSWORD}';
    END IF;
END
\$\$;
GRANT CONNECT ON DATABASE bank_db TO bank_app;
GRANT CONNECT ON DATABASE invest_db TO invest_app;
GRANT CONNECT ON DATABASE digital_db TO digital_app;
REVOKE CONNECT ON DATABASE bank_db FROM PUBLIC;
REVOKE CONNECT ON DATABASE invest_db FROM PUBLIC;
REVOKE CONNECT ON DATABASE digital_db FROM PUBLIC;
EOSQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname bank_db <<EOSQL
GRANT USAGE, CREATE ON SCHEMA public TO bank_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO bank_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO bank_app;
DO \$\$
DECLARE
    obj record;
BEGIN
    FOR obj IN
        SELECT c.relname, c.relkind
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'S')
        ORDER BY CASE WHEN c.relkind = 'S' THEN 1 ELSE 0 END, c.relname
    LOOP
        IF obj.relkind = 'S' THEN
            EXECUTE format('ALTER SEQUENCE public.%I OWNER TO bank_app', obj.relname);
        ELSE
            EXECUTE format('ALTER TABLE public.%I OWNER TO bank_app', obj.relname);
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM information_schema.tables
        WHERE table_schema = 'public' AND table_name = 'transactions'
    ) THEN
        ALTER TABLE transactions ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR;
        CREATE INDEX IF NOT EXISTS ix_transactions_idempotency_key
            ON transactions (idempotency_key);
    END IF;

    IF EXISTS (
        SELECT 1 FROM information_schema.tables
        WHERE table_schema = 'public' AND table_name = 'auto_payments'
    ) THEN
        ALTER TABLE auto_payments ADD COLUMN IF NOT EXISTS first_payment_date DATE;
        ALTER TABLE auto_payments ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR;
        CREATE UNIQUE INDEX IF NOT EXISTS ix_auto_payments_idempotency_key
            ON auto_payments (idempotency_key);
    END IF;

    IF EXISTS (
        SELECT 1 FROM information_schema.tables
        WHERE table_schema = 'public' AND table_name = 'idempotency_records'
    ) THEN
        ALTER TABLE idempotency_records ADD COLUMN IF NOT EXISTS operation_type VARCHAR DEFAULT 'bank_transfer';
        ALTER TABLE idempotency_records ALTER COLUMN transaction_id DROP NOT NULL;
        ALTER TABLE idempotency_records ADD COLUMN IF NOT EXISTS response_payload TEXT;
    END IF;
END
\$\$;
EOSQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname invest_db <<EOSQL
GRANT USAGE, CREATE ON SCHEMA public TO invest_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO invest_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO invest_app;
DO \$\$
DECLARE
    obj record;
BEGIN
    FOR obj IN
        SELECT c.relname, c.relkind
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'S')
        ORDER BY CASE WHEN c.relkind = 'S' THEN 1 ELSE 0 END, c.relname
    LOOP
        IF obj.relkind = 'S' THEN
            EXECUTE format('ALTER SEQUENCE public.%I OWNER TO invest_app', obj.relname);
        ELSE
            EXECUTE format('ALTER TABLE public.%I OWNER TO invest_app', obj.relname);
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM information_schema.tables
        WHERE table_schema = 'public' AND table_name = 'savings_accounts'
    ) THEN
        ALTER TABLE savings_accounts ADD COLUMN IF NOT EXISTS next_payment_date TIMESTAMP;
        ALTER TABLE savings_accounts ADD COLUMN IF NOT EXISTS next_payment_amount TEXT;
        ALTER TABLE savings_accounts ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR;
        ALTER TABLE savings_accounts ADD COLUMN IF NOT EXISTS response_payload TEXT;
        ALTER TABLE savings_accounts ADD COLUMN IF NOT EXISTS close_idempotency_key VARCHAR;
        ALTER TABLE savings_accounts ADD COLUMN IF NOT EXISTS close_response_payload TEXT;
        ALTER TABLE savings_accounts ADD COLUMN IF NOT EXISTS payout_key VARCHAR;
        ALTER TABLE savings_accounts ADD COLUMN IF NOT EXISTS payout_amount TEXT;
        ALTER TABLE savings_accounts ADD COLUMN IF NOT EXISTS payout_account_id VARCHAR;
        ALTER TABLE savings_accounts ADD COLUMN IF NOT EXISTS payout_nonce VARCHAR;
        CREATE INDEX IF NOT EXISTS ix_savings_accounts_next_payment_date
            ON savings_accounts (next_payment_date);
        CREATE UNIQUE INDEX IF NOT EXISTS ix_savings_accounts_idempotency_key
            ON savings_accounts (idempotency_key);
        CREATE UNIQUE INDEX IF NOT EXISTS ix_savings_accounts_close_idempotency_key
            ON savings_accounts (close_idempotency_key);
        CREATE INDEX IF NOT EXISTS ix_savings_accounts_payout_key
            ON savings_accounts (payout_key);
    END IF;

    IF EXISTS (
        SELECT 1 FROM information_schema.tables
        WHERE table_schema = 'public' AND table_name = 'deposits'
    ) THEN
        ALTER TABLE deposits ADD COLUMN IF NOT EXISTS next_payment_date TIMESTAMP;
        ALTER TABLE deposits ADD COLUMN IF NOT EXISTS next_payment_amount TEXT;
        ALTER TABLE deposits ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR;
        ALTER TABLE deposits ADD COLUMN IF NOT EXISTS response_payload TEXT;
        ALTER TABLE deposits ADD COLUMN IF NOT EXISTS close_idempotency_key VARCHAR;
        ALTER TABLE deposits ADD COLUMN IF NOT EXISTS close_response_payload TEXT;
        ALTER TABLE deposits ADD COLUMN IF NOT EXISTS payout_key VARCHAR;
        ALTER TABLE deposits ADD COLUMN IF NOT EXISTS payout_amount TEXT;
        ALTER TABLE deposits ADD COLUMN IF NOT EXISTS payout_account_id VARCHAR;
        ALTER TABLE deposits ADD COLUMN IF NOT EXISTS payout_nonce VARCHAR;
        CREATE INDEX IF NOT EXISTS ix_deposits_next_payment_date
            ON deposits (next_payment_date);
        CREATE UNIQUE INDEX IF NOT EXISTS ix_deposits_idempotency_key
            ON deposits (idempotency_key);
        CREATE UNIQUE INDEX IF NOT EXISTS ix_deposits_close_idempotency_key
            ON deposits (close_idempotency_key);
        CREATE INDEX IF NOT EXISTS ix_deposits_payout_key
            ON deposits (payout_key);
    END IF;

    IF EXISTS (
        SELECT 1 FROM information_schema.tables
        WHERE table_schema = 'public' AND table_name = 'broker_accounts'
    ) THEN
        ALTER TABLE broker_accounts ADD COLUMN IF NOT EXISTS next_commission_date TIMESTAMP;
        ALTER TABLE broker_accounts ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR;
        ALTER TABLE broker_accounts ADD COLUMN IF NOT EXISTS response_payload TEXT;
        CREATE INDEX IF NOT EXISTS ix_broker_accounts_next_commission_date
            ON broker_accounts (next_commission_date);
        CREATE UNIQUE INDEX IF NOT EXISTS ix_broker_accounts_idempotency_key
            ON broker_accounts (idempotency_key);
    END IF;
END
\$\$;
EOSQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname digital_db <<EOSQL
GRANT USAGE, CREATE ON SCHEMA public TO digital_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO digital_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT USAGE, SELECT, UPDATE ON SEQUENCES TO digital_app;
DO \$\$
DECLARE
    obj record;
BEGIN
    FOR obj IN
        SELECT c.relname, c.relkind
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p', 'S')
        ORDER BY CASE WHEN c.relkind = 'S' THEN 1 ELSE 0 END, c.relname
    LOOP
        IF obj.relkind = 'S' THEN
            EXECUTE format('ALTER SEQUENCE public.%I OWNER TO digital_app', obj.relname);
        ELSE
            EXECUTE format('ALTER TABLE public.%I OWNER TO digital_app', obj.relname);
        END IF;
    END LOOP;

    IF EXISTS (
        SELECT 1 FROM information_schema.tables
        WHERE table_schema = 'public' AND table_name = 'ruble_transactions'
    ) THEN
        ALTER TABLE ruble_transactions ADD COLUMN IF NOT EXISTS smart_contract_id VARCHAR;
        ALTER TABLE ruble_transactions ADD COLUMN IF NOT EXISTS signature VARCHAR;
        ALTER TABLE ruble_transactions ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR;
        ALTER TABLE ruble_transactions ADD COLUMN IF NOT EXISTS response_payload TEXT;
        CREATE INDEX IF NOT EXISTS ix_ruble_transactions_smart_contract_id
            ON ruble_transactions (smart_contract_id);
        CREATE UNIQUE INDEX IF NOT EXISTS ix_ruble_transactions_idempotency_key
            ON ruble_transactions (idempotency_key);
    END IF;

    IF EXISTS (
        SELECT 1 FROM information_schema.tables
        WHERE table_schema = 'public' AND table_name = 'smart_contracts'
    ) THEN
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS contract_code VARCHAR;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS contract_spec TEXT;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS contract_hash VARCHAR;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS template_id VARCHAR;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS template_version VARCHAR;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS timezone VARCHAR;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS scheduled_at TIMESTAMPTZ;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS expires_at TIMESTAMPTZ;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS cancelled_at TIMESTAMP;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS settled_paid_amount TEXT;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS settled_refund_amount TEXT;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS allow_cancel BOOLEAN NOT NULL DEFAULT true;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS error_message VARCHAR;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS idempotency_key VARCHAR;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS response_payload TEXT;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS cancel_idempotency_key VARCHAR;
        ALTER TABLE smart_contracts ADD COLUMN IF NOT EXISTS cancel_response_payload TEXT;
        CREATE INDEX IF NOT EXISTS ix_smart_contracts_contract_hash
            ON smart_contracts (contract_hash);
        CREATE INDEX IF NOT EXISTS ix_smart_contracts_template_id
            ON smart_contracts (template_id);
        CREATE INDEX IF NOT EXISTS ix_smart_contracts_scheduled_at
            ON smart_contracts (scheduled_at);
        CREATE INDEX IF NOT EXISTS ix_smart_contracts_expires_at
            ON smart_contracts (expires_at);
        CREATE UNIQUE INDEX IF NOT EXISTS ix_smart_contracts_idempotency_key
            ON smart_contracts (idempotency_key);
        CREATE UNIQUE INDEX IF NOT EXISTS ix_smart_contracts_cancel_idempotency_key
            ON smart_contracts (cancel_idempotency_key);
    END IF;
END
\$\$;
EOSQL

unset PGPASSWORD

mkdir -p /var/run/postgresql
: > /var/run/postgresql/.app_roles_ready
chmod 644 /var/run/postgresql/.app_roles_ready 2>/dev/null || true
