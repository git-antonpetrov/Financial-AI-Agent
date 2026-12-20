#!/bin/sh
# До открытия TCP запускает миграцию существующего кластера только на локальном сокете.
set -eu

: "${POSTGRES_USER:?POSTGRES_USER is required}"
: "${POSTGRES_DB:?POSTGRES_DB is required}"
: "${POSTGRES_PASSWORD:?POSTGRES_PASSWORD is required}"
: "${ADMIN_DB_PASSWORD:?ADMIN_DB_PASSWORD is required}"
: "${RAG_API_DB_PASSWORD:?RAG_API_DB_PASSWORD is required}"
: "${VECTOR_DB_PASSWORD:?VECTOR_DB_PASSWORD is required}"
: "${DOCUMENT_DB_PASSWORD:?DOCUMENT_DB_PASSWORD is required}"
: "${RUNTIME_DB_PASSWORD:?RUNTIME_DB_PASSWORD is required}"
[ "$POSTGRES_DB" = admin_db ] || { echo "Ожидается admin_db" >&2; exit 1; }
export POSTGRES_PREVIOUS_DB="${POSTGRES_PREVIOUS_DB:-financial_agent}"
if [ "$POSTGRES_PREVIOUS_DB" = admin_db ]; then
    POSTGRES_PREVIOUS_DB=financial_agent
fi
[ "${#POSTGRES_PREVIOUS_DB}" -le 63 ] || { echo "Слишком длинное имя базы" >&2; exit 1; }
case "$POSTGRES_PREVIOUS_DB" in
    [!a-z_]*|*[!a-z0-9_]*|all|sameuser|samerole|samegroup|replication|postgres|template0|template1|runtime_db|bank_db|invest_db|digital_db)
        echo "Некорректное имя прикладной базы PostgreSQL" >&2
        exit 1 ;;
esac
case "$POSTGRES_USER" in
    admin_app|rag_api_app|vector_app|document_app|runtime_app|bank_app|invest_app|digital_app)
        echo "Требуется отдельная роль владельца кластера PostgreSQL" >&2
        exit 1 ;;
esac
# Проверяет пароли внутри оболочки, не передавая их внешним программам.
validate_database_passwords() {
    while [ "$#" -gt 0 ]; do
        password=$1
        shift
        case "$password" in
            change_this_*) echo "Замени шаблонные пароли PostgreSQL" >&2; exit 1 ;;
        esac
        for other in "$@"; do
            if [ "$password" = "$other" ]; then
                echo "Каждой роли PostgreSQL необходим отдельный пароль" >&2
                exit 1
            fi
        done
    done
}
validate_database_passwords "$POSTGRES_PASSWORD" "$ADMIN_DB_PASSWORD" "$VECTOR_DB_PASSWORD" \
    "$RUNTIME_DB_PASSWORD" "$DOCUMENT_DB_PASSWORD" "$RAG_API_DB_PASSWORD"

PGDATA="${PGDATA:-/var/lib/postgresql/data}"
mkdir -p /var/run/postgresql /tmp/pg_certs
chown postgres:postgres /var/run/postgresql
rm -f /var/run/postgresql/.app_roles_ready
cp /certs/postgres.key /tmp/pg_certs/postgres.key
chmod 600 /tmp/pg_certs/postgres.key
chown postgres:postgres /tmp/pg_certs/postgres.key
cp /etc/postgresql/pg_hba.conf /tmp/pg_certs/pg_hba.conf

if [ -s "$PGDATA/PG_VERSION" ]; then
    # При неудачной миграции основной сервер не открывает порт.
    gosu postgres pg_ctl -D "$PGDATA" -w start \
        -o "-c listen_addresses='' -c ssl=off -c hba_file=/tmp/pg_certs/pg_hba.conf"
    trap 'gosu postgres pg_ctl -D "$PGDATA" -m fast -w stop' EXIT
    sh /docker-entrypoint-initdb.d/02-init_app_roles.sh
    gosu postgres pg_ctl -D "$PGDATA" -m fast -w stop
    trap - EXIT
fi
exec docker-entrypoint.sh "$@"
