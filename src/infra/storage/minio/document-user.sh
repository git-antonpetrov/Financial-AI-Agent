#!/bin/sh
# Создаёт ограниченные учётные записи document-worker и vector-worker без доступа к другим бакетам и удалению.
set -eu
umask 077
case "$DOCUMENT_MINIO_PASSWORD" in ''|change_this_*) exit 1 ;; esac
test "$MINIO_ACCESS_KEY" != document-worker
test "$DOCUMENT_MINIO_PASSWORD" != "$MINIO_SECRET_KEY"
case "$VECTOR_MINIO_PASSWORD" in ''|change_this_*) exit 1 ;; esac
test "$MINIO_ACCESS_KEY" != vector-worker
test "$VECTOR_MINIO_PASSWORD" != "$MINIO_SECRET_KEY"
test "$DOCUMENT_MINIO_PASSWORD" != "$VECTOR_MINIO_PASSWORD"
mkdir -p "$HOME/.mc/certs/CAs"
cp /certs/ca.crt "$HOME/.mc/certs/CAs/platform.crt"
mc alias set storage https://minio:9000 "$MINIO_ACCESS_KEY" "$MINIO_SECRET_KEY" >/dev/null
mc mb --ignore-existing storage/document-registry
mc admin policy create storage document-worker /policy.json
mc admin user add storage document-worker "$DOCUMENT_MINIO_PASSWORD" >/dev/null
mc admin policy attach storage document-worker --user document-worker
mc admin policy create storage vector-worker /vector-policy.json
mc admin user add storage vector-worker "$VECTOR_MINIO_PASSWORD" >/dev/null
mc admin policy attach storage vector-worker --user vector-worker
