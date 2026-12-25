FROM python:3.12-alpine

WORKDIR /app

RUN apk add --no-cache gcc musl-dev libffi-dev && \
    addgroup -S appgroup && \
    adduser -S appuser -G appgroup && \
    mkdir -p /data/ca /shared_certs \
        /export/ca_public /export/admin_certs /export/edge_certs \
        /export/caddy_internal_certs /export/agent_runtime_certs /export/rag_driver_certs \
        /export/rag_api_certs /export/admin_client_certs \
        /export/postgres_certs /export/redis_certs /export/minio_certs /app && \
    chown -R appuser:appgroup /data/ca /shared_certs /export /app && \
    mkdir -p /var/lib/admin-device-renewal /run/admin-device-renewal /run/admin-device-renewal-ca && \
    chown 10001:10001 /var/lib/admin-device-renewal /run/admin-device-renewal /run/admin-device-renewal-ca && \
    chmod 700 /var/lib/admin-device-renewal && \
    chmod 750 /run/admin-device-renewal

COPY src/pki/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY --chown=appuser:appgroup src/pki /app
COPY --chown=appuser:appgroup src/common/__init__.py /app/common/__init__.py
COPY --chown=appuser:appgroup src/common/security/__init__.py src/common/security/zeroize.py src/common/security/domain_validation.py src/common/security/production_secrets.py /app/common/security/

ENV ROOT_CA_DATA_DIR=/data/ca \
    SHARED_CERTS_DIR=/shared_certs \
    PYTHONUNBUFFERED=1

# Процесс остаётся root: одноразовый выпуск должен отдать ключи uid сервисов.
# Контейнер завершается и больше не слушает сеть.
ENTRYPOINT ["python", "bootstrap_pki.py"]
