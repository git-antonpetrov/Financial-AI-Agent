FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34 AS base

FROM base AS gramine

# Официальный пакет Debian 12. Из него нужны только компоненты для direct на x86-64.
ADD --checksum=sha256:599b7fea70117ffa3a1c1a4fda759c6f538daa5bc30c06714ed843626714f4d1 https://packages.gramineproject.io/pool/main/g/gramine/gramine_1.9_amd64.deb /tmp/gramine.deb
RUN test "$(dpkg --print-architecture)" = amd64 && dpkg-deb -x /tmp/gramine.deb /opt/gramine

FROM base

WORKDIR /app

# Создаёт непривилегированного пользователя appuser и каталоги томов для режима read-only rootfs.
RUN groupadd -g 10001 appuser && \
    useradd -u 10001 -g 10001 -s /sbin/nologin -M -d /app appuser && \
    mkdir -p /app/src /app/var /app/certs /app/data /app/run /app/jobs-key && \
    chmod 700 /app/run /app/jobs-key && \
    chown -R 10001:10001 /app

# Устанавливает зависимости отдельным слоем для сохранности кэша при правках кода.
COPY src/agent_runtime/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY --from=gramine /opt/gramine/usr/bin/gramine-direct /usr/bin/
COPY --from=gramine /opt/gramine/usr/lib/x86_64-linux-gnu/gramine/direct/ /usr/lib/x86_64-linux-gnu/gramine/direct/
COPY --from=gramine /opt/gramine/usr/lib/x86_64-linux-gnu/gramine/runtime/glibc/ /usr/lib/x86_64-linux-gnu/gramine/runtime/glibc/
COPY --from=gramine /opt/gramine/usr/lib/x86_64-linux-gnu/gramine/libsysdb.so /usr/lib/x86_64-linux-gnu/gramine/
RUN install -d /legacy-state /app/empty && gramine-direct --version

# Подготавливает приватные каталоги томов UDS даже при запуске ядра до коннекторов.
RUN install -d -o 10001 -g 10001 -m 0700 /app/connectors/api /app/connectors/browser /app/connectors/mcp

# Копирует только общую библиотеку и пакет рантайма.
COPY --chown=10001:10001 src/common /app/src/common
COPY --chown=10001:10001 src/agent_runtime /app/src/agent_runtime
RUN python -I -B /app/src/agent_runtime/enclave/build_manifest.py

ENV PYTHONPATH=/app \
    PYTHONUNBUFFERED=1

USER 10001:10001

CMD ["python", "-I", "-B", "/app/src/agent_runtime/enclave/bridge.py"]
