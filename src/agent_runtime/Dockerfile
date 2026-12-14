FROM python:3.11-slim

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

# Подготавливает приватные каталоги томов UDS даже при запуске ядра до коннекторов.
RUN install -d -o 10001 -g 10001 -m 0700 /app/connectors/api /app/connectors/browser /app/connectors/mcp

# Копирует только общую библиотеку и пакет рантайма.
COPY --chown=10001:10001 src/common /app/src/common
COPY --chown=10001:10001 src/agent_runtime /app/src/agent_runtime

ENV PYTHONPATH=/app \
    PYTHONUNBUFFERED=1

USER 10001:10001

CMD ["python", "-m", "src.agent_runtime.service"]
