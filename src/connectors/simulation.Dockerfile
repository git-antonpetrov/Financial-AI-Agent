FROM python:3.11-slim
WORKDIR /app
# Совместно с образом рантайма использует кэш установки клиентских зависимостей.
RUN groupadd -g 10001 appuser && \
    useradd -u 10001 -g 10001 -s /sbin/nologin -M -d /app appuser && \
    mkdir -p /app/src /app/var /app/certs /app/data /app/run /app/jobs-key && \
    chmod 700 /app/run /app/jobs-key && \
    chown -R 10001:10001 /app
COPY src/agent_runtime/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
RUN install -d -o 10001 -g 10001 -m 0700 /app/drivers
COPY src/common /app/src/common
COPY src/agent_runtime /app/src/agent_runtime
COPY src/connectors/*.py /app/src/connectors/
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
CMD ["python", "-m", "src.connectors.simulation"]
