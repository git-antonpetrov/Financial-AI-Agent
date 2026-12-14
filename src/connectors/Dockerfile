FROM python:3.11-slim
WORKDIR /app
RUN mkdir -p /app/run /app/drivers /app/catalog && \
    chmod 700 /app/run /app/drivers && chown 10001:10001 /app/run /app/drivers
COPY src/connectors/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY src/common/__init__.py src/common/connector_wire.py /app/src/common/
COPY src/connectors/__init__.py src/connectors/service.py src/connectors/drivers.py src/connectors/probe.py /app/src/connectors/
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
CMD ["python", "-m", "src.connectors.service"]
