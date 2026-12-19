FROM python:3.11-slim
WORKDIR /app
RUN mkdir -p /app/run /app/drivers /app/rag /app/tavily /app/catalog && \
    chmod 700 /app/run /app/drivers /app/rag /app/tavily && chown 10001:10001 /app/run /app/drivers /app/rag /app/tavily
COPY src/connectors/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY src/common/__init__.py /app/src/common/
COPY src/common/wire/__init__.py src/common/wire/connector.py src/common/wire/rag.py /app/src/common/wire/
COPY src/connectors/__init__.py src/connectors/service.py src/connectors/drivers.py src/connectors/probe.py /app/src/connectors/
COPY src/connectors/api/__init__.py src/connectors/api/knowledge.py src/connectors/api/rag_driver.py src/connectors/api/web_driver.py /app/src/connectors/api/
COPY src/connectors/mcp/__init__.py /app/src/connectors/mcp/
COPY src/connectors/browser/__init__.py /app/src/connectors/browser/
ENV PYTHONPATH=/app PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
USER 10001:10001
CMD ["python", "-m", "src.connectors.service"]
