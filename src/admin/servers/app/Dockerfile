FROM python:3.11-slim

WORKDIR /app

# Устанавливает системные зависимости для сборки Python-пакетов.
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

# Создаёт непривилегированного пользователя appuser.
RUN groupadd -g 10001 appuser && \
    useradd -u 10001 -g 10001 -s /sbin/nologin -M -d /app appuser

# Устанавливает Python-зависимости отдельным слоем.
COPY src/admin/servers/app/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Копирует общие библиотеки и канонический пакет административного сервера.
COPY --chown=appuser:appuser src/common /app/src/common
COPY --chown=appuser:appuser src/admin/__init__.py /app/src/admin/__init__.py
COPY --chown=appuser:appuser src/admin/document_processing /app/src/admin/document_processing
COPY --chown=appuser:appuser src/admin/servers/__init__.py /app/src/admin/servers/__init__.py
COPY --chown=appuser:appuser src/admin/servers/shared /app/src/admin/servers/shared
COPY --chown=appuser:appuser src/admin/servers/app /app/src/admin/servers/app
COPY --chown=appuser:appuser src/admin/servers/rag/__init__.py /app/src/admin/servers/rag/__init__.py
COPY --chown=appuser:appuser src/admin/servers/rag/engine /app/src/admin/servers/rag/engine
COPY --chown=appuser:appuser src/admin/servers/rag/workers/__init__.py /app/src/admin/servers/rag/workers/__init__.py
COPY --chown=appuser:appuser src/admin/servers/rag/workers/shared /app/src/admin/servers/rag/workers/shared
COPY docs/security/docker-links.json /app/share/docker-links.json

ENV PYTHONPATH=/app

USER appuser

CMD ["uvicorn", "src.admin.servers.app.app:app", "--host", "0.0.0.0", "--port", "8000", "--proxy-headers"]
