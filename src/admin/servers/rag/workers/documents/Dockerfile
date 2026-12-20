FROM python:3.11-slim

WORKDIR /app
ENV PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

# Устанавливает системные библиотеки для обработки документов и локальных моделей.
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

# Устанавливает зависимости обработки документов и воркера.
COPY src/admin/document_processing/requirements.txt /deps/requirements.txt
COPY src/admin/document_processing/ocr/requirements.txt /deps/ocr-requirements.txt
COPY src/admin/document_processing/correction/requirements.txt /deps/correction-requirements.txt
COPY src/admin/servers/rag/workers/documents/requirements.txt /deps/worker.txt
RUN pip install --index-url https://download.pytorch.org/whl/cpu torch==2.8.0 \
    && pip install --only-binary=llama-cpp-python --extra-index-url https://abetlen.github.io/llama-cpp-python/whl/cpu llama-cpp-python==0.3.38 \
    && pip install -r /deps/requirements.txt -r /deps/ocr-requirements.txt -r /deps/correction-requirements.txt -r /deps/worker.txt \
    && pip check

# Копирует общие библиотеки и пакет воркера документов.
COPY src/common /app/src/common
COPY src/admin/__init__.py /app/src/admin/__init__.py
COPY src/admin/document_processing /app/src/admin/document_processing
COPY src/admin/servers/__init__.py /app/src/admin/servers/__init__.py
COPY src/admin/servers/shared /app/src/admin/servers/shared
COPY src/admin/servers/rag/__init__.py /app/src/admin/servers/rag/__init__.py
COPY src/admin/servers/rag/workers/__init__.py /app/src/admin/servers/rag/workers/__init__.py
COPY src/admin/servers/rag/workers/shared /app/src/admin/servers/rag/workers/shared
COPY src/admin/servers/rag/workers/documents /app/src/admin/servers/rag/workers/documents

ENV PYTHONPATH=/app HOME=/tmp HF_HUB_OFFLINE=1 TRANSFORMERS_OFFLINE=1 OMP_NUM_THREADS=1 OPENBLAS_NUM_THREADS=1 MKL_NUM_THREADS=1
USER 10001:10001
CMD ["python", "-m", "src.admin.servers.rag.workers.documents.worker"]
