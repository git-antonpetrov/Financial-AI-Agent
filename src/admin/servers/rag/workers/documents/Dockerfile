FROM python:3.11-slim

WORKDIR /app
ENV PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1

# Устанавливает системные библиотеки для обработки документов и локальных моделей.
RUN apt-get update && apt-get install -y --no-install-recommends libgomp1 libglib2.0-0 curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Ставит закреплённый llama-mtmd-cli для DeepSeek-OCR-2 и зрительных моделей Qwen.
# Копирует обычные файлы и SONAME-ссылки библиотек, без которых динамический загрузчик не находит *.so.1.
ARG LLAMA_ARCHIVE=llama-b13669-bin-ubuntu-x64.tar.gz
ARG LLAMA_SHA256=87287bb056f515fed0b15a4613ba8339b918941804a544fdce7323ea39c11192
RUN curl -fsSL -o /tmp/llama.tar.gz "https://github.com/ggml-org/llama.cpp/releases/download/b13669/${LLAMA_ARCHIVE}" \
    && echo "${LLAMA_SHA256}  /tmp/llama.tar.gz" | sha256sum -c - \
    && mkdir -p /opt/llama /tmp/llama \
    && tar -xzf /tmp/llama.tar.gz -C /tmp/llama \
    && find /tmp/llama \( -type f -o -type l \) \( -name 'llama-mtmd-cli' -o -name '*.so*' -o -name 'lib*' \) -exec cp -a {} /opt/llama/ \; \
    && test -f /opt/llama/llama-mtmd-cli \
    && chmod 755 /opt/llama /opt/llama/llama-mtmd-cli \
    && chmod -R a+rX /opt/llama \
    && LD_LIBRARY_PATH=/opt/llama ldd /opt/llama/llama-mtmd-cli > /tmp/llama-mtmd-cli.ldd \
    && ! grep -F 'not found' /tmp/llama-mtmd-cli.ldd \
    && rm -f /tmp/llama-mtmd-cli.ldd \
    && rm -rf /tmp/llama /tmp/llama.tar.gz

# Устанавливает зависимости обработки документов и воркера.
COPY src/admin/document_processing/requirements.txt /deps/requirements.txt
COPY src/admin/document_processing/ocr/requirements.txt /deps/ocr-requirements.txt
COPY src/admin/document_processing/correction/requirements.txt /deps/correction-requirements.txt
COPY src/admin/servers/rag/workers/documents/requirements.txt /deps/worker.txt
RUN pip install -r /deps/requirements.txt -r /deps/ocr-requirements.txt -r /deps/correction-requirements.txt -r /deps/worker.txt \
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
ENV FAA_LLAMA_MTMD=/opt/llama/llama-mtmd-cli LD_LIBRARY_PATH=/opt/llama
USER 10001:10001
CMD ["python", "-m", "src.admin.servers.rag.workers.documents.worker"]
