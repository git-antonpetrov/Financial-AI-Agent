FROM python:3.11-slim

WORKDIR /app

# Создаёт непривилегированного пользователя appuser и каталоги томов для режима read-only rootfs.
RUN groupadd -g 10001 appuser && \
    useradd -u 10001 -g 10001 -s /sbin/nologin -M -d /app appuser && \
    mkdir -p /app/src /app/var /app/certs /app/data && \
    chown -R 10001:10001 /app

# Устанавливает зависимости отдельным слоем для сохранности кэша при правках кода.
COPY src/agent_runtime/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# Копирует только общую библиотеку и пакет рантайма.
COPY --chown=10001:10001 src/common /app/src/common
COPY --chown=10001:10001 src/agent_runtime /app/src/agent_runtime

ENV PYTHONPATH=/app \
    PYTHONUNBUFFERED=1

USER 10001:10001

# Держит контейнер без веб-сервера и не перехватывает CMD при docker compose run/exec.
CMD ["python", "-c", "import pathlib, signal, threading, src.agent_runtime.__main__; stop = threading.Event(); [signal.signal(sig, lambda *_: stop.set()) for sig in (signal.SIGTERM, signal.SIGINT)]; ready = pathlib.Path('/tmp/agent-runtime.ready'); ready.write_text('ok', encoding='utf-8'); stop.wait(); ready.unlink(missing_ok=True)"]
