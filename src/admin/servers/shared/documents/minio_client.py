"""Создаёт единый TLS-клиент MinIO с проверкой доверенного центра сертификации."""

import os

from minio import Minio
import urllib3


def create_minio_client(
    *,
    endpoint: str | None = None,
    access_key: str | None = None,
    secret_key: str | None = None,
    secure: bool | None = None,
    ca_certs: str | None = None,
    timeout: urllib3.Timeout | None = None,
) -> Minio:
    """Создаёт клиент MinIO с обязательной проверкой цепочки TLS при защищённом соединении.

    Поддерживает ``MINIO_URL`` с запасным чтением ``MINIO_ENDPOINT`` и
    значением по умолчанию ``minio:9000``. При включённом ``secure`` проверяет
    существование файла доверенного CA и передаёт ``CERT_REQUIRED``.

    Аргументы:
        endpoint: Адрес узла MinIO формата ``host:port``.
        access_key: Идентификатор доступа MinIO (по умолчанию ``MINIO_ACCESS_KEY``).
        secret_key: Секретный ключ MinIO (по умолчанию ``MINIO_SECRET_KEY``).
        secure: Признак использования HTTPS (по умолчанию зависит от ``MINIO_SECURE`` / ``STRICT_SECURITY``).
        ca_certs: Путь к PEM-файлу доверенного CA (по умолчанию ``MINIO_SSL_CA_CERTS`` или ``SSL_CERT_FILE``).
        timeout: Необязательные таймауты ``urllib3.Timeout`` для пула соединений.

    Возвращает:
        Настроенный экземпляр ``minio.Minio``.

    Вызывает:
        RuntimeError: Если ``secure=True``, но файл доверенного CA не найден.
    """
    resolved_endpoint = (
        endpoint
        if endpoint is not None
        else (os.getenv("MINIO_URL") or os.getenv("MINIO_ENDPOINT") or "minio:9000")
    )
    resolved_access_key = access_key if access_key is not None else os.getenv("MINIO_ACCESS_KEY", "")
    resolved_secret_key = secret_key if secret_key is not None else os.getenv("MINIO_SECRET_KEY", "")

    if secure is None:
        strict_default = os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes")
        resolved_secure = os.getenv("MINIO_SECURE", "true" if strict_default else "false").lower() in (
            "true",
            "1",
            "yes",
        )
    else:
        resolved_secure = secure

    http_client = None
    if resolved_secure:
        resolved_ca = ca_certs if ca_certs is not None else (
            os.getenv("MINIO_SSL_CA_CERTS") or os.getenv("SSL_CERT_FILE") or "/certs/ca.crt"
        )
        if not resolved_ca or not os.path.isfile(resolved_ca):
            raise RuntimeError(f"TLS MinIO включён, но файл CA не найден: {resolved_ca}")
        pool_kwargs: dict[str, object] = {
            "ca_certs": resolved_ca,
            "cert_reqs": "CERT_REQUIRED",
        }
        if timeout is not None:
            pool_kwargs["timeout"] = timeout
        http_client = urllib3.PoolManager(**pool_kwargs)

    return Minio(
        resolved_endpoint,
        access_key=resolved_access_key,
        secret_key=resolved_secret_key,
        secure=resolved_secure,
        http_client=http_client,
    )
