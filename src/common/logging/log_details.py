"""Извлекает из журналов контейнеров только типизированные технические признаки для администратора."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from http import HTTPStatus

_MAX_RAW_BYTES = 4096
_MAX_DETAIL_LENGTH = 512
_MAX_DETAIL_PARTS = 8
_SEPARATOR = " · "

_METHODS = ("GET", "POST", "HEAD", "PUT", "PATCH", "DELETE", "OPTIONS")
_ROUTES = frozenset((
    "/health",
    "/ready",
    "/login",
    "/api/monitoring",
    "/api/auth/public-key",
    "/api/v1/auth/public-key",
    "/api/auth/me",
    "/api/auth/roles",
    "/api/auth/2fa/status",
    "/api/auth/2fa/pair",
    "/api/auth/2fa/setup",
    "/api/auth/2fa/verify-test",
    "/api/auth/mtls/status",
    "/api/auth/login",
    "/api/auth/refresh",
    "/api/auth/logout",
    "/api/auth/device-certificate/renew",
    "/api/documents",
    "/api/documents/search",
    "/api/documents/history",
    "/api/documents/check/md5",
    "/api/documents/check/date",
    "/api/agent-requests",
    "/api/agent-requests/approve",
    "/api/agent-requests/reject",
    "/api/certificates/revoke",
    "/api/llm/analyze",
    "/api/llm/find_repealed",
    "/api/audit/logs",
    "/api/audit/verify",
    "/api/audit/summary",
    "/api/v1/rag/runtime-report",
    "/api/v1/rag/search",
    "/api/v1/rag/requests",
    "/api/v1/rag/documents",
    "/api/v1/rag/documents/delete",
    "/v1/dialogs",
    "/v1/list_tools",
))
_SERVERS = ("vertex/global", "oauth/token", "regional/location")
_PEERS = (
    "postgres-db:5432",
    "app-server:8000",
    "admin-server.internal:443",
    "rag-api:8000",
    "rag-api.internal:443",
    "redis:6379",
    "minio:9000",
    "chromadb:8000",
    "aiplatform.googleapis.com:443",
    "oauth2.googleapis.com:443",
    "127.0.0.11:53",
)
_MODULES = frozenset((
    # Стандартные и сетевые модули
    "ssl.py",
    "socket.py",
    "threading.py",
    "routing.py",
    "middleware.py",
    "connection.py",
    # Разрешённые модули проекта
    "admin_device_renewal.py",
    "agent_requests.py",
    "analytics.py",
    "app.py",
    "asyncpg_ssl.py",
    "audit.py",
    "auth.py",
    "author.py",
    "bank.py",
    "base.py",
    "bootstrap_pki.py",
    "bridge.py",
    "build_manifest.py",
    "ca_engine.py",
    "canonical.py",
    "capabilities.py",
    "catalog.py",
    "categories.py",
    "cert_issuer.py",
    "cert_validator.py",
    "checkpointer.py",
    "chroma_envelope.py",
    "classifier.py",
    "client.py",
    "compiler.py",
    "config.py",
    "connections.py",
    "connector.py",
    "connector_wire.py",
    "console.py",
    "console_logger.py",
    "context.py",
    "contracts.py",
    "crl.py",
    "crud.py",
    "custom_types.py",
    "dashboard.py",
    "database.py",
    "dates.py",
    "depersonalizer.py",
    "detector.py",
    "device_renewal.py",
    "diagnostics.py",
    "digital.py",
    "document_admin.py",
    "document_registry.py",
    "document_slots.py",
    "document_upload.py",
    "documents_tools.py",
    "domain_validation.py",
    "drivers.py",
    "dynamic.py",
    "egress.py",
    "encryption.py",
    "engine.py",
    "errors.py",
    "evidence.py",
    "execution.py",
    "executor.py",
    "external.py",
    "extract.py",
    "gateway.py",
    "graph.py",
    "hardware_bridge.py",
    "healthcheck.py",
    "http.py",
    "http_pki.py",
    "hybrid.py",
    "identifiers.py",
    "instructions.py",
    "invest.py",
    "issue_admin_device.py",
    "jobs.py",
    "jobs_worker.py",
    "lexical.py",
    "lexicons.py",
    "log_details.py",
    "main.py",
    "models.py",
    "mtls.py",
    "network_catalog.py",
    "normalizer.py",
    "passphrase_vault.py",
    "pdf_publication.py",
    "personalizer.py",
    "pipeline.py",
    "policies.py",
    "postgres.py",
    "postgres_checkpointer.py",
    "probe.py",
    "processor.py",
    "production_secrets.py",
    "queue.py",
    "rag.py",
    "rag_documents.py",
    "rag_search.py",
    "rag_wire.py",
    "rbac.py",
    "redis_factory.py",
    "registry.py",
    "reindex.py",
    "remote_client.py",
    "renew_admin_device.py",
    "reporting.py",
    "rerank.py",
    "results.py",
    "runtime.py",
    "sandbox.py",
    "schemas.py",
    "security.py",
    "semantic.py",
    "server.py",
    "service.py",
    "service_auth.py",
    "signatures.py",
    "signer.py",
    "snapshot.py",
    "software_bridge.py",
    "sources.py",
    "store.py",
    "structure.py",
    "supervisor.py",
    "thread_lock.py",
    "tools.py",
    "totp.py",
    "transport.py",
    "two_factor.py",
    "uploads.py",
    "validator.py",
    "validators.py",
    "validity.py",
    "vector_worker.py",
    "vertex.py",
    "windows_enrollment.py",
    "windows_mtls.py",
    "wiring.py",
    "worker.py",
    "worker_store.py",
    "x509.py",
    "zeroize.py",
))
_EXCEPTIONS = (
    "TimeoutError",
    "ReadTimeout",
    "ConnectTimeout",
    "ConnectError",
    "ConnectionError",
    "ConnectionRefusedError",
    "ConnectionResetError",
    "BrokenPipeError",
    "OSError",
    "PermissionError",
    "FileNotFoundError",
    "RuntimeError",
    "KeyError",
    "ValueError",
    "TypeError",
    "AttributeError",
    "ValidationError",
    "IntegrityError",
    "OperationalError",
    "SSLError",
    "SSLCertVerificationError",
    "CancelledError",
    "HTTPException",
    "MemoryError",
)
_REASONS = (
    "certificate has expired",
    "certificate expired",
    "certificate is not yet valid",
    "unable to get local issuer certificate",
    "self-signed certificate",
    "hostname mismatch",
    "certificate revoked",
    "bad certificate",
    "unknown ca",
    "unknown authority",
    "unknown certificate authority",
    "certificate required",
    "client didn't provide a certificate",
    "TLS handshake timeout",
    "SSL error",
    "connection refused",
    "connection reset by peer",
    "connection timed out",
    "i/o timeout",
    "temporary failure in name resolution",
    "no such host",
    "no route to host",
    "broken pipe",
    "context deadline exceeded",
    "context canceled",
    "unexpected EOF",
    "upstream roundtrip",
    "dial tcp",
    "address already in use",
    "permission denied",
    "no space left on device",
    "Layer4 timeout",
    "Layer4 connection problem",
    "Layer6 timeout",
    "Layer6 invalid response",
    "Layer7 timeout",
    "Layer7 wrong status",
    "DNS timeout",
    "DNS NX status",
    "DNS valid",
    "has no server available",
    "entering maintenance",
    "leaving maintenance",
    "could not receive data from client",
    "could not accept SSL connection",
    "could not send data to client",
    "terminating connection",
    "password authentication failed",
    "no pg_hba.conf entry",
    "too many clients already",
    "remaining connection slots are reserved",
    "deadlock detected",
    "duplicate key value violates unique constraint",
    "statement timeout",
    "canceling statement",
    "current transaction is aborted",
    "syntax error",
    "does not exist",
    "checkpoint starting: time",
    "checkpoint starting: shutdown",
    "checkpoint complete",
    "database system was shut down",
    "database system is ready to accept connections",
    "Caddyfile input is not formatted",
    "Unnecessary header_up",
    "failed to sufficiently increase receive buffer size",
    "HTTP/2 skipped because it requires TLS",
    "HTTP/3 skipped because it requires TLS",
    "enabling automatic TLS certificate management",
    "stapling OCSP",
    "no OCSP stapling",
    "server running",
    "serving initial configuration",
    "traceback (most recent call last)",
    "exception in ASGI application",
    "application startup failed",
    "out of memory",
)
_STATUS = {code: f"HTTP {code}" for code in range(100, 600)}
_STATUS.update({int(code): f"HTTP {int(code)} {code.phrase}" for code in HTTPStatus})
# Допускает обе формулировки кодов 413 и 422 при разных версиях Python.
_COMPAT_STATUSES = (
    "HTTP 413 Request Entity Too Large",
    "HTTP 413 Content Too Large",
    "HTTP 422 Unprocessable Entity",
    "HTTP 422 Unprocessable Content",
)
_FIXED = frozenset((
    *_REASONS,
    *_EXCEPTIONS,
    *_PEERS,
    *_SERVERS,
    *_STATUS.values(),
    *_COMPAT_STATUSES,
    "IP changed by docker/dns",
    "IP changed via DNS",
    "Server DOWN",
    "Server UP",
    "certificate verify failed",
    "TLS handshake error",
    "PostgreSQL FATAL",
    "PostgreSQL ERROR",
    "PostgreSQL WARNING",
    "PostgreSQL PANIC",
    "PostgreSQL LOG",
    *(f"{method} {route}" for method in _METHODS for route in (*_ROUTES, "[path omitted]")),
))
_FRAME = re.compile(r"File ([a-z][a-z0-9_]*\.py), line ([1-9][0-9]{0,4})")
_ACCESS_RE = re.compile(r'"([A-Z]+) (\S+) HTTP/[0-9.]+" ([1-5]\d\d)\b')
_PG_LEVEL_RE = re.compile(r"\b(FATAL|PANIC|ERROR|WARNING|LOG):")
_HAPROXY_DNS_RE = re.compile(r"(?:ip changed|changed its ip) from \S+ to \S+ by \S+/dns")
_HAPROXY_STATE_RE = re.compile(r"server \S+ is (up|down)\b")
_TRACEBACK_ANY_FRAME_RE = re.compile(r'\bFile "[^"\r\n]*", line [0-9]+\b')
_TRACEBACK_FRAME_RE = re.compile(r'File "(?:[^"\r\n]*[\\/])?([a-z][a-z0-9_]*\.py)", line ([1-9][0-9]{0,4})\b')
_EXCEPTION_PATTERNS = tuple((name, re.compile(rf"\b{re.escape(name)}(?::|$)")) for name in _EXCEPTIONS)


def validate_detail(value: str) -> bool:
    """Проверяет каждый фрагмент технической детали на границе API без доверия к сборщику.

    Аргументы:
        value: Строка фрагментов, соединённых разделителем ``" · "``.

    Возвращает:
        True, если строка непуста, содержит до 8 допустимых фрагментов и не превышает 512 символов.
    """
    if not isinstance(value, str) or not 0 < len(value) <= _MAX_DETAIL_LENGTH:
        return False
    parts = value.split(_SEPARATOR)
    if len(parts) > _MAX_DETAIL_PARTS:
        return False
    for part in parts:
        if part in _FIXED:
            continue
        frame = _FRAME.fullmatch(part)
        if not frame or frame[1] not in _MODULES:
            return False
    return True


def _request(method: str, uri: str) -> str:
    """Отбрасывает параметры запроса, фрагменты, идентификаторы и неизвестные пути."""
    path = uri.partition("?")[0].partition("#")[0]
    return f"{method} {path if path in _ROUTES else '[path omitted]'}"


@dataclass(frozen=True)
class ParsedLog:
    """Хранит безопасную деталь и служебные признаки для локальной классификации.

    Поле diagnostic_text остаётся на хосте и не входит в снимок мониторинга.
    """

    diagnostic_text: str = field(repr=False)
    detail: str | None
    status: int | None
    level: str | None


def _caddy(line: str, parts: list[str]) -> tuple[str, int | None, str | None]:
    """Читает только верхнеуровневую диагностику и безопасные поля запроса Caddy."""
    try:
        data = json.loads(line)
    except (ValueError, RecursionError):
        return "", None, None
    if not isinstance(data, dict):
        return "", None, None
    request = data.get("request")
    if isinstance(request, dict):
        method = request.get("method")
        uri = request.get("uri")
        if isinstance(method, str) and method in _METHODS and isinstance(uri, str):
            parts.append(_request(method, uri))
    status = data.get("status")
    if type(status) is not int or status not in _STATUS:
        status = None
    else:
        parts.append(_STATUS[status])
    level = data.get("level")
    level = level if isinstance(level, str) and level in ("error", "warn", "info", "debug") else None
    diagnostics = " ".join(data[k] for k in ("msg", "error", "upstream") if isinstance(data.get(k), str))
    return diagnostics.strip(), status, level


def parse_log(service: str, raw: bytes) -> ParsedLog:
    """Извлекает технические признаки и отделяет служебный текст от выдаваемой детали.

    Аргументы:
        service: Имя сервиса Docker, которому принадлежит строка журнала.
        raw: Сырая строка журнала в байтах; разбираются не более первых 4096 байт.

    Возвращает:
        Признаки уровня, при наличии фактический код HTTP и техническую деталь,
        проверенную по закрытому списку, либо None в поле detail.
    """
    line = raw[:_MAX_RAW_BYTES].decode("utf-8", errors="replace").strip()
    parts: list[str] = []
    status = None
    level = None
    if service in {"caddy", "caddy-app", "caddy-rag"} and line.startswith("{"):
        line, status, level = _caddy(line, parts)
    else:
        access = _ACCESS_RE.search(line)
        if access:
            status = int(access[3])
            if access[1] in _METHODS:
                parts.append(_request(access[1], access[2]))
            parts.append(_STATUS[status])
            line = ""
    if service == "postgres-db":
        pg_level = _PG_LEVEL_RE.search(line)
        if pg_level:
            parts.append(f"PostgreSQL {pg_level[1]}")
            level = {"LOG": "info", "WARNING": "warn"}.get(pg_level[1], "error")
    lower = line.lower()
    if service == "vertex-egress":
        parts.extend(server for server in _SERVERS if server in lower)
        if _HAPROXY_DNS_RE.search(lower):
            parts.append("IP changed by docker/dns" if " by docker/dns" in lower else "IP changed via DNS")
        state = _HAPROXY_STATE_RE.search(lower)
        if state:
            parts.append(f"Server {state[1].upper()}")
    is_frame = bool(_TRACEBACK_ANY_FRAME_RE.search(line))
    if is_frame:
        # Строка стека может содержать путь и имя функции, поэтому прочие шаблоны на ней не проверяются.
        frame = _TRACEBACK_FRAME_RE.search(line)
        if frame and frame[1] in _MODULES:
            parts.append(f"File {frame[1]}, line {frame[2]}")
    else:
        parts.extend(name for name, pattern in _EXCEPTION_PATTERNS if pattern.search(line))
        parts.extend(peer for peer in _PEERS if peer in lower)
        parts.extend(reason for reason in _REASONS if reason.lower() in lower)
    if parts and not is_frame:
        if "certificate verify failed" in lower:
            parts.insert(0, "certificate verify failed")
        if "tls handshake error" in lower:
            parts.insert(0, "TLS handshake error")
    selected: list[str] = []
    length = 0
    for part in dict.fromkeys(parts):
        if len(selected) == _MAX_DETAIL_PARTS:
            break
        added = len(part) if not selected else len(_SEPARATOR) + len(part)
        if length + added <= _MAX_DETAIL_LENGTH:
            selected.append(part)
            length += added
    detail = _SEPARATOR.join(selected)
    if not validate_detail(detail):
        detail = None
    return ParsedLog(line, detail, status, level)


def log_detail(service: str, raw: bytes) -> str | None:
    """Возвращает только безопасную техническую деталь без служебного текста."""
    return parse_log(service, raw).detail
