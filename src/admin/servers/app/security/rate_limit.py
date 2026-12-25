"""Реализует определение IP клиента, rate-limiting, защиту от подбора пароля и повтора TOTP."""

import ipaddress
import os
import threading
import time
from typing import Any

from fastapi import Request

from src.admin.servers.app.security import config
from src.admin.servers.shared.security.signatures import ReplayStoreUnavailable
from src.common.logging import log_warning

_in_memory_rate_limits: dict[str, list[float]] = {}
_rate_limit_lock = threading.Lock()
_in_memory_login_failures: dict[str, list[float]] = {}
_login_failure_lock = threading.Lock()
_LOGIN_FAILURE_WINDOW_SECONDS = 300
_LOGIN_FAILURE_LIMIT = 5
_in_memory_totp_replays: dict[str, float] = {}
_totp_replay_lock = threading.Lock()


def _get_redis_client() -> Any | None:
    """Возвращает клиент Redis административного API."""
    return config.redis_client


def get_client_ip(request: Request) -> str:
    """Извлекает реальный IP-адрес клиента с защитой от спуфинга X-Forwarded-For.

    За обратным прокси Caddy доверенный IP клиента добавляется в конец списка X-Forwarded-For.
    """
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        ips = [ip.strip() for ip in forwarded.split(",") if ip.strip()]
        if ips:
            candidate = ips[-1]
            try:
                ipaddress.ip_address(candidate)
                return candidate
            except ValueError:
                pass
    if request.client and request.client.host:
        try:
            ipaddress.ip_address(request.client.host)
            return request.client.host
        except ValueError:
            pass
    return "127.0.0.1"


def check_rate_limit(key: str, max_requests: int = 15, window_seconds: int = 60) -> bool:
    """Проверяет лимит запросов через Redis с отказоустойчивым in-memory fallback (SEC-24).

    Возвращает True, если лимит не превышен, и False при превышении.
    """
    now = time.time()
    client = _get_redis_client()
    if client:
        try:
            current = client.incr(key)
            if current == 1 or (hasattr(client, "ttl") and callable(client.ttl) and client.ttl(key) == -1):
                client.expire(key, window_seconds)
            return current <= max_requests
        except Exception as exc:
            log_warning(
                "RateLimit",
                f"Redis недоступен для rate limiting ({exc}), переключение на in-memory fallback",
            )

    # In-memory fallback со скользящим окном (Fail-Secure вместо Fail-Open).
    with _rate_limit_lock:
        timestamps = _in_memory_rate_limits.get(key, [])
        valid_ts = [t for t in timestamps if now - t < window_seconds]
        if len(valid_ts) >= max_requests:
            _in_memory_rate_limits[key] = valid_ts
            return False
        valid_ts.append(now)
        _in_memory_rate_limits[key] = valid_ts
        return True


def _memory_login_failure_count(key: str, now: float) -> int:
    """Считает недавние неудачные входы в памяти процесса.

    Аргументы:
        key: Ключ адреса клиента.
        now: Текущее время в секундах.

    Возвращает:
        Число попыток внутри окна блокировки.
    """
    with _login_failure_lock:
        stamps = [
            stamp
            for stamp in _in_memory_login_failures.get(key, [])
            if now - stamp < _LOGIN_FAILURE_WINDOW_SECONDS
        ]
        _in_memory_login_failures[key] = stamps
        return len(stamps)


def _memory_record_login_failure(key: str, now: float) -> int:
    """Запоминает неудачный вход, когда Redis не ответил.

    Аргументы:
        key: Ключ адреса клиента.
        now: Текущее время в секундах.

    Возвращает:
        Число попыток после записи.
    """
    with _login_failure_lock:
        stamps = [
            stamp
            for stamp in _in_memory_login_failures.get(key, [])
            if now - stamp < _LOGIN_FAILURE_WINDOW_SECONDS
        ]
        stamps.append(now)
        _in_memory_login_failures[key] = stamps
        return len(stamps)


def _memory_clear_login_failures(key: str) -> None:
    """Синхронно очищает счётчик неудачных входов в памяти процесса."""
    with _login_failure_lock:
        _in_memory_login_failures.pop(key, None)


def is_login_failure_blocked(failed_key: str) -> bool:
    """Проверяет превышение лимита неудачных попыток входа через Redis с in-memory fallback."""
    client = _get_redis_client()
    if client:
        try:
            failed_count = int(client.get(failed_key) or 0)
            return failed_count >= _LOGIN_FAILURE_LIMIT
        except Exception as exc:
            log_warning("RateLimit", f"Failed to check failed attempts in Redis: {exc}")
    return _memory_login_failure_count(failed_key, time.time()) >= _LOGIN_FAILURE_LIMIT


def record_login_failure(failed_key: str) -> None:
    """Фиксирует неудачную попытку входа в Redis или потокобезопасном in-memory хранилище."""
    client = _get_redis_client()
    if client:
        try:
            curr = client.incr(failed_key)
            if curr == 1 or (hasattr(client, "ttl") and callable(client.ttl) and client.ttl(failed_key) == -1):
                client.expire(failed_key, _LOGIN_FAILURE_WINDOW_SECONDS)
            return
        except Exception as exc:
            log_warning("RateLimit", f"Failed to increment failed attempts in Redis: {exc}")
    _memory_record_login_failure(failed_key, time.time())


def clear_login_failures(failed_key: str) -> None:
    """Сбрасывает счётчик неудачных попыток входа в Redis и локальном кэше процесса."""
    _memory_clear_login_failures(failed_key)
    client = _get_redis_client()
    if client:
        try:
            client.delete(failed_key)
        except Exception:
            pass


def check_and_record_totp_replay(username: str, totp_code: str, window_seconds: int = 90) -> bool:
    """Атомарно проверяет и регистрирует одноразовый TOTP-код (защита от Replay Attack и TOCTOU).

    Возвращает True, если код уникален и успешно зафиксирован, и False при повторе.
    """
    normalized_user = (username or "admin").strip().lower()
    replay_key = f"totp_used:{normalized_user}:{totp_code}"
    now = time.time()
    client = _get_redis_client()
    if client:
        try:
            # Атомарный SET c NX=True и EX=window_seconds исключает состояние гонки (TOCTOU).
            acquired = client.set(replay_key, "used", nx=True, ex=window_seconds)
            return bool(acquired)
        except Exception as exc:
            log_warning("Auth", f"Redis недоступен для TOTP replay check ({exc})")
            if os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes"):
                raise ReplayStoreUnavailable("Проверка TOTP недоступна") from exc

    if not client and os.getenv("STRICT_SECURITY", "true").lower() in ("true", "1", "yes"):
        raise ReplayStoreUnavailable("Проверка TOTP недоступна")

    # In-memory fallback с потокобезопасной блокировкой.
    with _totp_replay_lock:
        expired_keys = [k for k, exp in _in_memory_totp_replays.items() if exp < now]
        for k in expired_keys:
            _in_memory_totp_replays.pop(k, None)

        if replay_key in _in_memory_totp_replays:
            return False
        _in_memory_totp_replays[replay_key] = now + window_seconds
        return True
