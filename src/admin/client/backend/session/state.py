"""Хранит часы, константы расписания и состояния подключения и продления сертификата."""

from dataclasses import dataclass
from datetime import datetime, timezone
import time
from typing import Any, Literal, Protocol

PROBE_INTERVAL_SECONDS = 30.0
PROBE_BACKOFF_SCHEDULE = (10.0, 20.0, 40.0, 60.0)
PROBE_MAX_BACKOFF_SECONDS = 60.0
STALE_AFTER_SECONDS = 90.0

RENEWAL_INITIAL_DELAY_SECONDS = 5.0
RENEWAL_INTERVAL_SECONDS = 3600.0
RENEWAL_INITIAL_BACKOFF_SECONDS = 60.0
RENEWAL_MAX_BACKOFF_SECONDS = 3600.0

WAKE_OR_CLOCK_JUMP_THRESHOLD_SECONDS = 15.0
LOOP_TICK_SECONDS = 5.0

ConnectionState = Literal[
    "unknown",
    "checking",
    "connected",
    "unreachable",
    "mtls_rejected",
    "enrollment_required",
    "session_expired",
    "stale",
]

ConnectionReason = Literal[
    "initial",
    "unauthenticated",
    "verified",
    "network_error",
    "mtls_rejected",
    "enrollment_required",
    "session_expired",
    "wake_detected",
    "clock_jump",
    "stale_timeout",
]

RenewalState = Literal[
    "idle",
    "checking",
    "not_due",
    "renewed",
    "failed",
    "sign_in_required",
]

RenewalWarning = Literal["renewal_failed", "relogin_required"] | None


class Clock(Protocol):
    """Определяет источник монотонного и системного времени UTC для расчёта задержек и свежести."""

    def monotonic(self) -> float:
        """Возвращает монотонное время в секундах."""
        ...

    def utc_now(self) -> datetime:
        """Возвращает текущее системное время в часовом поясе UTC."""
        ...


class SystemClock:
    """Предоставляет системные монотонные часы и время UTC по умолчанию."""

    def monotonic(self) -> float:
        """Возвращает значение time.monotonic в секундах."""
        return time.monotonic()

    def utc_now(self) -> datetime:
        """Возвращает текущее системное время в часовом поясе UTC."""
        return datetime.now(timezone.utc)


def iso_utc(moment: datetime | None) -> str | None:
    """Форматирует отметку времени в строку ISO-8601 в часовом поясе UTC."""
    if moment is None:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    else:
        moment = moment.astimezone(timezone.utc)
    return moment.isoformat()


def probe_backoff_seconds(consecutive_failures: int) -> float:
    """Вычисляет интервал повтора проверки подключения в секундах по числу последовательных сбоев."""
    if consecutive_failures <= 0:
        return PROBE_INTERVAL_SECONDS
    index = min(consecutive_failures - 1, len(PROBE_BACKOFF_SCHEDULE) - 1)
    return min(PROBE_BACKOFF_SCHEDULE[index], PROBE_MAX_BACKOFF_SECONDS)


def renewal_backoff_seconds(consecutive_failures: int) -> float:
    """Вычисляет интервал повтора автопродления в секундах с экспоненциальным ростом до 60 минут."""
    if consecutive_failures <= 0:
        return RENEWAL_INTERVAL_SECONDS
    delay = RENEWAL_INITIAL_BACKOFF_SECONDS * (2 ** (consecutive_failures - 1))
    return float(min(delay, RENEWAL_MAX_BACKOFF_SECONDS))


@dataclass
class ConnectionStatus:
    """Хранит состояние mTLS-подключения текущей сессии администратора."""

    state: ConnectionState = "unknown"
    checking: bool = False
    stale: bool = False
    reason: ConnectionReason = "unauthenticated"
    last_success_at: datetime | None = None
    last_attempt_at: datetime | None = None
    last_success_mono: float | None = None
    next_check_mono: float | None = None
    consecutive_failures: int = 0

    def reset(self, *, authenticated: bool, now_mono: float) -> None:
        """Сбрасывает историю подключения при старте, входе или выходе из сеанса."""
        self.state = "unknown"
        self.checking = False
        self.stale = False
        self.reason = "initial" if authenticated else "unauthenticated"
        self.last_success_at = None
        self.last_attempt_at = None
        self.last_success_mono = None
        self.next_check_mono = now_mono if authenticated else None
        self.consecutive_failures = 0

    def to_dict(self, now_mono: float) -> dict[str, Any]:
        """Сериализует состояние подключения для снимка и маршрутов диагностики."""
        next_in: float | None = None
        if self.next_check_mono is not None:
            next_in = max(0.0, round(self.next_check_mono - now_mono, 3))
        return {
            "state": self.state,
            "checking": self.checking,
            "stale": self.stale,
            "reason": self.reason,
            "last_success_at": iso_utc(self.last_success_at),
            "last_attempt_at": iso_utc(self.last_attempt_at),
            "next_check_in_seconds": next_in,
            "consecutive_failures": self.consecutive_failures,
        }


@dataclass
class RenewalStatus:
    """Хранит состояние фонового и ручного продления сертификата рабочей станции."""

    state: RenewalState = "idle"
    in_progress: bool = False
    last_attempt_at: datetime | None = None
    last_success_at: datetime | None = None
    next_check_mono: float | None = None
    consecutive_failures: int = 0
    warning: RenewalWarning = None

    def reset(self, *, authenticated: bool, now_mono: float) -> None:
        """Сбрасывает состояние продления при входе или выходе из сеанса."""
        self.state = "idle"
        self.in_progress = False
        self.last_attempt_at = None
        self.last_success_at = None
        self.next_check_mono = now_mono + RENEWAL_INITIAL_DELAY_SECONDS if authenticated else None
        self.consecutive_failures = 0
        self.warning = None

    def to_dict(self, now_mono: float) -> dict[str, Any]:
        """Сериализует состояние продления сертификата для снимка и маршрутов диагностики."""
        next_in: float | None = None
        if self.next_check_mono is not None:
            next_in = max(0.0, round(self.next_check_mono - now_mono, 3))
        return {
            "state": self.state,
            "in_progress": self.in_progress,
            "last_attempt_at": iso_utc(self.last_attempt_at),
            "last_success_at": iso_utc(self.last_success_at),
            "next_check_in_seconds": next_in,
            "consecutive_failures": self.consecutive_failures,
            "warning": self.warning,
        }
