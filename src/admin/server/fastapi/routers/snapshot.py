"""Проверяет однонаправленный снимок хоста до выдачи панели мониторинга."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    IPvAnyNetwork,
    ValidationError,
    field_validator,
    model_validator,
)

try:
    from src.common.logging.log_details import validate_detail
except ImportError:
    from common.logging.log_details import validate_detail

_SNAPSHOT_PATH = Path("/monitoring/snapshot.json")
_MAX_BYTES = 512 * 1024
_MAX_AGE_SECONDS = 120

_Counter = Annotated[int, Field(ge=0, le=2**63 - 1)]
_Count = Annotated[int, Field(ge=0, le=2**31 - 1)]
_Rate = Annotated[float, Field(ge=0, le=2**63 - 1)]
_Percent = Annotated[float, Field(ge=0, le=100)]
_Name = Annotated[str, Field(pattern=r"^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,127}$")]


class _Record(BaseModel):
    """Отклоняет неизвестные поля, нечисловые метрики и неявные преобразования."""

    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class _Sample(_Record):
    """Хранит измерение с направлением трафика относительно хоста."""

    rx_bps: _Rate | None
    tx_bps: _Rate | None
    cpu_percent: _Percent | None
    memory_used: _Counter | None


class _History(_Sample):
    """Привязывает измерение к моменту времени."""

    at: AwareDatetime
    memory_total: _Counter | None = Field(default=None, exclude=True)


class _Host(_Sample):
    """Описывает счётчики хоста в байтах и время работы в секундах."""

    cpu_count: Annotated[int, Field(ge=1, le=65536)] | None
    memory_total: _Counter | None
    disk_used: _Counter
    disk_total: _Counter
    rx_bytes: _Counter | None
    tx_bytes: _Counter | None
    uptime_seconds: _Counter | None

    @model_validator(mode="after")
    def validate_metrics(self) -> Self:
        """Отбрасывает невозможные объёмы и скорость без исходного счётчика."""
        if self.disk_used > self.disk_total:
            raise ValueError("Использование диска превышает ёмкость")
        if self.memory_used is not None and (self.memory_total is None or self.memory_used > self.memory_total):
            raise ValueError("Невозможно подтвердить использование памяти")
        if (self.rx_bps is not None and self.rx_bytes is None) or (self.tx_bps is not None and self.tx_bytes is None):
            raise ValueError("Нет показаний сетевого интерфейса")
        return self


class _Container(_Record):
    """Ограничивает набор публичных свойств контейнера."""

    service: _Name
    container: str = Field(pattern=r"^[A-Za-z0-9._-]{1,128}$")
    state: Literal["created", "running", "paused", "restarting", "removing", "exited", "dead"]
    health: Literal["healthy", "unhealthy", "starting", "none"]
    restarts: _Count
    exit_code: int | None = Field(default=None, ge=0, le=2**31 - 1)
    networks: list[_Name] = Field(max_length=16)
    logs_available: bool


class _Subnet(_Record):
    """Описывает контейнерную сеть с валидными префиксами."""

    name: _Name
    internal: bool
    subnets: list[IPvAnyNetwork] = Field(max_length=8)


class _Link(_Record):
    """Содержит агрегат наблюдаемых TCP-сеансов без предположений об их шифровании."""

    source: _Name
    target: _Name
    port: int = Field(ge=1, le=65535)
    connections: int = Field(ge=1, le=65535)
    expected: bool
    source_container: _Name | None = None
    target_container: _Name | None = None
    source_network: _Name | None = None
    target_network: _Name | None = None


_PUBLIC_MESSAGES = frozenset({
    "IP changed from [redacted] to [redacted] by [redacted]/dns",
    "Server [redacted] is DOWN",
    "Server [redacted] is UP",
    "Backend [redacted] has no server available",
    "Application startup complete",
    "Application shutdown complete",
    "Database system is ready to accept connections",
    "Ready to accept connections",
    "Certificate verify failed",
    "TLS handshake error",
    "TLS failure",
    "Authentication failed",
    "Permission denied",
    "Connection refused",
    "Connection reset by peer",
    "Connection timed out",
    "Too many connections",
    "No space left on device",
    "Out of memory",
    "Checkpoint complete",
    "Checkpoint starting",
    "Background saving terminated with success",
    "DB saved on disk",
    "Server started",
    "Shutting down",
})


class _Event(_Record):
    """Принимает классификацию и безопасные фрагменты известных сообщений."""

    at: AwareDatetime
    service: _Name
    level: Literal["info", "warning", "error"]
    message: str | None = None
    detail: str | None = Field(default=None, max_length=512, exclude=True, repr=False)
    category: Literal[
        "startup", "shutdown", "health", "auth", "tls", "connection",
        "timeout", "failure", "warning", "activity",
    ]

    @field_validator("message")
    @classmethod
    def validate_message(cls, value: str | None) -> str | None:
        """Допускает в общий текст только прежние фиксированные сообщения."""
        if value is not None and value not in _PUBLIC_MESSAGES:
            raise ValueError("Неизвестный шаблон события")
        return value

    @field_validator("detail")
    @classmethod
    def validate_log_detail(cls, value: str | None) -> str | None:
        """Повторно проверяет формат технических деталей на границе API."""
        if value is not None and not validate_detail(value):
            raise ValueError("Недопустимые подробности события")
        return value


class _Enclave(_Record):
    """Передаёт наблюдаемые флаги контейнера без утверждений об аттестации."""

    mode: Literal["gramine-direct", "unknown"]
    read_only: bool
    privileged: bool
    no_new_privileges: bool
    cap_drop_all: bool
    seccomp: bool
    manifest_verified: bool | None = None
    manifest_sha256: Annotated[str, Field(pattern="^[0-9a-f]{64}$")] | None = None
    allowed_connections: list[Annotated[str, Field(pattern=(
        r"^(?:postgres-db:5432|admin-server\.internal:443|oauth2\.googleapis\.com:443|"
        r"(?:[a-z0-9-]{1,32}-)?aiplatform\.googleapis\.com:443|127\.0\.0\.1:1700[0-3])$"
    ))]] = Field(default_factory=list, max_length=12)

    @model_validator(mode="after")
    def validate_manifest(self) -> Self:
        """Показывает каналы только для проверенного манифеста запущенного процесса."""
        if self.manifest_verified:
            if self.mode != "gramine-direct" or not self.manifest_sha256 or not self.allowed_connections:
                raise ValueError("Неполная проверка манифеста")
        elif self.manifest_sha256 or self.allowed_connections:
            raise ValueError("Не подтверждён манифест")
        return self


class Snapshot(_Record):
    """Проверяет версию и верхние границы массивов снимка."""

    version: Literal[2]
    captured_at: AwareDatetime
    host: _Host
    services: list[_Container] = Field(min_length=1, max_length=32)
    networks: list[_Subnet] = Field(max_length=16)
    tcp_status: Literal["ok", "partial", "unavailable"]
    unattributed_tcp: _Count | None
    links: list[_Link] = Field(max_length=1024)
    events: list[_Event] = Field(max_length=300)
    enclave: _Enclave | None
    history: list[_History] = Field(max_length=120)

    @model_validator(mode="after")
    def validate_observations(self) -> Self:
        """Сверяет наблюдения с текущими контейнерами и хронологией замеров."""
        if len({service.container for service in self.services}) != len(self.services):
            raise ValueError("Дублирование контейнера")
        if len({network.name for network in self.networks}) != len(self.networks):
            raise ValueError("Дублирование сети")
        running = {item.service for item in self.services if item.state == "running"}
        if self.enclave is not None and "agent-runtime" not in running:
            raise ValueError("Нет работающего ядра")
        if self.links and self.tcp_status == "unavailable":
            raise ValueError("Связи без показаний TCP")
        if (self.unattributed_tcp is None) != (self.tcp_status == "unavailable"):
            raise ValueError("Счётчик неопознанных сокетов не соответствует доступности TCP")
        if any(link.source not in running or link.target not in running for link in self.links):
            raise ValueError("Связь с отсутствующим или остановленным сервисом")
        instances = {item.container: item for item in self.services if item.state == "running"}
        pairs = set()
        for link in self.links:
            endpoints = (link.source_container, link.target_container, link.source_network, link.target_network)
            if any(endpoints):
                source = instances.get(link.source_container)
                target = instances.get(link.target_container)
                if (
                    not source or not target or source == target
                    or source.service != link.source or target.service != link.target
                    or link.source_network not in source.networks or link.target_network not in target.networks
                ):
                    raise ValueError("Нет подтверждённой сетевой привязки соединения")
            pairs.add((link.source, link.target, link.port, *endpoints))
        if len(pairs) != len(self.links):
            raise ValueError("Дублирование направления TCP")
        observed = {item.service for item in self.services if item.logs_available}
        if any(event.service not in observed for event in self.events):
            raise ValueError("Событие без источника")
        previous = self.captured_at - timedelta(hours=1)
        for point in self.history:
            if not previous < point.at <= self.captured_at:
                raise ValueError("Нарушена хронология измерений")
            if (
                not point.memory_total or point.memory_total != self.host.memory_total
                or (point.memory_used is not None and point.memory_used > point.memory_total)
            ):
                point.memory_used = None
            previous = point.at
        return self


def read_snapshot() -> tuple[str, Snapshot | None]:
    """Читает один ограниченный файл и отделяет устаревшие данные от недоступных."""
    try:
        if not _SNAPSHOT_PATH.is_file() or _SNAPSHOT_PATH.is_symlink():
            return "unavailable", None
        with _SNAPSHOT_PATH.open("rb") as stream:
            data = stream.read(_MAX_BYTES + 1)
        if len(data) > _MAX_BYTES:
            return "unavailable", None
        snapshot = Snapshot.model_validate_json(data)
        age = (datetime.now(UTC) - snapshot.captured_at).total_seconds()
    except (OSError, ValidationError, OverflowError):
        return "unavailable", None
    if age < -5:
        return "unavailable", None
    if age > _MAX_AGE_SECONDS:
        return "stale", None
    return "ok", snapshot
