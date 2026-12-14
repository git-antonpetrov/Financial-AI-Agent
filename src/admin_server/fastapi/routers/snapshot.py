"""Проверяет однонаправленный снимок хоста до выдачи панели мониторинга."""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, IPvAnyNetwork, ValidationError, model_validator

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


class _Event(_Record):
    """Принимает только классификацию события без исходного текста."""

    at: AwareDatetime
    service: _Name
    level: Literal["info", "warning", "error"]
    category: Literal[
        "startup", "shutdown", "health", "auth", "tls", "connection",
        "timeout", "failure", "warning", "activity",
    ]


class _Enclave(_Record):
    """Передаёт наблюдаемые флаги контейнера без утверждений об аттестации."""

    mode: Literal["gramine-direct", "unknown"]
    read_only: bool
    privileged: bool
    no_new_privileges: bool
    cap_drop_all: bool
    seccomp: bool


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
        if len({(link.source, link.target, link.port) for link in self.links}) != len(self.links):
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
