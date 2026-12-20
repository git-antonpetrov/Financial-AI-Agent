"""Содержит общие схемы отчёта ядра для системного RAG API и панели мониторинга."""

from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field

from src.common.wire.rag import SUBGRAPHS

REPORT_KEY = "rag:runtime-report"
REPORT_TTL = 90

_Count = Annotated[int, Field(ge=0, le=2**63 - 1)]


class Totals(BaseModel):
    """Показывает завершённые задания с момента запуска."""

    model_config = ConfigDict(strict=True, extra="forbid", allow_inf_nan=False)
    processed: _Count
    errors: _Count
    average_ms: float | None = Field(ge=0)


class Subgraph(Totals):
    """Принимает показатели одного маршрута ядра."""

    name: str


class RuntimeReport(Totals):
    """Принимает только агрегаты текущего процесса без идентификаторов и пользовательских полей."""

    started_at: datetime
    healthy: bool
    authorized_api: bool
    active_dialogs: _Count
    running: _Count
    queued: _Count
    subgraphs: list[Subgraph] = Field(max_length=len(SUBGRAPHS))


class Core(RuntimeReport):
    """Добавляет к отчёту серверное время проверки связи."""

    checked_at: datetime
