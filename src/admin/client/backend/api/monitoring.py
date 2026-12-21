"""Предоставляет валидированный снимок и специализированные представления мониторинга."""

from typing import Any, Literal

from fastapi import APIRouter, Query, Request

from ..monitoring import (
    build_checks,
    build_enclave,
    build_full_report,
    build_logs,
    build_resources,
    build_services,
    build_summary,
    build_topology,
)
from .dependencies import Client

router = APIRouter()


@router.get("/api/local/monitoring")
async def local_monitoring(
    request: Request,
    client: Client,
    refresh: bool = False,
    include_logs: bool = False,
) -> dict[str, Any]:
    """Возвращает полный валидированный отчёт мониторинга с вычисленными представлениями."""
    report = await request.app.state.monitoring.get_report(client=client, refresh=refresh)
    return build_full_report(report, include_logs=include_logs)


@router.get("/api/local/monitoring/summary")
async def local_monitoring_summary(
    request: Request,
    client: Client,
    refresh: bool = False,
) -> dict[str, Any]:
    """Возвращает сводные показатели состояния платформы."""
    report = await request.app.state.monitoring.get_report(client=client, refresh=refresh)
    return build_summary(report)


@router.get("/api/local/monitoring/resources")
async def local_monitoring_resources(
    request: Request,
    client: Client,
    refresh: bool = False,
) -> dict[str, Any]:
    """Возвращает метрики ресурсов хоста и историю замеров с вычисленными процентами."""
    report = await request.app.state.monitoring.get_report(client=client, refresh=refresh)
    return build_resources(report)


@router.get("/api/local/monitoring/services")
async def local_monitoring_services(
    request: Request,
    client: Client,
    refresh: bool = False,
) -> dict[str, Any]:
    """Возвращает состояние контейнеров Docker и счётчики неисправностей."""
    report = await request.app.state.monitoring.get_report(client=client, refresh=refresh)
    return build_services(report)


@router.get("/api/local/monitoring/topology")
async def local_monitoring_topology(
    request: Request,
    client: Client,
    refresh: bool = False,
) -> dict[str, Any]:
    """Возвращает карту сетей Docker, узлов и наблюдаемых или документированных маршрутов."""
    report = await request.app.state.monitoring.get_report(client=client, refresh=refresh)
    return build_topology(report)


@router.get("/api/local/monitoring/logs")
async def local_monitoring_logs(
    request: Request,
    client: Client,
    service: str | None = Query(default=None, max_length=128),
    level: Literal["info", "warning", "error"] | None = None,
    limit: int = Query(100, ge=1, le=300),
    refresh: bool = False,
) -> dict[str, Any]:
    """Возвращает отфильтрованные события журналов с ограничением объёма."""
    report = await request.app.state.monitoring.get_report(client=client, refresh=refresh)
    return build_logs(report, service=service, level=level, limit=limit)


@router.get("/api/local/monitoring/checks")
async def local_monitoring_checks(
    request: Request,
    client: Client,
    refresh: bool = False,
) -> dict[str, Any]:
    """Возвращает проверки соединений административного API и сроки сертификатов."""
    report = await request.app.state.monitoring.get_report(client=client, refresh=refresh)
    return build_checks(report)


@router.get("/api/local/monitoring/enclave")
async def local_monitoring_enclave(
    request: Request,
    client: Client,
    refresh: bool = False,
) -> dict[str, Any]:
    """Возвращает параметры изоляции контейнера ядра и последние события agent-runtime."""
    report = await request.app.state.monitoring.get_report(client=client, refresh=refresh)
    return build_enclave(report)
