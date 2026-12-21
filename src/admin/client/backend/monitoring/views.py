"""Формирует типизированные представления мониторинга из валидированного отчёта."""

from datetime import datetime, timezone
from typing import Any

from .topology import build_topology, is_service_fault
from .validation import parse_iso_datetime

MONITORING_UNITS: dict[str, str] = {
    "memory": "bytes",
    "disk": "bytes",
    "network_bytes": "bytes",
    "network_rate": "bytes_per_second",
    "cpu": "percent",
    "memory_percent": "percent",
    "disk_percent": "percent",
    "uptime": "seconds",
    "cpu_count": "cores",
    "latency": "milliseconds",
}

_EPOCH_UTC = datetime.fromtimestamp(0, tz=timezone.utc)


def _normalize_iso(value: Any) -> str | None:
    """Нормализует ISO-8601 метку времени к формату UTC."""
    parsed = parse_iso_datetime(value)
    return parsed.isoformat() if parsed is not None else None


def _sort_timestamp(value: Any) -> datetime:
    """Возвращает UTC-метку для стабильной сортировки событий по убыванию."""
    parsed = parse_iso_datetime(value)
    return parsed if parsed is not None else _EPOCH_UTC


def _percent(used: int | float | None, total: int | float | None) -> float | None:
    """Вычисляет процент использования ресурса в диапазоне [0, 100]."""
    if used is None or total is None or total <= 0:
        return None
    return round(max(0.0, min(100.0, (float(used) / float(total)) * 100.0)), 2)


def service_status_kind(service: dict[str, Any]) -> str:
    """Классифицирует визуальный статус контейнера для представления служб."""
    if is_service_fault(service):
        return "fault"
    if service.get("state") == "running" and service.get("health") == "healthy":
        return "healthy"
    return "neutral"


def _decorate_service(service: dict[str, Any]) -> dict[str, Any]:
    """Дополняет описание контейнера вычисленными флагами неисправности и статуса."""
    return {
        "service": str(service.get("service", "")),
        "container": str(service.get("container", "")),
        "state": str(service.get("state", "")),
        "health": str(service.get("health", "none")),
        "restarts": int(service.get("restarts", 0) or 0),
        "networks": list(service.get("networks") or ()),
        "logs_available": bool(service.get("logs_available", False)),
        "exit_code": service.get("exit_code"),
        "fault": is_service_fault(service),
        "status_kind": service_status_kind(service),
    }


def _decorate_event(event: dict[str, Any]) -> dict[str, Any]:
    """Нормализует запись журнала событий мониторинга."""
    return {
        "at": _normalize_iso(event.get("at")) or str(event.get("at", "")),
        "service": str(event.get("service", "")),
        "level": str(event.get("level", "info")),
        "category": str(event.get("category", "")),
        "message": event.get("message"),
    }


def _captured_at(report: dict[str, Any]) -> str | None:
    """Извлекает и нормализует время снятия снимка хоста."""
    snapshot = report.get("snapshot")
    if not isinstance(snapshot, dict):
        return None
    return _normalize_iso(snapshot.get("captured_at"))


def build_summary(report: dict[str, Any]) -> dict[str, Any]:
    """Строит сводное представление состояния платформы, служб, проверок и сертификатов."""
    status = str(report.get("status", "unavailable"))
    snapshot = report.get("snapshot")
    services = snapshot["services"] if isinstance(snapshot, dict) else []
    links = snapshot.get("links") if isinstance(snapshot, dict) else []
    unexpected_tcp_connections = sum(
        int(link["connections"])
        for link in (links or ())
        if isinstance(link, dict) and link.get("expected") is False
    )
    checks = report.get("checks") or []
    certificates = report.get("certificates") or []
    enclave = snapshot.get("enclave") if isinstance(snapshot, dict) else None
    enclave_active = isinstance(enclave, dict) and enclave.get("mode") == "gramine-direct"

    core = report.get("core")
    normalized_core: dict[str, Any] | None = None
    if isinstance(core, dict):
        normalized_core = {
            **core,
            "checked_at": _normalize_iso(core.get("checked_at")),
            "started_at": _normalize_iso(core.get("started_at")),
        }

    return {
        "status": status,
        "stale": status == "stale",
        "captured_at": _captured_at(report),
        "snapshot_available": isinstance(snapshot, dict),
        "core": normalized_core,
        "services_running": sum(1 for item in services if item.get("state") == "running"),
        "services_total": len(services),
        "services_faults": sum(1 for item in services if is_service_fault(item)),
        "unexpected_tcp_connections": unexpected_tcp_connections,
        "checks_ok": sum(1 for item in checks if item.get("status") == "ok"),
        "checks_violations": sum(1 for item in checks if item.get("status") == "violation"),
        "checks_total": len(checks),
        "certificates_valid": sum(1 for item in certificates if item.get("status") == "valid"),
        "certificates_expiring": sum(1 for item in certificates if item.get("status") == "expiring"),
        "certificates_expired": sum(1 for item in certificates if item.get("status") == "expired"),
        "certificates_total": len(certificates),
        "enclave_active": enclave_active,
        "units": dict(MONITORING_UNITS),
    }


def build_resources(report: dict[str, Any]) -> dict[str, Any]:
    """Строит представление загрузки хоста и временного ряда с предвычисленными процентами."""
    status = str(report.get("status", "unavailable"))
    snapshot = report.get("snapshot")
    captured = _captured_at(report)
    if not isinstance(snapshot, dict):
        return {
            "status": status,
            "stale": status == "stale",
            "captured_at": captured,
            "available": False,
            "host": None,
            "history": [],
            "units": dict(MONITORING_UNITS),
        }

    raw_host = snapshot.get("host") or {}
    mem_used = raw_host.get("memory_used")
    mem_total = raw_host.get("memory_total")
    disk_used = raw_host.get("disk_used")
    disk_total = raw_host.get("disk_total")

    rates: list[float] = []
    for rate in (raw_host.get("rx_bps"), raw_host.get("tx_bps")):
        if isinstance(rate, (int, float)) and not isinstance(rate, bool):
            rates.append(float(rate))

    history_items: list[dict[str, Any]] = []
    for point in snapshot.get("history") or ():
        point_rx = point.get("rx_bps")
        point_tx = point.get("tx_bps")
        for rate in (point_rx, point_tx):
            if isinstance(rate, (int, float)) and not isinstance(rate, bool):
                rates.append(float(rate))
        point_mem_used = point.get("memory_used")
        history_items.append(
            {
                "at": _normalize_iso(point.get("at")) or str(point.get("at", "")),
                "cpu_percent": point.get("cpu_percent"),
                "memory_used": point_mem_used,
                "memory_percent": _percent(point_mem_used, mem_total),
                "rx_bps": point_rx,
                "tx_bps": point_tx,
            }
        )

    peak_rx_tx = max(rates) if rates else None
    host = {
        "cpu_percent": raw_host.get("cpu_percent"),
        "cpu_count": raw_host.get("cpu_count"),
        "memory_used": mem_used,
        "memory_total": mem_total,
        "memory_percent": _percent(mem_used, mem_total),
        "disk_used": disk_used,
        "disk_total": disk_total,
        "disk_percent": _percent(disk_used, disk_total),
        "rx_bytes": raw_host.get("rx_bytes"),
        "tx_bytes": raw_host.get("tx_bytes"),
        "rx_bps": raw_host.get("rx_bps"),
        "tx_bps": raw_host.get("tx_bps"),
        "peak_rx_tx_bps": peak_rx_tx,
        "uptime_seconds": raw_host.get("uptime_seconds"),
    }

    return {
        "status": status,
        "stale": status == "stale",
        "captured_at": captured,
        "available": True,
        "host": host,
        "history": history_items,
        "units": dict(MONITORING_UNITS),
    }


def build_services(report: dict[str, Any]) -> dict[str, Any]:
    """Строит отсортированный список контейнеров проекта и агрегированные счётчики."""
    status = str(report.get("status", "unavailable"))
    snapshot = report.get("snapshot")
    captured = _captured_at(report)
    if not isinstance(snapshot, dict):
        return {
            "status": status,
            "stale": status == "stale",
            "captured_at": captured,
            "available": False,
            "running_count": 0,
            "total_count": 0,
            "fault_count": 0,
            "items": [],
        }

    items = [
        _decorate_service(service)
        for service in sorted(snapshot["services"], key=lambda item: str(item.get("service", "")))
    ]
    return {
        "status": status,
        "stale": status == "stale",
        "captured_at": captured,
        "available": True,
        "running_count": sum(1 for item in items if item["state"] == "running"),
        "total_count": len(items),
        "fault_count": sum(1 for item in items if item["fault"]),
        "items": items,
    }


def build_logs(
    report: dict[str, Any],
    *,
    service: str | None = None,
    level: str | None = None,
    limit: int = 100,
) -> dict[str, Any]:
    """Фильтрует и сортирует события журналов с учётом доступности логов служб."""
    status = str(report.get("status", "unavailable"))
    snapshot = report.get("snapshot")
    captured = _captured_at(report)
    bounded_limit = max(1, min(300, limit))
    if not isinstance(snapshot, dict):
        return {
            "status": status,
            "stale": status == "stale",
            "captured_at": captured,
            "available": False,
            "service_filter": service,
            "level_filter": level,
            "limit": bounded_limit,
            "total_matched": 0,
            "available_services": [],
            "logs_unavailable_services": [],
            "items": [],
        }

    services = snapshot["services"]
    available_services = sorted(
        {
            *(str(item.get("service", "")) for item in services if item.get("service")),
            *([service] if service else ()),
        }
    )
    unavailable_services = sorted(
        str(item.get("service", ""))
        for item in services
        if not item.get("logs_available", False) and item.get("service")
    )
    filtered = [
        event
        for event in snapshot["events"]
        if (service is None or event.get("service") == service)
        and (level is None or event.get("level") == level)
    ]
    filtered.sort(key=lambda item: _sort_timestamp(item.get("at")), reverse=True)
    return {
        "status": status,
        "stale": status == "stale",
        "captured_at": captured,
        "available": True,
        "service_filter": service,
        "level_filter": level,
        "limit": bounded_limit,
        "total_matched": len(filtered),
        "available_services": available_services,
        "logs_unavailable_services": unavailable_services,
        "items": [_decorate_event(item) for item in filtered[:bounded_limit]],
    }


def build_checks(report: dict[str, Any]) -> dict[str, Any]:
    """Возвращает результаты проверок API и сроки действия сертификатов."""
    status = str(report.get("status", "unavailable"))
    checks = [
        {
            "name": str(item.get("name", "")),
            "status": str(item.get("status", "unavailable")),
            "latency_ms": item.get("latency_ms"),
            "checked_at": _normalize_iso(item.get("checked_at")),
            "is_rag": item.get("name") == "RAG",
        }
        for item in (report.get("checks") or ())
    ]
    certificates = [
        {
            "name": str(item.get("name", "")),
            "status": str(item.get("status", "unavailable")),
            "expires_at": _normalize_iso(item.get("expires_at")),
        }
        for item in (report.get("certificates") or ())
    ]
    return {
        "status": status,
        "stale": status == "stale",
        "captured_at": _captured_at(report),
        "checks": checks,
        "certificates": certificates,
        "units": dict(MONITORING_UNITS),
    }


def build_enclave(report: dict[str, Any]) -> dict[str, Any]:
    """Возвращает состояние изоляции ядра, контейнеры agent-runtime и последние 10 их событий."""
    status = str(report.get("status", "unavailable"))
    snapshot = report.get("snapshot")
    captured = _captured_at(report)
    if not isinstance(snapshot, dict):
        return {
            "status": status,
            "stale": status == "stale",
            "captured_at": captured,
            "available": False,
            "active": False,
            "isolation": None,
            "runtimes": [],
            "logs_available": False,
            "events": [],
        }

    runtimes = [_decorate_service(svc) for svc in snapshot["services"] if svc.get("service") == "agent-runtime"]
    isolation = snapshot.get("enclave")
    active = isinstance(isolation, dict) and isolation.get("mode") == "gramine-direct"
    logs_available = bool(runtimes) and all(item["logs_available"] for item in runtimes)
    runtime_events = sorted(
        (event for event in snapshot["events"] if event.get("service") == "agent-runtime"),
        key=lambda item: _sort_timestamp(item.get("at")),
        reverse=True,
    )
    return {
        "status": status,
        "stale": status == "stale",
        "captured_at": captured,
        "available": True,
        "active": active,
        "isolation": isolation,
        "runtimes": runtimes,
        "logs_available": logs_available,
        "events": [_decorate_event(event) for event in runtime_events[:10]] if logs_available else [],
    }


def build_full_report(report: dict[str, Any], *, include_logs: bool = False) -> dict[str, Any]:
    """Собирает полный валидированный отчёт с вычисленными представлениями."""
    status = str(report.get("status", "unavailable"))
    snapshot = report.get("snapshot")
    output_snapshot: dict[str, Any] | None = None
    if isinstance(snapshot, dict):
        output_snapshot = dict(snapshot)
        if not include_logs:
            output_snapshot["events"] = []

    checks_view = build_checks(report)
    summary = build_summary(report)
    return {
        "status": status,
        "stale": status == "stale",
        "captured_at": _captured_at(report),
        "snapshot": output_snapshot,
        "summary": summary,
        "services": build_services(report),
        "resources": build_resources(report),
        "topology": build_topology(report),
        "checks": checks_view["checks"],
        "certificates": checks_view["certificates"],
        "enclave": build_enclave(report),
        "core": summary["core"],
        "network_catalog": report.get("network_catalog"),
        "units": dict(MONITORING_UNITS),
    }
