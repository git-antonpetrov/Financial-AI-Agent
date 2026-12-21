"""Проверяет структуру и инварианты диагностического отчёта мониторинга."""

from datetime import datetime, timezone
from typing import Any


class MonitoringValidationError(ValueError):
    """Сообщает о несовместимой версии, пустых элементах или противоречии в отчёте мониторинга."""


def parse_iso_datetime(value: Any) -> datetime | None:
    """Разбирает строку даты и времени ISO-8601 и нормализует результат к UTC."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _is_int(value: Any) -> bool:
    """Проверяет, что значение является целым числом, исключая булевы значения."""
    return isinstance(value, int) and not isinstance(value, bool)


def validate_report(report: Any) -> dict[str, Any]:
    """Проверяет совместимость отчёта мониторинга и выбрасывает MonitoringValidationError при нарушении."""
    if not isinstance(report, dict):
        raise MonitoringValidationError("Отчёт мониторинга должен быть объектом.")

    core = report.get("core")
    if core is not None:
        if not isinstance(core, dict):
            raise MonitoringValidationError("Блок core должен быть объектом.")
        if parse_iso_datetime(core.get("checked_at")) is None or parse_iso_datetime(core.get("started_at")) is None:
            raise MonitoringValidationError("Блок core содержит некорректную временную метку.")
        subgraphs = core.get("subgraphs")
        if not isinstance(subgraphs, list) or any(
            not isinstance(item, dict) or not isinstance(item.get("name"), str) or not item["name"].strip()
            for item in subgraphs
        ):
            raise MonitoringValidationError("Блок core.subgraphs содержит некорректные записи.")

    certificates = report.get("certificates")
    if not isinstance(certificates, list):
        raise MonitoringValidationError("Список certificates обязателен.")
    for cert in certificates:
        if not isinstance(cert, dict):
            raise MonitoringValidationError("Элемент certificates должен быть объектом.")
        if cert.get("status") != "unavailable" and parse_iso_datetime(cert.get("expires_at")) is None:
            raise MonitoringValidationError("Сертификат с доступным статусом требует корректный expires_at.")

    checks = report.get("checks")
    if not isinstance(checks, list):
        raise MonitoringValidationError("Список checks обязателен.")
    for check in checks:
        if not isinstance(check, dict):
            raise MonitoringValidationError("Элемент checks должен быть объектом.")
        check_status = check.get("status")
        if check_status not in {"ok", "unavailable", "violation"}:
            raise MonitoringValidationError("Проверка содержит недопустимый статус.")
        checked_at = check.get("checked_at")
        is_rag = check.get("name") == "RAG"
        if checked_at is None:
            if not is_rag or check_status == "ok":
                raise MonitoringValidationError("Проверка требует временную метку checked_at.")
        elif parse_iso_datetime(checked_at) is None:
            raise MonitoringValidationError("Проверка содержит некорректную метку checked_at.")

    status = report.get("status")
    snapshot = report.get("snapshot")
    if status in {"unavailable", "stale"} and snapshot is None:
        return report

    if status != "ok" or not isinstance(snapshot, dict) or snapshot.get("version") != 2:
        raise MonitoringValidationError("Снимок мониторинга должен иметь статус ok и версию 2.")

    if parse_iso_datetime(snapshot.get("captured_at")) is None:
        raise MonitoringValidationError("Снимок мониторинга требует корректный captured_at.")

    tcp_status = snapshot.get("tcp_status")
    if tcp_status not in {"ok", "partial", "unavailable"}:
        raise MonitoringValidationError("Недопустимый статус tcp_status.")

    links = snapshot.get("links")
    unattributed_tcp = snapshot.get("unattributed_tcp")
    if not isinstance(links, list):
        raise MonitoringValidationError("Поле snapshot.links должно быть списком.")
    if tcp_status == "unavailable":
        if len(links) != 0 or unattributed_tcp is not None:
            raise MonitoringValidationError("При tcp_status=unavailable связи и unattributed_tcp должны отсутствовать.")
    elif not _is_int(unattributed_tcp) or unattributed_tcp < 0:
        raise MonitoringValidationError("Поле unattributed_tcp должно быть неотрицательным целым числом.")

    for list_field in ("services", "networks", "events", "history"):
        items = snapshot.get(list_field)
        if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
            raise MonitoringValidationError(f"Поле snapshot.{list_field} должно быть списком объектов.")

    running = {
        service.get("service")
        for service in snapshot["services"]
        if service.get("state") == "running" and isinstance(service.get("service"), str)
    }

    for link in links:
        if not isinstance(link, dict):
            raise MonitoringValidationError("Элемент snapshot.links должен быть объектом.")
        port = link.get("port")
        connections = link.get("connections")
        if (
            not _is_int(port)
            or not 1 <= port <= 65535
            or not _is_int(connections)
            or not 1 <= connections <= 65535
            or link.get("source") not in running
            or link.get("target") not in running
        ):
            raise MonitoringValidationError("Связь snapshot.links противоречит набору запущенных служб.")

    enclave = snapshot.get("enclave")
    if isinstance(enclave, dict) and enclave.get("mode") == "gramine-direct" and "agent-runtime" not in running:
        raise MonitoringValidationError("Режим gramine-direct несовместим с остановленным agent-runtime.")

    return report
