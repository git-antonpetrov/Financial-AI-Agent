"""Проверяет валидацию отчётов, построение топологии, представления, кэш и маршруты мониторинга."""

import asyncio
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from threading import Event
from typing import Any
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from src.admin.client.backend.app import create_app
from src.admin.client.backend.monitoring import (
    MonitoringService,
    MonitoringValidationError,
    build_checks,
    build_enclave,
    build_logs,
    build_resources,
    build_services,
    build_summary,
    build_topology,
    is_service_fault,
    read_network_catalog,
    validate_report,
)
from src.admin.client.backend.remote import reports

IPC_SECRET = "monitoring-unit-secret"


class FakeClock:
    """Управляет монотонным временем для детерминированной проверки кэша и cooldown."""

    def __init__(self, start: float = 100.0) -> None:
        """Устанавливает начальное монотонное время."""
        self._mono = start
        self._utc = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    def monotonic(self) -> float:
        """Возвращает текущее монотонное время."""
        return self._mono

    def utc_now(self) -> datetime:
        """Возвращает текущее время UTC."""
        return self._utc

    def advance(self, seconds: float) -> None:
        """Сдвигает оба счётчика времени вперёд."""
        self._mono += seconds
        self._utc += timedelta(seconds=seconds)


def _sample_report() -> dict[str, Any]:
    """Возвращает валидный отчёт мониторинга версии 2 со всеми секциями."""
    return {
        "status": "ok",
        "core": {
            "checked_at": "2026-06-01T12:00:00Z",
            "started_at": "2026-06-01T10:00:00Z",
            "healthy": True,
            "authorized_api": True,
            "active_dialogs": 3,
            "running": 1,
            "queued": 0,
            "processed": 42,
            "errors": 1,
            "average_ms": 125.5,
            "subgraphs": [{"name": "bank", "processed": 40, "errors": 1, "average_ms": 120.0}],
        },
        "certificates": [
            {"name": "edge", "status": "valid", "expires_at": "2027-01-01T00:00:00Z"},
            {"name": "admin", "status": "expiring", "expires_at": "2026-06-10T00:00:00Z"},
            {"name": "missing", "status": "unavailable", "expires_at": None},
        ],
        "checks": [
            {"name": "PostgreSQL", "status": "ok", "latency_ms": 3.4, "checked_at": "2026-06-01T12:00:00Z"},
            {"name": "RAG", "status": "unavailable", "latency_ms": None, "checked_at": None},
        ],
        "network_catalog": [
            {
                "from": "clients",
                "to": "caddy-app",
                "network": "edge_net",
                "port": 443,
                "protocol": "HTTPS/mTLS",
                "ru": "Вход администраторов",
                "en": "Admin ingress",
                "boundary": "ingress",
                "label_ru": "Клиенты",
                "label_en": "Clients",
            },
            {
                "from": "caddy-app",
                "to": "app-server",
                "network": "admin_net",
                "port": 8000,
                "protocol": "HTTP",
                "ru": "Проксирование API",
                "en": "API proxy",
            },
            {
                "from": "app-server",
                "to": "agent-runtime",
                "network": None,
                "port": None,
                "protocol": "Unix socket",
                "ru": "Локальный сокет",
                "en": "Unix socket",
            },
        ],
        "snapshot": {
            "version": 2,
            "captured_at": "2026-06-01T12:00:00Z",
            "host": {
                "cpu_percent": 22.5,
                "cpu_count": 8,
                "memory_used": 4_000_000_000,
                "memory_total": 16_000_000_000,
                "disk_used": 25_000_000_000,
                "disk_total": 100_000_000_000,
                "rx_bytes": 10_000,
                "tx_bytes": 20_000,
                "rx_bps": 1000.0,
                "tx_bps": 2000.0,
                "uptime_seconds": 3600,
            },
            "services": [
                {
                    "service": "caddy-app",
                    "container": "fia-caddy-app",
                    "state": "running",
                    "health": "healthy",
                    "restarts": 0,
                    "networks": ["edge_net", "admin_net"],
                    "logs_available": True,
                },
                {
                    "service": "app-server",
                    "container": "fia-app-server",
                    "state": "running",
                    "health": "healthy",
                    "restarts": 1,
                    "networks": ["admin_net"],
                    "logs_available": True,
                },
                {
                    "service": "agent-runtime",
                    "container": "fia-agent-runtime",
                    "state": "running",
                    "health": "healthy",
                    "restarts": 0,
                    "networks": ["agent_runtime_net"],
                    "logs_available": True,
                },
                {
                    "service": "root-ca",
                    "container": "fia-root-ca",
                    "state": "exited",
                    "health": "none",
                    "restarts": 0,
                    "networks": [],
                    "logs_available": False,
                    "exit_code": 0,
                },
                {
                    "service": "orphan-worker",
                    "container": "fia-orphan",
                    "state": "exited",
                    "health": "none",
                    "restarts": 2,
                    "networks": [],
                    "logs_available": False,
                    "exit_code": 1,
                },
            ],
            "networks": [
                {"name": "pki_net", "internal": True, "subnets": ["10.0.9.0/24"]},
                {"name": "edge_net", "internal": False, "subnets": ["10.0.1.0/24"]},
                {"name": "admin_net", "internal": True, "subnets": ["10.0.2.0/24"]},
                {"name": "agent_runtime_net", "internal": True, "subnets": ["10.0.3.0/24"]},
            ],
            "tcp_status": "partial",
            "unattributed_tcp": 2,
            "links": [
                {
                    "source": "caddy-app",
                    "target": "app-server",
                    "port": 8000,
                    "connections": 4,
                    "expected": True,
                    "source_container": "fia-caddy-app",
                    "target_container": "fia-app-server",
                    "source_network": "admin_net",
                    "target_network": "admin_net",
                },
                {
                    "source": "caddy-app",
                    "target": "app-server",
                    "port": 9999,
                    "connections": 1,
                    "expected": False,
                    "source_container": "fia-caddy-app",
                    "target_container": "fia-app-server",
                    "source_network": "admin_net",
                    "target_network": "admin_net",
                },
            ],
            "events": [
                {
                    "at": f"2026-06-01T11:59:{i:02d}Z",
                    "service": "agent-runtime",
                    "level": "warning" if i % 2 else "info",
                    "category": "runtime",
                    "message": f"runtime event {i}",
                }
                for i in range(12)
            ]
            + [
                {
                    "at": "2026-06-01T12:00:00Z",
                    "service": "app-server",
                    "level": "error",
                    "category": "auth",
                    "message": "auth failure",
                }
            ],
            "enclave": {
                "mode": "gramine-direct",
                "read_only": True,
                "privileged": False,
                "no_new_privileges": True,
                "cap_drop_all": True,
                "seccomp": True,
                "manifest_verified": True,
                "manifest_sha256": "a" * 64,
                "allowed_connections": ["rag-api:8443"],
            },
            "history": [
                {
                    "at": "2026-06-01T11:59:00Z",
                    "cpu_percent": 15.0,
                    "memory_used": 8_000_000_000,
                    "rx_bps": 5000.0,
                    "tx_bps": 1500.0,
                }
            ],
        },
    }


def test_validate_report_accepts_valid_and_rejects_broken() -> None:
    """Подтверждает валидные отчёты и отклоняет противоречия инвариантов."""
    valid = _sample_report()
    assert validate_report(valid) is valid
    assert validate_report({"status": "stale", "snapshot": None, "certificates": [], "checks": []})["status"] == "stale"

    wrong_version = deepcopy(valid)
    wrong_version["snapshot"]["version"] = 1
    with pytest.raises(MonitoringValidationError):
        validate_report(wrong_version)

    bad_tcp = deepcopy(valid)
    bad_tcp["snapshot"]["tcp_status"] = "unavailable"
    with pytest.raises(MonitoringValidationError):
        validate_report(bad_tcp)

    stopped_enclave = deepcopy(valid)
    for svc in stopped_enclave["snapshot"]["services"]:
        if svc["service"] == "agent-runtime":
            svc["state"] = "exited"
    with pytest.raises(MonitoringValidationError):
        validate_report(stopped_enclave)

    bad_check = deepcopy(valid)
    bad_check["checks"] = [{"name": "PostgreSQL", "status": "ok", "checked_at": None}]
    with pytest.raises(MonitoringValidationError):
        validate_report(bad_check)


def test_topology_priority_root_ca_isolated_external_and_tones() -> None:
    """Строит карту сетей в приоритетном порядке с root-ca, изолированными и внешними узлами."""
    report = _sample_report()
    topo = build_topology(report)
    assert topo["available"] is True
    assert topo["partial_tcp"] is True
    assert topo["catalog_available"] is True
    assert topo["has_observed_links"] is True
    assert topo["enclave_active"] is True

    zone_names = [zone["name"] for zone in topo["zones"]]
    assert zone_names == ["edge_net", "admin_net", "agent_runtime_net", "pki_net", None, "_outside"]

    pki_zone = next(zone for zone in topo["zones"] if zone["name"] == "pki_net")
    assert [node["service"] for node in pki_zone["nodes"]] == ["root-ca"]
    assert pki_zone["nodes"][0]["fault"] is False

    isolated_zone = next(zone for zone in topo["zones"] if zone["kind"] == "isolated")
    assert [node["service"] for node in isolated_zone["nodes"]] == ["orphan-worker"]
    assert isolated_zone["nodes"][0]["fault"] is True

    outside_zone = next(zone for zone in topo["zones"] if zone["kind"] == "outside")
    assert outside_zone["nodes"][0]["external"] is True
    assert outside_zone["nodes"][0]["ingress"] is True
    assert outside_zone["nodes"][0]["label_ru"] == "Клиенты"

    tones = {(r["from_service"], r["to_service"], r["port"]): r["tone"] for r in topo["routes"]}
    assert tones[("caddy-app", "app-server", 8000)] == "observed_expected"
    assert tones[("caddy-app", "app-server", 9999)] == "observed_unexpected"
    assert tones[("clients", "caddy-app", 443)] == "documented_only"
    assert ("app-server", "agent-runtime", None) not in tones  # target network is None != agent_runtime_net

    # Проверяем отбрасывание несовместимого каталога.
    assert read_network_catalog([{"from": "a", "to": "b", "network": "edge_net", "port": None}]) is None

    # При отсутствии root-ca в services он добавляется в pki_net со state='missing'.
    no_issuer = _sample_report()
    no_issuer["snapshot"]["services"] = [
        svc for svc in no_issuer["snapshot"]["services"] if svc["service"] != "root-ca"
    ]
    no_issuer_topo = build_topology(no_issuer)
    missing_pki = next(zone for zone in no_issuer_topo["zones"] if zone["name"] == "pki_net")
    assert missing_pki["nodes"][0]["service"] == "root-ca"
    assert missing_pki["nodes"][0]["state"] == "missing"


def test_views_calculations_and_filters() -> None:
    """Проверяет расчёт ресурсов, неисправностей служб, фильтрацию логов и срез анклава."""
    report = _sample_report()
    assert is_service_fault({"service": "root-ca", "state": "exited", "exit_code": 0, "health": "none"}) is False
    assert is_service_fault({"service": "root-ca", "state": "exited", "exit_code": 1, "health": "none"}) is True
    assert is_service_fault({"service": "document-storage-init", "state": "exited", "exit_code": 0, "health": "none"}) is False
    assert is_service_fault({"service": "document-storage-init", "state": "exited", "exit_code": 1, "health": "none"}) is True

    summary = build_summary(report)
    assert summary["services_running"] == 3
    assert summary["services_total"] == 5
    assert summary["services_faults"] == 1
    assert summary["checks_ok"] == 1
    assert summary["certificates_valid"] == 1
    assert summary["certificates_expiring"] == 1
    assert summary["enclave_active"] is True

    resources = build_resources(report)
    assert resources["host"]["memory_percent"] == 25.0
    assert resources["host"]["disk_percent"] == 25.0
    assert resources["host"]["peak_rx_tx_bps"] == 5000.0
    assert resources["history"][0]["memory_percent"] == 50.0
    assert resources["units"]["network_rate"] == "bytes_per_second"

    services = build_services(report)
    assert services["running_count"] == 3
    assert services["fault_count"] == 1

    logs = build_logs(report, service="agent-runtime", level="warning", limit=3)
    assert logs["total_matched"] == 6
    assert len(logs["items"]) == 3
    assert logs["items"][0]["at"] > logs["items"][1]["at"]
    assert "root-ca" in logs["logs_unavailable_services"]

    checks = build_checks(report)
    assert any(item["is_rag"] for item in checks["checks"])

    enclave = build_enclave(report)
    assert enclave["active"] is True
    assert enclave["logs_available"] is True
    assert len(enclave["events"]) == 10
    assert enclave["events"][0]["at"] > enclave["events"][-1]["at"]


def test_monitoring_service_cache_single_flight_cooldown_and_generation_reset() -> None:
    """Проверяет кэширование, single-flight, cooldown для refresh и сброс кэша при смене сессии."""
    clock = FakeClock()
    app = create_app(IPC_SECRET)
    remote = app.state.remote_client
    remote.access_token = "tok"
    remote._authenticated_server_url = "https://admin.example.test"
    service = MonitoringService(remote, clock=clock)

    entered, release = Event(), Event()
    calls = 0

    def slow_read(*args: object, **kwargs: object) -> dict[str, Any]:
        """Имитирует сетевой запрос отчёта мониторинга с синхронизацией."""
        nonlocal calls
        calls += 1
        if calls == 1:
            entered.set()
            assert release.wait(5)
        return _sample_report()

    async def scenario() -> None:
        with patch.object(reports, "read_dashboard", side_effect=slow_read):
            first = asyncio.create_task(service.get_report())
            await asyncio.to_thread(entered.wait, 5)
            second = asyncio.create_task(service.get_report())
            release.set()
            r1, r2 = await asyncio.gather(first, second)
            assert r1 is r2
            assert calls == 1

            # Повтор в пределах TTL (5 с) использует кэш.
            clock.advance(2.0)
            await service.get_report()
            assert calls == 1

            # Первый refresh=True обновляет кэш, второй через 0.5 с поглощается cooldown (1 с).
            await service.get_report(refresh=True)
            assert calls == 2
            clock.advance(0.5)
            await service.get_report(refresh=True)
            assert calls == 2
            clock.advance(0.6)
            await service.get_report(refresh=True)
            assert calls == 3

            # Смена поколения сессии сбрасывает кэш немедленно.
            remote._session_generation += 1
            await service.get_report()
            assert calls == 4

    asyncio.run(scenario())


def test_monitoring_api_endpoints_and_validation_failure() -> None:
    """Проверяет полный и специализированные маршруты мониторинга и 502 при битом отчёте."""
    app = create_app(IPC_SECRET)
    remote = app.state.remote_client
    remote.access_token = "tok"
    remote._authenticated_server_url = "https://admin.example.test"
    sample = _sample_report()

    with (
        patch.object(reports, "read_dashboard", return_value=sample) as read_mock,
        TestClient(app, headers={"X-Local-Secret": IPC_SECRET}) as client,
    ):
        full = client.get("/api/local/monitoring").json()
        assert full["status"] == "ok"
        assert full["snapshot"]["events"] == []
        assert "topology" in full and "resources" in full and "units" in full

        full_with_logs = client.get("/api/local/monitoring?include_logs=true").json()
        assert len(full_with_logs["snapshot"]["events"]) == 13

        assert client.get("/api/local/monitoring/summary").json()["services_running"] == 3
        assert client.get("/api/local/monitoring/resources").json()["host"]["memory_percent"] == 25.0
        assert client.get("/api/local/monitoring/services").json()["total_count"] == 5
        assert client.get("/api/local/monitoring/topology").json()["enclave_active"] is True
        logs_res = client.get("/api/local/monitoring/logs?service=app-server&level=error&limit=5")
        assert logs_res.status_code == 200 and len(logs_res.json()["items"]) == 1
        assert client.get("/api/local/monitoring/logs?limit=301").status_code == 422
        assert client.get("/api/local/monitoring/checks").json()["checks"][0]["name"] == "PostgreSQL"
        assert len(client.get("/api/local/monitoring/enclave").json()["events"]) == 10
        # Все 9 запросов обслужились одним кэшированным снимком.
        assert read_mock.call_count == 1

    app.state.monitoring.invalidate()
    with (
        patch.object(reports, "read_dashboard", return_value={"status": "ok", "snapshot": {"version": 1}}),
        TestClient(app, headers={"X-Local-Secret": IPC_SECRET}) as client,
    ):
        assert client.get("/api/local/monitoring").status_code == 502


def test_topology_preserves_server_expected_false_and_counts_unattributed_unexpected() -> None:
    """Не маскирует серверный expected=False по каталогу и учитывает неатрибутированные связи."""
    report = _sample_report()
    report["snapshot"]["tcp_status"] = "ok"
    report["snapshot"]["links"] = [
        # Связь присутствует в network_catalog (caddy-app -> app-server:8000), но сервер пометил expected=False.
        {
            "source": "caddy-app",
            "target": "app-server",
            "port": 8000,
            "connections": 3,
            "expected": False,
            "source_container": "fia-caddy-app",
            "target_container": "fia-app-server",
            "source_network": "admin_net",
            "target_network": "admin_net",
        },
        # Неожиданная связь с неполной атрибуцией (source_network=None).
        {
            "source": "caddy-app",
            "target": "app-server",
            "port": 7777,
            "connections": 5,
            "expected": False,
            "source_container": "fia-caddy-app",
            "target_container": "fia-app-server",
            "source_network": None,
            "target_network": "admin_net",
        },
    ]

    topo = build_topology(report)
    assert topo["captured_at"].endswith("+00:00")
    assert topo["partial_tcp"] is True
    assert topo["unexpected_links_count"] == 8

    route_8000 = next(
        route
        for route in topo["routes"]
        if route["from_service"] == "caddy-app" and route["to_service"] == "app-server" and route["port"] == 8000
    )
    assert route_8000["documented"] is True
    assert route_8000["expected"] is False
    assert route_8000["tone"] == "observed_unexpected"

    summary = build_summary(report)
    assert summary["unexpected_tcp_connections"] == 8


def test_monitoring_service_invalidates_inflight_on_logout() -> None:
    """Отбрасывает и не кэширует результат in-flight запроса мониторинга после logout."""
    from fastapi import HTTPException

    clock = FakeClock()
    app = create_app(IPC_SECRET)
    remote = app.state.remote_client
    remote.access_token = "tok"
    remote._authenticated_server_url = "https://admin.example.test"
    service = MonitoringService(remote, clock=clock)
    entered, release = Event(), Event()

    def slow_read(*args: object, **kwargs: object) -> dict[str, Any]:
        entered.set()
        assert release.wait(5)
        return _sample_report()

    async def scenario() -> None:
        with patch.object(reports, "read_dashboard", side_effect=slow_read):
            task = asyncio.create_task(service.get_report())
            await asyncio.to_thread(entered.wait, 5)
            remote.logout()
            service.invalidate()
            release.set()
            with pytest.raises(HTTPException) as exc_info:
                await task
            assert exc_info.value.status_code == 401
            assert service._cached_report is None
            assert service._inflight_task is None

    asyncio.run(scenario())


def test_monitoring_service_invalidate_raises_401_for_coalesced_and_propagates_external_cancel() -> None:
    """Переводит отмену от invalidate() в 401 для всех ожидающих и сохраняет внешнюю отмену."""
    from fastapi import HTTPException

    clock = FakeClock()
    app = create_app(IPC_SECRET)
    remote = app.state.remote_client
    remote.access_token = "tok"
    remote._authenticated_server_url = "https://admin.example.test"
    service = MonitoringService(remote, clock=clock)
    entered, release = Event(), Event()

    def slow_read(*args: object, **kwargs: object) -> dict[str, Any]:
        entered.set()
        assert release.wait(5)
        return _sample_report()

    async def scenario() -> None:
        with patch.object(reports, "read_dashboard", side_effect=slow_read):
            first = asyncio.create_task(service.get_report())
            await asyncio.to_thread(entered.wait, 5)
            second = asyncio.create_task(service.get_report())
            await asyncio.sleep(0)
            service.invalidate()
            release.set()
            for task in (first, second):
                with pytest.raises(HTTPException) as exc_info:
                    await task
                assert exc_info.value.status_code == 401

        entered.clear()
        release.clear()
        with patch.object(reports, "read_dashboard", side_effect=slow_read):
            outer = asyncio.create_task(service.get_report())
            await asyncio.to_thread(entered.wait, 5)
            outer.cancel()
            release.set()
            with pytest.raises(asyncio.CancelledError):
                await outer

    asyncio.run(scenario())
