"""Проверяет машину состояний, часы, backoff, сон, single-flight и сброс сессии в SessionMonitor."""

import asyncio
from datetime import datetime, timedelta, timezone
from threading import Event
from unittest.mock import MagicMock

import pytest

from src.admin.client.backend.documents.jobs import DocumentJobs
from src.admin.client.backend.remote.errors import RemoteClientError, SessionExpiredError
from src.admin.client.backend.remote.session import RemoteAdminClient
from src.admin.client.backend.security.identity import EnrollmentError, WindowsIdentity
from src.admin.client.backend.session.monitor import SessionMonitor
from src.admin.client.backend.session.state import (
    PROBE_INTERVAL_SECONDS,
    RENEWAL_INITIAL_DELAY_SECONDS,
    RENEWAL_INTERVAL_SECONDS,
    STALE_AFTER_SECONDS,
)


class FakeClock:
    """Управляет монотонным и системным временем UTC в тестах без реальных задержек."""

    def __init__(self, start_mono: float = 1000.0) -> None:
        """Инициализирует детерминированные часы заданным значением."""
        self._mono = start_mono
        self._utc = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    def monotonic(self) -> float:
        """Возвращает текущее искусственное монотонное время."""
        return self._mono

    def utc_now(self) -> datetime:
        """Возвращает текущее искусственное время UTC."""
        return self._utc

    def advance(self, seconds: float, *, wall_delta: float | None = None) -> None:
        """Сдвигает монотонные и при необходимости независимо системные часы."""
        self._mono += seconds
        delta = seconds if wall_delta is None else wall_delta
        self._utc += timedelta(seconds=delta)


def _make_client(*, authenticated: bool = False, mtls_configured: bool = True) -> RemoteAdminClient:
    """Создаёт изолированный клиент с настраиваемой сессией и статусом mTLS."""
    client = RemoteAdminClient()
    if authenticated:
        client.access_token = "unit-access-token"
        client._authenticated_server_url = "https://admin.example.test"
        client.username = "admin"
        client.role = "admin"
    identity = WindowsIdentity("A" * 40, "", "", "") if mtls_configured else None
    client._get_windows_identity_status = staticmethod(lambda: identity)  # type: ignore[method-assign]
    return client


def test_unauthenticated_monitor_skips_background_checks() -> None:
    """Не выполняет удалённые проверки подключения и автопродления до входа."""
    clock = FakeClock()
    client = _make_client(authenticated=False)
    client.probe_mtls = MagicMock(return_value=True)  # type: ignore[method-assign]
    renew = MagicMock(return_value={"status": "not_due"})
    monitor = SessionMonitor(client, DocumentJobs(client), clock=clock, renew_fn=renew)

    async def scenario() -> None:
        clock.advance(10.0)
        await monitor.tick()
        snap = monitor.snapshot()
        assert snap["authenticated"] is False
        assert snap["connection"]["state"] == "unknown"
        assert snap["connection"]["reason"] == "unauthenticated"
        assert snap["renewal"]["state"] == "idle"
        client.probe_mtls.assert_not_called()  # type: ignore[attr-defined]
        renew.assert_not_called()

    asyncio.run(scenario())


def test_probe_state_machine_backoff_and_stale_timeout() -> None:
    """Проверяет переходы connected, unreachable, mtls_rejected, stale и расписание backoff."""
    clock = FakeClock()
    client = _make_client(authenticated=True, mtls_configured=True)
    outcomes: list[bool | None] = [True, None, None, False, None, None, True]
    probe_mock = MagicMock(side_effect=outcomes)
    client.probe_mtls = probe_mock  # type: ignore[method-assign]
    renew = MagicMock(return_value={"status": "not_due"})
    monitor = SessionMonitor(client, DocumentJobs(client), clock=clock, renew_fn=renew)

    async def scenario() -> None:
        await monitor.tick()
        snap = monitor.snapshot()
        assert snap["connection"]["state"] == "connected"
        assert snap["connection"]["reason"] == "verified"
        assert snap["connection"]["consecutive_failures"] == 0
        assert snap["connection"]["next_check_in_seconds"] == PROBE_INTERVAL_SECONDS
        assert snap["mtls_verified"] is True

        # Проходит больше порога устаревания без новых проверок: снимок помечается stale.
        clock.advance(STALE_AFTER_SECONDS + 1.0)
        stale_snap = monitor.snapshot()
        assert stale_snap["connection"]["state"] == "stale"
        assert stale_snap["connection"]["stale"] is True
        assert stale_snap["connection"]["reason"] == "stale_timeout"

        # Проверка сбоев и backoff: 10 -> 20 -> 40 -> 60 -> 60.
        expected_backoffs = [
            ("unreachable", "network_error", 10.0),
            ("unreachable", "network_error", 20.0),
            ("mtls_rejected", "mtls_rejected", 40.0),
            ("unreachable", "network_error", 60.0),
            ("unreachable", "network_error", 60.0),
        ]
        for state, reason, delay in expected_backoffs:
            await monitor.trigger_probe()
            snap = monitor.snapshot()
            assert snap["connection"]["state"] == state
            assert snap["connection"]["reason"] == reason
            assert snap["connection"]["next_check_in_seconds"] == delay

        # Успех сбрасывает счётчик сбоев и возвращает интервал 30 с.
        await monitor.trigger_probe()
        recovered = monitor.snapshot()
        assert recovered["connection"]["state"] == "connected"
        assert recovered["connection"]["consecutive_failures"] == 0
        assert recovered["connection"]["next_check_in_seconds"] == PROBE_INTERVAL_SECONDS

    asyncio.run(scenario())


def test_probe_enrollment_required_and_session_expired() -> None:
    """Фиксирует enrollment_required без сети и session_expired без автоповтора."""
    clock = FakeClock()
    client = _make_client(authenticated=True, mtls_configured=False)
    client.probe_mtls = MagicMock(side_effect=SessionExpiredError("expired"))  # type: ignore[method-assign]
    monitor = SessionMonitor(client, DocumentJobs(client), clock=clock, renew_fn=lambda _: {"status": "not_due"})

    async def scenario() -> None:
        await monitor.trigger_probe()
        snap = monitor.snapshot()
        assert snap["connection"]["state"] == "enrollment_required"
        assert snap["connection"]["reason"] == "enrollment_required"
        client.probe_mtls.assert_not_called()  # type: ignore[attr-defined]

        # Включаем сертификат и моделируем истечение сессии на сервере.
        identity = WindowsIdentity("A" * 40, "", "", "")
        client._get_windows_identity_status = staticmethod(lambda: identity)  # type: ignore[method-assign]
        with pytest.raises(SessionExpiredError):
            await monitor.trigger_probe()
        expired = monitor.snapshot()
        assert expired["connection"]["state"] == "session_expired"
        assert expired["connection"]["reason"] == "session_expired"
        assert expired["connection"]["next_check_in_seconds"] is None

    asyncio.run(scenario())


def test_wake_and_clock_jump_trigger_stale_and_immediate_checks() -> None:
    """Реагирует на сон и скачок системных часов немедленной проверкой подключения и продления."""
    clock = FakeClock()
    client = _make_client(authenticated=True, mtls_configured=True)
    probe_mock = MagicMock(return_value=True)
    client.probe_mtls = probe_mock  # type: ignore[method-assign]
    renew_mock = MagicMock(return_value={"status": "not_due"})
    monitor = SessionMonitor(client, DocumentJobs(client), clock=clock, renew_fn=renew_mock)

    async def scenario() -> None:
        await monitor.tick()
        assert probe_mock.call_count == 1
        assert renew_mock.call_count == 0

        # Пробуждение после сна: большой скачок монотонного времени (> 15 с).
        clock.advance(20.0)
        await monitor.tick()
        assert probe_mock.call_count == 2
        assert renew_mock.call_count == 1
        assert any(
            event["reason"] == "wake_detected" and event["connection"]["state"] == "stale"
            for event in monitor._history
        )

        # Скачок системных часов при малом сдвиге монотонных часов.
        clock.advance(2.0, wall_delta=120.0)
        await monitor.tick()
        assert probe_mock.call_count == 3
        assert renew_mock.call_count == 2
        assert any(
            event["reason"] == "clock_jump" and event["connection"]["state"] == "stale"
            for event in monitor._history
        )

    asyncio.run(scenario())


def test_renewal_backoff_and_relogin_required() -> None:
    """Проверяет расписание автопродления, экспоненциальный backoff и остановку при relogin."""
    clock = FakeClock()
    client = _make_client(authenticated=True, mtls_configured=True)
    client.probe_mtls = MagicMock(return_value=True)  # type: ignore[method-assign]
    outcomes: list[object] = [
        {"status": "not_due"},
        RemoteClientError("network"),
        EnrollmentError("store busy"),
        {"status": "renewed"},
        SessionExpiredError("relogin"),
    ]

    def renew_side_effect(_submit: object) -> dict[str, str]:
        """Возвращает очередной исход автопродления из сценария."""
        item = outcomes.pop(0)
        if isinstance(item, Exception):
            raise item
        return item  # type: ignore[return-value]

    monitor = SessionMonitor(client, DocumentJobs(client), clock=clock, renew_fn=renew_side_effect)

    async def scenario() -> None:
        clock.advance(RENEWAL_INITIAL_DELAY_SECONDS)
        await monitor.tick()
        snap = monitor.snapshot()
        assert snap["renewal"]["state"] == "not_due"
        assert snap["renewal"]["next_check_in_seconds"] == RENEWAL_INTERVAL_SECONDS
        assert snap["renewal"]["warning"] is None

        with pytest.raises(RemoteClientError):
            await monitor.trigger_renewal()
        snap = monitor.snapshot()
        assert snap["renewal"]["state"] == "failed"
        assert snap["renewal"]["warning"] == "renewal_failed"
        assert snap["renewal"]["next_check_in_seconds"] == 60.0

        with pytest.raises(EnrollmentError):
            await monitor.trigger_renewal()
        snap = monitor.snapshot()
        assert snap["renewal"]["state"] == "failed"
        assert snap["renewal"]["next_check_in_seconds"] == 120.0

        res = await monitor.trigger_renewal()
        assert res == {"status": "renewed"}
        snap = monitor.snapshot()
        assert snap["renewal"]["state"] == "renewed"
        assert snap["renewal"]["warning"] is None
        assert snap["renewal"]["consecutive_failures"] == 0
        assert snap["renewal"]["next_check_in_seconds"] == RENEWAL_INTERVAL_SECONDS

        with pytest.raises(SessionExpiredError):
            await monitor.trigger_renewal()
        snap = monitor.snapshot()
        assert snap["renewal"]["state"] == "sign_in_required"
        assert snap["renewal"]["warning"] == "relogin_required"
        assert snap["renewal"]["next_check_in_seconds"] is None

    asyncio.run(scenario())


def test_single_flight_coalesces_concurrent_probes_and_renewals() -> None:
    """Объединяет параллельные проверки подключения и продления в одну выполняемую задачу."""
    clock = FakeClock()
    client = _make_client(authenticated=True, mtls_configured=True)
    probe_entered, probe_release = Event(), Event()
    renew_entered, renew_release = Event(), Event()
    probe_calls = 0
    renew_calls = 0

    def slow_probe() -> bool:
        """Удерживает первую проверку mTLS до запуска второго параллельного вызова."""
        nonlocal probe_calls
        probe_calls += 1
        probe_entered.set()
        assert probe_release.wait(5)
        return True

    def slow_renew(_submit: object) -> dict[str, str]:
        """Удерживает первое продление сертификата до запуска второго параллельного вызова."""
        nonlocal renew_calls
        renew_calls += 1
        renew_entered.set()
        assert renew_release.wait(5)
        return {"status": "renewed"}

    client.probe_mtls = slow_probe  # type: ignore[method-assign]
    monitor = SessionMonitor(client, DocumentJobs(client), clock=clock, renew_fn=slow_renew)

    async def scenario() -> None:
        first_probe = asyncio.create_task(monitor.trigger_probe())
        await asyncio.to_thread(probe_entered.wait, 5)
        second_probe = asyncio.create_task(monitor.trigger_probe())
        probe_release.set()
        results_probe = await asyncio.gather(first_probe, second_probe)
        assert results_probe == [True, True]
        assert probe_calls == 1

        first_renew = asyncio.create_task(monitor.trigger_renewal())
        await asyncio.to_thread(renew_entered.wait, 5)
        second_renew = asyncio.create_task(monitor.trigger_renewal())
        renew_release.set()
        results_renew = await asyncio.gather(first_renew, second_renew)
        assert results_renew == [{"status": "renewed"}, {"status": "renewed"}]
        assert renew_calls == 1

    asyncio.run(scenario())


def test_logout_resets_state_and_discards_stale_probe_response() -> None:
    """Очищает состояние при выходе и игнорирует запоздалый ответ прежней сессии."""
    clock = FakeClock()
    client = _make_client(authenticated=True, mtls_configured=True)
    entered, release = Event(), Event()

    def slow_probe() -> bool:
        """Завершает проверку уже после выхода из сеанса."""
        entered.set()
        assert release.wait(5)
        return True

    client.probe_mtls = slow_probe  # type: ignore[method-assign]
    monitor = SessionMonitor(client, DocumentJobs(client), clock=clock, renew_fn=lambda _: {"status": "not_due"})

    async def scenario() -> None:
        task = asyncio.create_task(monitor.trigger_probe())
        await asyncio.to_thread(entered.wait, 5)
        client.logout()
        snap_after_logout = monitor.snapshot()
        assert snap_after_logout["authenticated"] is False
        assert snap_after_logout["connection"]["state"] == "unknown"
        assert snap_after_logout["connection"]["reason"] == "unauthenticated"
        assert snap_after_logout["renewal"]["state"] == "idle"
        assert snap_after_logout["mtls_verified"] is None

        release.set()
        with pytest.raises(SessionExpiredError):
            await task
        final_snap = monitor.snapshot()
        assert final_snap["authenticated"] is False
        assert final_snap["connection"]["state"] == "unknown"
        assert final_snap["mtls_verified"] is None

    asyncio.run(scenario())


def test_renewal_unexpected_exception_resets_in_progress_and_sets_backoff() -> None:
    """Сбрасывает in_progress и назначает backoff при неожиданном исключении в renew_fn."""
    clock = FakeClock()
    client = _make_client(authenticated=True, mtls_configured=True)

    def broken_renew(_submit: object) -> dict[str, str]:
        raise RuntimeError("unexpected storage error")

    monitor = SessionMonitor(client, DocumentJobs(client), clock=clock, renew_fn=broken_renew)

    async def scenario() -> None:
        with pytest.raises(RuntimeError, match="unexpected storage error"):
            await monitor.trigger_renewal()
        snap = monitor.snapshot()
        assert snap["renewal"]["in_progress"] is False
        assert snap["renewal"]["state"] == "failed"
        assert snap["renewal"]["warning"] == "renewal_failed"
        assert snap["renewal"]["consecutive_failures"] == 1
        assert snap["renewal"]["next_check_in_seconds"] == 60.0
        assert monitor._renewal_task is None

    asyncio.run(scenario())


def test_logout_cancels_active_probe_and_renewal_and_discards_late_renewal() -> None:
    """Отменяет активные задачи проверки и продления при выходе и не записывает запоздалый ответ."""
    clock = FakeClock()
    client = _make_client(authenticated=True, mtls_configured=True)
    probe_entered, probe_release = Event(), Event()
    renew_entered, renew_release = Event(), Event()

    def slow_probe() -> bool:
        probe_entered.set()
        assert probe_release.wait(5)
        return True

    def slow_renew(_submit: object) -> dict[str, str]:
        renew_entered.set()
        assert renew_release.wait(5)
        return {"status": "renewed"}

    client.probe_mtls = slow_probe  # type: ignore[method-assign]
    monitor = SessionMonitor(client, DocumentJobs(client), clock=clock, renew_fn=slow_renew)

    async def scenario() -> None:
        probe_task = asyncio.create_task(monitor.trigger_probe())
        renew_task = asyncio.create_task(monitor.trigger_renewal())
        await asyncio.to_thread(probe_entered.wait, 5)
        await asyncio.to_thread(renew_entered.wait, 5)
        internal_probe = monitor._probe_task
        internal_renew = monitor._renewal_task
        assert internal_probe is not None and internal_renew is not None

        client.logout()
        monitor.snapshot()
        assert monitor._probe_task is None
        assert monitor._renewal_task is None

        probe_release.set()
        renew_release.set()
        await asyncio.gather(probe_task, renew_task, return_exceptions=True)
        assert internal_probe.cancelled() or internal_probe.done()
        assert internal_renew.cancelled() or internal_renew.done()

        final_snap = monitor.snapshot()
        assert final_snap["authenticated"] is False
        assert final_snap["connection"]["state"] == "unknown"
        assert final_snap["renewal"]["state"] == "idle"
        assert final_snap["renewal"]["in_progress"] is False

    asyncio.run(scenario())


def test_mtls_status_route_with_active_monitor_and_no_secret_leakage() -> None:
    """Проверяет GET /api/local/auth/mtls/status в TestClient и отсутствие секретов в снимках."""
    import json
    from fastapi.testclient import TestClient
    from src.admin.client.backend.app import create_app

    secret = "super-ipc-secret-value"
    app = create_app(secret)
    remote = app.state.remote_client
    remote.access_token = "secret-access-token-value"
    remote.refresh_token = "secret-refresh-token-value"
    remote._authenticated_server_url = "https://admin.example.test"

    with TestClient(app, headers={"X-Local-Secret": secret}) as test_client:
        response = test_client.get("/api/local/auth/mtls/status")
        assert response.status_code == 200
        status_payload = response.json()
        assert "connection" in status_payload and "renewal" in status_payload
        state_payload = test_client.get("/ipc/state").json()

    serialized = json.dumps({"status": status_payload, "state": state_payload})
    for leaked in (secret, "secret-access-token-value", "secret-refresh-token-value"):
        assert leaked not in serialized
