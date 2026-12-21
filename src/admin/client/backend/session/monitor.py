"""Управляет фоновым мониторингом сессии, автопродлением сертификата и потоком снимков."""

import asyncio
from collections import deque
from collections.abc import AsyncIterator, Callable
from contextlib import suppress
from datetime import datetime
from typing import Any
from uuid import uuid4

from ..documents.jobs import DocumentJobs
from ..remote.errors import RemoteClientError, SessionExpiredError
from ..remote.session import RemoteAdminClient
from ..security.identity import EnrollmentError, renew_windows_identity
from .state import (
    LOOP_TICK_SECONDS,
    PROBE_INTERVAL_SECONDS,
    RENEWAL_INTERVAL_SECONDS,
    STALE_AFTER_SECONDS,
    WAKE_OR_CLOCK_JUMP_THRESHOLD_SECONDS,
    Clock,
    ConnectionReason,
    ConnectionStatus,
    RenewalStatus,
    SystemClock,
    iso_utc,
    probe_backoff_seconds,
    renewal_backoff_seconds,
)

RenewHandler = Callable[[Callable[..., tuple[str, str]]], dict[str, str]]


class SessionMonitor:
    """Публикует согласованные снимки приложения и координирует фоновые проверки сеанса."""

    def __init__(
        self,
        client: RemoteAdminClient,
        jobs: DocumentJobs,
        *,
        clock: Clock | None = None,
        renew_fn: RenewHandler | None = None,
        on_session_change: Callable[[], None] | None = None,
    ) -> None:
        """Создаёт монитор одного экземпляра приложения с инъектируемыми часами."""
        self.client = client
        self.jobs = jobs
        self.clock: Clock = clock if clock is not None else SystemClock()
        self._renew_fn: RenewHandler = renew_fn if renew_fn is not None else renew_windows_identity
        self._on_session_change = on_session_change
        self.instance_id = uuid4().hex
        self.session_id = uuid4().hex
        self.sequence = 0
        self._identity = client.public_identity()
        self._verified: bool | None = None
        self._history: deque[dict[str, Any]] = deque(maxlen=32)
        self._changed = asyncio.Event()
        self._wakeup = asyncio.Event()
        self._closed = False

        now_mono = self.clock.monotonic()
        self._last_tick_mono = now_mono
        self._last_tick_utc: datetime = self.clock.utc_now()

        _, authenticated, _, _ = self._identity
        self._connection = ConnectionStatus()
        self._connection.reset(authenticated=authenticated, now_mono=now_mono)
        self._renewal = RenewalStatus()
        self._renewal.reset(authenticated=authenticated, now_mono=now_mono)

        self._probe_task: asyncio.Task[bool | None] | None = None
        self._probe_session_id: str | None = None
        self._renewal_task: asyncio.Task[dict[str, str]] | None = None
        self._renewal_session_id: str | None = None
        self._loop_task: asyncio.Task[None] | None = None

        self._publish("startup")
        jobs.changed = self.publish

    def snapshot(self) -> dict[str, Any]:
        """Синхронизирует поколение сеанса, проверяет устаревание и возвращает последний снимок."""
        self._sync_identity()
        self._check_stale()
        return self._history[-1]

    @property
    def generation(self) -> int:
        """Возвращает внутреннее поколение последнего снимка без повторного чтения транспорта."""
        return self._identity[0]

    def publish(self, reason: str) -> None:
        """Обновляет снимок после локальной команды или изменения задания."""
        self.snapshot()
        self._publish(reason)

    def probe(self, session_id: str, verified: bool | None) -> None:
        """Принимает результат внешней проверки подключения только в исходном сеансе."""
        if self.snapshot()["session_id"] != session_id:
            return
        self._apply_probe_result(verified)
        self._publish("mtls")

    def mtls_status(
        self,
        client: RemoteAdminClient | None = None,
        *,
        base_status: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Возвращает локальный статус mTLS и кэшированное состояние подключения без сетевых запросов."""
        active_client = client if client is not None else self.client
        base = base_status if base_status is not None else active_client.get_mtls_status()
        snap = self.snapshot()
        connection = snap["connection"]
        renewal = snap["renewal"]
        return {
            **base,
            "connected": connection["state"] == "connected",
            "certificate_verified": snap["mtls_verified"],
            "connection_state": connection["state"],
            "reason": connection["reason"],
            "stale": connection["stale"],
            "checking": connection["checking"],
            "last_success_at": connection["last_success_at"],
            "last_attempt_at": connection["last_attempt_at"],
            "connection": connection,
            "renewal": renewal,
        }

    async def start(self) -> None:
        """Запускает фоновый цикл мониторинга подключения и автопродления сертификата."""
        if self._closed or (self._loop_task is not None and not self._loop_task.done()):
            return
        self._last_tick_mono = self.clock.monotonic()
        self._last_tick_utc = self.clock.utc_now()
        self._loop_task = asyncio.create_task(self._background_loop())

    def close(self) -> None:
        """Останавливает цикл событий и освобождает подписки синхронно."""
        self._closed = True
        self._changed.set()
        self._wakeup.set()
        for task in (self._loop_task, self._probe_task, self._renewal_task):
            if task is not None and not task.done():
                task.cancel()

    async def aclose(self) -> None:
        """Останавливает фоновый цикл и дожидается отмены активных задач."""
        self.close()
        tasks = [task for task in (self._loop_task, self._probe_task, self._renewal_task) if task is not None]
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        self._loop_task = None
        self._probe_task = None
        self._renewal_task = None

    async def trigger_probe(self) -> bool | None:
        """Запускает или коалесцирует проверку mTLS-подключения в текущей сессии."""
        snap = self.snapshot()
        if not snap["authenticated"]:
            raise SessionExpiredError("Session expired")
        session_id = snap["session_id"]
        if (
            self._probe_task is not None
            and not self._probe_task.done()
            and self._probe_session_id == session_id
        ):
            task = self._probe_task
        else:
            self._probe_session_id = session_id
            task = asyncio.create_task(self._run_probe(session_id))
            self._probe_task = task
        try:
            return await task
        except asyncio.CancelledError:
            current = asyncio.current_task()
            if current is not None and current.cancelling():
                raise
            raise SessionExpiredError("Session changed") from None

    async def trigger_renewal(
        self,
        *,
        client: RemoteAdminClient | None = None,
        renew_fn: RenewHandler | None = None,
    ) -> dict[str, str]:
        """Запускает или коалесцирует продление сертификата устройства в текущей сессии."""
        active_client = client if client is not None else self.client
        active_renew = renew_fn if renew_fn is not None else self._renew_fn
        if not active_client.is_authenticated():
            raise SessionExpiredError("Войди с паролем и кодом 2FA для продления сертификата.")
        snap = self.snapshot()
        session_id = snap["session_id"]
        if (
            self._renewal_task is not None
            and not self._renewal_task.done()
            and self._renewal_session_id == session_id
        ):
            task = self._renewal_task
        else:
            self._renewal_session_id = session_id
            task = asyncio.create_task(self._run_renewal(session_id, active_client, active_renew))
            self._renewal_task = task
        try:
            return await task
        except asyncio.CancelledError:
            current = asyncio.current_task()
            if current is not None and current.cancelling():
                raise
            raise SessionExpiredError("Session changed") from None

    async def tick(self) -> None:
        """Выполняет один шаг фонового планировщика по текущим часам монитора."""
        now_mono = self.clock.monotonic()
        now_utc = self.clock.utc_now()
        delta_mono = now_mono - self._last_tick_mono
        delta_wall = (now_utc - self._last_tick_utc).total_seconds()
        self._last_tick_mono = now_mono
        self._last_tick_utc = now_utc

        self.snapshot()
        _, authenticated, _, _ = self._identity
        if not authenticated:
            return

        clock_jump = abs(delta_wall - delta_mono) > WAKE_OR_CLOCK_JUMP_THRESHOLD_SECONDS
        wake_detected = delta_mono > WAKE_OR_CLOCK_JUMP_THRESHOLD_SECONDS
        if clock_jump or wake_detected:
            reason: ConnectionReason = "clock_jump" if clock_jump else "wake_detected"
            if self._connection.last_success_mono is not None and self._connection.state in {"connected", "stale"}:
                self._connection.state = "stale"
                self._connection.stale = True
                self._connection.reason = reason
                self._publish(reason)
            if self._connection.state != "session_expired":
                self._connection.next_check_mono = now_mono
            if self._renewal.state != "sign_in_required":
                self._renewal.next_check_mono = now_mono

        if not self.client.has_bound_server():
            return

        coroutines: list[Any] = []
        if (
            self._connection.state != "session_expired"
            and self._connection.next_check_mono is not None
            and now_mono >= self._connection.next_check_mono
        ):
            coroutines.append(self._safe_background_probe())

        if (
            self._renewal.state != "sign_in_required"
            and self._renewal.next_check_mono is not None
            and now_mono >= self._renewal.next_check_mono
        ):
            coroutines.append(self._safe_background_renewal())

        if coroutines:
            await asyncio.gather(*coroutines, return_exceptions=True)

    async def events(self, instance_id: str, session_id: str, after: int) -> AsyncIterator[dict[str, Any] | None]:
        """Повторяет события с курсора или требует новый снимок после пропуска."""
        while not self._closed:
            self.snapshot()
            if (
                instance_id != self.instance_id
                or session_id != self.session_id
                or not self._history[0]["sequence"] - 1 <= after <= self.sequence
            ):
                yield {"reset": True}
                return
            if after < self.sequence:
                event = self._history[after - self.sequence]
                after = event["sequence"]
                yield event
                continue
            try:
                await asyncio.wait_for(self._changed.wait(), 10)
            except TimeoutError:
                yield None

    async def _background_loop(self) -> None:
        """Периодически вызывает шаг планировщика до закрытия монитора."""
        try:
            while not self._closed:
                try:
                    await asyncio.wait_for(self._wakeup.wait(), timeout=LOOP_TICK_SECONDS)
                    self._wakeup.clear()
                except TimeoutError:
                    pass
                if self._closed:
                    break
                await self.tick()
        except asyncio.CancelledError:
            return

    async def _safe_background_probe(self) -> None:
        """Выполняет фоновую проверку подключения без падения фонового цикла."""
        with suppress(SessionExpiredError, Exception):
            await self.trigger_probe()

    async def _safe_background_renewal(self) -> None:
        """Выполняет фоновую проверку продления без падения фонового цикла."""
        with suppress(SessionExpiredError, EnrollmentError, RemoteClientError, Exception):
            await self.trigger_renewal()

    async def _run_probe(self, session_id: str) -> bool | None:
        """Выполняет проверку mTLS вне цикла событий и обновляет машину состояний."""
        current_task = asyncio.current_task()
        try:
            status = await asyncio.to_thread(self.client.get_mtls_status)
            mtls_configured = bool(status.get("mtls_configured"))
            if not mtls_configured:
                if self.snapshot()["session_id"] != session_id:
                    return None
                now_mono = self.clock.monotonic()
                now_utc = self.clock.utc_now()
                self._verified = None
                self._connection.state = "enrollment_required"
                self._connection.checking = False
                self._connection.stale = False
                self._connection.reason = "enrollment_required"
                self._connection.last_attempt_at = now_utc
                self._connection.consecutive_failures += 1
                self._connection.next_check_mono = now_mono + probe_backoff_seconds(
                    self._connection.consecutive_failures
                )
                self._publish("mtls")
                return None

            if self.snapshot()["session_id"] != session_id:
                return None
            if self._connection.last_success_mono is None and self._connection.state == "unknown":
                self._connection.state = "checking"
            self._connection.checking = True
            self._publish("mtls_checking")

            try:
                verified = await asyncio.to_thread(self.client.probe_mtls)
            except SessionExpiredError:
                if self.snapshot()["session_id"] == session_id:
                    now_utc = self.clock.utc_now()
                    self._verified = None
                    self._connection.state = "session_expired"
                    self._connection.checking = False
                    self._connection.stale = False
                    self._connection.reason = "session_expired"
                    self._connection.last_attempt_at = now_utc
                    self._connection.consecutive_failures += 1
                    self._connection.next_check_mono = None
                    self._publish("session_expired")
                raise
            except Exception:
                verified = None

            if self.snapshot()["session_id"] != session_id:
                return None
            self._apply_probe_result(verified)
            self._publish("mtls")
            return verified
        finally:
            if self._connection.checking and self.session_id == session_id:
                self._connection.checking = False
                if self._connection.state == "checking":
                    self._connection.state = "unknown"
                self._publish("mtls")
            if self._probe_task is current_task:
                self._probe_task = None
                self._probe_session_id = None

    def _apply_probe_result(self, verified: bool | None) -> None:
        """Обновляет состояние подключения по результату проверки mTLS."""
        now_mono = self.clock.monotonic()
        now_utc = self.clock.utc_now()
        self._verified = verified
        self._connection.checking = False
        self._connection.stale = False
        self._connection.last_attempt_at = now_utc
        if verified is True:
            self._connection.state = "connected"
            self._connection.reason = "verified"
            self._connection.last_success_at = now_utc
            self._connection.last_success_mono = now_mono
            self._connection.consecutive_failures = 0
            self._connection.next_check_mono = now_mono + PROBE_INTERVAL_SECONDS
        elif verified is False:
            self._connection.state = "mtls_rejected"
            self._connection.reason = "mtls_rejected"
            self._connection.consecutive_failures += 1
            self._connection.next_check_mono = now_mono + probe_backoff_seconds(
                self._connection.consecutive_failures
            )
        else:
            self._connection.state = "unreachable"
            self._connection.reason = "network_error"
            self._connection.consecutive_failures += 1
            self._connection.next_check_mono = now_mono + probe_backoff_seconds(
                self._connection.consecutive_failures
            )

    async def _run_renewal(
        self,
        session_id: str,
        active_client: RemoteAdminClient,
        active_renew: RenewHandler,
    ) -> dict[str, str]:
        """Выполняет продление сертификата устройства вне цикла событий и обновляет статус."""
        current_task = asyncio.current_task()
        self._renewal.state = "checking"
        self._renewal.in_progress = True
        self._publish("renewal")

        try:
            result = await asyncio.to_thread(active_renew, active_client.renew_device_certificate)
        except SessionExpiredError:
            if self.snapshot()["session_id"] == session_id:
                now_utc = self.clock.utc_now()
                self._renewal.state = "sign_in_required"
                self._renewal.in_progress = False
                self._renewal.last_attempt_at = now_utc
                self._renewal.consecutive_failures += 1
                self._renewal.warning = "relogin_required"
                self._renewal.next_check_mono = None
                self._publish("renewal")
            raise
        except Exception:
            if self.snapshot()["session_id"] == session_id:
                now_mono = self.clock.monotonic()
                now_utc = self.clock.utc_now()
                self._renewal.state = "failed"
                self._renewal.in_progress = False
                self._renewal.last_attempt_at = now_utc
                self._renewal.consecutive_failures += 1
                self._renewal.warning = "renewal_failed"
                self._renewal.next_check_mono = now_mono + renewal_backoff_seconds(
                    self._renewal.consecutive_failures
                )
                self._publish("renewal")
            raise
        else:
            if self.snapshot()["session_id"] == session_id:
                now_mono = self.clock.monotonic()
                now_utc = self.clock.utc_now()
                status = result.get("status")
                self._renewal.state = "renewed" if status == "renewed" else "not_due"
                self._renewal.in_progress = False
                self._renewal.last_attempt_at = now_utc
                self._renewal.last_success_at = now_utc
                self._renewal.consecutive_failures = 0
                self._renewal.warning = None
                self._renewal.next_check_mono = now_mono + RENEWAL_INTERVAL_SECONDS
                self._publish("renewal")
            return result
        finally:
            if self._renewal.in_progress and self.session_id == session_id:
                self._renewal.in_progress = False
                if self._renewal.state == "checking":
                    self._renewal.state = "idle"
                self._publish("renewal")
            if self._renewal_task is current_task:
                self._renewal_task = None
                self._renewal_session_id = None

    def _sync_identity(self) -> None:
        """Сбрасывает историю, задания, кэш и активные задачи проверок при смене поколения сеанса."""
        identity = self.client.public_identity()
        if identity == self._identity:
            return
        self._identity = identity
        self.session_id = uuid4().hex
        self._verified = None
        self._history.clear()
        self.jobs.revoke()

        for task in (self._probe_task, self._renewal_task):
            if task is not None and not task.done():
                task.cancel()
        self._probe_task = None
        self._probe_session_id = None
        self._renewal_task = None
        self._renewal_session_id = None

        if self._on_session_change is not None:
            self._on_session_change()

        _, authenticated, _, _ = identity
        now_mono = self.clock.monotonic()
        self._connection.reset(authenticated=authenticated, now_mono=now_mono)
        self._renewal.reset(authenticated=authenticated, now_mono=now_mono)
        if authenticated:
            self._wakeup.set()
        self._publish("session")

    def _check_stale(self) -> None:
        """Помечает подтверждённое подключение устаревшим после превышения порога свежести."""
        _, authenticated, _, _ = self._identity
        if not authenticated:
            return
        if self._connection.state != "connected" or self._connection.last_success_mono is None:
            return
        now_mono = self.clock.monotonic()
        if now_mono - self._connection.last_success_mono > STALE_AFTER_SECONDS:
            self._connection.state = "stale"
            self._connection.stale = True
            self._connection.reason = "stale_timeout"
            self._publish("stale")

    def _publish(self, reason: str) -> None:
        """Добавляет снимок без реквизитов доступа, содержимого документов и путей."""
        _, authenticated, username, role = self._identity
        now_mono = self.clock.monotonic()
        self.sequence += 1
        self._history.append(
            {
                "instance_id": self.instance_id,
                "session_id": self.session_id,
                "sequence": self.sequence,
                "updated_at": iso_utc(self.clock.utc_now()),
                "authenticated": authenticated,
                "username": username,
                "role": role,
                "mtls_verified": self._verified,
                "reason": reason,
                "actions": ["logout", "probe"] if authenticated else ["login"],
                "jobs": self.jobs.snapshot(),
                "connection": self._connection.to_dict(now_mono),
                "renewal": self._renewal.to_dict(now_mono),
            }
        )
        self._changed.set()
        self._changed = asyncio.Event()
