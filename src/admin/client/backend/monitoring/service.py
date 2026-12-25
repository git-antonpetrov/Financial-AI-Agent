"""Кэширует валидированный отчёт мониторинга с защитой от параллельных и частых запросов."""

import asyncio
from typing import Any

import requests
from fastapi import HTTPException

from ..remote import reports
from ..remote.errors import RemoteClientError, SessionExpiredError
from ..remote.session import RemoteAdminClient
from ..session.state import Clock, SystemClock
from .validation import MonitoringValidationError, validate_report

CACHE_TTL_SECONDS = 5.0
REFRESH_COOLDOWN_SECONDS = 1.0


class MonitoringService:
    """Управляет чтением, валидацией и кэшированием диагностического снимка в пределах поколения сеанса."""

    def __init__(self, remote_client: RemoteAdminClient, *, clock: Clock | None = None) -> None:
        """Создаёт сервис мониторинга с инъектируемыми часами для детерминированных проверок."""
        self._client = remote_client
        self._clock: Clock = clock if clock is not None else SystemClock()
        self._cached_report: dict[str, Any] | None = None
        self._cached_generation: int | None = None
        self._cached_at_mono: float | None = None
        self._last_refresh_mono: float | None = None
        self._inflight_task: asyncio.Task[dict[str, Any]] | None = None
        self._inflight_generation: int | None = None

    def invalidate(self) -> None:
        """Очищает кэш отчёта, отметку обновления и отменяет активный сетевой запрос."""
        if self._inflight_task is not None and not self._inflight_task.done():
            self._inflight_task.cancel()
        self._cached_report = None
        self._cached_generation = None
        self._cached_at_mono = None
        self._last_refresh_mono = None
        self._inflight_task = None
        self._inflight_generation = None

    async def get_report(
        self,
        *,
        client: RemoteAdminClient | None = None,
        refresh: bool = False,
    ) -> dict[str, Any]:
        """Возвращает свежий валидированный отчёт, используя кэш, cooldown и single-flight."""
        active_client = client if client is not None else self._client
        generation, authenticated, _, _ = active_client.public_identity()
        if not authenticated:
            self.invalidate()
            raise HTTPException(status_code=401, detail="Session expired")

        if self._cached_generation is not None and self._cached_generation != generation:
            self.invalidate()

        now_mono = self._clock.monotonic()
        if self._cached_report is not None and self._cached_at_mono is not None:
            age = now_mono - self._cached_at_mono
            if not refresh and age < CACHE_TTL_SECONDS:
                return self._cached_report
            if (
                refresh
                and self._last_refresh_mono is not None
                and now_mono - self._last_refresh_mono < REFRESH_COOLDOWN_SECONDS
            ):
                return self._cached_report

        if (
            self._inflight_task is not None
            and not self._inflight_task.done()
            and self._inflight_generation == generation
        ):
            task = self._inflight_task
            owns_task = False
        else:
            task = asyncio.create_task(self._fetch_and_validate(active_client, generation, refresh))
            self._inflight_generation = generation
            self._inflight_task = task
            owns_task = True
        try:
            return await task
        except asyncio.CancelledError:
            current = asyncio.current_task()
            if current is not None and current.cancelling():
                raise
            raise HTTPException(status_code=401, detail="Session expired") from None
        finally:
            if owns_task and self._inflight_task is task:
                self._inflight_task = None
                self._inflight_generation = None

    async def _fetch_and_validate(
        self,
        client: RemoteAdminClient,
        generation: int,
        refresh: bool,
    ) -> dict[str, Any]:
        """Читает отчёт с сервера вне цикла событий, сверяет поколение и валидирует структуру."""
        try:
            raw = await asyncio.to_thread(reports.read_dashboard, client, "/api/monitoring")
        except SessionExpiredError:
            raise HTTPException(status_code=401, detail="Session expired") from None
        except requests.HTTPError as exc:
            code = exc.response.status_code if exc.response is not None else 502
            raise HTTPException(status_code=code, detail="Report unavailable") from None
        except (RemoteClientError, requests.RequestException, ValueError):
            raise HTTPException(status_code=502, detail="Report unavailable") from None

        current_generation, authenticated, _, _ = client.public_identity()
        if not authenticated or current_generation != generation:
            self.invalidate()
            raise HTTPException(status_code=401, detail="Session expired")

        try:
            validated = validate_report(raw)
        except MonitoringValidationError:
            raise HTTPException(status_code=502, detail="Report unavailable") from None

        if self._inflight_task is asyncio.current_task():
            now_mono = self._clock.monotonic()
            self._cached_report = validated
            self._cached_generation = generation
            self._cached_at_mono = now_mono
            if refresh:
                self._last_refresh_mono = now_mono
        return validated
