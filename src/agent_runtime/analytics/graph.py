"""Выполняет чтение источников и построение аналитического отчёта в LangGraph."""

from __future__ import annotations

from calendar import monthrange
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, date, datetime
from decimal import Decimal, InvalidOperation
import re
from typing import Any, TypedDict
import weakref
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context
from pydantic import ValidationError

from ..shared.postgres import PostgresError
from ..adapters.analytics import (
    AnalyticsBankSourceAdapter,
    AnalyticsDigitalSourceAdapter,
    AnalyticsInvestSourceAdapter,
    AnalyticsSnapshotStoreAdapter,
)
from ..bank.models import BankServiceReadError
from ..digital.models import DigitalReadError
from ..invest.models import InvestReadError
from ..privacy import (
    PrivacyAuthSecretInputError,
    PrivacyEngine,
    PrivacyError,
    PrivacyPrincipal,
    PrivacyScope,
    TrustZone,
    get_active_privacy_context,
)
from ..shared.models import ModelCallError, format_money, validate_identifier
from ..tools.connections import ConnectionRegistry
from ..tools.contracts import (
    AnalyticsBankSnapshotOutput,
    AnalyticsDigitalSnapshotOutput,
    AnalyticsInvestSnapshotOutput,
    StoredSnapshotsOutput,
    ToolDomain,
)
from ..tools.errors import ToolErrorCode
from ..tools.executor import AdapterRegistry, ToolExecutor
from ..tools.policies import ToolPolicyContext
from ..tools.registry import build_default_tool_registry
from .engine import (
    DomainDataset,
    PeriodClarificationError,
    ResolvedPeriod,
    compute_period_report,
    compute_summary,
    resolve_period_bounds,
)
from .instructions import ANALYTICS_INTENT_INSTRUCTION
from .models import (
    ALL_ANALYTICS_DOMAINS,
    ANALYTICS_INTENT_JSON_SCHEMA,
    AnalyticsBankReader,
    AnalyticsDataMode,
    AnalyticsDigitalReader,
    AnalyticsDomain,
    AnalyticsIntent,
    AnalyticsInvestReader,
    AnalyticsModel,
    AnalyticsPeriodPreset,
    AnalyticsResult,
    canonical_json,
    sanitize_analytics_text,
)
from .sources import SourceSnapshot
from .store import AnalyticsStore

_SHARED_ANALYTICS_TOOL_REGISTRY = build_default_tool_registry()
_ACCESS_DENIED_CODES = frozenset({ToolErrorCode.INSUFFICIENT_PERMISSIONS, ToolErrorCode.AUTHORIZATION_REQUIRED})

_INTENT_LIMIT = 16_384
_DATE_PATTERN = re.compile(
    r"\b\d{4}-\d{2}-\d{2}(?:[Tt ]\d{2}:\d{2}(?::\d{2}(?:[.,]\d+)?)?(?:Z|[+-]\d{2}:\d{2})?)?\b"
)
_MONTHS = (
    "январ", "феврал", "март", "апрел", "ма[йяе]", "июн",
    "июл", "август", "сентябр", "октябр", "ноябр", "декабр",
)
_MONTH_NAME = r"\b(" + "|".join(_MONTHS) + r")[а-яё]*\b"
_MONTH_PATTERN = re.compile(_MONTH_NAME + r"\s+(\d{4})(?!\d)", re.IGNORECASE)
_BARE_MONTH_PATTERN = re.compile(_MONTH_NAME, re.IGNORECASE)
_TIMEZONE_PATTERN = re.compile(r"\b[A-Za-z][A-Za-z_+-]*/[A-Za-z][A-Za-z0-9_+-]*(?:/[A-Za-z0-9_+-]+)*\b")
_WHOLE_MONTH_TAIL = re.compile(
    rf"(?:\s+(?:по московскому времени|(?:(?:в|по)\s+)?(?:мск|utc|{_TIMEZONE_PATTERN.pattern})))?[\s.!?]*",
    re.IGNORECASE,
)
_RANGE_START = re.compile(r"\bс\s+(?:\d{1,2}\b|" + _MONTH_NAME + ")", re.IGNORECASE)
_RANGE_END = re.compile(r"\b(?:по|до)\s+(?:\d{1,2}\b|" + _MONTH_NAME + ")", re.IGNORECASE)
_PERIOD_PRESETS: tuple[tuple[tuple[str, ...], AnalyticsPeriodPreset], ...] = (
    (("прошлый месяц", "предыдущий месяц"), "previous_month"),
    (("текущий месяц", "этот месяц"), "current_month"),
    (("за сегодня", "сегодня"), "today"),
    (("за вчера", "вчера"), "yesterday"),
    (("последние 7 дней", "за неделю"), "last_7_days"),
    (("последние 30 дней",), "last_30_days"),
    (("текущий квартал", "этот квартал"), "current_quarter"),
    (("текущий год", "этот год"), "current_year"),
)
_SUMMARY_TERMS = ("сводк", "остат", "баланс", "сколько у меня", "сколько средств")
_FLOW_TERMS = ("доход", "расход", "поток", "переоцен", "поступлен", "динамик", "за период", "изменил")
_SUMMARY_DOMAINS = tuple(re.compile(pattern) for pattern in (
    r"\bбанк[а-яё]*\b", r"\b(?:инвест|вклад|брокер)[а-яё]*\b", r"\bцифров[а-яё]*\s+рубл[а-яё]*\b",
))
_NEW_OPERATION = re.compile(
    r"\b(?:переведи|перечисли|пополни|выведи|открой|закрой|купи|продай|создай|отмени|подтверди|"
    r"запланируй|спиши|заморозь|заблокируй|активируй|оформи|отправь|выполни|сделай перевод)\b"
)
_SOURCE_ERRORS = (
    BankServiceReadError, DigitalReadError, InvestReadError, OSError,
    ValueError, TypeError, KeyError, InvalidOperation,
)
_DOMAIN_NAMES = {"bank": "банк", "invest": "инвестиции", "digital": "цифровой рубль"}


class _State(TypedDict, total=False):
    """Хранит временный контекст запроса без чекпоинта денежных операций."""

    message: str
    client_id: str
    thread_id: str
    outcome: AnalyticsResult


class AnalyticsRuntime:
    """Исполняет сводку или периодический отчёт с изолированными источниками чтения."""

    def __init__(
        self,
        store: AnalyticsStore,
        model: AnalyticsModel | None = None,
        *,
        bank_reader: AnalyticsBankReader | None = None,
        invest_reader: AnalyticsInvestReader | None = None,
        digital_reader: AnalyticsDigitalReader | None = None,
        bank_readers: Sequence[AnalyticsBankReader] = (),
        invest_readers: Sequence[AnalyticsInvestReader] = (),
        digital_readers: Sequence[AnalyticsDigitalReader] = (),
        tool_executor: ToolExecutor | None = None,
        connection_registry: ConnectionRegistry | None = None,
        adapter_registry: AdapterRegistry | None = None,
        clock: Callable[[], datetime] | None = None,
        privacy_engine: PrivacyEngine | None = None,
    ) -> None:
        """Компилирует граф без передачи модели доступа к клиентам или хранилищу."""
        self._store = store
        self._model = model
        self._clock = clock or _utc_now
        self._privacy_engine = privacy_engine
        self._owns_privacy_engine = False
        self._privacy_finalizer: weakref.finalize | None = None
        self._external_executor = tool_executor
        self._external_conn_reg = connection_registry or (
            getattr(tool_executor, "_connection_registry", None) if tool_executor is not None else None
        )
        self._external_adapter_reg = adapter_registry or (
            getattr(tool_executor, "_adapter_registry", None) if tool_executor is not None else None
        )
        self._store_adapter = AnalyticsSnapshotStoreAdapter(store)
        self._source_adapters: dict[AnalyticsDomain, list[Any]] = {
            "bank": _wrap_readers(bank_reader, bank_readers, AnalyticsBankSourceAdapter),
            "invest": _wrap_readers(invest_reader, invest_readers, AnalyticsInvestSourceAdapter),
            "digital": _wrap_readers(digital_reader, digital_readers, AnalyticsDigitalSourceAdapter),
        }
        graph = StateGraph(_State)
        graph.add_node("report", self._build_report)
        graph.add_edge(START, "report")
        graph.add_edge("report", END)
        self._graph = graph.compile()

    def bind_privacy_engine(self, privacy_engine: PrivacyEngine) -> None:
        """Подключает общий движок защиты ПДн и освобождает собственный при наличии."""
        if (
            self._owns_privacy_engine
            and self._privacy_engine is not None
            and self._privacy_engine is not privacy_engine
        ):
            if self._privacy_finalizer is not None:
                self._privacy_finalizer.detach()
                self._privacy_finalizer = None
            self._privacy_engine.close()
        self._privacy_engine = privacy_engine
        self._owns_privacy_engine = False

    def close(self) -> None:
        """Закрывает внутренний движок защиты ПДн, если он был создан локально."""
        if self._privacy_finalizer is not None:
            self._privacy_finalizer.detach()
            self._privacy_finalizer = None
        if self._owns_privacy_engine and self._privacy_engine is not None:
            self._privacy_engine.close()
        self._owns_privacy_engine = False
        self._privacy_engine = None

    def _get_privacy_engine(self) -> PrivacyEngine:
        """Возвращает привязанный движок защиты ПДн либо лениво открывает его для хранилища."""
        if self._privacy_engine is not None:
            return self._privacy_engine
        raw_db_path = getattr(self._store, "db_path", None)
        if raw_db_path is not None and str(raw_db_path).strip():
            engine = PrivacyEngine.from_db_path(raw_db_path)
        else:
            engine = PrivacyEngine.for_runtime()
        self._privacy_engine = engine
        self._owns_privacy_engine = True
        self._privacy_finalizer = weakref.finalize(self, engine.close)
        return engine

    def can_continue(self, message: str, *, client_id: str, thread_id: str) -> bool:
        """Распознаёт самостоятельный ответ с периодом для открытого уточнения владельца."""
        return (
            _NEW_OPERATION.search(message.lower()) is None
            and _explicit_period(message) is not None
            and self._store.get_dialog_state(thread_id=thread_id, client_id=client_id) is not None
        )

    @staticmethod
    def matches_multidomain_summary(message: str) -> bool:
        """Выделяет однозначную сводку нескольких доменов до модельной маршрутизации."""
        text = message.lower()
        return (
            _NEW_OPERATION.search(text) is None
            and any(term in text for term in _SUMMARY_TERMS)
            and not any(term in text for term in _FLOW_TERMS)
            and (
                sum(bool(pattern.search(text)) for pattern in _SUMMARY_DOMAINS) >= 2
                or "по всем доменам" in text
            )
        )

    @staticmethod
    def matches_request(message: str) -> bool:
        """Распознаёт формулировки отчёта, которые можно обработать при отказе модели."""
        text = message.lower()
        return (
            _NEW_OPERATION.search(text) is None
            and any(term in text for term in _SUMMARY_TERMS + _FLOW_TERMS)
            and any(cue in text for cue in ("покажи", "посчитай", "сводк", "отчёт", "отчет", "отобрази", "какие"))
        )

    def run(self, message: str, *, client_id: str, thread_id: str) -> AnalyticsResult:
        """Возвращает результат аналитики, не затрагивая журналы и черновики денежных операций."""
        clean_client = validate_identifier(client_id, field_name="client_id")
        clean_thread = validate_identifier(thread_id, field_name="thread_id")
        dialog_principal = PrivacyPrincipal(clean_client, PrivacyScope.DIALOG, clean_thread)
        active_ctx = get_active_privacy_context()
        from_supervisor = (
            active_ctx is not None
            and active_ctx.principal.owner_client_id == clean_client
            and active_ctx.principal.scope == PrivacyScope.DIALOG
            and active_ctx.principal.scope_id == clean_thread
        )
        engine = active_ctx.engine if active_ctx is not None else self._get_privacy_engine()
        try:
            if not from_supervisor:
                engine.scan_user_input_or_raise(
                    message, principal=dialog_principal, field_path="analytics.message"
                )
            depersonalized = engine.depersonalize_text(
                message,
                principal=dialog_principal,
                trust_zone=TrustZone.USER_INPUT,
                allow_existing_tokens=from_supervisor,
                field_path="analytics.message",
            )
        except PrivacyAuthSecretInputError as error:
            return {"status": "analytics_rejected", "message": error.safe_message}
        except PrivacyError as error:
            return {"status": "analytics_rejected", "message": error.safe_message}

        safe_message = sanitize_analytics_text(depersonalized.text) or ""
        with tracing_context(enabled=False, parent=False):
            with engine.use_principal(dialog_principal):
                result = self._graph.invoke(
                    {
                        "message": safe_message,
                        "client_id": clean_client,
                        "thread_id": clean_thread,
                    }
                )
        return result["outcome"]

    def _build_report(self, state: _State) -> _State:
        """Уточняет период, получает доступные снимки и рассчитывает показатели."""
        client_id = state["client_id"]
        thread_id = state["thread_id"]
        now = self._clock().astimezone(UTC)
        pending = self._store.get_dialog_state(thread_id=thread_id, client_id=client_id)
        try:
            intent = self._resolve_intent(
                state["message"],
                pending,
                now,
                client_id=client_id,
                thread_id=thread_id,
            )
        except PrivacyError as error:
            return {"outcome": {"status": "analytics_rejected", "message": error.safe_message}}
        try:
            period = resolve_period_bounds(intent, now_utc=now)
        except PeriodClarificationError as error:
            question = str(error)
            timezone = intent.timezone
            if timezone is not None:
                try:
                    ZoneInfo(timezone)
                except (ValueError, ZoneInfoNotFoundError):
                    timezone = None
            self._store.save_dialog_state(
                thread_id=thread_id,
                client_id=client_id,
                pending_scenario="period_report",
                data_mode=intent.data_mode,
                timezone=timezone,
                domains=intent.domains,
                clarification_question=question,
                updated_at=now,
            )
            return {"outcome": {"status": "analytics_clarify", "message": question}}

        domains = [domain for domain in ALL_ANALYTICS_DOMAINS if not intent.domains or domain in intent.domains]
        datasets = {
            domain: self._load_source(
                domain,
                client_id,
                period=period,
                data_mode=intent.data_mode,
            )
            for domain in domains
        }
        if period is None:
            report = compute_summary(datasets=datasets, requested_domains=domains, data_mode=intent.data_mode)
        else:
            invest = datasets.get("invest")
            invest_snapshots = (
                self._collect_invest_snapshots(client_id, invest)
                if invest is not None and invest.payload is not None
                else []
            )
            report = compute_period_report(
                client_id=client_id,
                period=period,
                datasets=datasets,
                invest_snapshots=invest_snapshots,
                requested_domains=domains,
                data_mode=intent.data_mode,
                now_utc=now,
            )
        if pending is not None:
            self._store.clear_dialog_state(thread_id=thread_id, client_id=client_id)
        status = "analytics_read" if any(dataset.payload is not None for dataset in datasets.values()) else (
            "analytics_error"
        )
        return {"outcome": {"status": status, "message": _format_report(report), "analytics_data": report}}

    def _resolve_intent(
        self,
        message: str,
        pending: dict[str, Any] | None,
        now: datetime,
        *,
        client_id: str = "",
        thread_id: str = "",
    ) -> AnalyticsIntent:
        """Использует только проверенное намерение, с локальным разбором при отказе модели."""
        mode = _data_mode(message, pending)
        bounds = _explicit_period(message)
        timezone = _explicit_timezone(message) or (pending or {}).get("timezone")
        needs_model_bounds = bounds is None and _MONTH_PATTERN.search(message) is not None
        if bounds is None and _requires_period_clarification(message):
            return _local_intent(message, pending)
        if self._model is not None:
            safe_context = (
                {
                    key: pending[key]
                    for key in ("pending_scenario", "data_mode", "timezone", "domains")
                    if key in pending
                }
                if pending is not None else None
            )
            active_ctx = get_active_privacy_context()
            engine = active_ctx.engine if active_ctx is not None else self._get_privacy_engine()
            principal = (
                active_ctx.principal
                if active_ctx is not None
                else PrivacyPrincipal(client_id or "__analytics", PrivacyScope.DIALOG, thread_id or "analytics")
            )
            raw_payload = {"request": message, "now_utc": now.isoformat(), "pending_dialog_context": safe_context}
            safe_payload = engine.depersonalize_structured(
                raw_payload,
                principal=principal,
                trust_zone=TrustZone.TRUSTED_TOOL,
                allow_existing_tokens=True,
                field_path="analytics.intent_payload",
            )
            payload = canonical_json(safe_payload)
            try:
                with engine.use_principal(principal):
                    response = self._model.generate_structured(
                        ANALYTICS_INTENT_INSTRUCTION, payload, response_schema=ANALYTICS_INTENT_JSON_SCHEMA
                    )
                if isinstance(response, str) and len(response) <= _INTENT_LIMIT:
                    parsed = AnalyticsIntent.model_validate_json(response)
                    has_model_bounds = (
                        parsed.scenario == "period_report" and parsed.start_date is not None
                        and parsed.end_date is not None
                    )
                    if parsed.scenario != "clarify" and (not needs_model_bounds or has_model_bounds):
                        changes: dict[str, Any] = {"data_mode": mode, "clarification_question": None}
                        if timezone is not None:
                            changes["timezone"] = timezone
                        if bounds is not None:
                            changes.update(
                                scenario="period_report", period_preset=None, start_date=None, end_date=None
                            )
                            changes.update(bounds)
                        elif self.matches_multidomain_summary(message):
                            changes.update(scenario="summary", domains=_multidomain_selection(message))
                        return parsed.model_copy(update=changes)
            except (ModelCallError, ValidationError):
                pass
        return _local_intent(message, pending)

    def _privacy_for_tools(self) -> PrivacyEngine | None:
        """Возвращает активный или привязанный ``PrivacyEngine`` для проверок ``ToolExecutor``."""
        if self._privacy_engine is not None:
            return self._privacy_engine
        active = get_active_privacy_context()
        return active.engine if active is not None else None

    def _local_executor_for(self, client_id: str, domain: AnalyticsDomain | None = None) -> ToolExecutor:
        """Собирает локальный read-only ``ToolExecutor`` для указанного владельца."""
        conn_reg = ConnectionRegistry()
        adapter_reg = AdapterRegistry()
        store_conn = self._store_adapter.build_trusted_connection(owner_client_id=client_id, read_only=True)
        conn_reg.register(store_conn)
        adapter_reg.register(self._store_adapter)
        target_domains = (domain,) if domain is not None else ALL_ANALYTICS_DOMAINS
        for dom in target_domains:
            for adapter in self._source_adapters[dom]:
                conn_reg.register(adapter.build_trusted_connection(owner_client_id=client_id, read_only=True))
                adapter_reg.register(adapter)
        return ToolExecutor(
            _SHARED_ANALYTICS_TOOL_REGISTRY,
            conn_reg,
            adapter_reg,
            privacy_engine=self._privacy_for_tools(),
        )

    def _targets_for_domain(self, domain: AnalyticsDomain, client_id: str) -> list[dict[str, Any]]:
        """Возвращает упорядоченный список доступных подключений домена для ``client_id``."""
        req_cap = f"supports_{domain}_snapshot"
        targets: list[dict[str, Any]] = []
        seen_ids: set[str] = set()

        if self._external_executor is not None and self._external_conn_reg is not None:
            external_conns = self._external_conn_reg.list_for_owner(
                client_id,
                domain=ToolDomain.ANALYTICS,
                include_inactive=False,
            )
            for conn in external_conns:
                has_cap = req_cap in conn.capabilities or bool(getattr(conn.domain_capabilities, req_cap, False))
                if not has_cap or conn.connection_id in seen_ids:
                    continue
                seen_ids.add(conn.connection_id)
                targets.append(
                    {
                        "connection_id": conn.connection_id,
                        "provider_id": conn.provider_id,
                        "environment": conn.environment.value,
                        "executor": self._external_executor,
                    }
                )

        if self._source_adapters[domain]:
            local_executor = self._local_executor_for(client_id, domain=domain)
            for adapter in self._source_adapters[domain]:
                if adapter.connection_id in seen_ids:
                    continue
                seen_ids.add(adapter.connection_id)
                targets.append(
                    {
                        "connection_id": adapter.connection_id,
                        "provider_id": adapter.provider_id,
                        "environment": adapter.environment.value,
                        "executor": local_executor,
                    }
                )
        return targets

    def _stored_history(
        self,
        client_id: str,
        domain: AnalyticsDomain,
        *,
        connection_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Читает сохранённые снимки владельца через инструмент ``analytics.stored_snapshots``."""
        executor: ToolExecutor | None = None
        store_conn_id: str | None = None
        if self._external_executor is not None and self._external_conn_reg is not None:
            conns = self._external_conn_reg.list_for_owner(
                client_id,
                domain=ToolDomain.ANALYTICS,
                include_inactive=False,
            )
            for conn in conns:
                has_store = "supports_stored_snapshots" in conn.capabilities or bool(
                    getattr(conn.domain_capabilities, "supports_stored_snapshots", False)
                )
                if has_store:
                    executor = self._external_executor
                    store_conn_id = conn.connection_id
                    break
        if executor is None:
            executor = self._local_executor_for(client_id)
            store_conn_id = self._store_adapter.connection_id

        now = self._clock().astimezone(UTC)
        res = executor.execute(
            domain=ToolDomain.ANALYTICS,
            name="stored_snapshots",
            arguments={
                "client_id": client_id,
                "source": domain,
                "source_connection_id": connection_id,
                "latest_only": False,
                "connection_id": store_conn_id,
            },
            policy_context=ToolPolicyContext(
                caller_client_id=client_id,
                caller_permissions=frozenset({"analytics:read"}),
                read_only_reconcile=True,
                privacy_consent_granted=True,
                now=now,
            ),
            privacy_principal=PrivacyPrincipal(client_id, PrivacyScope.DIALOG, "analytics"),
            preserve_masked_output=True,
        )
        if not res.ok or not isinstance(res.data, StoredSnapshotsOutput):
            return []
        return [_stored_snapshot_to_dict(item) for item in res.data.snapshots]

    def _collect_invest_snapshots(self, client_id: str, invest_ds: DomainDataset) -> list[dict[str, Any]]:
        """Собирает сохранённые снимки инвестиционных подключений для рыночной переоценки."""
        if invest_ds.source_connections:
            snapshots: list[dict[str, Any]] = []
            seen_ids: set[int] = set()
            for entry in invest_ds.source_connections:
                if entry.get("status") == "unavailable":
                    continue
                conn_id = entry.get("source_connection_id")
                if not isinstance(conn_id, str) or not conn_id:
                    continue
                for snap in self._stored_history(client_id, "invest", connection_id=conn_id):
                    snap_id = int(snap.get("id", 0))
                    if snap_id not in seen_ids:
                        seen_ids.add(snap_id)
                        snapshots.append(snap)
            snapshots.sort(key=lambda item: (str(item.get("captured_at") or ""), int(item.get("id", 0))))
            return snapshots
        return self._stored_history(client_id, "invest", connection_id=invest_ds.connection_id)

    def _load_source(
        self,
        domain: AnalyticsDomain,
        client_id: str,
        *,
        period: ResolvedPeriod | None,
        data_mode: AnalyticsDataMode,
    ) -> DomainDataset:
        """Загружает данные по всем настроенным подключениям домена или сохранённым снимкам."""
        targets = self._targets_for_domain(domain, client_id)
        if not targets:
            return self._load_zero_provider_source(domain, client_id, period=period, data_mode=data_mode)

        datasets = [
            self._load_connection_source(
                domain,
                client_id,
                connection_id=target["connection_id"],
                provider_id=target["provider_id"],
                environment=target["environment"],
                executor=target["executor"],
                period=period,
                snapshots_only=data_mode == "snapshots_only",
            )
            for target in targets
        ]
        if len(datasets) == 1:
            return datasets[0]
        return _merge_domain_datasets(domain, client_id, datasets, period=period)

    def _load_zero_provider_source(
        self,
        domain: AnalyticsDomain,
        client_id: str,
        *,
        period: ResolvedPeriod | None,
        data_mode: AnalyticsDataMode,
    ) -> DomainDataset:
        """Обрабатывает домен при отсутствии live-источников без выдуманных нулевых балансов."""
        if data_mode == "live":
            return DomainDataset(domain, "unavailable", None, error="Подключение источника не настроено.")
        snapshots = self._stored_history(client_id, domain, connection_id=None)
        if not snapshots:
            reason = "Запрошены сохранённые данные. Снимок отсутствует." if data_mode == "snapshots_only" else (
                "Подключение источника не настроено."
            )
            return DomainDataset(domain, "unavailable", None, error=reason)

        by_conn: dict[str, list[dict[str, Any]]] = {}
        for item in snapshots:
            conn_id = str(item.get("connection_id") or "")
            if conn_id:
                by_conn.setdefault(conn_id, []).append(item)
        reason = (
            "Запрошены сохранённые данные."
            if data_mode == "snapshots_only"
            else "Live-источник не подключён; использован сохранённый снимок."
        )
        selected: list[DomainDataset] = []
        for conn_id, conn_snaps in sorted(by_conn.items()):
            chosen = _choose_snapshot(conn_snaps, period)
            if chosen is not None:
                selected.append(_dataset_from_snapshot(domain, conn_id, chosen, reason))
        if not selected:
            return DomainDataset(domain, "unavailable", None, error="Подключение источника не настроено.")
        if len(selected) == 1:
            return selected[0]
        return _merge_domain_datasets(domain, client_id, selected, period=period)

    def _load_connection_source(
        self,
        domain: AnalyticsDomain,
        client_id: str,
        *,
        connection_id: str,
        provider_id: str | None,
        environment: str | None,
        executor: ToolExecutor,
        period: ResolvedPeriod | None,
        snapshots_only: bool,
    ) -> DomainDataset:
        """Читает одно подключение через ``ToolExecutor`` или сохранённый снимок этого подключения."""
        reason = "Запрошены сохранённые данные."
        if not snapshots_only:
            read_started_at = self._clock().astimezone(UTC)
            res = executor.execute(
                domain=ToolDomain.ANALYTICS,
                name=f"{domain}_snapshot",
                arguments={
                    "client_id": client_id,
                    "include_history": period is not None,
                    "now_utc": read_started_at,
                    "connection_id": connection_id,
                },
                policy_context=ToolPolicyContext(
                    caller_client_id=client_id,
                    caller_permissions=frozenset({"analytics:read", f"{domain}:read"}),
                    read_only_reconcile=True,
                    privacy_consent_granted=True,
                    now=read_started_at,
                ),
                privacy_principal=PrivacyPrincipal(client_id, PrivacyScope.DIALOG, "analytics"),
                preserve_masked_output=True,
            )
            if res.ok and res.data is not None:
                captured_at = self._clock().astimezone(UTC)
                snapshot = _tool_output_to_snapshot(domain, res.data)
                if period is not None and snapshot.gaps:
                    prior = _choose_snapshot(
                        self._stored_history(client_id, domain, connection_id=connection_id),
                        period,
                    )
                    if prior is not None and _prefer_saved_history(prior, snapshot, period):
                        return _dataset_from_snapshot(
                            domain,
                            connection_id,
                            prior,
                            "Живой источник вернул неполную историю.",
                            provider_id=snapshot.provider_id or provider_id,
                            environment=snapshot.environment or environment,
                        )
                return self._save_source(
                    domain,
                    client_id,
                    connection_id,
                    snapshot,
                    period,
                    captured_at,
                    provider_id=snapshot.provider_id or provider_id,
                    environment=snapshot.environment or environment,
                )

            if res.error is not None and res.error.code in _ACCESS_DENIED_CODES:
                return DomainDataset(
                    domain,
                    "unavailable",
                    None,
                    connection_id=connection_id,
                    error="Источник отказал в доступе к данным.",
                    provider_id=provider_id,
                    environment=environment,
                )
            reason = "Источник сейчас недоступен."

        snapshots = self._stored_history(client_id, domain, connection_id=connection_id)
        item = _choose_snapshot(snapshots, period)
        if item is None:
            return DomainDataset(
                domain,
                "unavailable",
                None,
                connection_id=connection_id,
                error=f"{reason} Снимок отсутствует.",
                provider_id=provider_id,
                environment=environment,
            )
        return _dataset_from_snapshot(
            domain,
            connection_id,
            item,
            reason,
            provider_id=provider_id,
            environment=environment,
        )

    def _save_source(
        self,
        domain: AnalyticsDomain,
        client_id: str,
        connection: str,
        snapshot: SourceSnapshot,
        period: ResolvedPeriod | None,
        now: datetime,
        *,
        provider_id: str | None = None,
        environment: str | None = None,
    ) -> DomainDataset:
        """Фиксирует нормализованный срез и сохраняет видимые ограничения источника."""
        payload = {**snapshot.payload, "history_requested": period is not None, "source_gaps": list(snapshot.gaps)}
        notes = list(snapshot.gaps)
        try:
            self._store.save_snapshot(
                client_id=client_id,
                source=domain,
                connection_id=connection,
                captured_at=now,
                history_from=snapshot.history_from,
                history_to=snapshot.history_to,
                payload=payload,
            )
        except PostgresError:
            notes.append("Не удалось сохранить снимок этого источника.")
        status = "fresh"
        if snapshot.gaps:
            status = "partial" if period is None else "insufficient_history"
        return DomainDataset(
            domain,
            status,
            now.isoformat(),
            history_from=snapshot.history_from.isoformat() if snapshot.history_from is not None else None,
            history_to=snapshot.history_to.isoformat() if snapshot.history_to is not None else None,
            connection_id=connection,
            payload=payload,
            error=" ".join(notes) or None,
            provider_id=provider_id or snapshot.provider_id,
            environment=environment or snapshot.environment,
        )


def _wrap_readers(
    single: Any,
    many: Sequence[Any],
    adapter_cls: type[Any],
) -> list[Any]:
    """Нормализует одиночный и множественные ридеры домена в read-only адаптеры без дублей."""
    raw_items: list[Any] = []
    if single is not None:
        raw_items.append(single)
    raw_items.extend(item for item in many if item is not None)
    adapters: list[Any] = []
    seen_connections: set[str] = set()
    for item in raw_items:
        adapter = item if isinstance(item, adapter_cls) else adapter_cls(item)
        if adapter.connection_id in seen_connections:
            continue
        seen_connections.add(adapter.connection_id)
        adapters.append(adapter)
    return adapters


def _json_scalar(value: Any) -> Any:
    """Преобразует ``Decimal`` и ``datetime`` к сериализуемому виду аналитического снимка."""
    if isinstance(value, Decimal):
        return format_money(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Mapping):
        return {str(key): _json_scalar(val) for key, val in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_scalar(item) for item in value]
    return value


def _compact_model_dict(model: Any, *, keep_none_keys: frozenset[str] = frozenset()) -> dict[str, Any]:
    """Преобразует Pydantic-модель в словарь снимка, удаляя лишние ``None``."""
    raw = model.model_dump(mode="python")
    cleaned: dict[str, Any] = {}
    for key, value in raw.items():
        if value is None and key not in keep_none_keys:
            continue
        if key == "quantity" and isinstance(value, Decimal):
            normalized = value.normalize()
            cleaned[key] = str(normalized) if normalized == normalized.to_integral_value() else str(value)
        else:
            cleaned[key] = _json_scalar(value)
    return cleaned


def _stored_snapshot_to_dict(item: Any) -> dict[str, Any]:
    """Преобразует ``StoredSnapshotItem`` в словарь формата ``AnalyticsStore``."""
    return {
        "id": item.id,
        "client_id": item.client_id,
        "source": item.source,
        "connection_id": item.connection_id,
        "captured_at": item.captured_at.isoformat(),
        "history_from": item.history_from.isoformat() if item.history_from is not None else None,
        "history_to": item.history_to.isoformat() if item.history_to is not None else None,
        "payload": dict(item.payload),
    }


def _tool_output_to_snapshot(domain: AnalyticsDomain, output: Any) -> SourceSnapshot:
    """Преобразует ответ инструмента ``analytics.*_snapshot`` в ``SourceSnapshot``."""
    if domain == "bank":
        assert isinstance(output, AnalyticsBankSnapshotOutput)
        payload: dict[str, Any] = {
            "accounts": [_compact_model_dict(acc) for acc in output.accounts],
        }
        if output.transactions or output.history_from is not None or output.history_to is not None:
            payload["transactions"] = [
                _compact_model_dict(
                    tx,
                    keep_none_keys=frozenset({"date", "time", "idempotency_key", "counterparty_account_id"}),
                )
                for tx in output.transactions
            ]
        return SourceSnapshot(
            payload=payload,
            history_from=output.history_from,
            history_to=output.history_to,
            gaps=tuple(output.gaps),
            source_connection_id=output.connection_id,
            provider_id=output.provider_id,
            environment=output.environment,
        )

    if domain == "invest":
        assert isinstance(output, AnalyticsInvestSnapshotOutput)
        payload = {
            "deposits": [_compact_model_dict(item) for item in output.deposits],
            "savings_accounts": [_compact_model_dict(item) for item in output.savings_accounts],
            "broker_accounts": [_compact_model_dict(item) for item in output.broker_accounts],
        }
        if output.positions:
            payload["positions"] = [_compact_model_dict(pos) for pos in output.positions]
        if output.local_state_available:
            payload["local_state"] = {
                "strategies": [_compact_model_dict(st) for st in output.strategies],
                "orders": [_compact_model_dict(order) for order in output.orders],
            }
        return SourceSnapshot(
            payload=payload,
            history_from=output.history_from,
            history_to=output.history_to,
            gaps=tuple(output.gaps),
            source_connection_id=output.connection_id,
            provider_id=output.provider_id,
            environment=output.environment,
        )

    assert isinstance(output, AnalyticsDigitalSnapshotOutput)
    payload = {
        "wallet": (
            _compact_model_dict(output.wallet, keep_none_keys=frozenset({"opened_at"}))
            if output.wallet is not None
            else None
        )
    }
    if output.smart_contracts_available or output.smart_contracts:
        payload["smart_contracts"] = [
            _compact_model_dict(sc, keep_none_keys=frozenset({"contract_hash", "executed_at"}))
            for sc in output.smart_contracts
        ]
    if output.transactions_available or output.transactions:
        payload["transactions"] = [
            _compact_model_dict(
                tx,
                keep_none_keys=frozenset({"sender_wallet_id", "smart_contract_id", "timestamp"}),
            )
            for tx in output.transactions
        ]
    return SourceSnapshot(
        payload=payload,
        history_from=output.history_from,
        history_to=output.history_to,
        gaps=tuple(output.gaps),
        source_connection_id=output.connection_id,
        provider_id=output.provider_id,
        environment=output.environment,
    )


def _connection_meta_entry(ds: DomainDataset) -> dict[str, Any]:
    """Формирует описание отдельного подключения для метаданных многоисточникового домена."""
    entry: dict[str, Any] = {
        "source_connection_id": ds.connection_id,
        "status": ds.status,
        "snapshot_at": ds.snapshot_at,
        "from_snapshot": ds.from_snapshot,
    }
    if ds.provider_id is not None:
        entry["provider_id"] = ds.provider_id
    if ds.environment is not None:
        entry["environment"] = ds.environment
    if ds.error:
        entry["reason"] = ds.error
    return entry


def _merge_domain_datasets(
    domain: AnalyticsDomain,
    client_id: str,
    datasets: list[DomainDataset],
    *,
    period: ResolvedPeriod | None,
) -> DomainDataset:
    """Объединяет несколько подключений одного домена строго для одного ``client_id``."""
    conn_entries = [_connection_meta_entry(ds) for ds in datasets]
    usable = [ds for ds in datasets if ds.payload is not None and ds.status != "unavailable"]
    errors = [ds.error for ds in datasets if ds.error]
    if not usable:
        return DomainDataset(
            source=domain,
            status="unavailable",
            snapshot_at=None,
            error=" ".join(dict.fromkeys(errors)) or "Источники домена недоступны.",
            source_connections=conn_entries,
        )

    merged_payload: dict[str, Any] = {
        "history_requested": all((ds.payload or {}).get("history_requested") for ds in usable),
        "source_gaps": [gap for ds in usable for gap in (ds.payload or {}).get("source_gaps", [])],
    }
    if domain == "bank":
        accounts: list[dict[str, Any]] = []
        txs: list[dict[str, Any]] = []
        for ds in usable:
            payload = ds.payload or {}
            accounts.extend(
                acc for acc in payload.get("accounts") or [] if acc.get("client_id") in (None, client_id)
            )
            txs.extend(tx for tx in payload.get("transactions") or [] if tx.get("client_id") in (None, client_id))
        merged_payload["accounts"] = accounts
        if any("transactions" in (ds.payload or {}) for ds in usable):
            merged_payload["transactions"] = txs
    elif domain == "invest":
        for section in ("deposits", "savings_accounts", "broker_accounts", "positions"):
            rows = []
            for ds in usable:
                for row in (ds.payload or {}).get(section) or []:
                    if section == "positions" or row.get("client_id") in (None, client_id):
                        rows.append(row)
            if rows or section != "positions":
                merged_payload[section] = rows
        if any("local_state" in (ds.payload or {}) for ds in usable):
            strategies: list[dict[str, Any]] = []
            orders: list[dict[str, Any]] = []
            for ds in usable:
                ls = (ds.payload or {}).get("local_state")
                if isinstance(ls, dict):
                    strategies.extend(ls.get("strategies") or [])
                    orders.extend(ls.get("orders") or [])
            merged_payload["local_state"] = {"strategies": strategies, "orders": orders}
    elif domain == "digital":
        wallets = [
            (ds.payload or {}).get("wallet")
            for ds in usable
            if isinstance((ds.payload or {}).get("wallet"), dict)
            and (ds.payload or {}).get("wallet", {}).get("client_id") in (None, client_id)
        ]
        merged_payload["wallet"] = wallets[0] if wallets else None
        if len(wallets) > 1:
            merged_payload["wallets"] = wallets
        if any("smart_contracts" in (ds.payload or {}) for ds in usable):
            merged_payload["smart_contracts"] = [
                sc for ds in usable for sc in (ds.payload or {}).get("smart_contracts") or []
            ]
        if any("transactions" in (ds.payload or {}) for ds in usable):
            merged_payload["transactions"] = [
                tx
                for ds in usable
                for tx in (ds.payload or {}).get("transactions") or []
                if tx.get("client_id") in (None, client_id)
            ]

    all_snapshots = [ds.snapshot_at for ds in usable if ds.snapshot_at is not None]
    latest_snapshot = max(all_snapshots) if all_snapshots else None
    hist_froms = [ds.history_from for ds in usable]
    hist_tos = [ds.history_to for ds in usable]
    merged_hist_from = max(hist_froms) if hist_froms and all(item is not None for item in hist_froms) else None
    merged_hist_to = min(hist_tos) if hist_tos and all(item is not None for item in hist_tos) else None

    from_snapshot = any(ds.from_snapshot for ds in usable)
    partial_sources = len(usable) < len(datasets)
    if partial_sources:
        status = "insufficient_history" if period is not None else "partial"
    elif any(ds.status == "insufficient_history" for ds in usable):
        status = "insufficient_history"
    elif any(ds.status == "partial" for ds in usable):
        status = "partial"
    elif all(ds.status == "stale_snapshot" for ds in usable):
        status = "stale_snapshot"
    elif from_snapshot:
        status = "partial"
    else:
        status = "fresh"

    return DomainDataset(
        source=domain,
        status=status,  # type: ignore[arg-type]
        snapshot_at=latest_snapshot,
        history_from=merged_hist_from,
        history_to=merged_hist_to,
        connection_id=usable[0].connection_id,
        payload=merged_payload,
        error=" ".join(dict.fromkeys(errors)) or None,
        from_snapshot=from_snapshot,
        provider_id=usable[0].provider_id,
        environment=usable[0].environment,
        source_connections=conn_entries,
    )


def _dataset_from_snapshot(
    domain: AnalyticsDomain,
    connection: str,
    item: dict[str, Any],
    reason: str,
    *,
    provider_id: str | None = None,
    environment: str | None = None,
) -> DomainDataset:
    """Создаёт набор отчёта со статусом сохранённого среза и его исходными ограничениями."""
    return DomainDataset(
        domain,
        "stale_snapshot",
        item["captured_at"],
        history_from=item["history_from"],
        history_to=item["history_to"],
        connection_id=connection,
        payload=item["payload"],
        error=" ".join((reason, *item["payload"].get("source_gaps", []))),
        from_snapshot=True,
        provider_id=provider_id,
        environment=environment,
    )


def _utc_now() -> datetime:
    """Возвращает текущее время UTC."""
    return datetime.now(UTC)


def _choose_snapshot(
    snapshots: list[dict[str, Any]], period: ResolvedPeriod | None
) -> dict[str, Any] | None:
    """Предпочитает снимок истории, сохраняя известную дату при пробеле отчётного периода."""
    if period is not None:
        latest_history = None
        for item in reversed(snapshots):
            if item["payload"].get("history_requested") is True:
                latest_history = latest_history or item
                if _has_period_coverage(item, period):
                    return item
        if latest_history is not None:
            return latest_history
    return snapshots[-1] if snapshots else None


def _has_period_coverage(item: dict[str, Any], period: ResolvedPeriod) -> bool:
    """Проверяет, включают ли подтверждённые границы снимка запрошенный период."""
    start, end = item["history_from"], item["history_to"]
    return isinstance(start, str) and isinstance(end, str) and (
        datetime.fromisoformat(start) <= period.start_at <= period.end_at <= datetime.fromisoformat(end)
    )


def _prefer_saved_history(prior: dict[str, Any], fresh: SourceSnapshot, period: ResolvedPeriod) -> bool:
    """Выбирает полный сохранённый срез при пробеле в новой загрузке."""
    return _has_period_coverage(prior, period) and not (
        fresh.history_from is not None
        and fresh.history_to is not None
        and fresh.history_from <= period.start_at <= period.end_at <= fresh.history_to
    )


def _explicit_period(message: str) -> dict[str, str] | None:
    """Разбирает однозначный диапазон ISO, именованный месяц с годом или готовый период."""
    dates = _DATE_PATTERN.findall(message)
    if len(dates) == 2:
        return {"start_date": dates[0], "end_date": dates[1]}
    if match := _whole_month_match(message):
        month = next(index for index, pattern in enumerate(_MONTHS, 1) if re.fullmatch(pattern, match[1].lower()))
        year = int(match[2])
        try:
            first = date(year, month, 1)
            last = date(year, month, monthrange(year, month)[1])
        except ValueError:
            return None
        return {"start_date": first.isoformat(), "end_date": last.isoformat()}
    if _BARE_MONTH_PATTERN.search(message):
        return None
    text = message.lower()
    for phrases, preset in _PERIOD_PRESETS:
        if any(re.search(rf"\b{re.escape(phrase)}\b", text) for phrase in phrases):
            return {"period_preset": preset}
    return None


def _whole_month_match(message: str) -> re.Match[str] | None:
    """Возвращает месяц с годом, когда текст явно запрашивает целый месяц."""
    matches = list(_MONTH_PATTERN.finditer(message))
    if len(matches) != 1 or _DATE_PATTERN.search(message):
        return None
    match = matches[0]
    prefix = message[:match.start()].strip()
    if prefix and re.search(r"\bза$", prefix, re.IGNORECASE) is None:
        return None
    return match if _WHOLE_MONTH_TAIL.fullmatch(message[match.end():]) else None


def _requires_period_clarification(message: str) -> bool:
    """Выделяет неполные границы, для которых нельзя достраивать даты по догадке."""
    range_start = _RANGE_START.search(message)
    if _MONTH_PATTERN.search(message):
        return range_start is not None and _RANGE_END.search(message, range_start.end()) is None
    return bool(
        _DATE_PATTERN.search(message)
        or _BARE_MONTH_PATTERN.search(message)
        or "за период" in message.lower()
    )


def _explicit_timezone(message: str) -> str | None:
    """Извлекает явно указанный пояс IANA и распространённые названия Москвы и UTC."""
    if match := _TIMEZONE_PATTERN.search(message):
        return match[0]
    if re.search(r"\bмск\b|по московскому времени", message, re.IGNORECASE):
        return "Europe/Moscow"
    if re.search(r"\butc\b", message, re.IGNORECASE):
        return "UTC"
    return None


def _multidomain_selection(message: str) -> list[AnalyticsDomain] | None:
    """Сохраняет явно перечисленные домены многодоменной сводки."""
    text = message.lower()
    if "по всем доменам" in text:
        return None
    selection = [domain for domain, pattern in zip(ALL_ANALYTICS_DOMAINS, _SUMMARY_DOMAINS) if pattern.search(text)]
    return selection if len(selection) >= 2 else None


def _local_intent(message: str, pending: dict[str, Any] | None) -> AnalyticsIntent:
    """Разбирает однозначные учебные формулировки и запрашивает даты в остальных случаях."""
    context = pending or {}
    text = message.lower()
    mode = _data_mode(message, pending)
    timezone = _explicit_timezone(message) or context.get("timezone")
    period = _explicit_period(message)
    is_summary = (
        pending is None and any(term in text for term in _SUMMARY_TERMS)
        and not any(term in text for term in _FLOW_TERMS)
        and _MONTH_PATTERN.search(message) is None
        and not _requires_period_clarification(message)
    )
    scenario = "period_report" if period else ("summary" if is_summary else "clarify")
    return AnalyticsIntent.model_validate(
        {"scenario": scenario, "data_mode": mode, "timezone": timezone,
         "domains": _multidomain_selection(message) if is_summary else context.get("domains"),
         **(period or {})}
    )


def _data_mode(message: str, pending: dict[str, Any] | None) -> AnalyticsDataMode:
    """Определяет разрешение на обновление по запросу и открытому уточнению владельца."""
    text = message.lower()
    if any(term in text for term in (
        "сохранённ", "сохраненн", "оффлайн", "офлайн", "без обращения", "не обращайся", "без запросов",
    )):
        return "snapshots_only"
    if any(term in text for term in ("обнови", "загрузи свеж", "свежие данн")):
        return "live"
    previous_mode = (pending or {}).get("data_mode")
    if previous_mode == "snapshots_only":
        return "snapshots_only"
    if previous_mode == "live":
        return "live"
    return "auto"


def _format_report(report: dict[str, Any]) -> str:
    """Поясняет результат на основе рассчитанных сумм и дат фактически использованных источников."""
    lines: list[str] = []
    summary = report["scenario"] == "summary"
    if summary:
        for currency, totals in report["totals_by_currency"].items():
            lines.append(
                f"{currency} — всего {totals['total']}, доступно {totals['available_total']}, "
                f"в резервах {totals['reserved_total']}, в инвестпродуктах {totals['investment_total']}."
            )
            if totals["restricted_total"] != "0.00":
                lines.append(f"На счетах с ограничениями — {totals['restricted_total']} {currency}.")
    else:
        period = report["period"]
        lines.append(f"Отчёт с {period['start_at'][:10]} по {period['end_at'][:10]} ({period['timezone']}).")
        for currency, flows in report["flows_by_currency"].items():
            lines.append(
                f"{currency} — поступления {flows['income']}, расходы {flows['expense']}, "
                f"комиссии {flows['commissions']}, чистый поток {flows['net_cash_flow']}, "
                f"внутренние перемещения {flows['internal_transfers']}."
            )
        revaluation = report["market_revaluation"]
        if revaluation["status"] in ("unavailable", "insufficient_history"):
            lines.append("Рыночная переоценка недоступна.")
        elif revaluation["by_currency"]:
            amounts = ", ".join(f"{currency} {amount}" for currency, amount in revaluation["by_currency"].items())
            lines.append(f"Рыночная переоценка — {amounts}.")
        if report["unclassified"]:
            lines.append("Движения с неполными или противоречивыми сведениями показаны отдельно.")
    if not report["totals_by_currency" if summary else "flows_by_currency"]:
        lines.append("Нет подтверждённых сумм для вывода.")
    if summary and not report["is_atomic"]:
        lines.append("Общая сумма собрана из отдельных срезов источников.")
    labels = {
        "fresh": "актуальные данные", "confirmed_zero": "подтверждённый ноль", "empty": "пустая выборка",
        "stale_snapshot": "сохранённый снимок", "partial": "данные получены частично",
        "insufficient_history": "недостаточная история",
        "unavailable": "данные недоступны",
    }
    for domain, source in report["sources"].items():
        timestamp = f" ({source['snapshot_at']})" if source["snapshot_at"] else ""
        label = labels[source["status"]]
        if source["from_snapshot"] and source["status"] != "stale_snapshot":
            label = f"сохранённый снимок, {label}"
        lines.append(f"{_DOMAIN_NAMES[domain]} — {label}{timestamp}.")
        if source.get("reason"):
            lines.append(source["reason"])
    lines.append(report["coverage_note"])
    return " ".join(lines)
