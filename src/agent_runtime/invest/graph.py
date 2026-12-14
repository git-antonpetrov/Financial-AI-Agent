"""Связывает инвестиционные инструменты, согласия и исполнение через LangGraph."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime, timedelta
import hmac
import secrets
import sqlite3
import threading
from typing import Any, Literal, TypedDict
from uuid import uuid4
import weakref

from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context
from pydantic import ValidationError

from ..privacy.engine import PrivacyEngine, get_active_privacy_context
from ..privacy.errors import PrivacyAuthSecretInputError, PrivacyBindingError, PrivacyEgressViolationError
from ..privacy.models import (
    SAFE_PLACEHOLDERS,
    TOKEN_REGEX,
    PrivacyDraftBinding,
    PrivacyPrincipal,
    PrivacyScope,
    TrustZone,
)
from ..privacy.policies import REDACTED_TAG_REGEX
from ..privacy.validator import sanitize_exception_message
from ..shared.models import ModelCallError, validate_approval, validate_identifier
from ..tools.capabilities import InvestAdapterCapabilities
from ..tools.connections import ConnectionRegistry
from ..tools.executor import AdapterRegistry, ToolExecutor
from .instructions import INVEST_INSTRUCTION
from .models import (
    REMOTE_ACTIONS,
    InvestClarification,
    InvestConfirmationError,
    InvestIntent,
    InvestModel,
    InvestOperation,
    InvestProvenRejectionError,
    InvestReadError,
    InvestRejectedError,
    InvestResult,
    InvestService,
    InvestStatus,
    InvestTermsChangedError,
    InvestUncertainError,
    TradingAdapter,
    draft_digest,
)
from .store import InvestStore
from .tools import InvestTools, InvestToolSession, _required_id

_DRAFT_TTL = timedelta(minutes=5)
_STRATEGY_ACTIONS = {"design_strategy", "revise_strategy", "resume_strategy", "complete_strategy"}
_PAPER_ACTIONS = {"create_order", "cancel_order"}
_INTENT_SCHEMA = InvestIntent.model_json_schema()
_RESULT_MESSAGES: dict[str, tuple[InvestStatus, str]] = {
    "completed": ("operation_completed", "Операция подтверждена."),
    "rejected": ("operation_rejected", "Операция отклонена."),
    "cancelled": ("operation_cancelled", "Черновик операции отменён."),
    "sending": ("operation_uncertain", "Результат отправки ещё не подтверждён."),
    "uncertain": ("operation_uncertain", "Результат отправки пока не подтверждён."),
}


class _State(TypedDict, total=False):
    """Передаёт контекст запроса, выбранную ветку и её структурированный результат."""

    mode: Literal["request", "confirm", "reconcile"]
    client_id: str
    thread_id: str
    message: str
    approved: bool
    operation_id: str | None
    draft_hash: str | None
    outcome: InvestResult


class InvestRuntime:
    """Исполняет подграф и хранит его подтверждения вне недоверенной истории модели."""

    def __init__(
        self,
        service: InvestService,
        store: InvestStore,
        model: InvestModel | None = None,
        *,
        allow_drafts: bool = True,
        trading: TradingAdapter | None = None,
        privacy_engine: PrivacyEngine | None = None,
        tool_executor: ToolExecutor | None = None,
        connection_registry: ConnectionRegistry | None = None,
        adapter_registry: AdapterRegistry | None = None,
        capabilities: InvestAdapterCapabilities | None = None,
        connection_id: str | None = None,
        provider_id: str | None = None,
    ) -> None:
        """Компилирует подграф для новых запросов, отдельных согласий и сверки."""
        self._service = service
        self._store = store
        self._model = model
        self._allow_drafts = allow_drafts
        self._trading = trading
        self._privacy_engine = privacy_engine
        self._privacy_lock = threading.Lock()
        self._owned_privacy_engine: PrivacyEngine | None = None
        self._session = InvestToolSession(
            service=service,
            store=store,
            trading=trading,
            tool_executor=tool_executor,
            connection_registry=connection_registry,
            adapter_registry=adapter_registry,
            capabilities=capabilities,
            connection_id=connection_id,
            provider_id=provider_id,
            privacy_engine=privacy_engine,
        )
        self._tools = InvestTools(
            service,
            store,
            trading,
            tool_session=self._session,
            capabilities=capabilities,
        )
        self._finalizer = weakref.finalize(self, _close_optional_engine, self)
        graph = StateGraph(_State)
        graph.add_node("prepare", self._request)
        graph.add_node("admit", self._confirm)
        graph.add_node("reconcile", self._reconcile)
        graph.add_conditional_edges(START, _entry, ["prepare", "admit", "reconcile"])
        for node in ("prepare", "admit", "reconcile"):
            graph.add_edge(node, END)
        self._graph = graph.compile()

    def bind_privacy_engine(self, privacy_engine: PrivacyEngine) -> None:
        """Подключает общий ``PrivacyEngine`` от ``Supervisor``, если свой ещё не задан."""
        with self._privacy_lock:
            if self._privacy_engine is None and self._owned_privacy_engine is None:
                self._privacy_engine = privacy_engine
                self._session.set_privacy_engine(privacy_engine)

    def close(self) -> None:
        """Закрывает внутренний ``PrivacyEngine``, если он создавался подграфом."""
        with self._privacy_lock:
            owned = self._owned_privacy_engine
            self._owned_privacy_engine = None
        if owned is not None:
            owned.close()

    def _get_privacy_engine(self) -> PrivacyEngine:
        """Возвращает переданный, активный или лениво созданный ``PrivacyEngine``."""
        if self._privacy_engine is not None:
            self._session.set_privacy_engine(self._privacy_engine)
            return self._privacy_engine
        active = get_active_privacy_context()
        if active is not None:
            self._session.set_privacy_engine(active.engine)
            return active.engine
        with self._privacy_lock:
            if self._owned_privacy_engine is None:
                db_path = getattr(self._store, "db_path", None)
                self._owned_privacy_engine = (
                    PrivacyEngine.from_db_path(db_path) if db_path is not None else PrivacyEngine.ephemeral()
                )
            self._session.set_privacy_engine(self._owned_privacy_engine)
            return self._owned_privacy_engine

    def run(self, message: str, *, client_id: str, thread_id: str) -> InvestResult:
        """Классифицирует новый запрос, читает данные и при необходимости готовит черновик."""
        return self._invoke({
            "mode": "request", "message": message,
            "client_id": validate_identifier(client_id, field_name="client_id"),
            "thread_id": validate_identifier(thread_id, field_name="thread_id"),
        })

    def resume(
        self,
        *,
        client_id: str,
        thread_id: str,
        operation_id: str | None = None,
        draft_hash: str | None = None,
        approved: bool,
    ) -> InvestResult:
        """Проверяет явное решение по указанному черновику, его владельца и поток."""
        return self._invoke({
            "mode": "confirm", "approved": validate_approval(approved), "draft_hash": draft_hash,
            "operation_id": validate_identifier(operation_id) if operation_id is not None else None,
            "client_id": validate_identifier(client_id, field_name="client_id"),
            "thread_id": validate_identifier(thread_id, field_name="thread_id"),
        })

    def reconcile_operation(self, operation_id: str, *, client_id: str) -> InvestResult:
        """Сверяет исход только через адаптер сохранённого подключения."""
        return self._invoke({
            "mode": "reconcile", "operation_id": validate_identifier(operation_id),
            "client_id": validate_identifier(client_id, field_name="client_id"), "thread_id": "",
        })

    def owns_operation(self, operation_id: str, *, client_id: str) -> bool:
        """Определяет доступность операции без раскрытия данных другого владельца."""
        operation = self._store.get(operation_id)
        return operation is not None and operation.client_id == client_id

    def has_operation(self, thread_id: str, *, client_id: str, draft_hash: str) -> bool:
        """Проверяет наличие точной версии согласия в указанном потоке."""
        return self._store.find(thread_id, client_id, draft_hash) is not None

    def has_pending(self, thread_id: str, *, client_id: str) -> bool:
        """Проверяет наличие черновика, который ещё можно подтвердить."""
        operation = self._store.find(thread_id, client_id)
        return operation is not None and datetime.now(UTC) < operation.expires_at

    def _invoke(self, state: _State) -> InvestResult:
        """Вызывает подграф с отключённой трассировкой и ограничивает ошибки хранилища."""
        try:
            with tracing_context(enabled=False, parent=False):
                return self._graph.invoke(state)["outcome"]
        except (OSError, sqlite3.Error):
            return _result("invest_error", "Локальное хранилище инвестиций недоступно.", state["thread_id"])

    def _request(self, state: _State) -> _State:
        """Обезличивает ввод, классифицирует намерение и исполняет только зарегистрированное действие."""
        thread_id = state["thread_id"]
        client_id = state["client_id"]
        if self._model is None:
            return {"outcome": _result("invest_error", "Модель инвестиционной ветки недоступна.", thread_id)}

        privacy_engine = self._get_privacy_engine()
        dialog_principal = PrivacyPrincipal(client_id, PrivacyScope.DIALOG, thread_id)
        active = get_active_privacy_context()
        from_supervisor = (
            active is not None
            and active.engine is privacy_engine
            and active.principal == dialog_principal
        )
        try:
            if not from_supervisor:
                privacy_engine.scan_user_input_or_raise(state["message"], principal=dialog_principal)
            dep_res = privacy_engine.depersonalize_text(
                state["message"],
                principal=dialog_principal,
                trust_zone=TrustZone.USER_INPUT,
                allow_existing_tokens=from_supervisor,
            )
        except PrivacyAuthSecretInputError as error:
            return {"outcome": _result("invest_rejected", error.safe_message, thread_id)}

        try:
            with privacy_engine.use_principal(dialog_principal):
                raw = self._model.generate_structured(
                    INVEST_INSTRUCTION,
                    dep_res.text,
                    response_schema=_INTENT_SCHEMA,
                )
            if not isinstance(raw, str) or len(raw) > 16_384:
                raise ModelCallError
            intent = InvestIntent.model_validate_json(raw)
        except PrivacyEgressViolationError as error:
            if from_supervisor:
                raise
            return {"outcome": _result("invest_rejected", error.safe_message, thread_id)}
        except ModelCallError:
            return {"outcome": _result("model_error", "Модель инвестиционной ветки недоступна.", thread_id)}
        except ValidationError:
            return {"outcome": _result("invest_clarify", "Уточни инвестиционный запрос.", thread_id)}

        try:
            intent = _validate_invest_intent_tokens(intent)
            outcome = self._dispatch(intent, client_id=client_id, thread_id=thread_id)
        except (InvestClarification, InvestReadError, InvestRejectedError, ValueError) as error:
            outcome = _preflight_failure(error, thread_id)
        return {"outcome": outcome}

    def _dispatch(self, intent: InvestIntent, *, client_id: str, thread_id: str) -> InvestResult:
        """Направляет намерение в чтение, управление стратегией или подготовку черновика."""
        action = intent.action
        now = datetime.now(UTC)
        if action in REMOTE_ACTIONS | _STRATEGY_ACTIONS | _PAPER_ACTIONS:
            details = self._prepare_details(intent, client_id, now)
            return self._draft(action, details, client_id, thread_id, now)

        if action == "pause_strategy":
            if not self._allow_drafts:
                raise InvestRejectedError("Для записи стратегии настрой постоянное хранилище инвестиционной ветки.")
            strategy_id = _required_id(intent.strategy_id, "пользовательской стратегии")
            self._session.pause_strategy(client_id=client_id, strategy_id=strategy_id)
            strategy = self._store.strategy(client_id, strategy_id)
            if strategy is None:
                raise InvestRejectedError("Стратегия владельца не найдена.")
            return _result("operation_completed", "Стратегия приостановлена.", thread_id,
                           {"strategy": _display_details(strategy)})

        if action == "reconcile_order":
            caps = self._session.get_capabilities(client_id)
            order_id = _required_id(intent.order_id, "торгового поручения")
            if not caps.supports_reconcile_order:
                raise InvestRejectedError("Подключённый адаптер не поддерживает сверку торговых заявок.")
            operation = self._owned_order(order_id, client_id)
            return self._reconcile_record(operation)
        data = self._read(intent, client_id)
        return _result("invest_read", "Получены инвестиционные данные.", thread_id, data)

    def _read(self, intent: InvestIntent, client_id: str) -> dict[str, Any]:
        """Выполняет чтение через ``ToolExecutor`` либо в локальном журнале владельца."""
        action = intent.action
        if action == "portfolio":
            return self._session.get_portfolio(client_id)
        if action == "terms":
            return self._session.get_product_terms(client_id)
        if action == "catalog":
            return {"catalog": self._session.get_strategies(client_id)}
        if action == "funding_accounts":
            return {"accounts": self._session.get_funding_accounts(client_id)}
        if action == "get_strategy_status":
            if intent.strategy_id is not None:
                return {"strategy": _display_details(self._tools.strategy(client_id, intent.strategy_id))}
            return {"strategy_versions": [_display_details(row) for row in self._store.list_strategies(client_id)]}
        if action == "get_quote":
            return self._tools.quote_data(intent.instrument, client_id=client_id)
        if action == "list_orders":
            return {"orders": self._store.list_orders(client_id)}
        cap_out = self._session.get_capabilities_output(client_id)
        return {
            "environment": cap_out.environment,
            "provider_id": cap_out.provider_id,
            "connection_id": cap_out.connection_id,
            "read_only": cap_out.read_only,
            "capabilities": dict(cap_out.capabilities),
            "supported_instruments": list(cap_out.supported_instruments),
            "actions": list(cap_out.actions),
            "durable_writes_enabled": self._allow_drafts,
        }

    def _prepare_details(self, intent: InvestIntent, client_id: str, now: datetime) -> dict[str, Any]:
        """Строит данные для согласия без отправки команд и резервирования денег."""
        if not self._allow_drafts:
            raise InvestRejectedError("Для записи настрой постоянное хранилище инвестиционной ветки.")
        if intent.action in REMOTE_ACTIONS:
            return self._tools.remote_details(intent, client_id)
        if intent.action in _STRATEGY_ACTIONS:
            return self._tools.strategy_details(intent, client_id, now)
        if intent.action == "create_order":
            return self._tools.order_details(intent, client_id, now)
        order_id = _required_id(intent.order_id, "торгового поручения")
        caps = self._session.get_capabilities(client_id)
        if not caps.supports_cancel_order:
            raise InvestRejectedError("Подключённый адаптер не поддерживает отмену торговых заявок.")
        order = self._owned_order(order_id, client_id)
        observed = self._session.reconcile_order(client_id, order_id, connection_id=order.connection_id, now=now)
        if observed is None or observed.status not in ("open", "partially_filled"):
            raise InvestRejectedError("У поручения нет подтверждённой открытой части для отмены.")
        return {"order_id": order_id, "status": observed.status, "filled_quantity": observed.filled_quantity}

    def _draft(
        self, action: str, details: dict[str, Any], client_id: str, thread_id: str, now: datetime,
        *, previous: InvestOperation | None = None, replace_pending: bool = True,
    ) -> InvestResult:
        """Сохраняет версию предложения до показа резолюции пользователю."""
        if previous is None and replace_pending:
            previous = self._store.find(thread_id, client_id)
        operation = InvestOperation(
            operation_id=str(uuid4()), thread_id=thread_id, client_id=client_id, action=action,
            connection_id=self._connection_id(action), draft_hash="", prepared_at=now, expires_at=now + _DRAFT_TTL,
            details=details,
        )
        provider = self._session.provider_for(client_id, operation.connection_id)
        if provider is None:
            raise InvestRejectedError("Исходный провайдер недоступен.")
        operation = replace(operation, provider_id=provider)
        operation = replace(operation, draft_hash=draft_digest(operation))
        privacy_engine = self._get_privacy_engine()
        try:
            privacy_engine.create_draft_binding(
                operation_id=operation.operation_id,
                client_id=client_id,
                thread_id=thread_id,
                domain="invest",
                draft_hash=operation.draft_hash,
                resolved_details=operation.details,
                tokens=(),
                ttl_seconds=max(1.0, (operation.expires_at - operation.prepared_at).total_seconds()),
            )
        except PrivacyBindingError as error:
            raise InvestRejectedError(error.safe_message) from None
        self._store.save_draft(operation, replace=previous)
        return _draft_result(operation)

    def _confirm(self, state: _State) -> _State:
        """Связывает согласие с точной версией, повторно проверяет входы и передаёт команду исполнителю."""
        client_id = state["client_id"]
        thread_id = state["thread_id"]
        operation_id = state.get("operation_id")
        draft_hash = state.get("draft_hash")
        operation = (
            self._store.get(operation_id) if operation_id is not None else (
                self._store.find(thread_id, client_id, draft_hash) if draft_hash is not None else None
            )
        )
        if (
            operation is None or operation.thread_id != thread_id or operation.client_id != client_id
            or (draft_hash is not None and not _hash_matches(operation.draft_hash, draft_hash))
            or not hmac.compare_digest(operation.draft_hash, draft_digest(operation))
        ):
            raise InvestConfirmationError("Реквизиты согласия не совпадают с черновиком в указанном потоке.")
        if operation.status != "draft":
            return {"outcome": self._reconcile_record(operation) if state["approved"] else _operation_result(operation)}
        if not state["approved"]:
            self._store.finish(operation.operation_id, ("draft",), "cancelled")
            return {"outcome": self._latest(operation)}
        if not self._allow_drafts:
            return {"outcome": _result("invest_rejected", "Постоянное хранилище не настроено.", thread_id)}
        if (
            operation.connection_id != self._connection_id(operation.action)
            or not operation.provider_id
            or operation.provider_id != self._session.provider_for(operation.client_id, operation.connection_id)
        ):
            return {"outcome": _result("invest_rejected", "Исходное подключение изменилось.", thread_id)}
        now = datetime.now(UTC)
        if now >= operation.expires_at:
            self._store.finish(operation.operation_id, ("draft",), "rejected", {"reason": "Срок согласия истёк."})
            return {"outcome": self._latest(operation)}

        privacy_engine = self._get_privacy_engine()
        try:
            privacy_engine.verify_draft_binding(
                operation_id=operation.operation_id,
                client_id=client_id,
                thread_id=thread_id,
                domain="invest",
                draft_hash=operation.draft_hash,
                resolved_details=operation.details,
                consume=False,
            )
        except PrivacyBindingError as error:
            self._store.finish(operation.operation_id, ("draft",), "rejected", {"reason": error.safe_message})
            return {"outcome": self._latest(operation)}

        try:
            replacement = self._recheck(operation, now)
            if replacement is not None:
                return {"outcome": self._draft(
                    operation.action, replacement, client_id, thread_id, now, previous=operation,
                )}
            if operation.action in _STRATEGY_ACTIONS:
                if self._store.activate_strategy(operation):
                    privacy_engine.consume_draft_binding(
                        operation_id=operation.operation_id,
                        client_id=client_id,
                        thread_id=thread_id,
                        domain="invest",
                        draft_hash=operation.draft_hash,
                        resolved_details=operation.details,
                    )
            elif self._store.begin_send(operation, sent_at=datetime.now(UTC), nonce=secrets.token_urlsafe(32)):
                current = self._store.get(operation.operation_id)
                if current is not None:
                    return {"outcome": self._send(current)}
            return {"outcome": self._latest(operation)}
        except PrivacyBindingError as error:
            self._store.finish(operation.operation_id, ("draft",), "rejected", {"reason": error.safe_message})
            return {"outcome": self._latest(operation)}
        except (InvestClarification, InvestReadError, InvestRejectedError, ValueError) as error:
            if isinstance(error, (InvestRejectedError, ValueError)):
                self._store.finish(operation.operation_id, ("draft",), "rejected",
                                   {"reason": _preflight_failure(error, thread_id)["message"]})
                return {"outcome": self._latest(operation)}
            return {"outcome": _preflight_failure(error, thread_id)}

    def _recheck(self, operation: InvestOperation, now: datetime) -> dict[str, Any] | None:
        """Возвращает новую редакцию при существенном изменении условий перед исполнением."""
        action = operation.action
        details = operation.details
        client_id = operation.client_id
        if action in REMOTE_ACTIONS:
            request = details["request"]
            intent = InvestIntent(
                action=action, amount=request.get("initial_amount"),
                bank_account_id=request.get("from_bank_account_id", request.get("to_bank_account_id")),
                product_id=details.get("product_id"), term_months=request.get("term_months"),
                broker_account_id=details.get("broker_account_id"), catalog_strategy_id=request.get("strategy_id"),
            )
            latest = self._tools.remote_details(intent, client_id)
            return latest if details != latest else None
        if action == "complete_strategy":
            return None
        if action in _STRATEGY_ACTIONS:
            self._tools.product(client_id, "broker_accounts", details["broker_account_id"])
            return None
        if action == "create_order":
            if self._tools.order_current(details, client_id, now):
                return None
            intent = InvestIntent(action="create_order", strategy_id=details["strategy_id"],
                                  instrument=details["instrument"], quantity=details["quantity"])
            return self._tools.order_details(intent, client_id, now)
        order = self._owned_order(details["order_id"], client_id)
        result = self._session.reconcile_order(
            client_id,
            order.operation_id,
            connection_id=order.connection_id,
            now=now,
        )
        if result is None or result.status not in ("open", "partially_filled"):
            raise InvestRejectedError("У поручения больше нет открытой части для отмены.")
        latest = {"order_id": order.operation_id, "status": result.status, "filled_quantity": result.filled_quantity}
        return latest if details != latest else None

    def _send(self, operation: InvestOperation) -> InvestResult:
        """Вызывает исполнителя только после долговечной фиксации согласия и проверки §13."""
        privacy_engine = self._get_privacy_engine()
        try:
            verified_binding = privacy_engine.verify_draft_binding(
                operation_id=operation.operation_id,
                client_id=operation.client_id,
                thread_id=operation.thread_id,
                domain="invest",
                draft_hash=operation.draft_hash,
                resolved_details=operation.details,
                consume=False,
            )
            if datetime.now(UTC) >= operation.expires_at:
                raise InvestRejectedError("Срок согласия истёк до отправки операции.")
            if operation.action in REMOTE_ACTIONS:
                outcome = self._session.execute_remote_operation(operation, privacy_binding=verified_binding)
                if self._store.finish(operation.operation_id, ("sending", "uncertain"), "completed", outcome):
                    privacy_engine.consume_draft_binding(
                        operation_id=operation.operation_id,
                        client_id=operation.client_id,
                        thread_id=operation.thread_id,
                        domain="invest",
                        draft_hash=operation.draft_hash,
                        resolved_details=operation.details,
                    )
            elif operation.action == "create_order":
                result = self._session.place_order(
                    operation,
                    privacy_binding=verified_binding,
                    now=datetime.now(UTC),
                )
                if not self._store.settle_paper_order(operation, result):
                    raise InvestUncertainError
                if result.status != "rejected":
                    privacy_engine.consume_draft_binding(
                        operation_id=operation.operation_id,
                        client_id=operation.client_id,
                        thread_id=operation.thread_id,
                        domain="invest",
                        draft_hash=operation.draft_hash,
                        resolved_details=operation.details,
                    )
            else:
                result = self._session.cancel_order(
                    operation,
                    privacy_binding=verified_binding,
                    now=datetime.now(UTC),
                )
                if not self._store.settle_paper_order(operation, result):
                    raise InvestUncertainError
                if result.status != "rejected":
                    privacy_engine.consume_draft_binding(
                        operation_id=operation.operation_id,
                        client_id=operation.client_id,
                        thread_id=operation.thread_id,
                        domain="invest",
                        draft_hash=operation.draft_hash,
                        resolved_details=operation.details,
                    )
        except PrivacyBindingError as error:
            if operation.action == "create_order":
                self._store.reject_paper_send(operation, reason=error.safe_message)
            else:
                self._store.finish(operation.operation_id, ("sending",), "rejected", {"reason": error.safe_message})
        except InvestProvenRejectionError as error:
            self._record_proven_rejection(operation, error)
        except InvestTermsChangedError as error:
            rejected = (
                self._store.reject_paper_send(operation, reason=str(error)) if operation.action == "create_order"
                else self._store.finish(operation.operation_id, ("sending",), "rejected", {"reason": str(error)})
            )
            if rejected:
                return self._redraft_after_precondition(operation)
        except InvestRejectedError as error:
            if operation.action == "create_order":
                self._store.reject_paper_send(operation, reason=str(error))
            else:
                self._store.finish(operation.operation_id, ("sending",), "rejected", {"reason": str(error)})
        except (InvestUncertainError, InvestReadError, OSError, sqlite3.Error):
            self._store.finish(operation.operation_id, ("sending",), "uncertain")
        return self._latest(operation)

    def _redraft_after_precondition(self, operation: InvestOperation) -> InvestResult:
        """Показывает новые условия после доказанного отказа до движения."""
        now = datetime.now(UTC)
        try:
            latest = self._recheck(operation, now)
            return self._draft(
                operation.action, operation.details if latest is None else latest,
                operation.client_id, operation.thread_id, now, replace_pending=False,
            )
        except (InvestClarification, InvestReadError, InvestRejectedError, ValueError) as error:
            return _preflight_failure(error, operation.thread_id)

    def _reconcile(self, state: _State) -> _State:
        """Проверяет владельца перед доступом к сохранённому исходу отправки."""
        operation_id = state["operation_id"]
        operation = self._store.get(operation_id) if operation_id is not None else None
        if operation is None or operation.client_id != state["client_id"]:
            return {"outcome": _result("invest_rejected", "Операция владельца не найдена.", state["thread_id"])}
        return {"outcome": self._reconcile_record(operation)}

    def _reconcile_record(self, operation: InvestOperation) -> InvestResult:
        """Сверяет подтверждение по исходному подключению и сохраняет резерв без доказательства."""
        is_paper = operation.action in _PAPER_ACTIONS
        if operation.status not in ("sending", "uncertain") and not (is_paper and operation.status == "completed"):
            return _operation_result(operation)
        if (
            not hmac.compare_digest(operation.draft_hash, draft_digest(operation))
            or operation.connection_id != self._connection_id(operation.action)
            or not operation.provider_id
            or operation.provider_id != self._session.provider_for(operation.client_id, operation.connection_id)
        ):
            return _result("operation_uncertain", "Сверка возможна только по исходному подключению и черновику.",
                           operation.thread_id, _operation_data(operation))
        privacy_engine = self._get_privacy_engine()
        was_pending = operation.status in ("sending", "uncertain")
        verified_binding: PrivacyDraftBinding | None = None
        try:
            if was_pending:
                verified_binding = privacy_engine.verify_draft_binding(
                    operation_id=operation.operation_id,
                    client_id=operation.client_id,
                    thread_id=operation.thread_id,
                    domain="invest",
                    draft_hash=operation.draft_hash,
                    resolved_details=operation.details,
                    consume=False,
                    allow_consumed=True,
                )
            read_only = verified_binding is not None and verified_binding.read_only
            if is_paper:
                order_id = operation.details.get("order_id", operation.operation_id)
                result = self._session.reconcile_order(
                    operation.client_id,
                    order_id,
                    connection_id=operation.connection_id,
                )
                if result is not None:
                    settled = self._store.settle_paper_order(operation, result)
                    if settled and was_pending and result.status != "rejected":
                        if verified_binding is not None and not read_only:
                            privacy_engine.consume_draft_binding(
                                operation_id=operation.operation_id,
                                client_id=operation.client_id,
                                thread_id=operation.thread_id,
                                domain="invest",
                                draft_hash=operation.draft_hash,
                                resolved_details=operation.details,
                            )
                elif getattr(self._trading, "supports_unplaced_local_reconcile", False):
                    assert self._trading is not None
                    self._trading.reject_expired_unplaced_order(operation, journal=self._store)  # type: ignore[attr-defined]
            else:
                outcome = self._session.reconcile_remote_operation(
                    operation,
                    read_only=read_only,
                    privacy_binding=verified_binding,
                )
                if outcome is not None:
                    if self._store.finish(operation.operation_id, ("sending", "uncertain"), "completed", outcome):
                        if verified_binding is not None and not read_only:
                            privacy_engine.consume_draft_binding(
                                operation_id=operation.operation_id,
                                client_id=operation.client_id,
                                thread_id=operation.thread_id,
                                domain="invest",
                                draft_hash=operation.draft_hash,
                                resolved_details=operation.details,
                            )
        except PrivacyBindingError as error:
            if was_pending:
                if operation.action == "create_order":
                    self._store.reject_paper_send(operation, reason=error.safe_message)
                else:
                    self._store.finish(
                        operation.operation_id, ("sending", "uncertain"), "rejected", {"reason": error.safe_message}
                    )
        except InvestProvenRejectionError as error:
            self._record_proven_rejection(operation, error)
        except (InvestReadError, InvestRejectedError, InvestUncertainError, OSError):
            pass
        return self._latest(operation)

    def _record_proven_rejection(self, operation: InvestOperation, error: InvestProvenRejectionError) -> None:
        """Фиксирует итог только для отправленной или ранее неопределённой операции."""
        self._store.finish(
            operation.operation_id, ("sending", "uncertain"), "rejected", dict(error.evidence, reason=str(error)),
        )

    def _owned_order(self, order_id: str, client_id: str) -> InvestOperation:
        """Возвращает только учебное поручение указанного владельца."""
        order = self._store.get(order_id)
        if order is None or order.client_id != client_id or order.action != "create_order":
            raise InvestRejectedError("Учебное поручение владельца не найдено.")
        if (
            not order.provider_id
            or order.connection_id != self._session.trading_connection_id
            or order.provider_id != self._session.provider_for(client_id, order.connection_id)
        ):
            raise InvestRejectedError("Исходное торговое подключение недоступно.")
        return order

    def _latest(self, operation: InvestOperation) -> InvestResult:
        """Читает результат после изменения либо конкурентного завершения команды."""
        current = self._store.get(operation.operation_id) or operation
        if current.status == "draft" and datetime.now(UTC) >= current.expires_at:
            self._store.finish(operation.operation_id, ("draft",), "rejected", {"reason": "Срок согласия истёк."})
            current = self._store.get(operation.operation_id) or current
        return _operation_result(current)

    def _connection_id(self, action: str) -> str:
        """Выбирает закрепляемое подключение для торгового или продуктового инструмента."""
        if action in _PAPER_ACTIONS:
            return self._session.trading_connection_id
        return self._session.service_connection_id


def _entry(state: _State) -> Literal["prepare", "admit", "reconcile"]:
    """Выбирает вход подграфа по доверенному способу вызова."""
    if state["mode"] == "request":
        return "prepare"
    if state["mode"] == "confirm":
        return "admit"
    return "reconcile"


def _hash_matches(expected: str, received: str) -> bool:
    """Сравнивает хеш согласия, отклоняя несовместимые с форматом значения."""
    return isinstance(received, str) and received.isascii() and hmac.compare_digest(expected, received)


def _result(status: InvestStatus, message: str, thread_id: str, data: dict[str, Any] | None = None) -> InvestResult:
    """Формирует результат со стабильными ключами корневого графа."""
    return {"status": status, "message": message, "thread_id": thread_id, "invest_data": data, "confirmation": None}


def _draft_result(operation: InvestOperation) -> InvestResult:
    """Показывает подготовленные условия и реквизиты для отдельного подтверждения."""
    outcome = _result("awaiting_confirmation", "Проверь условия и отдельно подтверди операцию.", operation.thread_id,
                      _operation_data(operation))
    outcome["confirmation"] = {
        "domain": "invest", "operation_id": operation.operation_id, "draft_hash": operation.draft_hash,
        "thread_id": operation.thread_id, "expires_at": operation.expires_at.isoformat(), "action": operation.action,
        "details": _display_details(operation.details),
    }
    return outcome


def _display_details(details: dict[str, Any]) -> dict[str, Any]:
    """Исключает внутренний идентификатор подключения из выводимых условий."""
    return {key: value for key, value in details.items() if key != "broker_connection_id"}


def _operation_data(operation: InvestOperation) -> dict[str, Any]:
    """Отбирает публичные поля журнала без transport nonce и идентификатора подключения."""
    return {
        "operation_id": operation.operation_id, "draft_hash": operation.draft_hash,
        "action": operation.action, "status": operation.status, "result": operation.result,
    }


def _operation_result(operation: InvestOperation) -> InvestResult:
    """Собирает текущий результат из журнала или возвращает ожидающий согласия черновик."""
    if operation.status == "draft":
        return _draft_result(operation)
    status, message = _RESULT_MESSAGES[operation.status]
    if operation.status == "rejected" and isinstance(operation.result, dict):
        message = operation.result.get("reason", message)
    return _result(status, message, operation.thread_id, _operation_data(operation))


def _close_optional_engine(runtime: InvestRuntime) -> None:
    """Закрывает внутренний ``PrivacyEngine`` при освобождении ``InvestRuntime``."""
    owned = getattr(runtime, "_owned_privacy_engine", None)
    if owned is not None:
        owned.close()


def _has_forbidden_placeholder(value: str) -> bool:
    """Проверяет наличие защитных плейсхолдеров или маскировки в техническом поле."""
    if any(placeholder in value for placeholder in SAFE_PLACEHOLDERS):
        return True
    return REDACTED_TAG_REGEX.search(value) is not None


def _validate_invest_intent_tokens(intent: InvestIntent) -> InvestIntent:
    """Отклоняет токены в идентификаторах и свободном тексте инвестиционной стратегии."""
    for field_name in (
        "amount",
        "bank_account_id",
        "product_id",
        "broker_account_id",
        "catalog_strategy_id",
        "strategy_id",
        "instrument",
        "order_id",
    ):
        raw_val = getattr(intent, field_name)
        if isinstance(raw_val, str) and (
            TOKEN_REGEX.search(raw_val) is not None or _has_forbidden_placeholder(raw_val)
        ):
            raise InvestClarification("Уточни параметры инвестиционной операции.")

    if intent.strategy is not None:
        strategy = intent.strategy
        if _has_forbidden_placeholder(strategy.budget) or TOKEN_REGEX.search(strategy.budget) is not None:
            raise InvestClarification("Уточни бюджет инвестиционной стратегии.")
        for item in strategy.instruments:
            if _has_forbidden_placeholder(item) or TOKEN_REGEX.search(item) is not None:
                raise InvestClarification("Уточни перечень инструментов инвестиционной стратегии.")
        if TOKEN_REGEX.search(strategy.goal) or _has_forbidden_placeholder(strategy.goal):
            raise InvestClarification("Уточни цель стратегии без персональных данных.")
    return intent


def _preflight_failure(error: Exception, thread_id: str) -> InvestResult:
    """Возвращает только проверенные сообщения подготовки, не раскрывая внутренние ошибки."""
    safe_msg = sanitize_exception_message(error)
    if isinstance(error, InvestClarification):
        return _result("invest_clarify", safe_msg, thread_id, error.data)
    if isinstance(error, InvestRejectedError):
        return _result("invest_rejected", safe_msg, thread_id)
    if isinstance(error, InvestReadError):
        return _result("invest_error", "Инвестиционный сервис не вернул проверяемые данные.", thread_id)
    return _result("invest_clarify", "Проверь сумму или идентификаторы инвестиционной операции.", thread_id)
