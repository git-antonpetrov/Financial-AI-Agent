"""Собирает корневой граф Supervisor, подграфы и жизненный цикл подтверждения операций."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import contextmanager, nullcontext
from contextvars import Context, ContextVar
import copy
from dataclasses import asdict, dataclass, replace
import json
import secrets
from string import hexdigits
import threading
from typing import TYPE_CHECKING, Any, Literal, Protocol, TypedDict
import uuid
import weakref

from langgraph.checkpoint.base import BaseCheckpointSaver
from langgraph.checkpoint.memory import InMemorySaver
from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.graph import END, START, StateGraph
from langgraph.types import Command
from langsmith import tracing_context
from pydantic import BaseModel, ConfigDict, Field, model_validator

from src.common.wire.connector import decode_json

from .analytics.models import AnalyticsResult, AnalyticsStatus, sanitize_analytics_text
from .bank.graph import BankGraph, BankRuntimeContext, outcome_from_record
from .bank.models import BankModel, BankService, BankStatus, mask_card_number, sanitize_card_text
from .bank.store import BankOperationStore, InMemoryBankOperationStore
from .bank.tools import draft_hash_matches
from .digital.models import DigitalConfirmationError, DigitalResult, DigitalStatus, mask_wallet_number
from .instructions import EXTERNAL_INSTRUCTION, SUPERVISOR_INSTRUCTION
from .invest.models import InvestConfirmationError, InvestResult, InvestStatus
from .privacy import (
    REDACTED_SECRET_PLACEHOLDER,
    TOKEN_REGEX,
    UNTRUSTED_REF_PLACEHOLDER,
    PrivacyAuthSecretInputError,
    PrivacyEgressViolationError,
    PrivacyEngine,
    PrivacyError,
    PrivacyPrincipal,
    PrivacyScope,
    TrustZone,
    get_active_privacy_context,
)
from .rag.graph import RagGraph, RagHit, RagSearch, RagStatus
from .rag.knowledge import KnowledgeAgent, Mode, choose_mode, requires_check
from .shared.models import (
    ModelCallError,
    Route,
    mask_account_number,
    validate_approval,
    validate_identifier,
)
from .shared.postgres_checkpointer import PostgresCheckpointSaver
from .shared.vertex import _default_route_schema
from .tools.connections import ConnectionRegistry
from .tools.contracts import ToolDomain
from .tools.executor import AdapterRegistry, ToolExecutor
from .tools.registry import ToolRegistry, build_default_tool_registry

if TYPE_CHECKING:
    from src.common.wire.connector import ExternalTool

    from .analytics.graph import AnalyticsRuntime
    from .digital.graph import DigitalRuntime
    from .dynamic import DynamicRuntime
    from .invest.graph import InvestRuntime

MAX_MESSAGE_LENGTH = 8192
MAX_DECISION_LENGTH = 16_384
MAX_REPLY_LENGTH = 3000
RECURSION_LIMIT = 24
_TRANSIENT_DIGITAL_MESSAGE: ContextVar[str | None] = ContextVar("_TRANSIENT_DIGITAL_MESSAGE", default=None)

Status = (
    Literal["answer", "clarify", "branch_unavailable", "model_error", "privacy_rejected", "external_result"]
    | RagStatus
    | BankStatus
    | InvestStatus
    | DigitalStatus
    | AnalyticsStatus
)

_BRANCH_NAMES: dict[Route, str] = {
    "rag": "Поиск по базе знаний недоступен: сервис поиска не подключён.",
    "bank": "Банковские операции недоступны: подключение к банковскому провайдеру не настроено.",
    "invest": "Инвестиционные операции недоступны: подключение к инвестиционному провайдеру не настроено.",
    "digital": "Операции с цифровым рублём недоступны: подключение к провайдеру цифрового рубля не настроено.",
    "analytics": "Аналитическая ветка недоступна: аналитический модуль не подключён.",
}


class SupervisorModel(Protocol):
    """Определяет границу вызова модели с отдельной системной инструкцией."""

    def generate(self, instruction: str, message: str) -> str:
        """Возвращает одно JSON-решение или вызывает ModelCallError при сбое модели.

        Аргументы:
            instruction: Системная инструкция маршрутизатора.
            message: Пользовательское сообщение.

        Возвращает:
            Строку JSON с выбранным маршрутом и необязательным текстом.

        Вызывает:
            ModelCallError: Вызов модели завершился ошибкой или вернул непригодный ответ.
        """


class _Decision(BaseModel):
    """Проверяет недоверенный выбор модели и текст для диалоговых маршрутов."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    route: Route | Literal["external"]
    text: str | None = Field(default=None, min_length=1, max_length=MAX_REPLY_LENGTH)
    knowledge_mode: Mode | None = None
    knowledge_query: str | None = Field(default=None, min_length=1, max_length=400)
    tool_id: str | None = Field(default=None, min_length=1, max_length=128)
    arguments: dict[str, Any] | None = None
    cancel_operation_id: str | None = Field(default=None, min_length=1, max_length=128)

    @model_validator(mode="after")
    def _validate_dialog_text(self) -> "_Decision":
        """Требует непустой текст для ответа или уточнения."""
        if self.route in ("answer", "clarify") and self.text is None:
            raise ValueError("Для диалогового маршрута нужен текст.")
        if self.route == "external":
            if not self.tool_id or self.arguments is None or self.text is not None:
                raise ValueError("Внешний вызов требует идентификатора и аргументов.")
        elif self.model_fields_set.intersection({"tool_id", "arguments", "cancel_operation_id"}):
            raise ValueError("Аргументы внешнего вызова не относятся к этому маршруту.")
        return self


_TRANSIENT_DECISION: ContextVar[_Decision | None] = ContextVar("_TRANSIENT_DECISION", default=None)


@dataclass(frozen=True, slots=True)
class SupervisorResult:
    """Хранит статус графа и явно отделяет текст модели от данных инструментов и подтверждений."""

    status: Status
    route: Route | Literal["external"] | None
    message: str
    model_text: str | None = None
    hits: tuple[RagHit, ...] = ()
    thread_id: str | None = None
    requires_confirmation: bool = False
    confirmation: dict[str, Any] | None = None
    bank_data: dict[str, Any] | None = None
    invest_data: dict[str, Any] | None = None
    digital_data: dict[str, Any] | None = None
    analytics_data: dict[str, Any] | None = None
    external_data: dict[str, Any] | None = None
    knowledge_data: dict[str, Any] | None = None


class _GraphInput(TypedDict):
    """Принимает сообщение, проверенного владельца и идентификатор потока."""

    message: str
    owner_client_id: str | None
    thread_id: str


class _GraphOutput(TypedDict):
    """Возвращает сериализуемый итог корневого графа."""

    result_payload: dict[str, Any] | None


class _GraphState(_GraphInput, _GraphOutput, total=False):
    """Хранит промежуточные решения и контракты подграфов строго в JSON-словарях."""

    decision_data: dict[str, Any] | None
    bank_input: dict[str, Any] | None
    bank_output: dict[str, Any] | None
    active_operation_id: str | None


_PENDING_OP_STATUSES = ("draft", "executing", "uncertain", "reconciling")
_MODEL_ERROR_MESSAGE = "Не удалось обработать запрос с помощью модели."


def _extract_interrupt_op_id(snapshot: Any) -> str | None:
    """Извлекает идентификатор операции из активного прерывания LangGraph."""
    interrupts = getattr(snapshot, "interrupts", None)
    if not interrupts:
        return None
    val = getattr(interrupts[0], "value", None)
    return val.get("operation_id") if isinstance(val, dict) else None


class Supervisor:
    """Выполняет маршрутизацию, подграфы и возобновление операций через корневой граф LangGraph."""

    def __init__(
        self,
        model: SupervisorModel | None = None,
        *,
        rag_search: RagSearch | None = None,
        suggest_topic: Callable[[str], None] | None = None,
        bank_service: BankService | None = None,
        bank_model: BankModel | None = None,
        invest_runtime: InvestRuntime | None = None,
        digital_runtime: DigitalRuntime | None = None,
        analytics_runtime: AnalyticsRuntime | None = None,
        dynamic_runtime: DynamicRuntime | None = None,
        checkpointer: BaseCheckpointSaver[Any] | None = None,
        operation_store: BankOperationStore | None = None,
        privacy_engine: PrivacyEngine | None = None,
        tool_registry: ToolRegistry | None = None,
        connection_registry: ConnectionRegistry | None = None,
        adapter_registry: AdapterRegistry | None = None,
        tool_executor: ToolExecutor | None = None,
        bank_connection_id: str | None = None,
        bank_provider_id: str | None = None,
    ) -> None:
        """Компилирует граф с заданной моделью, адаптерами, checkpointer и хранилищем операций.

        Аргументы:
            model: Модель маршрутизатора (может также реализовывать ``BankModel``).
            rag_search: Адаптер поиска по утверждённой базе знаний или ``None``.
            bank_service: Банковский адаптер или ``None``.
            bank_model: Отдельная структурированная модель для банковской ветки или ``None``.
            invest_runtime: Настроенный инвестиционный подграф или ``None``.
            digital_runtime: Настроенный подграф цифрового рубля или ``None``.
            analytics_runtime: Настроенный аналитический подграф или ``None``.
            dynamic_runtime: Доверенный доступ к внешнему каталогу для текущего запуска.
            checkpointer: Постоянный или оперативный checkpointer LangGraph.
            operation_store: Постоянное или оперативное хранилище банковских операций.
            privacy_engine: Общий движок защиты ПДн, секретов и привязок или ``None``.
            tool_registry: Замороженный единый реестр спецификаций инструментов или ``None``.
            connection_registry: Реестр доверенных подключений ``TrustedConnection`` или ``None``.
            adapter_registry: Реестр адаптеров провайдеров или ``None``.
            tool_executor: Единый исполнитель инструментов поверх реестров или ``None``.
            bank_connection_id: Необязательный идентификатор банковского подключения по умолчанию.
            bank_provider_id: Необязательный идентификатор банковского провайдера по умолчанию.
        """
        self._model = model
        self._bank_service = bank_service
        self._invest = invest_runtime
        self._digital = digital_runtime
        self._analytics = analytics_runtime
        self._dynamic = dynamic_runtime
        self._suggest_topic = suggest_topic
        if bank_model is not None:
            self._bank_model: BankModel | None = bank_model
        elif isinstance(model, BankModel):
            self._bank_model = model
        else:
            self._bank_model = None
        self._checkpointer: BaseCheckpointSaver[Any] = (
            checkpointer
            if checkpointer is not None
            else InMemorySaver(serde=JsonPlusSerializer(pickle_fallback=False, allowed_msgpack_modules=None))
        )
        self._operation_store: BankOperationStore = (
            operation_store if operation_store is not None else InMemoryBankOperationStore()
        )
        self._privacy_finalizer: weakref.finalize | None = None
        if privacy_engine is not None:
            self._privacy_engine = privacy_engine
            self._owns_privacy_engine = False
        else:
            inferred_db_path = (
                getattr(self._operation_store, "db_path", None)
                or getattr(self._checkpointer, "db_path", None)
                or getattr(getattr(invest_runtime, "_store", None), "db_path", None)
                or getattr(getattr(digital_runtime, "_store", None), "db_path", None)
                or getattr(getattr(analytics_runtime, "_store", None), "db_path", None)
            )
            if inferred_db_path is not None and str(inferred_db_path).strip() not in ("", ":memory:"):
                self._privacy_engine = PrivacyEngine.from_db_path(inferred_db_path)
            else:
                self._privacy_engine = PrivacyEngine.for_runtime()
            self._owns_privacy_engine = True
            self._privacy_finalizer = weakref.finalize(self, self._privacy_engine.close)

        if tool_executor is None and connection_registry is not None and adapter_registry is not None:
            tool_executor = ToolExecutor(
                tool_registry or build_default_tool_registry(freeze=True),
                connection_registry,
                adapter_registry,
                privacy_engine=self._privacy_engine,
            )
        if tool_executor is not None:
            if any(
                given is not None and given is not actual
                for given, actual in (
                    (tool_registry, tool_executor.tool_registry),
                    (connection_registry, tool_executor.connection_registry),
                    (adapter_registry, tool_executor.adapter_registry),
                )
            ):
                raise ValueError("Реестры графа и исполнителя должны совпадать.")
            connection_registry = tool_executor.connection_registry
            adapter_registry = tool_executor.adapter_registry
        self._connection_registry = connection_registry
        self._adapter_registry = adapter_registry
        self._tool_executor = tool_executor
        self._bank_connection_id = bank_connection_id
        self._bank_provider_id = bank_provider_id

        for runtime in (self._invest, self._digital, self._analytics):
            if runtime is not None and getattr(runtime, "_privacy_engine", None) is None:
                binder_fn = getattr(runtime, "bind_privacy_engine", None)
                if callable(binder_fn):
                    binder_fn(self._privacy_engine)

        self._rag = RagGraph(rag_search, privacy_engine=self._privacy_engine) if rag_search is not None else None
        self._bank = BankGraph(privacy_engine=self._privacy_engine) if self._is_bank_available() else None
        binder = getattr(bank_service, "bind_nonce_store", None)
        if callable(binder):
            binder(self._operation_store)
        self._bind_registered_bank_nonce_stores()
        self._thread_locks_guard = threading.Lock()
        self._thread_locks: dict[str, tuple[threading.RLock, int]] = {}
        self._held_thread_locks = threading.local()

        graph = StateGraph(
            _GraphState,
            context_schema=BankRuntimeContext,
            input_schema=_GraphInput,
            output_schema=_GraphOutput,
        )
        graph.add_node("decide", self._decide)
        graph.add_node("reply", _reply)
        graph.add_node("branch_unavailable", _branch_unavailable)
        graph.add_node("bank_missing_client", _bank_missing_client)
        graph.add_node("invest_missing_client", _invest_missing_client)
        graph.add_node("digital_missing_client", _digital_missing_client)
        graph.add_node("model_error", _model_error)
        graph.add_edge(START, "decide")
        routes = [
            "reply",
            "branch_unavailable",
            "bank_missing_client",
            "invest_missing_client",
            "digital_missing_client",
            "model_error",
        ]
        if self._rag is not None or self._dynamic is not None:
            graph.add_node("rag", self._search_rag)
            graph.add_edge("rag", END)
            routes.append("rag")
        if self._bank is not None:
            graph.add_node("bank", self._bank.compiled)
            graph.add_node("bank_reply", _bank_reply)
            graph.add_edge("bank", "bank_reply")
            graph.add_edge("bank_reply", END)
            routes.append("bank")
        if self._invest is not None:
            graph.add_node("invest", self._run_invest)
            graph.add_edge("invest", END)
            routes.append("invest")
        if self._digital is not None:
            graph.add_node("digital", self._run_digital)
            graph.add_edge("digital", END)
            routes.append("digital")
        if self._analytics is not None:
            graph.add_node("analytics", self._analytics_node)
            graph.add_edge("analytics", END)
            routes.append("analytics")
        graph.add_conditional_edges("decide", self._next_node, routes)
        graph.add_edge("reply", END)
        graph.add_edge("branch_unavailable", END)
        graph.add_edge("bank_missing_client", END)
        graph.add_edge("invest_missing_client", END)
        graph.add_edge("digital_missing_client", END)
        graph.add_edge("model_error", END)
        self._graph = graph.compile(checkpointer=self._checkpointer)

    def _bind_registered_bank_nonce_stores(self) -> None:
        """Передаёт постоянный реестр nonce всем банковским адаптерам из реестра."""
        if self._connection_registry is None or self._adapter_registry is None:
            return
        bank_conns = self._connection_registry.list_for_domain(ToolDomain.BANK)
        for conn in bank_conns:
            adapter = self._adapter_registry.get(conn.connection_id, domain=ToolDomain.BANK)
            binder = getattr(adapter, "bind_nonce_store", None) if adapter is not None else None
            if callable(binder):
                binder(self._operation_store)

    def _has_registered_bank_adapter(self, client_id: str | None = None) -> bool:
        """Проверяет наличие зарегистрированного банковского подключения и адаптера в реестрах."""
        if self._tool_executor is None or self._connection_registry is None or self._adapter_registry is None:
            return False
        if client_id is not None:
            conns = self._connection_registry.list_for_owner(
                client_id,
                domain=ToolDomain.BANK,
                include_inactive=True,
            )
            return any(
                self._adapter_registry.get(conn.connection_id, domain=ToolDomain.BANK) is not None
                for conn in conns
            )
        bank_conns = self._connection_registry.list_for_domain(ToolDomain.BANK)
        return any(
            self._adapter_registry.get(conn.connection_id, domain=ToolDomain.BANK) is not None
            for conn in bank_conns
        )

    def _is_bank_available(self, client_id: str | None = None) -> bool:
        """Сообщает, настроен ли банковский сервис напрямую либо через реестр инструментов."""
        if self._bank_service is not None:
            return True
        return self._has_registered_bank_adapter(client_id)

    def close(self) -> None:
        """Закрывает внутренний движок защиты ПДн, если он был создан самим супервизором."""
        if self._privacy_finalizer is not None:
            self._privacy_finalizer.detach()
            self._privacy_finalizer = None
        if self._owns_privacy_engine:
            self._privacy_engine.close()
        self._owns_privacy_engine = False

    @staticmethod
    def _dialog_principal(client_id: str | None, thread_id: str) -> PrivacyPrincipal:
        """Формирует область изоляции диалога с безопасным замещением анонимного владельца."""
        owner = client_id if client_id is not None else f"__anon_{thread_id}"
        return PrivacyPrincipal(owner, PrivacyScope.DIALOG, thread_id)

    def _format_dialog_reply(self, text: str, *, client_id: str | None, thread_id: str) -> str:
        """Показывает только маски платёжных реквизитов в свободном тексте модели."""
        principal = self._dialog_principal(client_id, thread_id)

        def _mask_payment_or_secret(match: Any) -> str:
            """Преобразует платёжный токен в маску и необратимо скрывает токены секретов."""
            token = match.group(0)
            tag = match.group(1)
            if tag == "AUTH_SECRET":
                return REDACTED_SECRET_PLACEHOLDER
            if tag not in ("CARD", "ACCOUNT", "WALLET"):
                return UNTRUSTED_REF_PLACEHOLDER
            raw = self._privacy_engine.resolve_token(token, principal=principal, strict=False)
            if raw == UNTRUSTED_REF_PLACEHOLDER:
                return UNTRUSTED_REF_PLACEHOLDER
            if tag == "CARD":
                return mask_card_number(raw)
            if tag == "ACCOUNT":
                return mask_account_number(raw)
            return mask_wallet_number(raw)

        return sanitize_analytics_text(TOKEN_REGEX.sub(_mask_payment_or_secret, text)) or ""

    @contextmanager
    def _acquire_thread_lock(self, thread_id: str) -> Iterator[None]:
        """Сериализует операции графа в одном ``thread_id`` с безопасной реентерабельностью."""
        held: dict[str, int] | None = getattr(self._held_thread_locks, "counts", None)
        if held is None:
            held = {}
            self._held_thread_locks.counts = held
        depth = held.get(thread_id, 0)
        if depth > 0:
            held[thread_id] = depth + 1
            try:
                yield
            finally:
                held[thread_id] = depth
            return

        with self._thread_locks_guard:
            lock, refcount = self._thread_locks.get(thread_id, (threading.RLock(), 0))
            self._thread_locks[thread_id] = (lock, refcount + 1)
        lock.acquire()
        try:
            file_lock = (
                self._checkpointer.lock_thread(thread_id)
                if isinstance(self._checkpointer, PostgresCheckpointSaver)
                else nullcontext()
            )
            with file_lock:
                held[thread_id] = 1
                try:
                    yield
                finally:
                    held.pop(thread_id, None)
        finally:
            lock.release()
            with self._thread_locks_guard:
                current = self._thread_locks.get(thread_id)
                if current is not None:
                    cur_lock, cur_count = current
                    if cur_count <= 1:
                        self._thread_locks.pop(thread_id, None)
                    else:
                        self._thread_locks[thread_id] = (cur_lock, cur_count - 1)

    def run(
        self,
        message: str,
        *,
        client_id: str | None = None,
        thread_id: str | None = None,
    ) -> SupervisorResult:
        """Запускает обработку сообщения и при необходимости приостанавливает поток для согласия.

        Аргументы:
            message: Пользовательское сообщение UTF-8 длиной до ``MAX_MESSAGE_LENGTH`` символов.
            client_id: Идентификатор клиента из доверенного контекста запуска или ``None``.
            thread_id: Необязательный идентификатор потока диалога.

        Возвращает:
            Структурированный результат ``SupervisorResult``.

        Вызывает:
            ValueError: Сообщение, клиент или поток имеют недопустимый формат.
            PermissionError: Указанный поток уже принадлежит другому клиенту.
        """
        if not isinstance(message, str) or len(message) > MAX_MESSAGE_LENGTH or not message.strip():
            raise ValueError(f"Введи непустое сообщение длиной до {MAX_MESSAGE_LENGTH} символов.")
        try:
            message.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("Сообщение должно содержать корректный текст UTF-8.") from None

        clean_client_id = validate_identifier(client_id, field_name="client_id") if client_id is not None else None
        resolved_thread_id = (
            validate_identifier(thread_id, field_name="thread_id") if thread_id is not None else str(uuid.uuid4())
        )
        config = {"configurable": {"thread_id": resolved_thread_id}}

        with self._acquire_thread_lock(resolved_thread_id):
            snapshot = self._graph.get_state(config)
            if snapshot.values:
                existing_owner = snapshot.values.get("owner_client_id")
                if existing_owner != clean_client_id:
                    raise PermissionError("Идентификатор потока принадлежит другому клиенту.")

            existing_op = self._operation_store.get_by_thread(resolved_thread_id)
            if existing_op is not None and existing_op.client_id != clean_client_id:
                raise PermissionError("Идентификатор потока принадлежит другому клиенту.")

            if not self._operation_store.claim_thread_owner(resolved_thread_id, clean_client_id):
                raise PermissionError("Идентификатор потока принадлежит другому клиенту.")

            return Context().run(
                self._dispatch_message, message, clean_client_id, resolved_thread_id
            )

    def _dispatch_message(
        self,
        raw_message: str,
        client_id: str | None,
        thread_id: str,
    ) -> SupervisorResult:
        """Проверяет секреты и обезличивает ввод до записи в checkpointer и выбора ветки."""
        dialog_principal = self._dialog_principal(client_id, thread_id)
        try:
            self._privacy_engine.scan_user_input_or_raise(
                raw_message,
                principal=dialog_principal,
                field_path="supervisor.message",
            )
            depersonalized = self._privacy_engine.depersonalize_text(
                raw_message,
                principal=dialog_principal,
                trust_zone=TrustZone.USER_INPUT,
                allow_existing_tokens=False,
                field_path="supervisor.message",
            )
        except PrivacyAuthSecretInputError as error:
            return SupervisorResult(
                status="privacy_rejected",
                route=None,
                message=error.safe_message,
                thread_id=thread_id,
            )
        except PrivacyError as error:
            return SupervisorResult(
                status="privacy_rejected",
                route=None,
                message=error.safe_message,
                thread_id=thread_id,
            )

        safe_message = depersonalized.text
        try:
            with tracing_context(enabled=False, parent=False):
                with self._privacy_engine.use_principal(dialog_principal):
                    if self._analytics is not None and client_id is not None and self._analytics.can_continue(
                        safe_message, client_id=client_id, thread_id=thread_id,
                    ):
                        return self._run_analytics(safe_message, client_id=client_id, thread_id=thread_id)

                    catalog = self._dynamic.available(client_id) if client_id and self._dynamic else {}
                    summary = self._analytics is not None and self._analytics.matches_multidomain_summary(safe_message)
                    if summary and not any(tool.domain == "analytics" for tool in catalog.values()):
                        return self._run_analytics(safe_message, client_id=client_id, thread_id=thread_id)
                    decision = self._get_decision(safe_message, catalog)
                    route = decision.route if decision is not None else None
                    evidence = None
                    if decision and route in ("external", "bank", "digital", "invest", "analytics") and (
                        decision.knowledge_query or decision.knowledge_mode or requires_check(safe_message)
                    ):
                        # Только общий вопрос. Тело поручения, подтверждение и реквизиты не покидают ветку.
                        query = decision.knowledge_query or ""
                        if not set(query.casefold().split()) <= set(safe_message.casefold().split()):
                            query = ""
                        mode = choose_mode(query, decision.knowledge_mode, mandatory=requires_check(safe_message))
                        evidence = self._knowledge(client_id, query, mode)
                        if not evidence or not evidence["sufficient"]:
                            return SupervisorResult(
                                status="rag_error", route=route, thread_id=thread_id, knowledge_data=evidence,
                                message="Недостаточно подтверждений из источников. Действие не запущено.",
                            )
                    if decision is not None and route == "external":
                        tool = catalog.get(decision.tool_id or "")
                        if tool is None or self._dynamic is None:
                            return SupervisorResult(
                                status="branch_unavailable", route="external", thread_id=thread_id,
                                message="Внешний инструмент недоступен.",
                            )
                        outcome = self._dynamic.run(
                            tool, principal=dialog_principal, arguments=decision.arguments or {},
                            allowed_tokens=depersonalized.tokens_used, cancel_operation_id=decision.cancel_operation_id,
                        )
                        return SupervisorResult(
                            route="external", thread_id=thread_id, knowledge_data=evidence, **outcome,
                        )
                    if summary or route == "analytics" or (
                        route is None
                        and self._analytics is not None
                        and client_id is not None
                        and self._analytics.matches_request(safe_message)
                    ):
                        outcome = self._run_analytics(safe_message, client_id=client_id, thread_id=thread_id)
                        return replace(outcome, knowledge_data=evidence)

                    # Сбой маршрутизации не является новым поручением и не отменяет ранее выданное подтверждение.
                    if decision is None:
                        return SupervisorResult(
                            status="model_error", route=None, message=_MODEL_ERROR_MESSAGE, thread_id=thread_id
                        )

                    existing_op = self._operation_store.get_by_thread(thread_id)
                    if existing_op is not None and existing_op.status == "draft":
                        self._operation_store.mark_rejected(
                            existing_op.operation_id,
                            reason="Отменено новым запросом пользователя в потоке.",
                            expected_statuses=("draft",),
                        )

                    result = self._invoke_run(safe_message, safe_message, client_id, thread_id, decision)
                    return replace(result, knowledge_data=evidence) if evidence else result
        except PrivacyEgressViolationError as error:
            return SupervisorResult(
                status="privacy_rejected",
                route=None,
                message=error.safe_message,
                thread_id=thread_id,
            )
        except PrivacyError as error:
            return SupervisorResult(
                status="privacy_rejected",
                route=None,
                message=error.safe_message,
                thread_id=thread_id,
            )

    def _has_pending_confirmation(self, snapshot: Any, *, client_id: str | None, thread_id: str) -> bool:
        """Проверяет, есть ли в потоке незавершённый черновик, который нельзя затирать чтением."""
        if getattr(snapshot, "interrupts", None):
            return True
        existing_op = self._operation_store.get_by_thread(thread_id)
        if existing_op is not None and existing_op.status in _PENDING_OP_STATUSES:
            return True
        snapshot_values = getattr(snapshot, "values", None)
        if isinstance(snapshot_values, dict):
            active_op_id = snapshot_values.get("active_operation_id")
            if isinstance(active_op_id, str) and active_op_id:
                active_op = self._operation_store.get(active_op_id)
                if active_op is not None and active_op.status in _PENDING_OP_STATUSES:
                    return True
        if client_id is not None:
            if self._digital is not None and self._digital.has_draft_or_expire(thread_id, client_id=client_id):
                return True
            if self._invest is not None and self._invest.has_pending(thread_id, client_id=client_id):
                return True
        return False

    def _sync_branch_checkpoint(
        self,
        *,
        thread_id: str | None,
        client_id: str | None,
        result_payload: dict[str, Any],
        as_node: str,
        extra_state: dict[str, Any] | None = None,
        operation_id: str | None = None,
    ) -> None:
        """Синхронизирует состояние checkpointer с итогом выполнения или сверки подграфа."""
        if not isinstance(thread_id, str) or not thread_id:
            return
        config = {"configurable": {"thread_id": thread_id}}
        snapshot = self._graph.get_state(config)
        if getattr(snapshot, "interrupts", None):
            interrupt_op_id = _extract_interrupt_op_id(snapshot)
            if operation_id is None or interrupt_op_id != operation_id:
                return

        existing_op = self._operation_store.get_by_thread(thread_id)
        if (
            existing_op is not None
            and existing_op.status in _PENDING_OP_STATUSES
            and (operation_id is None or existing_op.operation_id != operation_id)
        ):
            return

        snapshot_values = getattr(snapshot, "values", None)
        if isinstance(snapshot_values, dict):
            snap_active_id = snapshot_values.get("active_operation_id")
            if isinstance(snap_active_id, str) and snap_active_id:
                snap_op = self._operation_store.get(snap_active_id)
                if (
                    snap_op is not None
                    and snap_op.status in _PENDING_OP_STATUSES
                    and (operation_id is None or snap_op.operation_id != operation_id)
                ):
                    return

        if client_id is not None:
            if self._digital is not None:
                digital_store = getattr(self._digital, "_store", None)
                active_digital = (
                    digital_store.find(thread_id, client_id)
                    if digital_store is not None and callable(getattr(digital_store, "find", None))
                    else None
                )
                if active_digital is not None:
                    if (
                        active_digital.client_id == client_id
                        and active_digital.status in _PENDING_OP_STATUSES
                        and (operation_id is None or active_digital.operation_id != operation_id)
                    ):
                        return
                elif (
                    (as_node != "digital" or result_payload.get("status") != "awaiting_confirmation")
                    and self._digital.has_draft_or_expire(thread_id, client_id=client_id)
                ):
                    return
            if self._invest is not None:
                invest_store = getattr(self._invest, "_store", None)
                active_invest = (
                    invest_store.find(thread_id, client_id)
                    if invest_store is not None and callable(getattr(invest_store, "find", None))
                    else None
                )
                if active_invest is not None:
                    if (
                        active_invest.client_id == client_id
                        and active_invest.status in _PENDING_OP_STATUSES
                        and (operation_id is None or active_invest.operation_id != operation_id)
                    ):
                        return
                elif (
                    (as_node != "invest" or result_payload.get("status") != "awaiting_confirmation")
                    and self._invest.has_pending(thread_id, client_id=client_id)
                ):
                    return

        state_update: dict[str, Any] = {
            "owner_client_id": client_id,
            "result_payload": copy.deepcopy(result_payload),
        }
        if extra_state:
            state_update.update(extra_state)
        self._graph.update_state(
            config,
            state_update,
            as_node=as_node,
        )

    def _run_analytics(
        self, message: str, *, client_id: str | None, thread_id: str
    ) -> SupervisorResult:
        """Выполняет чтение и сохраняет итог в checkpointer, не затирая активные черновики."""
        config = {"configurable": {"thread_id": thread_id}}
        snapshot = self._graph.get_state(config)
        has_pending = self._has_pending_confirmation(snapshot, client_id=client_id, thread_id=thread_id)
        if self._analytics is None:
            result_payload = _branch_unavailable_output("analytics")["result_payload"]
            if not has_pending and isinstance(result_payload, dict):
                self._sync_branch_checkpoint(
                    thread_id=thread_id,
                    client_id=client_id,
                    result_payload=result_payload,
                    as_node="branch_unavailable",
                    extra_state={"active_operation_id": None},
                )
            return SupervisorResult(
                status="branch_unavailable", route="analytics", message=_BRANCH_NAMES["analytics"], thread_id=thread_id
            )
        if client_id is None:
            result_payload = {
                "status": "analytics_rejected",
                "route": "analytics",
                "message": "Для аналитики нужен доверенный идентификатор клиента.",
                "analytics_data": None,
            }
            if not has_pending:
                self._sync_branch_checkpoint(
                    thread_id=thread_id,
                    client_id=None,
                    result_payload=result_payload,
                    as_node="analytics",
                    extra_state={"active_operation_id": None},
                )
            return SupervisorResult(
                status="analytics_rejected",
                route="analytics",
                message="Для аналитики нужен доверенный идентификатор клиента.",
                thread_id=thread_id,
            )
        outcome = self._analytics.run(message, client_id=client_id, thread_id=thread_id)
        result_payload = _analytics_payload(outcome)
        if not has_pending:
            self._sync_branch_checkpoint(
                thread_id=thread_id,
                client_id=client_id,
                result_payload=result_payload,
                as_node="analytics",
                extra_state={"active_operation_id": None},
            )
        return _result_from_payload(result_payload, thread_id=thread_id)

    def resume(
        self,
        *,
        thread_id: str,
        client_id: str,
        approved: bool,
        operation_id: str | None = None,
        draft_hash: str | None = None,
    ) -> SupervisorResult:
        """Возобновляет приостановленный поток, возвращает завершённый итог или сверяет сбойную операцию.

        Аргументы:
            thread_id: Идентификатор ранее созданного потока диалога.
            client_id: Доверенный идентификатор владельца потока.
            approved: Явное согласие (``True``) или отклонение (``False``) операции.
            operation_id: Контрольный идентификатор подтверждаемой операции.
            draft_hash: Контрольный SHA-256 хэш проекта операции. Для решения нужен хотя бы один реквизит.

        Возвращает:
            Структурированный результат ``SupervisorResult``.

        Вызывает:
            ValueError: Поток не найден, реквизиты не совпадают или сервис не настроен.
            PermissionError: Поток или операция принадлежат другому клиенту.
        """
        validate_approval(approved)
        clean_thread_id = validate_identifier(thread_id, field_name="thread_id")
        clean_client_id = validate_identifier(client_id, field_name="client_id")
        clean_op_id = validate_identifier(operation_id, field_name="operation_id") if operation_id is not None else None
        clean_hash = _validate_optional_hash(draft_hash)

        config = {"configurable": {"thread_id": clean_thread_id}}
        with self._acquire_thread_lock(clean_thread_id):
            if self._dynamic is not None and clean_op_id is not None:
                principal = self._dialog_principal(clean_client_id, clean_thread_id)
                outcome = self._dynamic.resume(
                    clean_op_id, principal=principal, draft_hash=clean_hash, approved=approved,
                )
                if outcome is not None:
                    return SupervisorResult(route="external", thread_id=clean_thread_id, **outcome)
            snapshot = self._graph.get_state(config)
            if not snapshot.values and snapshot.created_at is None:
                raise ValueError("Указанный поток диалога не найден.")

            existing_owner = snapshot.values.get("owner_client_id")
            if existing_owner != clean_client_id:
                raise PermissionError("Доступ к чужому потоку запрещён.")

            saved_payload = snapshot.values.get("result_payload")
            last_route = saved_payload.get("route") if isinstance(saved_payload, dict) else None

            if clean_op_id is not None:
                if self._digital is not None:
                    digital_owner = self._digital.operation_owner(clean_op_id)
                    if digital_owner is not None:
                        if digital_owner != clean_client_id:
                            raise PermissionError("Доступ к чужой операции запрещён.")
                        return Context().run(
                            self._resume_digital,
                            clean_thread_id,
                            clean_client_id,
                            approved,
                            clean_op_id,
                            clean_hash,
                        )
                if self._invest is not None:
                    invest_store = getattr(self._invest, "_store", None)
                    invest_op = invest_store.get(clean_op_id) if invest_store is not None else None
                    if invest_op is not None:
                        if invest_op.client_id != clean_client_id:
                            raise PermissionError("Доступ к чужой операции запрещён.")
                        return Context().run(
                            self._resume_invest,
                            clean_thread_id,
                            clean_client_id,
                            approved,
                            clean_op_id,
                            clean_hash,
                        )
                    if self._invest.owns_operation(operation_id=clean_op_id, client_id=clean_client_id):
                        return Context().run(
                            self._resume_invest,
                            clean_thread_id,
                            clean_client_id,
                            approved,
                            clean_op_id,
                            clean_hash,
                        )
            elif clean_hash is not None:
                if self._digital is not None and self._digital.has_operation(
                    clean_thread_id, client_id=clean_client_id, draft_hash=clean_hash
                ):
                    return Context().run(
                        self._resume_digital, clean_thread_id, clean_client_id, approved, None, clean_hash
                    )
                if self._invest is not None and self._invest.has_operation(
                    clean_thread_id, client_id=clean_client_id, draft_hash=clean_hash
                ):
                    return Context().run(
                        self._resume_invest, clean_thread_id, clean_client_id, approved, None, clean_hash
                    )
                if last_route == "digital":
                    raise DigitalConfirmationError(
                        "Переданный draft_hash не совпадает с операцией цифрового рубля в этом потоке."
                    )
                if last_route == "invest":
                    raise InvestConfirmationError(
                        "Переданный draft_hash не совпадает с инвестиционной операцией в этом потоке."
                    )
            else:
                if last_route == "digital":
                    has_digital_draft = (
                        self._digital is not None
                        and self._digital.has_draft_or_expire(clean_thread_id, client_id=clean_client_id)
                    )
                    if has_digital_draft or (
                        isinstance(saved_payload, dict) and saved_payload.get("status") == "awaiting_confirmation"
                    ):
                        raise DigitalConfirmationError(
                            "Для решения укажи operation_id или draft_hash из подтверждения."
                        )
                if last_route == "invest" and self._invest is not None and self._invest.has_pending(
                    clean_thread_id, client_id=clean_client_id
                ):
                    raise InvestConfirmationError("Для решения укажи operation_id или draft_hash из подтверждения.")

            confirmation = snapshot.interrupts[0].value if snapshot.interrupts else None
            pending_id = confirmation.get("operation_id") if isinstance(confirmation, dict) else None
            if snapshot.interrupts and (not isinstance(pending_id, str) or not pending_id):
                raise ValueError("Поток содержит подтверждение без идентификатора операции.")
            if pending_id is not None and clean_op_id in (None, pending_id):
                pending_hash = confirmation.get("draft_hash")
                if clean_op_id is None and clean_hash is None:
                    raise ValueError("Для решения укажи operation_id или draft_hash из подтверждения.")
                if clean_hash is not None and (
                    not isinstance(pending_hash, str) or not secrets.compare_digest(clean_hash, pending_hash)
                ):
                    raise ValueError("Переданный draft_hash не совпадает с операцией потока.")
                if clean_op_id is None:
                    pending_record = self._operation_store.get(pending_id)
                    if pending_record is None or not draft_hash_matches(pending_record, require_operation_id=True):
                        raise ValueError("Для этого черновика требуется явный operation_id.")
                if not self._is_bank_available(clean_client_id):
                    raise ValueError("Банковский сервис не настроен для возобновления операции.")
                return Context().run(
                    self._invoke_resume,
                    clean_client_id,
                    clean_thread_id,
                    approved,
                    pending_id,
                    clean_hash,
                )

            if clean_op_id is not None:
                existing_op = self._operation_store.get(clean_op_id)
                if existing_op is None:
                    if last_route == "digital":
                        raise DigitalConfirmationError(
                            "В указанном потоке нет операции цифрового рубля с переданными реквизитами."
                        )
                    if last_route == "invest":
                        raise InvestConfirmationError(
                            "В указанном потоке нет инвестиционной операции с переданными реквизитами."
                        )
                    raise ValueError("В указанном потоке нет операции с переданными реквизитами.")
                if existing_op.client_id != clean_client_id:
                    raise PermissionError("Доступ к чужой операции запрещён.")
                if existing_op.thread_id != clean_thread_id:
                    raise ValueError("Переданный operation_id не принадлежит указанному потоку.")
            else:
                active_op_id = snapshot.values.get("active_operation_id")
                existing_op = (
                    self._operation_store.get(active_op_id) if isinstance(active_op_id, str) and active_op_id else None
                )
                if existing_op is not None and (
                    existing_op.client_id != clean_client_id or existing_op.thread_id != clean_thread_id
                ):
                    raise PermissionError("Доступ к чужой операции запрещён.")

            if existing_op is not None:
                if clean_hash is not None and not secrets.compare_digest(clean_hash, existing_op.draft_hash):
                    raise ValueError("Переданный draft_hash не совпадает с операцией потока.")
                if existing_op.status not in ("completed", "rejected") and clean_op_id is None:
                    if clean_hash is None:
                        raise ValueError("Для решения укажи operation_id или draft_hash из подтверждения.")
                    if not draft_hash_matches(existing_op, require_operation_id=True):
                        raise ValueError("Для этого черновика требуется явный operation_id.")
                if existing_op.status == "draft":
                    if pending_id is not None or existing_op.operation_id != snapshot.values.get("active_operation_id"):
                        raise ValueError("Указанный черновик больше не ожидает решения в этом потоке.")
                    if self._bank is None or not self._is_bank_available(clean_client_id):
                        raise ValueError("Банковский сервис не настроен для возобновления операции.")
                    bank_context = self._build_bank_context(clean_client_id)
                    outcome = Context().run(
                        self._invoke_resume_draft,
                        self._bank,
                        existing_op.operation_id,
                        approved,
                        clean_hash,
                        bank_context,
                        clean_thread_id,
                    )
                    result_payload = {
                        "status": outcome["status"],
                        "route": "bank",
                        "message": outcome["message"],
                        "model_text": None,
                        "hits": [],
                        "bank_data": copy.deepcopy(outcome.get("bank_data")),
                    }
                    self._graph.update_state(
                        config,
                        {
                            "bank_output": copy.deepcopy(outcome),
                            "result_payload": result_payload,
                            "active_operation_id": existing_op.operation_id,
                        },
                        as_node="bank_reply",
                    )
                    return _result_from_payload(result_payload, thread_id=clean_thread_id)
                if existing_op.status in ("uncertain", "executing", "reconciling"):
                    if approved:
                        return self.reconcile_operation(
                            operation_id=existing_op.operation_id, client_id=clean_client_id
                        )
                    target = existing_op
                    if existing_op.status in ("executing", "reconciling"):
                        target = self._operation_store.wait_until_settled(existing_op.operation_id) or existing_op
                    status, message, data = outcome_from_record(target)
                    return SupervisorResult(
                        status=status,
                        route="bank",
                        message=message,
                        thread_id=clean_thread_id,
                        bank_data=data,
                    )
                if existing_op.status in ("completed", "rejected"):
                    status, message, data = outcome_from_record(existing_op)
                    return SupervisorResult(
                        status=status,
                        route="bank",
                        message=message,
                        thread_id=clean_thread_id,
                        bank_data=data,
                    )
            elif clean_hash is not None:
                raise ValueError("В указанном потоке нет операции с переданными реквизитами.")

            if isinstance(saved_payload, dict):
                formatted_payload = copy.deepcopy(saved_payload)
                if formatted_payload.get("route") in ("answer", "clarify") and isinstance(
                    formatted_payload.get("model_text"), str
                ):
                    formatted_payload["model_text"] = self._format_dialog_reply(
                        formatted_payload["model_text"],
                        client_id=clean_client_id,
                        thread_id=clean_thread_id,
                    )
                return _result_from_payload(formatted_payload, thread_id=clean_thread_id)
            raise ValueError("Поток не содержит ожидающего подтверждения или сохранённого результата.")

    def reconcile_operation(self, *, operation_id: str, client_id: str) -> SupervisorResult:
        """Сверяет зависшую банковскую, инвестиционную или цифровую операцию для проверенного владельца.

        Аргументы:
            operation_id: Идентификатор операции в журнале соответствующей ветки.
            client_id: Доверенный идентификатор владельца операции.

        Возвращает:
            Структурированный результат ``SupervisorResult`` со статусом сверки.

        Вызывает:
            ValueError: Операция не найдена или идентификатор некорректен.
            PermissionError: Операция принадлежит другому клиенту.
        """
        clean_op_id = validate_identifier(operation_id, field_name="operation_id")
        clean_client_id = validate_identifier(client_id, field_name="client_id")
        if self._digital is not None:
            digital_store = getattr(self._digital, "_store", None)
            digital_op = digital_store.get(clean_op_id) if digital_store is not None else None
            if digital_op is not None:
                if digital_op.client_id != clean_client_id:
                    raise PermissionError("Доступ к чужой операции запрещён.")
                thread_id = digital_op.thread_id
                has_thread = isinstance(thread_id, str) and bool(thread_id)
                lock_ctx = self._acquire_thread_lock(thread_id) if has_thread else nullcontext()
                with lock_ctx:
                    locked_op = digital_store.get(clean_op_id) if digital_store is not None else digital_op
                    if locked_op is None or locked_op.client_id != clean_client_id:
                        raise PermissionError("Доступ к чужой операции запрещён.")
                    with tracing_context(enabled=False, parent=False):
                        principal = self._dialog_principal(clean_client_id, thread_id or clean_op_id)
                        with self._privacy_engine.use_principal(principal):
                            outcome = self._digital.reconcile_operation(clean_op_id, client_id=clean_client_id)
                    result_payload = _digital_payload(outcome)
                    resolved_thread = outcome.get("thread_id") or thread_id
                    self._sync_branch_checkpoint(
                        thread_id=resolved_thread,
                        client_id=clean_client_id,
                        result_payload=result_payload,
                        as_node="digital",
                        extra_state={"active_operation_id": None},
                        operation_id=clean_op_id,
                    )
                return _result_from_payload(result_payload, thread_id=resolved_thread)
            digital_owner = self._digital.operation_owner(clean_op_id)
            if digital_owner is not None:
                if digital_owner != clean_client_id:
                    raise PermissionError("Доступ к чужой операции запрещён.")
                thread_resolver = getattr(self._digital, "operation_thread_id", None)
                resolved_before = thread_resolver(clean_op_id) if callable(thread_resolver) else None
                has_thread = isinstance(resolved_before, str) and bool(resolved_before)
                lock_ctx = self._acquire_thread_lock(resolved_before) if has_thread else nullcontext()
                with lock_ctx:
                    if has_thread and self._digital.operation_owner(clean_op_id) != clean_client_id:
                        raise PermissionError("Доступ к чужой операции запрещён.")
                    with tracing_context(enabled=False, parent=False):
                        principal = self._dialog_principal(clean_client_id, resolved_before or clean_op_id)
                        with self._privacy_engine.use_principal(principal):
                            outcome = self._digital.reconcile_operation(clean_op_id, client_id=clean_client_id)
                    result_payload = _digital_payload(outcome)
                    resolved_thread = outcome.get("thread_id") or resolved_before
                    if isinstance(resolved_thread, str) and resolved_thread:
                        if has_thread:
                            self._sync_branch_checkpoint(
                                thread_id=resolved_thread,
                                client_id=clean_client_id,
                                result_payload=result_payload,
                                as_node="digital",
                                extra_state={"active_operation_id": None},
                                operation_id=clean_op_id,
                            )
                        else:
                            with self._acquire_thread_lock(resolved_thread):
                                self._sync_branch_checkpoint(
                                    thread_id=resolved_thread,
                                    client_id=clean_client_id,
                                    result_payload=result_payload,
                                    as_node="digital",
                                    extra_state={"active_operation_id": None},
                                    operation_id=clean_op_id,
                                )
                return _result_from_payload(result_payload, thread_id=resolved_thread)
        if self._invest is not None:
            invest_store = getattr(self._invest, "_store", None)
            invest_op = invest_store.get(clean_op_id) if invest_store is not None else None
            if invest_op is not None:
                if invest_op.client_id != clean_client_id:
                    raise PermissionError("Доступ к чужой операции запрещён.")
                thread_id = invest_op.thread_id
                has_thread = isinstance(thread_id, str) and bool(thread_id)
                lock_ctx = self._acquire_thread_lock(thread_id) if has_thread else nullcontext()
                with lock_ctx:
                    locked_op = invest_store.get(clean_op_id) if invest_store is not None else invest_op
                    if locked_op is None or locked_op.client_id != clean_client_id:
                        raise PermissionError("Доступ к чужой операции запрещён.")
                    with tracing_context(enabled=False, parent=False):
                        principal = self._dialog_principal(clean_client_id, thread_id or clean_op_id)
                        with self._privacy_engine.use_principal(principal):
                            outcome = self._invest.reconcile_operation(clean_op_id, client_id=clean_client_id)
                    result_payload = _invest_payload(outcome)
                    resolved_thread = outcome.get("thread_id") or thread_id
                    self._sync_branch_checkpoint(
                        thread_id=resolved_thread,
                        client_id=clean_client_id,
                        result_payload=result_payload,
                        as_node="invest",
                        extra_state={"active_operation_id": None},
                        operation_id=clean_op_id,
                    )
                return _result_from_payload(result_payload, thread_id=resolved_thread)
            if self._invest.owns_operation(operation_id=clean_op_id, client_id=clean_client_id):
                thread_resolver = getattr(self._invest, "operation_thread_id", None)
                resolved_before = thread_resolver(clean_op_id) if callable(thread_resolver) else None
                has_thread = isinstance(resolved_before, str) and bool(resolved_before)
                lock_ctx = self._acquire_thread_lock(resolved_before) if has_thread else nullcontext()
                with lock_ctx:
                    if has_thread and not self._invest.owns_operation(
                        operation_id=clean_op_id, client_id=clean_client_id
                    ):
                        raise PermissionError("Доступ к чужой операции запрещён.")
                    with tracing_context(enabled=False, parent=False):
                        principal = self._dialog_principal(clean_client_id, resolved_before or clean_op_id)
                        with self._privacy_engine.use_principal(principal):
                            outcome = self._invest.reconcile_operation(clean_op_id, client_id=clean_client_id)
                    result_payload = _invest_payload(outcome)
                    resolved_thread = outcome.get("thread_id") or resolved_before
                    if isinstance(resolved_thread, str) and resolved_thread:
                        if has_thread:
                            self._sync_branch_checkpoint(
                                thread_id=resolved_thread,
                                client_id=clean_client_id,
                                result_payload=result_payload,
                                as_node="invest",
                                extra_state={"active_operation_id": None},
                                operation_id=clean_op_id,
                            )
                        else:
                            with self._acquire_thread_lock(resolved_thread):
                                self._sync_branch_checkpoint(
                                    thread_id=resolved_thread,
                                    client_id=clean_client_id,
                                    result_payload=result_payload,
                                    as_node="invest",
                                    extra_state={"active_operation_id": None},
                                    operation_id=clean_op_id,
                                )
                return _result_from_payload(result_payload, thread_id=resolved_thread)
        record = self._operation_store.get(clean_op_id)
        if record is None:
            raise ValueError("Операция не найдена.")
        if record.client_id != clean_client_id:
            raise PermissionError("Доступ к чужой операции запрещён.")
        with self._acquire_thread_lock(record.thread_id):
            locked_record = self._operation_store.get(clean_op_id)
            if locked_record is None:
                raise ValueError("Операция не найдена.")
            if locked_record.client_id != clean_client_id:
                raise PermissionError("Доступ к чужой операции запрещён.")
            if not self._is_bank_available(clean_client_id):
                return SupervisorResult(
                    status="branch_unavailable",
                    route="bank",
                    message=_BRANCH_NAMES["bank"],
                    thread_id=locked_record.thread_id,
                )
            bank_graph = self._bank or BankGraph(privacy_engine=self._privacy_engine)
            bank_context = self._build_bank_context(clean_client_id)
            outcome = Context().run(
                self._invoke_reconcile, bank_graph, clean_op_id, bank_context, locked_record.thread_id
            )
            result_payload = {
                "status": outcome["status"],
                "route": "bank",
                "message": outcome["message"],
                "model_text": None,
                "hits": [],
                "bank_data": copy.deepcopy(outcome.get("bank_data")),
            }
            self._sync_branch_checkpoint(
                thread_id=locked_record.thread_id,
                client_id=clean_client_id,
                result_payload=result_payload,
                as_node="bank_reply",
                extra_state={
                    "bank_output": copy.deepcopy(outcome),
                    "active_operation_id": clean_op_id,
                },
                operation_id=clean_op_id,
            )
            return SupervisorResult(
                status=outcome["status"],
                route="bank",
                message=outcome["message"],
                thread_id=locked_record.thread_id,
                bank_data=copy.deepcopy(outcome.get("bank_data")),
            )

    def _resume_digital(
        self,
        thread_id: str,
        client_id: str,
        approved: bool,
        operation_id: str | None,
        draft_hash: str | None,
    ) -> SupervisorResult:
        """Передаёт явное решение подграфу цифрового рубля и обновляет checkpointer."""
        if self._digital is None:
            raise ValueError("Сервис цифрового рубля не настроен для возобновления операции.")
        principal = self._dialog_principal(client_id, thread_id)
        with tracing_context(enabled=False, parent=False):
            with self._privacy_engine.use_principal(principal):
                outcome = self._digital.resume(
                    client_id=client_id,
                    thread_id=thread_id,
                    operation_id=operation_id,
                    draft_hash=draft_hash,
                    approved=approved,
                )
        result_payload = _digital_payload(outcome)
        resolved_op_id = operation_id or (outcome.get("digital_data") or {}).get("operation_id")
        self._sync_branch_checkpoint(
            thread_id=thread_id,
            client_id=client_id,
            result_payload=result_payload,
            as_node="digital",
            extra_state={"active_operation_id": None},
            operation_id=resolved_op_id if isinstance(resolved_op_id, str) and resolved_op_id else None,
        )
        return _result_from_payload(result_payload, thread_id=thread_id)

    def _resume_invest(
        self,
        thread_id: str,
        client_id: str,
        approved: bool,
        operation_id: str | None,
        draft_hash: str | None,
    ) -> SupervisorResult:
        """Передаёт явное решение инвестиционному графу и обновляет checkpointer."""
        if self._invest is None:
            raise ValueError("Инвестиционный сервис не настроен для возобновления операции.")
        principal = self._dialog_principal(client_id, thread_id)
        with tracing_context(enabled=False, parent=False):
            with self._privacy_engine.use_principal(principal):
                outcome = self._invest.resume(
                    client_id=client_id,
                    thread_id=thread_id,
                    operation_id=operation_id,
                    draft_hash=draft_hash,
                    approved=approved,
                )
        result_payload = _invest_payload(outcome)
        resolved_op_id = operation_id or (outcome.get("invest_data") or {}).get("operation_id")
        self._sync_branch_checkpoint(
            thread_id=thread_id,
            client_id=client_id,
            result_payload=result_payload,
            as_node="invest",
            extra_state={"active_operation_id": None},
            operation_id=resolved_op_id if isinstance(resolved_op_id, str) and resolved_op_id else None,
        )
        return _result_from_payload(result_payload, thread_id=thread_id)

    def _invoke_run(
        self,
        safe_message: str,
        raw_message: str,
        client_id: str | None,
        thread_id: str,
        decision: _Decision | None,
    ) -> SupervisorResult:
        """Запускает граф с обезличенным сообщением и несериализуемым контекстом ветки."""
        config = {"configurable": {"thread_id": thread_id}, "recursion_limit": RECURSION_LIMIT}
        context = (
            self._build_bank_context(client_id, transient_message=raw_message)
            if client_id is not None and self._is_bank_available(client_id)
            else None
        )
        token = _TRANSIENT_DIGITAL_MESSAGE.set(raw_message)
        decision_token = _TRANSIENT_DECISION.set(decision)
        try:
            with tracing_context(enabled=False, parent=False):
                output = self._graph.invoke(
                    {"message": safe_message, "owner_client_id": client_id, "thread_id": thread_id},
                    config=config,
                    context=context,
                )
        finally:
            _TRANSIENT_DIGITAL_MESSAGE.reset(token)
            _TRANSIENT_DECISION.reset(decision_token)
        result = self._extract_output_result(output, thread_id=thread_id, client_id=client_id)
        if client_id is not None and result.route is not None and result.route != "digital" and self._digital:
            self._digital.cancel_pending(thread_id, client_id=client_id, clear_dialog=True)
        return result

    def _invoke_resume(
        self,
        client_id: str,
        thread_id: str,
        approved: bool,
        operation_id: str | None,
        draft_hash: str | None,
    ) -> SupervisorResult:
        """Возобновляет прерванный граф без наследования внешней трассировки."""
        config = {"configurable": {"thread_id": thread_id}, "recursion_limit": RECURSION_LIMIT}
        context = self._build_bank_context(client_id)
        resume_payload = {
            "approved": approved,
            "operation_id": operation_id,
            "draft_hash": draft_hash,
        }
        principal = self._dialog_principal(client_id, thread_id)
        with tracing_context(enabled=False, parent=False):
            with self._privacy_engine.use_principal(principal):
                output = self._graph.invoke(
                    Command(resume=resume_payload),
                    config=config,
                    context=context,
                )
        return self._extract_output_result(output, thread_id=thread_id, client_id=client_id)

    def _invoke_resume_draft(
        self,
        bank_graph: BankGraph,
        operation_id: str,
        approved: bool,
        draft_hash: str | None,
        context: BankRuntimeContext,
        thread_id: str,
    ) -> dict[str, Any]:
        """Возобновляет сохранённый черновик с отключённой внешней трассировкой."""
        principal = self._dialog_principal(context.client_id, thread_id)
        with tracing_context(enabled=False, parent=False):
            with self._privacy_engine.use_principal(principal):
                return bank_graph.resume_draft(
                    operation_id,
                    approved=approved,
                    draft_hash=draft_hash,
                    context=context,
                )

    def _invoke_reconcile(
        self,
        bank_graph: BankGraph,
        operation_id: str,
        context: BankRuntimeContext,
        thread_id: str,
    ) -> dict[str, Any]:
        """Запускает сверку банковской операции с отключённой трассировкой."""
        principal = self._dialog_principal(context.client_id, thread_id)
        with tracing_context(enabled=False, parent=False):
            with self._privacy_engine.use_principal(principal):
                return bank_graph.reconcile_operation(operation_id, context=context)

    def _build_bank_context(
        self,
        client_id: str,
        *,
        transient_message: str | None = None,
    ) -> BankRuntimeContext:
        """Собирает контекст запуска для банковского подграфа."""
        if not self._is_bank_available(client_id):
            raise ValueError("Банковский сервис не настроен.")
        return BankRuntimeContext(
            client_id=client_id,
            bank_service=self._bank_service,
            bank_model=self._bank_model,
            operation_store=self._operation_store,
            transient_message=transient_message,
            privacy_engine=self._privacy_engine,
            tool_executor=self._tool_executor,
            connection_registry=self._connection_registry,
            adapter_registry=self._adapter_registry,
            connection_id=self._bank_connection_id,
            provider_id=self._bank_provider_id,
        )

    def _extract_output_result(
        self,
        output: dict[str, Any],
        *,
        thread_id: str,
        client_id: str | None = None,
    ) -> SupervisorResult:
        """Преобразует выход графа либо событие ``__interrupt__`` в ``SupervisorResult``."""
        interrupts = output.get("__interrupt__")
        if interrupts:
            raw_value = interrupts[0].value
            confirmation = copy.deepcopy(raw_value) if isinstance(raw_value, dict) else {}
            op_id = confirmation.get("operation_id")
            draft_hash = confirmation.get("draft_hash")
            purpose = confirmation.get("purpose")
            record = self._operation_store.get(op_id) if isinstance(op_id, str) else None
            message = (
                f"Подготовлена операция: {purpose}. Требуется подтверждение."
                if purpose
                else "Подготовлена банковская операция. Требуется подтверждение."
            )
            bank_data = {
                "operation_id": op_id,
                "draft_hash": draft_hash,
                "display": copy.deepcopy(record.display) if record is not None else None,
            }
            return SupervisorResult(
                status="awaiting_confirmation",
                route="bank",
                message=message,
                thread_id=thread_id,
                requires_confirmation=True,
                confirmation=confirmation,
                bank_data=bank_data,
            )

        payload = output.get("result_payload")
        if not isinstance(payload, dict):
            return SupervisorResult(
                status="model_error",
                route=None,
                message="Не удалось обработать запрос.",
                thread_id=thread_id,
            )
        formatted_payload = copy.deepcopy(payload)
        if formatted_payload.get("route") in ("answer", "clarify") and isinstance(
            formatted_payload.get("model_text"), str
        ):
            resolved_client = client_id if client_id is not None else output.get("owner_client_id")
            formatted_payload["model_text"] = self._format_dialog_reply(
                formatted_payload["model_text"],
                client_id=resolved_client if isinstance(resolved_client, str) else None,
                thread_id=thread_id,
            )
        return _result_from_payload(formatted_payload, thread_id=thread_id)

    def _decide(self, state: _GraphState) -> dict[str, Any]:
        """Вносит проверенное решение в граф и сбрасывает данные прошлого шага."""
        reset: dict[str, Any] = {
            "decision_data": None,
            "bank_input": None,
            "bank_output": None,
            "result_payload": None,
            "active_operation_id": None,
        }
        decision = _TRANSIENT_DECISION.get()
        if decision is None:
            return reset
        decision_dict = decision.model_dump(mode="json", exclude={"knowledge_query"})
        if isinstance(decision_dict.get("text"), str):
            active_ctx = get_active_privacy_context()
            if active_ctx is not None:
                dep_text = active_ctx.engine.depersonalize_text(
                    decision_dict["text"],
                    principal=active_ctx.principal,
                    trust_zone=TrustZone.USER_INPUT,
                    allow_existing_tokens=True,
                    field_path="supervisor.decision_text",
                ).text
            else:
                dep_text = decision_dict["text"]
            decision_dict["text"] = sanitize_analytics_text(dep_text)
        owner_client_id = state.get("owner_client_id")
        if (
            decision.route == "bank"
            and self._bank is not None
            and self._bank_model is not None
            and isinstance(owner_client_id, str)
            and self._is_bank_available(owner_client_id)
        ):
            reset["bank_input"] = {
                "message": state["message"],
                "thread_id": state["thread_id"],
            }
        return {**reset, "decision_data": decision_dict}

    def _get_decision(self, message: str, catalog: dict[str, ExternalTool]) -> _Decision | None:
        """Запрашивает и проверяет одно решение до запуска ветки с побочными эффектами."""
        if self._model is None:
            return None
        try:
            if catalog:
                fields = {"tool_id", "domain", "version", "description", "effect", "input_schema", "supports_cancel"}
                tools = [item.model_dump(mode="json", include=fields) for item in catalog.values()]
                prompt = json.dumps({"request": message, "tools": tools}, ensure_ascii=False, sort_keys=True)
                instruction = SUPERVISOR_INSTRUCTION + EXTERNAL_INSTRUCTION
                generate = getattr(self._model, "generate_structured", None)
                if callable(generate):
                    raw_decision = generate(instruction, prompt, response_schema=_default_route_schema(external=True))
                else:
                    raw_decision = self._model.generate(instruction, prompt)
            else:
                raw_decision = self._model.generate(SUPERVISOR_INSTRUCTION, message)
            if not isinstance(raw_decision, str) or len(raw_decision) > MAX_DECISION_LENGTH:
                return None
            if catalog:
                return _Decision.model_validate(decode_json(raw_decision.encode("utf-8")))
            return _Decision.model_validate_json(raw_decision)
        except (ModelCallError, ValueError):
            return None

    def _next_node(
        self,
        state: _GraphState,
    ) -> Literal[
        "reply",
        "rag",
        "bank",
        "invest",
        "digital",
        "analytics",
        "bank_missing_client",
        "invest_missing_client",
        "digital_missing_client",
        "branch_unavailable",
        "model_error",
    ]:
        """Выбирает заданный в коде переход с учётом доступности веток и наличия клиента."""
        decision = state.get("decision_data")
        if not isinstance(decision, dict):
            return "model_error"
        route = decision.get("route")
        if route in ("answer", "clarify"):
            return "reply"
        if route == "rag" and (self._rag is not None or self._dynamic is not None):
            return "rag"
        if route == "bank" and self._bank is not None and self._bank_model is not None:
            owner_client_id = state.get("owner_client_id")
            if owner_client_id is None:
                return "bank_missing_client" if self._is_bank_available() else "branch_unavailable"
            return "bank" if self._is_bank_available(owner_client_id) else "branch_unavailable"
        if route == "invest" and self._invest is not None:
            if state.get("owner_client_id") is None:
                return "invest_missing_client"
            return "invest"
        if route == "digital" and self._digital is not None:
            if state.get("owner_client_id") is None:
                return "digital_missing_client"
            return "digital"
        if route == "analytics" and self._analytics is not None:
            return "analytics"
        return "branch_unavailable"

    def _analytics_node(self, state: _GraphState) -> _GraphOutput:
        """Выполняет аналитический подграф при переходе корневого графа."""
        if self._analytics is None:
            return _branch_unavailable_output("analytics")
        client_id = state.get("owner_client_id")
        if client_id is None:
            return {
                "result_payload": {
                    "status": "analytics_rejected",
                    "route": "analytics",
                    "message": "Для аналитики нужен доверенный идентификатор клиента.",
                    "analytics_data": None,
                }
            }
        outcome = self._analytics.run(state["message"], client_id=client_id, thread_id=state["thread_id"])
        return {"result_payload": _analytics_payload(outcome)}

    def _run_invest(self, state: _GraphState) -> _GraphOutput:
        """Передаёт запрос и доверенного владельца настроенному инвестиционному подграфу."""
        if self._invest is None:
            return _branch_unavailable_output("invest")
        client_id = state.get("owner_client_id")
        if client_id is None:
            return _invest_missing_client(state)
        outcome = self._invest.run(state["message"], client_id=client_id, thread_id=state["thread_id"])
        return {"result_payload": _invest_payload(outcome)}

    def _run_digital(self, state: _GraphState) -> _GraphOutput:
        """Передаёт запрос и доверенного владельца подграфу цифрового рубля."""
        if self._digital is None:
            return _branch_unavailable_output("digital")
        client_id = state.get("owner_client_id")
        if client_id is None:
            return _digital_missing_client(state)
        transient_raw = _TRANSIENT_DIGITAL_MESSAGE.get()
        message = transient_raw if isinstance(transient_raw, str) and transient_raw.strip() else state["message"]
        outcome = self._digital.run(message, client_id=client_id, thread_id=state["thread_id"])
        return {"result_payload": _digital_payload(outcome)}

    def _knowledge(self, owner: str | None, query: str, mode: Mode) -> dict | None:
        """Связывает чтение с текущим владельцем без передачи контекста исполнительного графа."""
        if self._dynamic is None or not owner:
            return None
        return KnowledgeAgent(self._dynamic.gateway, owner, self._suggest_topic).run(query, mode)

    def _search_rag(self, state: _GraphState) -> _GraphOutput:
        """Передаёт подграфу RAG только исходный запрос и сохраняет сериализованные выдержки."""
        decision = state.get("decision_data") or {}
        query = state["message"]
        mode = choose_mode(query, decision.get("knowledge_mode"))
        evidence = self._knowledge(state["owner_client_id"], query, mode)
        if evidence:
            hits = [
                asdict(RagHit(
                    document_id=fact["document_id"], version=fact["version"], title=fact["title"],
                    snippet=fact["quote"], source_url=fact["source_url"],
                ))
                for fact in evidence["facts"][:5]
            ]
            status = "rag_results" if hits else "rag_error"
            if not hits and all(gap.endswith(".empty") for gap in evidence["gaps"]):
                status = "rag_no_results"
            return {"result_payload": {
                "route": "rag", "status": status, "hits": hits, "knowledge_data": evidence,
                "message": "Найдены источники." if evidence["sufficient"] else "Недостаточно подтверждений.",
            }}
        if self._rag is None:
            return _branch_unavailable_output("rag")
        result = self._rag.run(state["message"])
        return {
            "result_payload": {
                "status": result.status,
                "route": "rag",
                "message": result.message,
                "model_text": None,
                "hits": [asdict(hit) for hit in result.hits],
                "bank_data": None,
            }
        }


def _reply(state: _GraphState) -> _GraphOutput:
    """Возвращает текст модели с фиксированной маркировкой источника и маскированием карт."""
    decision = state.get("decision_data")
    if not isinstance(decision, dict) or decision.get("route") not in ("answer", "clarify"):
        return _model_error(state)
    route = decision["route"]
    raw_text = decision.get("text")
    safe_text = sanitize_card_text(raw_text) if isinstance(raw_text, str) else None
    return {
        "result_payload": {
            "status": route,
            "route": route,
            "message": "Текст модели. Данные счетов и статус операций не проверялись.",
            "model_text": safe_text,
            "hits": [],
            "bank_data": None,
        }
    }


def _bank_reply(state: _GraphState) -> dict[str, Any]:
    """Преобразует выход банковского подграфа в сериализуемый итог корневого графа."""
    bank_output = state.get("bank_output")
    if not isinstance(bank_output, dict):
        return {
            "result_payload": {
                "status": "bank_error",
                "route": "bank",
                "message": "Банковская ветка не вернула результат.",
                "model_text": None,
                "hits": [],
                "bank_data": None,
            },
            "active_operation_id": None,
        }
    bank_data = bank_output.get("bank_data")
    op_id = (
        bank_data.get("operation_id")
        if isinstance(bank_data, dict) and isinstance(bank_data.get("operation_id"), str)
        else None
    )
    return {
        "result_payload": {
            "status": bank_output.get("status", "bank_error"),
            "route": "bank",
            "message": bank_output.get("message", "Не удалось обработать банковский запрос."),
            "model_text": None,
            "hits": [],
            "bank_data": copy.deepcopy(bank_data),
        },
        "active_operation_id": op_id,
    }


def _bank_missing_client(_: _GraphState) -> _GraphOutput:
    """Отклоняет банковский запрос без доверенного идентификатора клиента."""
    return {
        "result_payload": {
            "status": "bank_rejected",
            "route": "bank",
            "message": "Для банковских операций необходимо указать идентификатор клиента.",
            "model_text": None,
            "hits": [],
            "bank_data": None,
        }
    }


def _invest_missing_client(_: _GraphState) -> _GraphOutput:
    """Отклоняет инвестиционный запрос без доверенного идентификатора клиента."""
    return {
        "result_payload": {
            "status": "invest_rejected",
            "route": "invest",
            "message": "Для инвестиционных операций необходимо указать идентификатор клиента.",
        }
    }


def _invest_payload(outcome: InvestResult) -> dict[str, Any]:
    """Преобразует итог инвестиционного подграфа в сериализуемый выход Supervisor."""
    confirmation = outcome.get("confirmation")
    return {
        "status": outcome["status"],
        "route": "invest",
        "message": outcome["message"],
        "requires_confirmation": isinstance(confirmation, dict),
        "confirmation": confirmation,
        "invest_data": outcome.get("invest_data"),
    }


def _digital_missing_client(_: _GraphState) -> _GraphOutput:
    """Отклоняет запрос цифрового рубля без доверенного идентификатора клиента."""
    return {
        "result_payload": {
            "status": "digital_rejected",
            "route": "digital",
            "message": "Для операций цифрового рубля необходимо указать идентификатор клиента.",
        }
    }


def _digital_payload(outcome: DigitalResult) -> dict[str, Any]:
    """Преобразует итог цифрового подграфа в сериализуемый выход Supervisor."""
    confirmation = outcome.get("confirmation")
    raw_message = outcome["message"]
    safe_message = sanitize_card_text(raw_message) if isinstance(raw_message, str) else raw_message
    return {
        "status": outcome["status"],
        "route": "digital",
        "message": safe_message if isinstance(safe_message, str) else raw_message,
        "requires_confirmation": isinstance(confirmation, dict),
        "confirmation": confirmation,
        "digital_data": outcome.get("digital_data"),
    }


def _branch_unavailable(state: _GraphState) -> _GraphOutput:
    """Сообщает о недоступной ветке без передачи её модельного текста."""
    decision = state.get("decision_data")
    if not isinstance(decision, dict) or decision.get("route") not in _BRANCH_NAMES:
        return _model_error(state)
    route: Route = decision["route"]
    return _branch_unavailable_output(route)


def _branch_unavailable_output(route: Route) -> _GraphOutput:
    """Формирует стандартный выход графа о недоступности выбранной ветки."""
    return {
        "result_payload": {
            "status": "branch_unavailable",
            "route": route,
            "message": _BRANCH_NAMES[route],
            "model_text": None,
            "hits": [],
            "bank_data": None,
        }
    }


def _model_error(_: _GraphState) -> _GraphOutput:
    """Завершает граф сообщением без ответа модели и деталей транспорта."""
    return {
        "result_payload": {
            "status": "model_error",
            "route": None,
            "message": _MODEL_ERROR_MESSAGE,
            "model_text": None,
            "hits": [],
            "bank_data": None,
        }
    }


def _analytics_payload(outcome: AnalyticsResult) -> dict[str, Any]:
    """Преобразует итог аналитического подграфа в сериализуемый выход Supervisor."""
    return {
        "status": outcome["status"],
        "route": "analytics",
        "message": outcome["message"],
        "analytics_data": copy.deepcopy(outcome.get("analytics_data")),
    }


def _result_from_payload(payload: dict[str, Any], *, thread_id: str | None) -> SupervisorResult:
    """Восстанавливает ``SupervisorResult`` из JSON-совместимого словаря состояния."""
    raw_hits = payload.get("hits") or []
    hits = tuple(RagHit(**hit) for hit in raw_hits)
    return SupervisorResult(
        status=payload["status"],
        route=payload.get("route"),
        message=payload["message"],
        model_text=payload.get("model_text"),
        hits=hits,
        thread_id=thread_id,
        requires_confirmation=bool(payload.get("requires_confirmation", False)),
        confirmation=copy.deepcopy(payload.get("confirmation")),
        bank_data=copy.deepcopy(payload.get("bank_data")),
        invest_data=copy.deepcopy(payload.get("invest_data")),
        digital_data=copy.deepcopy(payload.get("digital_data")),
        analytics_data=copy.deepcopy(payload.get("analytics_data")),
        knowledge_data=copy.deepcopy(payload.get("knowledge_data")),
    )


def _validate_optional_hash(value: str | None) -> str | None:
    """Принимает необязательный SHA-256 в шестнадцатеричном представлении."""
    if value is None:
        return None
    clean = value.strip() if isinstance(value, str) else ""
    if len(clean) != 64 or any(character not in hexdigits for character in clean):
        raise ValueError("Поле draft_hash должно содержать 64 шестнадцатеричных символа.")
    return clean.lower()
