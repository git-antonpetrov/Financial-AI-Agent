"""Связывает подграф цифрового рубля, каталог, автора, симулятор и исполнение в LangGraph."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
import hmac
import secrets
import threading
from typing import Any, Literal, TypedDict
from uuid import uuid4
import weakref

from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context
from pydantic import ValidationError

from ..shared.postgres import PostgresError
from ..bank.models import mask_card_number
from ..privacy.engine import PrivacyEngine, get_active_privacy_context
from ..privacy.errors import PrivacyAuthSecretInputError, PrivacyBindingError, PrivacyEgressViolationError
from ..privacy.models import SAFE_PLACEHOLDERS, TOKEN_REGEX, EntityCategory, PrivacyPrincipal, PrivacyScope, TrustZone
from ..privacy.policies import REDACTED_TAG_REGEX, TAG_TO_CATEGORY, UNTRUSTED_REF_PLACEHOLDER, permits_tool_token
from ..privacy.validator import sanitize_exception_message, sanitize_log_text
from ..shared.models import ModelCallError, mask_account_number, validate_approval, validate_identifier
from ..tools.connections import ConnectionRegistry
from ..tools.executor import AdapterRegistry, ToolExecutor
from .author import ContractAuthor
from .catalog import TemplateCatalog
from .instructions import DIGITAL_INSTRUCTION
from .models import (
    MUTATING_ACTIONS,
    DigitalAdapterCapabilities,
    DigitalAuthorError,
    DigitalCatalogError,
    DigitalClarification,
    DigitalConfirmationError,
    DigitalContractState,
    DigitalIntent,
    DigitalModel,
    DigitalOperation,
    DigitalProvenRejectionError,
    DigitalReadError,
    DigitalRejectedError,
    DigitalResult,
    DigitalService,
    DigitalStatus,
    DigitalUncertainError,
    canonical_json,
    draft_digest,
    mask_wallet_number,
    normalize_wallet_identifier,
    sanitize_wallet_text,
)
from .store import DigitalStore
from .tools import DigitalTools, DigitalToolSession, _CatalogFailureBridge, _merge_contract_context

_DRAFT_TTL = timedelta(minutes=5)
_INTENT_SCHEMA = DigitalIntent.model_json_schema()
_READ_CONTEXT_CLEARING_ACTIONS = frozenset(
    {
        "get_wallet",
        "get_transactions",
        "get_funding_accounts",
        "lookup_wallet",
        "capabilities",
    }
)
_RESULT_MESSAGES: dict[str, tuple[DigitalStatus, str]] = {
    "completed": ("operation_completed", "Операция цифрового рубля выполнена."),
    "rejected": ("operation_rejected", "Операция цифрового рубля отклонена."),
    "cancelled": ("operation_cancelled", "Черновик операции цифрового рубля отменён."),
    "sending": ("operation_uncertain", "Результат отправки операции пока не подтверждён."),
    "uncertain": ("operation_uncertain", "Результат отправки операции пока не подтверждён."),
}


class _State(TypedDict, total=False):
    """Передаёт параметры входа и итог узлов цифрового подграфа."""

    mode: Literal["request", "confirm", "reconcile", "reconcile_contract"]
    client_id: str
    thread_id: str
    message: str
    approved: bool
    operation_id: str | None
    draft_hash: str | None
    contract_id: str | None
    outcome: DigitalResult


class DigitalRuntime:
    """Исполняет цифровой подграф LangGraph с подтверждениями и сверкой контрактов."""

    def __init__(
        self,
        service: DigitalService | None,
        store: DigitalStore,
        model: DigitalModel | None = None,
        *,
        catalog: TemplateCatalog | None = None,
        author: ContractAuthor | None = None,
        allow_drafts: bool = True,
        clock: Callable[[], datetime] | None = None,
        privacy_engine: PrivacyEngine | None = None,
        tool_executor: ToolExecutor | None = None,
        connection_registry: ConnectionRegistry | None = None,
        adapter_registry: AdapterRegistry | None = None,
        capabilities: DigitalAdapterCapabilities | None = None,
        connection_id: str | None = None,
        provider_id: str | None = None,
    ) -> None:
        """Компилирует подграф цифрового рубля для запросов, подтверждений и сверки."""
        self._service = service
        self._store = store
        self._model = model
        self._catalog = catalog if catalog is not None else TemplateCatalog()
        self._author = author if author is not None else ContractAuthor(model, privacy_engine=privacy_engine)
        if privacy_engine is not None:
            binder = getattr(self._author, "bind_privacy_engine", None)
            if callable(binder):
                binder(privacy_engine)
        self._allow_drafts = allow_drafts
        self._clock = clock or (lambda: datetime.now(UTC))
        self._privacy_engine = privacy_engine
        self._privacy_lock = threading.Lock()
        self._owned_privacy_engine: PrivacyEngine | None = None
        self._finalizer = weakref.finalize(self, _close_optional_engine, self)
        self._session = DigitalToolSession(
            service=service,
            tool_executor=tool_executor,
            connection_registry=connection_registry,
            adapter_registry=adapter_registry,
            capabilities=capabilities,
            connection_id=connection_id,
            provider_id=provider_id,
            privacy_engine=privacy_engine,
            clock=self._clock,
        )
        self._tools = DigitalTools(
            service,
            store,
            self._catalog,
            self._author,
            clock=self._clock,
            tool_session=self._session,
            capabilities=capabilities,
        )

        graph = StateGraph(_State)
        graph.add_node("prepare", self._request)
        graph.add_node("admit", self._confirm)
        graph.add_node("reconcile", self._reconcile)
        graph.add_node("reconcile_contract", self._reconcile_contract_node)
        graph.add_conditional_edges(
            START,
            _entry,
            ["prepare", "admit", "reconcile", "reconcile_contract"],
        )
        for node in ("prepare", "admit", "reconcile", "reconcile_contract"):
            graph.add_edge(node, END)
        self._graph = graph.compile(checkpointer=False)

    def _connection_id(self) -> str:
        """Возвращает активный идентификатор подключения цифрового рубля."""
        return self._session.connection_id

    def bind_privacy_engine(self, privacy_engine: PrivacyEngine) -> None:
        """Подключает общий ``PrivacyEngine`` от ``Supervisor``, если свой ещё не задан."""
        with self._privacy_lock:
            if self._privacy_engine is None and self._owned_privacy_engine is None:
                self._privacy_engine = privacy_engine
                self._session.set_privacy_engine(privacy_engine)
                binder = getattr(self._author, "bind_privacy_engine", None)
                if callable(binder):
                    binder(privacy_engine)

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
            return self._privacy_engine
        active = get_active_privacy_context()
        if active is not None:
            self._session.set_privacy_engine(active.engine)
            return active.engine
        with self._privacy_lock:
            if self._owned_privacy_engine is None:
                db_path = getattr(self._store, "db_path", None)
                self._owned_privacy_engine = (
                    PrivacyEngine.from_db_path(db_path) if db_path is not None else PrivacyEngine.for_runtime()
                )
                self._session.set_privacy_engine(self._owned_privacy_engine)
            return self._owned_privacy_engine

    def run(self, message: str, *, client_id: str, thread_id: str) -> DigitalResult:
        """Обезличивает ввод, обрабатывает новый запрос и при необходимости готовит черновик."""
        clean_client = validate_identifier(client_id, field_name="client_id")
        clean_thread = validate_identifier(thread_id, field_name="thread_id")
        privacy_engine = self._get_privacy_engine()
        dialog_principal = PrivacyPrincipal(clean_client, PrivacyScope.DIALOG, clean_thread)
        active = get_active_privacy_context()
        from_supervisor = (
            active is not None
            and active.engine is privacy_engine
            and active.principal == dialog_principal
        )
        try:
            if not from_supervisor:
                privacy_engine.scan_user_input_or_raise(message, principal=dialog_principal)
            dep_res = privacy_engine.depersonalize_text(
                message,
                principal=dialog_principal,
                trust_zone=TrustZone.USER_INPUT,
                allow_existing_tokens=from_supervisor,
            )
        except PrivacyAuthSecretInputError as error:
            return _result("digital_rejected", error.safe_message, clean_thread)

        with privacy_engine.use_principal(dialog_principal):
            return self._invoke(
                {
                    "mode": "request",
                    "message": dep_res.text,
                    "client_id": clean_client,
                    "thread_id": clean_thread,
                }
            )

    def resume(
        self,
        *,
        client_id: str,
        thread_id: str,
        operation_id: str | None = None,
        draft_hash: str | None = None,
        approved: bool,
    ) -> DigitalResult:
        """Проверяет согласие или отказ по сохранённому черновику владельца."""
        return self._invoke(
            {
                "mode": "confirm",
                "approved": validate_approval(approved),
                "draft_hash": draft_hash,
                "operation_id": validate_identifier(operation_id) if operation_id is not None else None,
                "client_id": validate_identifier(client_id, field_name="client_id"),
                "thread_id": validate_identifier(thread_id, field_name="thread_id"),
            }
        )

    def reconcile_operation(self, operation_id: str, *, client_id: str) -> DigitalResult:
        """Сверяет зависшую операцию строго по исходному подключению владельца."""
        return self._invoke(
            {
                "mode": "reconcile",
                "operation_id": validate_identifier(operation_id, field_name="operation_id"),
                "client_id": validate_identifier(client_id, field_name="client_id"),
                "thread_id": "",
            }
        )

    def reconcile_contract(self, contract_id: str, *, client_id: str) -> DigitalResult:
        """Сверяет состояние активированного смарт-контракта и события оракула."""
        return self._invoke(
            {
                "mode": "reconcile_contract",
                "contract_id": validate_identifier(contract_id, field_name="contract_id"),
                "client_id": validate_identifier(client_id, field_name="client_id"),
                "thread_id": "",
            }
        )

    def operation_owner(self, operation_id: str) -> str | None:
        """Возвращает владельца операции по идентификатору или ``None``."""
        op = self._store.get(operation_id)
        return op.client_id if op is not None else None

    def owns_operation(self, operation_id: str, *, client_id: str) -> bool:
        """Проверяет принадлежность сохранённой операции указанному клиенту."""
        op = self._store.get(operation_id)
        return op is not None and op.client_id == client_id

    def has_operation(self, thread_id: str, *, client_id: str, draft_hash: str) -> bool:
        """Проверяет наличие операции с указанным хешем в потоке владельца."""
        return self._store.find(thread_id, client_id, draft_hash) is not None

    def has_pending(self, thread_id: str, *, client_id: str) -> bool:
        """Проверяет наличие действующего ожидающего черновика в потоке владельца."""
        op = self._store.find(thread_id, client_id)
        return op is not None and self._clock() < op.expires_at

    def has_draft_or_expire(self, thread_id: str, *, client_id: str) -> bool:
        """Проверяет наличие черновика в потоке; просроченный черновик переводит в ``rejected``."""
        op = self._store.find(thread_id, client_id)
        if op is None:
            return False
        if self._clock() >= op.expires_at:
            self._store.finish(op.operation_id, ("draft",), "rejected", {"reason": "Срок согласия истёк."})
        return True

    def cancel_pending(self, thread_id: str, *, client_id: str, clear_dialog: bool = True) -> bool:
        """Отменяет незавершённый черновик и очищает контекст уточнений при смене ветки."""
        return self._store.cancel_pending(thread_id, client_id=client_id, clear_dialog=clear_dialog)

    def _invoke(self, state: _State) -> DigitalResult:
        """Исполняет подграф без наследования трассировки и изолирует сбои PostgreSQL."""
        try:
            with tracing_context(enabled=False, parent=False):
                return self._graph.invoke(state)["outcome"]
        except (OSError, PostgresError):
            return _result("digital_error", "Локальное хранилище цифрового рубля недоступно.", state["thread_id"])

    def _request(self, state: _State) -> _State:
        """Обезличивает сообщение и контекст, разбирает намерение и исполняет допустимое действие."""
        thread_id = state["thread_id"]
        client_id = state["client_id"]
        if self._model is None:
            return {"outcome": _result("digital_error", "Модель ветки цифрового рубля недоступна.", thread_id)}

        privacy_engine = self._get_privacy_engine()
        dialog_principal = PrivacyPrincipal(client_id, PrivacyScope.DIALOG, thread_id)
        active = get_active_privacy_context()
        from_supervisor = (
            active is not None
            and active.engine is privacy_engine
            and active.principal == dialog_principal
        )

        pending_context = self._store.get_dialog_context(thread_id, client_id)
        try:
            safe_user_message = privacy_engine.depersonalize_text(
                state["message"],
                principal=dialog_principal,
                trust_zone=TrustZone.USER_INPUT,
                allow_existing_tokens=from_supervisor,
            ).text
        except PrivacyAuthSecretInputError as error:
            return {"outcome": _result("digital_rejected", error.safe_message, thread_id)}

        model_input = safe_user_message
        if pending_context:
            sanitized_context = _sanitize_context_for_model(
                pending_context,
                privacy_engine=privacy_engine,
                principal=dialog_principal,
            )
            model_input = canonical_json(
                {
                    "user_message": safe_user_message,
                    "pending_context": sanitized_context,
                }
            )
        try:
            with privacy_engine.use_principal(dialog_principal):
                raw = self._model.generate_structured(
                    DIGITAL_INSTRUCTION,
                    model_input,
                    response_schema=_INTENT_SCHEMA,
                )
            if not isinstance(raw, str) or len(raw) > 16_384:
                raise ModelCallError
            intent = DigitalIntent.model_validate_json(raw)
        except PrivacyEgressViolationError as error:
            if from_supervisor:
                raise
            return {"outcome": _result("digital_rejected", error.safe_message, thread_id)}
        except ModelCallError:
            return {"outcome": _result("model_error", "Модель ветки цифрового рубля недоступна.", thread_id)}
        except ValidationError:
            return {"outcome": _result("digital_clarify", "Уточни запрос по цифровому рублю.", thread_id)}

        intent, used_tokens = _resolve_wallet_destination(
            intent,
            privacy_engine=privacy_engine,
            principal=dialog_principal,
            pending_context=pending_context,
        )

        if intent.action == "clarify":
            try:
                merged = _merge_contract_context(pending_context or {}, intent)
                self._tools.apply_context_receiver(
                    pending_context or {},
                    merged,
                    incoming_receiver=intent.receiver_identifier,
                    client_id=client_id,
                )
            except (DigitalClarification, DigitalReadError, DigitalRejectedError, ValueError) as error:
                return {"outcome": _preflight_failure(error, thread_id)}

            if pending_context is not None or any(
                val is not None
                for val in (
                    intent.amount,
                    intent.receiver_identifier,
                    intent.timezone,
                    intent.scheduled_at,
                    intent.expires_at,
                    intent.required_events,
                )
            ):
                self._store.save_dialog_context(thread_id, client_id, merged)
            resolved_question = (
                _resolve_display_text_tokens(
                    intent.clarification_question,
                    privacy_engine=privacy_engine,
                    principal=dialog_principal,
                )
                if intent.clarification_question is not None
                else None
            )
            question = (
                sanitize_wallet_text(resolved_question)
                or "Уточни параметры операции с цифровым рублём."
            )
            return {"outcome": _result("digital_clarify", question, thread_id)}

        try:
            outcome = self._dispatch(intent, client_id=client_id, thread_id=thread_id, tokens=used_tokens)
        except _CatalogFailureBridge as error:
            outcome = _result(
                "digital_error",
                "Поиск шаблона контракта недоступен из-за ошибки каталога.",
                thread_id,
                {"catalog_outcome": "catalog_error", "error": sanitize_log_text(str(error))},
            )
        except (
            DigitalClarification,
            DigitalReadError,
            DigitalRejectedError,
            DigitalCatalogError,
            DigitalAuthorError,
            ValueError,
        ) as error:
            outcome = _preflight_failure(error, thread_id)
        return {"outcome": outcome}

    def _dispatch(
        self,
        intent: DigitalIntent,
        *,
        client_id: str,
        thread_id: str,
        tokens: tuple[str, ...] = (),
    ) -> DigitalResult:
        """Маршрутизирует проверенное намерение в чтение, сверку контракта или подготовку черновика."""
        action = intent.action
        now = self._clock()
        if action in MUTATING_ACTIONS:
            if not self._allow_drafts:
                raise DigitalRejectedError("Для операций цифрового рубля настрой постоянное хранилище PostgreSQL.")
            details, contract_hash = self._tools.prepare_details(intent, client_id=client_id, thread_id=thread_id)
            return self._draft(
                action,
                details,
                client_id=client_id,
                thread_id=thread_id,
                now=now,
                contract_hash=contract_hash,
                tokens=tokens,
            )

        if action == "reconcile_contract":
            return self._handle_contract_or_operation_reconcile(intent, client_id=client_id, thread_id=thread_id)

        if action in ("contract_status", "get_smart_contracts"):
            return self._handle_contract_status(intent, client_id=client_id, thread_id=thread_id)

        if action in _READ_CONTEXT_CLEARING_ACTIONS:
            self._store.clear_dialog_context(thread_id, client_id)

        data = self._read(intent, client_id)
        return _result("digital_read", "Получены данные сервиса цифрового рубля.", thread_id, data)

    def _handle_contract_or_operation_reconcile(
        self,
        intent: DigitalIntent,
        *,
        client_id: str,
        thread_id: str,
    ) -> DigitalResult:
        """Сверяет операцию по ``operation_id`` либо контракт по ``contract_id``."""
        if intent.operation_id is not None:
            op_id = validate_identifier(intent.operation_id, field_name="operation_id")
            op = self._store.get(op_id)
            if op is None or op.client_id != client_id:
                raise DigitalRejectedError("Операция цифрового рубля не найдена.")
            reconciled = self._reconcile_record(op)
            contract_id: str | None = None
            digital_data = reconciled.get("digital_data")
            if (
                reconciled.get("status") == "operation_completed"
                and isinstance(digital_data, dict)
                and isinstance(digital_data.get("contract_id"), str)
            ):
                contract_id = digital_data["contract_id"]
            else:
                refreshed = self._store.get(op_id)
                if (
                    refreshed is not None
                    and isinstance(refreshed.result, dict)
                    and isinstance(refreshed.result.get("contract_id"), str)
                ):
                    contract_id = refreshed.result["contract_id"]
            if contract_id is not None:
                return self._sync_contract(contract_id, client_id=client_id, thread_id=thread_id)
            return reconciled
        if intent.contract_id is not None:
            return self._sync_contract(
                validate_identifier(intent.contract_id, field_name="contract_id"),
                client_id=client_id,
                thread_id=thread_id,
            )
        raise DigitalClarification("Укажи идентификатор смарт-контракта или операции для сверки.")

    def _handle_contract_status(self, intent: DigitalIntent, *, client_id: str, thread_id: str) -> DigitalResult:
        """Читает статус конкретного контракта или перечень контрактов владельца."""
        if intent.action == "contract_status" and intent.contract_id is not None:
            return self._sync_contract(
                validate_identifier(intent.contract_id, field_name="contract_id"),
                client_id=client_id,
                thread_id=thread_id,
            )
        if intent.action == "contract_status" and intent.operation_id is not None:
            op = self._store.get(validate_identifier(intent.operation_id, field_name="operation_id"))
            if op is None or op.client_id != client_id:
                raise DigitalRejectedError("Операция цифрового рубля не найдена.")
            contract_id = (
                op.result.get("contract_id")
                if isinstance(op.result, dict) and isinstance(op.result.get("contract_id"), str)
                else None
            )
            if contract_id is not None:
                return self._sync_contract(contract_id, client_id=client_id, thread_id=thread_id)
            return _operation_result(op)
        wallet = self._tools.wallet(client_id, require_active=False)
        contracts = []
        for contract in self._session.get_smart_contracts(client_id, wallet["id"]):
            overview = dict(contract)
            overview["server_status"] = overview.pop("status")
            overview["settlement_verified"] = False
            contracts.append(overview)
        data = {"contracts": contracts}
        if intent.action == "contract_status":
            data["tracked_contracts"] = self._store.list_contracts(client_id)
        return _result(
            "digital_read",
            "Получен список смарт-контрактов кошелька. Для сверки расчёта укажи идентификатор контракта.",
            thread_id,
            data,
        )

    def _sync_contract(self, contract_id: str, *, client_id: str, thread_id: str) -> DigitalResult:
        """Сверяет контракт со шлюзом через ``DigitalToolSession``, проверяет владельца и обновляет статус."""
        stored_local = self._store.get_contract(contract_id, client_id=client_id)
        active_conn_id = self._connection_id()
        if stored_local is not None:
            if stored_local["client_id"] != client_id:
                raise DigitalRejectedError("Доступ к чужому смарт-контракту запрещён.")
            if stored_local["connection_id"] != active_conn_id:
                return _result(
                    "operation_uncertain",
                    "Сверка контракта разрешена только через исходное подключение.",
                    thread_id,
                    {"contract": stored_local, "settlement_verified": False},
                )
            verified = stored_local["payload"]
            if stored_local["status"] in {"executed", "expired", "cancelled", "failed"} and (
                verified.get("settlement_receipt_id")
                or (stored_local["status"] == "cancelled" and verified.get("receipt_id"))
            ):
                state = stored_local["status"]
                return _result(
                    "digital_read",
                    f"Статус смарт-контракта {contract_id}: {state}.",
                    thread_id,
                    {
                        "contract_id": contract_id,
                        "contract_status": state,
                        "server_status": state,
                        "contract_hash": stored_local["contract_hash"],
                        "condition_status": verified.get("condition_status"),
                        "events": verified.get("events", []),
                        "settlement_verified": True,
                        "contract": verified,
                    },
                )

        wallet = self._tools.wallet(client_id, require_active=False)
        remote = self._session.contract_status(client_id, contract_id)
        is_creator = remote["creator_wallet_id"] == wallet["id"]
        is_receiver = remote["receiver_wallet_id"] == wallet["id"]
        if not is_creator and not is_receiver:
            raise DigitalRejectedError("Доступ к чужому смарт-контракту запрещён.")

        if stored_local is not None:
            local_hash = stored_local.get("contract_hash")
            remote_hash = remote.get("contract_hash")
            if (
                not is_creator
                or not local_hash
                or remote_hash is None
                or stored_local["creator_wallet_id"] != remote["creator_wallet_id"]
                or stored_local["receiver_wallet_id"] != remote["receiver_wallet_id"]
                or not _same_amount(stored_local.get("amount"), remote.get("amount"))
                or local_hash != remote_hash
            ):
                return _result(
                    "operation_uncertain",
                    "Локальные реквизиты или хэш смарт-контракта не совпадают с ответом сервиса.",
                    thread_id,
                    {"contract_id": contract_id, "settlement_verified": False},
                )

        contract_state = _map_remote_contract_state(remote)
        settlement_verified = False
        if contract_state in {"executed", "expired", "cancelled", "failed"}:
            if is_creator and (stored_local is None or not stored_local.get("contract_hash")):
                return _result(
                    "operation_uncertain",
                    "Итог расчёта смарт-контракта пока не подтверждён локальной записью активации.",
                    thread_id,
                    {"contract_id": contract_id, "settlement_verified": False},
                )
            settlement_source = stored_local if is_creator and stored_local is not None else remote
            reconciled = self._session.reconcile_contract(
                client_id,
                contract_id=contract_id,
                creator_wallet_id=settlement_source["creator_wallet_id"],
                receiver_wallet_id=settlement_source["receiver_wallet_id"],
                amount=settlement_source["amount"],
                contract_hash=settlement_source.get("contract_hash"),
                expected_status=remote["status"],
                require_local_hash=is_creator,
                connection_id=active_conn_id,
            )
            if not reconciled.get("settlement_verified"):
                return _result(
                    "operation_uncertain",
                    "Итог расчёта смарт-контракта пока не подтверждён.",
                    thread_id,
                    {"contract_id": contract_id, "settlement_verified": False},
                )
            settlement_verified = True
            contract_state = reconciled.get("contract_status") or contract_state
            settlement_fields = {
                key: reconciled[key]
                for key in (
                    "contract_status",
                    "contract_hash",
                    "paid_amount",
                    "refunded_amount",
                    "settlement_receipt_id",
                )
                if reconciled.get(key) is not None
            }
            reconciled_contract = reconciled.get("contract")
            remote = {
                **remote,
                **(reconciled_contract if isinstance(reconciled_contract, dict) else {}),
                **settlement_fields,
            }

        if stored_local is not None:
            updated = self._store.update_contract_status(
                contract_id,
                client_id=client_id,
                connection_id=active_conn_id,
                status=contract_state,
                payload=remote,
            )
            if not updated:
                latest = self._store.get_contract(contract_id, client_id=client_id)
                if latest is not None and latest["status"] != contract_state:
                    return _result(
                        "operation_uncertain",
                        "Зафиксированный статус смарт-контракта конфликтует с ответом сервиса.",
                        thread_id,
                        {"contract_id": contract_id, "settlement_verified": False, "contract": latest},
                    )

        return _result(
            "digital_read",
            f"Статус смарт-контракта {contract_id}: {contract_state}.",
            thread_id,
            {
                "contract_id": contract_id,
                "contract_status": contract_state,
                "server_status": remote["status"],
                "condition_status": remote["condition_status"],
                "contract_hash": remote.get("contract_hash"),
                "events": remote.get("events", []),
                "settlement_verified": settlement_verified,
                "contract": remote,
            },
        )

    def _read(self, intent: DigitalIntent, client_id: str) -> dict[str, Any]:
        """Исполняет операции чтения кошелька, транзакций, счетов и возможностей через ``ToolExecutor``."""
        action = intent.action
        if action == "capabilities":
            caps_out = self._session.get_capabilities_output(client_id)
            return {
                "environment": caps_out.environment or self._session.environment.value,
                "provider_id": caps_out.provider_id or self._session.provider_id or "digital-provider",
                "connection_id": caps_out.connection_id or self._connection_id(),
                "read_only": caps_out.read_only,
                "capabilities": dict(caps_out.capabilities),
                "max_contract_events": caps_out.max_contract_events,
                "allowed_on_execute": list(caps_out.allowed_on_execute),
                "allowed_on_expire": list(caps_out.allowed_on_expire),
                "allowed_trusted_oracles": list(caps_out.allowed_trusted_oracles),
                "actions": list(caps_out.actions),
                "durable_writes_enabled": self._allow_drafts and not caps_out.read_only,
            }
        if action == "get_wallet":
            wallet_view = dict(self._tools.wallet(client_id, require_active=False))
            wallet_view["wallet_number"] = mask_wallet_number(wallet_view.get("wallet_number"))
            return {"wallet": wallet_view}
        if action == "get_funding_accounts":
            return {"accounts": self._session.get_funding_accounts(client_id)}
        if action == "lookup_wallet":
            if intent.receiver_identifier is None:
                raise DigitalClarification("Укажи идентификатор или номер кошелька для поиска.")
            clean_identifier = normalize_wallet_identifier(intent.receiver_identifier)
            if "*" in clean_identifier:
                raise DigitalClarification("Укажи полный номер или идентификатор кошелька для поиска.")
            recipient = dict(self._session.lookup_wallet(client_id, clean_identifier))
            recipient["wallet_number"] = mask_wallet_number(recipient.get("wallet_number"))
            return {"recipient": recipient}
        wallet = self._tools.wallet(client_id, require_active=False)
        if action == "get_transactions":
            return {"transactions": self._session.get_transactions(client_id, wallet["id"])}
        raise DigitalRejectedError("Неподдерживаемое действие чтения.")

    def _draft(
        self,
        action: str,
        details: dict[str, Any],
        *,
        client_id: str,
        thread_id: str,
        now: datetime,
        contract_hash: str | None = None,
        previous: DigitalOperation | None = None,
        replace_pending: bool = True,
        tokens: tuple[str, ...] = (),
    ) -> DigitalResult:
        """Сохраняет черновик с привязкой §13 в PostgreSQL и возвращает данные согласования."""
        if previous is None and replace_pending:
            previous = self._store.find(thread_id, client_id)
        operation = DigitalOperation(
            operation_id=str(uuid4()),
            thread_id=thread_id,
            client_id=client_id,
            action=action,
            connection_id=self._connection_id(),
            draft_hash="",
            prepared_at=now,
            expires_at=now + _DRAFT_TTL,
            details=details,
            contract_hash=contract_hash,
        )
        provider = self._session.provider_for(client_id, operation.connection_id)
        if provider is None:
            raise DigitalRejectedError("Исходный провайдер недоступен.")
        operation = replace(operation, provider_id=provider)
        operation = replace(operation, draft_hash=draft_digest(operation))
        privacy_engine = self._get_privacy_engine()
        try:
            privacy_engine.create_draft_binding(
                operation_id=operation.operation_id,
                client_id=client_id,
                thread_id=thread_id,
                domain="digital",
                draft_hash=operation.draft_hash,
                resolved_details=operation.details,
                tokens=tokens,
                ttl_seconds=max(1.0, (operation.expires_at - operation.prepared_at).total_seconds()),
            )
        except PrivacyBindingError as error:
            raise DigitalRejectedError(error.safe_message) from None
        self._store.save_draft(operation, replace_op=previous)
        return _draft_result(operation)

    def _confirm(self, state: _State) -> _State:
        """Проверяет реквизиты согласия, перепроверяет условия и отправляет запрос один раз."""
        client_id = state["client_id"]
        thread_id = state["thread_id"]
        operation_id = state.get("operation_id")
        draft_hash = state.get("draft_hash")
        operation = (
            self._store.get(operation_id)
            if operation_id is not None
            else (self._store.find(thread_id, client_id, draft_hash) if draft_hash is not None else None)
        )
        if (
            operation is None
            or operation.thread_id != thread_id
            or operation.client_id != client_id
            or (draft_hash is not None and not _hash_matches(operation.draft_hash, draft_hash))
            or not hmac.compare_digest(operation.draft_hash, draft_digest(operation))
        ):
            raise DigitalConfirmationError("Реквизиты согласия не совпадают с черновиком в указанном потоке.")

        if operation.status != "draft":
            return {"outcome": self._reconcile_record(operation) if state["approved"] else _operation_result(operation)}

        if not state["approved"]:
            self._store.finish(operation.operation_id, ("draft",), "cancelled")
            return {"outcome": self._latest(operation)}

        if not self._allow_drafts:
            return {"outcome": _result("digital_rejected", "Постоянное хранилище не настроено.", thread_id)}
        if (
            operation.connection_id != self._connection_id()
            or not operation.provider_id
            or operation.provider_id != self._session.provider_for(operation.client_id, operation.connection_id)
        ):
            return {"outcome": _result("digital_rejected", "Исходное подключение изменилось.", thread_id)}

        now = self._clock()
        if now >= operation.expires_at:
            self._store.finish(operation.operation_id, ("draft",), "rejected", {"reason": "Срок согласия истёк."})
            return {"outcome": self._latest(operation)}

        privacy_engine = self._get_privacy_engine()
        try:
            privacy_engine.verify_draft_binding(
                operation_id=operation.operation_id,
                client_id=client_id,
                thread_id=thread_id,
                domain="digital",
                draft_hash=operation.draft_hash,
                resolved_details=operation.details,
                consume=False,
            )
        except PrivacyBindingError as error:
            self._store.finish(operation.operation_id, ("draft",), "rejected", {"reason": error.safe_message})
            return {"outcome": self._latest(operation)}

        try:
            self._tools.recheck_before_send(operation.action, operation.details, client_id)
            if self._store.begin_send(operation, sent_at=now, nonce=secrets.token_urlsafe(32)):
                current = self._store.get(operation.operation_id)
                if current is not None:
                    return {"outcome": self._send(current)}
            return {"outcome": self._latest(operation)}
        except (DigitalClarification, DigitalReadError, DigitalRejectedError, ValueError) as error:
            if isinstance(error, (DigitalRejectedError, ValueError)):
                self._store.finish(
                    operation.operation_id,
                    ("draft",),
                    "rejected",
                    {"reason": _preflight_failure(error, thread_id)["message"]},
                )
                return {"outcome": self._latest(operation)}
            return {"outcome": _preflight_failure(error, thread_id)}

    def _send(self, operation: DigitalOperation) -> DigitalResult:
        """Выполняет один сетевой запрос через ``ToolExecutor`` после проверки §13."""
        privacy_engine = self._get_privacy_engine()
        try:
            binding = privacy_engine.verify_draft_binding(
                operation_id=operation.operation_id,
                client_id=operation.client_id,
                thread_id=operation.thread_id,
                domain="digital",
                draft_hash=operation.draft_hash,
                resolved_details=operation.details,
                consume=False,
            )
            if self._clock() >= operation.expires_at:
                raise DigitalRejectedError("Срок согласия истёк до отправки операции.")
            outcome = self._session.execute_operation(operation, is_retry=False, privacy_binding=binding)
            self._record_success(operation, outcome, consume_binding=True)
        except PrivacyBindingError as error:
            self._store.finish(operation.operation_id, ("sending",), "rejected", {"reason": error.safe_message})
        except DigitalProvenRejectionError as error:
            self._store.finish(
                operation.operation_id,
                ("sending", "uncertain"),
                "rejected",
                dict(error.evidence, reason=str(error)),
            )
        except DigitalRejectedError as error:
            self._store.finish(operation.operation_id, ("sending",), "rejected", {"reason": str(error)})
        except (DigitalUncertainError, DigitalReadError, OSError, PostgresError):
            self._store.finish(operation.operation_id, ("sending",), "uncertain")
        return self._latest(operation)

    def _reconcile(self, state: _State) -> _State:
        """Сверяет операцию после проверки принадлежности клиенту."""
        operation_id = state["operation_id"]
        operation = self._store.get(operation_id) if operation_id is not None else None
        if operation is None or operation.client_id != state["client_id"]:
            return {"outcome": _result("digital_rejected", "Операция владельца не найдена.", state["thread_id"])}
        return {"outcome": self._reconcile_record(operation)}

    def _reconcile_contract_node(self, state: _State) -> _State:
        """Сверяет активированный контракт через узел подграфа."""
        contract_id = state.get("contract_id")
        if contract_id is None:
            return {"outcome": _result("digital_rejected", "Не указан идентификатор контракта.", "")}
        try:
            return {"outcome": self._sync_contract(contract_id, client_id=state["client_id"], thread_id="")}
        except (DigitalClarification, DigitalReadError, DigitalRejectedError, ValueError) as error:
            return {"outcome": _preflight_failure(error, "")}

    def _reconcile_record(self, operation: DigitalOperation) -> DigitalResult:
        """Сверяет отправленную операцию строго по исходному ``connection_id``."""
        if operation.status not in ("sending", "uncertain"):
            return _operation_result(operation)
        if (
            not hmac.compare_digest(operation.draft_hash, draft_digest(operation))
            or operation.connection_id != self._connection_id()
            or not operation.provider_id
            or operation.provider_id != self._session.provider_for(operation.client_id, operation.connection_id)
        ):
            return _result(
                "operation_uncertain",
                "Сверка возможна только по исходному подключению и черновику.",
                operation.thread_id,
                _operation_data(operation),
            )
        try:
            try:
                binding = self._get_privacy_engine().verify_draft_binding(
                    operation_id=operation.operation_id, client_id=operation.client_id,
                    thread_id=operation.thread_id, domain="digital", draft_hash=operation.draft_hash,
                    resolved_details=operation.details, consume=False,
                )
            except PrivacyBindingError:
                binding = None
            outcome = self._session.execute_operation(operation, is_retry=True, privacy_binding=binding)
            self._record_success(operation, outcome)
        except DigitalProvenRejectionError as error:
            self._store.finish(
                operation.operation_id,
                ("sending", "uncertain"),
                "rejected",
                dict(error.evidence, reason=str(error)),
            )
        except (DigitalReadError, DigitalRejectedError, DigitalUncertainError, OSError):
            pass
        return self._latest(operation)

    def _record_success(
        self,
        operation: DigitalOperation,
        outcome: dict[str, Any],
        *,
        consume_binding: bool = False,
    ) -> None:
        """Фиксирует завершение операции, обновляет журнал контрактов и погашает привязку §13."""
        enriched = dict(outcome)
        if operation.action == "create_smart_contract":
            req = operation.details["request"]
            spec = req["contract_spec"]
            contract_state: DigitalContractState = "awaiting_events" if spec.get("required_events") else "reserved"
            enriched["contract_status"] = contract_state
            self._store.save_contract(
                contract_id=outcome["contract_id"],
                operation=operation,
                creator_wallet_id=operation.details["wallet_id"],
                receiver_wallet_id=req["receiver_wallet_id"],
                amount=req["amount"],
                allow_cancel=bool(req["allow_cancel"]),
                status=contract_state,
                payload=enriched,
            )
        elif operation.action == "cancel_smart_contract":
            self._store.finish_contract_cancellation(operation, enriched)
        else:
            self._store.finish(operation.operation_id, ("sending", "uncertain"), "completed", enriched)
        if consume_binding:
            self._get_privacy_engine().consume_draft_binding(
                operation_id=operation.operation_id,
                client_id=operation.client_id,
                thread_id=operation.thread_id,
                domain="digital",
                draft_hash=operation.draft_hash,
                resolved_details=operation.details,
            )

    def _latest(self, operation: DigitalOperation) -> DigitalResult:
        """Возвращает актуальный результат операции после записи или истечения срока."""
        current = self._store.get(operation.operation_id) or operation
        if current.status == "draft" and self._clock() >= current.expires_at:
            self._store.finish(operation.operation_id, ("draft",), "rejected", {"reason": "Срок согласия истёк."})
            current = self._store.get(operation.operation_id) or current
        return _operation_result(current)


def _entry(state: _State) -> Literal["prepare", "admit", "reconcile", "reconcile_contract"]:
    """Выбирает стартовый узел подграфа по режиму вызова."""
    mode = state["mode"]
    if mode == "request":
        return "prepare"
    if mode == "confirm":
        return "admit"
    if mode == "reconcile":
        return "reconcile"
    return "reconcile_contract"


def _hash_matches(expected: str, received: str) -> bool:
    """Сравнивает SHA-256 хеш согласия безопасным по времени сравнением."""
    return isinstance(received, str) and received.isascii() and hmac.compare_digest(expected, received)


def _map_remote_contract_state(remote: dict[str, Any]) -> DigitalContractState:
    """Преобразует серверный статус контракта в локальный жизненный цикл."""
    status = str(remote.get("status") or "active")
    if status == "executed":
        return "executed"
    if status == "expired":
        return "expired"
    if status == "cancelled":
        return "cancelled"
    if status == "failed":
        return "failed"
    spec = remote.get("contract_spec")
    if isinstance(spec, dict) and spec.get("required_events"):
        return "awaiting_events"
    return "reserved"


def _result(status: DigitalStatus, message: str, thread_id: str, data: dict[str, Any] | None = None) -> DigitalResult:
    """Собирает стандартный выход цифрового подграфа."""
    return {
        "status": status,
        "message": message,
        "thread_id": thread_id,
        "digital_data": data,
        "confirmation": None,
    }


def _draft_result(operation: DigitalOperation) -> DigitalResult:
    """Формирует ответ ожидания подтверждения с полным описанием условий и рисков."""
    display = operation.details.get("display", {})
    warnings = display.get("warnings") or []
    message = "Проверь условия операции цифрового рубля и отдельно подтверди её."
    if warnings:
        message = f"{message} {' '.join(warnings)}"
    data = _operation_data(operation)
    data["display"] = display
    if "catalog_outcome" in operation.details:
        data["catalog_outcome"] = operation.details["catalog_outcome"]
    if "authored_by_model" in operation.details:
        data["authored_by_model"] = operation.details["authored_by_model"]
    if isinstance(display, dict) and "simulation" in display:
        data["simulation"] = display["simulation"]
    outcome = _result("awaiting_confirmation", message, operation.thread_id, data)
    outcome["confirmation"] = {
        "domain": "digital",
        "operation_id": operation.operation_id,
        "draft_hash": operation.draft_hash,
        "contract_hash": operation.contract_hash,
        "thread_id": operation.thread_id,
        "expires_at": operation.expires_at.isoformat(),
        "action": operation.action,
        "details": display,
    }
    return outcome


def _operation_data(operation: DigitalOperation) -> dict[str, Any]:
    """Возвращает публичные поля операции без внутреннего ``nonce`` и ``connection_id``."""
    data: dict[str, Any] = {
        "operation_id": operation.operation_id,
        "draft_hash": operation.draft_hash,
        "action": operation.action,
        "status": operation.status,
        "result": operation.result,
    }
    if operation.contract_hash is not None:
        data["contract_hash"] = operation.contract_hash
    if isinstance(operation.result, dict):
        if "contract_id" in operation.result:
            data["contract_id"] = operation.result["contract_id"]
        if "contract_status" in operation.result:
            data["contract_status"] = operation.result["contract_status"]
    return data


def _operation_result(operation: DigitalOperation) -> DigitalResult:
    """Восстанавливает результат операции по её состоянию в PostgreSQL."""
    if operation.status == "draft":
        return _draft_result(operation)
    status, message = _RESULT_MESSAGES[operation.status]
    if operation.status == "rejected" and isinstance(operation.result, dict):
        message = operation.result.get("reason", message)
    return _result(status, message, operation.thread_id, _operation_data(operation))


def _close_optional_engine(runtime: DigitalRuntime) -> None:
    """Закрывает внутренний ``PrivacyEngine`` при уничтожении ``DigitalRuntime``."""
    owned = getattr(runtime, "_owned_privacy_engine", None)
    if owned is not None:
        owned.close()


def _preflight_failure(error: Exception, thread_id: str) -> DigitalResult:
    """Преобразует проверенные исключения подготовки в безопасный статус подграфа."""
    safe_message = sanitize_wallet_text(sanitize_exception_message(error)) or ""
    if isinstance(error, DigitalClarification):
        safe_data = _sanitize_error_data(error.data) if error.data is not None else None
        return _result("digital_clarify", safe_message, thread_id, safe_data)
    if isinstance(error, DigitalRejectedError):
        return _result("digital_rejected", safe_message, thread_id)
    if isinstance(error, (DigitalCatalogError, DigitalAuthorError, DigitalReadError)):
        return _result("digital_error", safe_message, thread_id)
    return _result("digital_clarify", "Проверь сумму, даты или идентификаторы операции цифрового рубля.", thread_id)


def _same_amount(left: object, right: object) -> bool:
    """Сравнивает две денежные суммы через конечный ``Decimal`` без падения на ошибке формата."""
    try:
        left_dec = Decimal(str(left))
        right_dec = Decimal(str(right))
    except (InvalidOperation, ValueError, TypeError):
        return False
    return left_dec.is_finite() and right_dec.is_finite() and left_dec == right_dec


def _sanitize_context_for_model(
    context: dict[str, Any],
    *,
    privacy_engine: PrivacyEngine,
    principal: PrivacyPrincipal,
) -> dict[str, Any]:
    """Удаляет внутренние идентификаторы, заменяет маски на токены ``[WALLET_...]`` и очищает контекст."""
    wallet_hint = context.get("resolved_receiver_wallet_id")
    hint_str = str(wallet_hint) if isinstance(wallet_hint, str) and wallet_hint.strip() else None
    prepared: dict[str, Any] = {}
    for key, value in context.items():
        if key == "resolved_receiver_wallet_id":
            continue
        if key in ("receiver_wallet_masked", "receiver_identifier") and isinstance(value, str) and value.strip():
            prepared[key] = privacy_engine.tokenize_value(
                value,
                category=EntityCategory.WALLET,
                principal=principal,
                field_path="pending_context.wallet_number",
                canonical_hint=hint_str,
            )
            continue
        prepared[key] = value
    return privacy_engine.depersonalize_structured(
        prepared,
        principal=principal,
        trust_zone=TrustZone.TRUSTED_TOOL,
        allow_existing_tokens=True,
        field_path="pending_context",
    )


def _sanitize_error_data(value: Any, *, field_key: str | None = None) -> Any:
    """Рекурсивно маскирует возможные номера кошельков в структурах контекста и уточнений."""
    if field_key in ("contract_hash", "draft_hash", "resolved_receiver_wallet_id"):
        return value
    if isinstance(value, str):
        return sanitize_wallet_text(value)
    if isinstance(value, dict):
        return {key: _sanitize_error_data(item, field_key=key) for key, item in value.items()}
    if isinstance(value, list):
        return [_sanitize_error_data(item) for item in value]
    return value


def _contains_forbidden_placeholder(text: str) -> bool:
    """Проверяет наличие защитных плейсхолдеров или символов маски в поле получателя."""
    if any(placeholder in text for placeholder in SAFE_PLACEHOLDERS):
        return True
    return REDACTED_TAG_REGEX.search(text) is not None


def _resolve_display_text_tokens(
    text: str,
    *,
    privacy_engine: PrivacyEngine,
    principal: PrivacyPrincipal,
) -> str:
    """В произвольном вопросе модели допускает лишь маски платёжных реквизитов."""
    def _replace(match: Any) -> str:
        tok = match.group(0)
        cat = TAG_TO_CATEGORY.get(match.group(1))
        if cat not in (EntityCategory.CARD, EntityCategory.ACCOUNT, EntityCategory.WALLET):
            return UNTRUSTED_REF_PLACEHOLDER
        resolved = privacy_engine.resolve_token(tok, principal=principal, strict=False)
        if resolved == UNTRUSTED_REF_PLACEHOLDER:
            return UNTRUSTED_REF_PLACEHOLDER
        if cat == EntityCategory.CARD:
            return mask_card_number(resolved)
        if cat == EntityCategory.ACCOUNT:
            return mask_account_number(resolved)
        return mask_wallet_number(resolved)

    replaced = TOKEN_REGEX.sub(_replace, text)
    return sanitize_wallet_text(replaced) or replaced


def _resolve_wallet_destination(
    intent: DigitalIntent,
    *,
    privacy_engine: PrivacyEngine,
    principal: PrivacyPrincipal,
    pending_context: dict[str, Any] | None = None,
) -> tuple[DigitalIntent, tuple[str, ...]]:
    """Восстанавливает подтверждённые токены получателя и санитизирует текстовые поля."""
    updates: dict[str, Any] = {}
    used_tokens: list[str] = []

    if intent.clarification_question is not None:
        safe_question = _resolve_display_text_tokens(
            intent.clarification_question,
            privacy_engine=privacy_engine,
            principal=principal,
        )
        if safe_question != intent.clarification_question:
            updates["clarification_question"] = safe_question

    if intent.reason is not None:
        if TOKEN_REGEX.search(intent.reason) or _contains_forbidden_placeholder(intent.reason):
            return DigitalIntent(action="clarify", clarification_question="Уточни причину без персональных данных."), ()
        safe_reason = sanitize_wallet_text(intent.reason)
        if safe_reason != intent.reason:
            updates["reason"] = safe_reason

    for field in ("amount", "condition_type", "timezone", "scheduled_at", "expires_at"):
        val = getattr(intent, field)
        if isinstance(val, str):
            if TOKEN_REGEX.search(val) is not None or _contains_forbidden_placeholder(val):
                return (
                    DigitalIntent(
                        action="clarify",
                        clarification_question="Уточни параметры операции с цифровым рублём.",
                    ),
                    (),
                )
            sanitized_val = sanitize_wallet_text(val)
            if sanitized_val != val:
                updates[field] = sanitized_val

    for id_field in ("contract_id", "operation_id", "bank_account_id"):
        id_val = getattr(intent, id_field)
        if isinstance(id_val, str) and (
            TOKEN_REGEX.search(id_val) is not None or _contains_forbidden_placeholder(id_val)
        ):
            return (
                DigitalIntent(
                    action="clarify",
                    clarification_question="Уточни идентификатор операции или счёта.",
                ),
                (),
            )

    dest = intent.receiver_identifier
    if dest is not None:
        if _contains_forbidden_placeholder(dest):
            return (
                DigitalIntent(
                    action="clarify",
                    clarification_question="Укажи один однозначный номер или идентификатор кошелька получателя.",
                ),
                (),
            )
        if TOKEN_REGEX.search(dest):
            stripped = dest.strip()
            if not permits_tool_token(stripped, EntityCategory.WALLET):
                return DigitalIntent(action="clarify", clarification_question="Уточни кошелёк получателя."), ()
            try:
                resolved = privacy_engine.resolve_token(stripped, principal=principal, strict=True)
            except PrivacyBindingError:
                return (
                    DigitalIntent(
                        action="clarify",
                        clarification_question="Укажи один однозначный номер или идентификатор кошелька получателя.",
                    ),
                    (),
                )
            if "*" in resolved or "•" in resolved:
                is_context_echo = (
                    intent.action in ("create_smart_contract", "clarify")
                    and isinstance(pending_context, dict)
                    and bool(pending_context.get("resolved_receiver_wallet_id"))
                    and resolved
                    in (
                        pending_context.get("receiver_wallet_masked"),
                        pending_context.get("receiver_identifier"),
                    )
                )
                if not is_context_echo:
                    return (
                        DigitalIntent(
                            action="clarify",
                            clarification_question=(
                                "Укажи полный номер или идентификатор кошелька получателя без маскировки."
                            ),
                        ),
                        (),
                    )
                used_tokens.append(stripped)
                updates["receiver_identifier"] = resolved
            else:
                normalized = normalize_wallet_identifier(resolved)
                is_compact_digits = normalized.isascii() and normalized.isdigit() and 13 <= len(normalized) <= 19
                if not is_compact_digits and sanitize_wallet_text(resolved) != resolved:
                    return (
                        DigitalIntent(
                            action="clarify",
                            clarification_question="Укажи один номер или идентификатор кошелька получателя.",
                        ),
                        (),
                    )
                used_tokens.append(stripped)
                updates["receiver_identifier"] = normalized
        elif "*" in dest:
            is_context_echo = (
                intent.action in ("create_smart_contract", "clarify")
                and isinstance(pending_context, dict)
                and bool(pending_context.get("resolved_receiver_wallet_id"))
                and dest
                in (
                    pending_context.get("receiver_wallet_masked"),
                    pending_context.get("receiver_identifier"),
                )
            )
            if not is_context_echo:
                return (
                    DigitalIntent(
                        action="clarify",
                        clarification_question=(
                            "Укажи полный номер или идентификатор кошелька получателя без маскировки."
                        ),
                    ),
                    (),
                )
        else:
            normalized = normalize_wallet_identifier(dest)
            is_compact_digits = normalized.isascii() and normalized.isdigit() and 13 <= len(normalized) <= 19
            if not is_compact_digits and sanitize_wallet_text(dest) != dest:
                return (
                    DigitalIntent(
                        action="clarify",
                        clarification_question="Укажи один номер или идентификатор кошелька получателя.",
                    ),
                    (),
                )
            if normalized != dest:
                updates["receiver_identifier"] = normalized

    resolved_intent = intent.model_copy(update=updates) if updates else intent
    return resolved_intent, tuple(dict.fromkeys(used_tokens))
