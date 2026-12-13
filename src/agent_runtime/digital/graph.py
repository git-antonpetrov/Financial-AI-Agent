"""Связывает подграф цифрового рубля, каталог, автора, симулятор и исполнение в LangGraph."""

from __future__ import annotations

from collections.abc import Callable
from contextvars import ContextVar
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
import hmac
import secrets
import sqlite3
from typing import Any, Literal, TypedDict
from uuid import uuid4

from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context
from pydantic import ValidationError

from ..shared.models import ModelCallError, validate_approval, validate_identifier
from .author import ContractAuthor
from .catalog import TemplateCatalog
from .instructions import DIGITAL_INSTRUCTION
from .models import (
    MUTATING_ACTIONS,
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
    mask_wallet_references,
    normalize_wallet_identifier,
    sanitize_wallet_text,
)
from .store import DigitalStore
from .tools import DigitalTools, _CatalogFailureBridge, _merge_contract_context

_TRANSIENT_DIGITAL_INPUT: ContextVar[str | None] = ContextVar("_TRANSIENT_DIGITAL_INPUT", default=None)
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
    "completed": ("operation_completed", "Операция цифрового рубля подтверждена симуляцией."),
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
        service: DigitalService,
        store: DigitalStore,
        model: DigitalModel | None = None,
        *,
        catalog: TemplateCatalog | None = None,
        author: ContractAuthor | None = None,
        allow_drafts: bool = True,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        """Компилирует подграф цифрового рубля для запросов, подтверждений и сверки."""
        self._service = service
        self._store = store
        self._model = model
        self._catalog = catalog if catalog is not None else TemplateCatalog()
        self._author = author if author is not None else ContractAuthor(model)
        self._allow_drafts = allow_drafts
        self._clock = clock or (lambda: datetime.now(UTC))
        self._tools = DigitalTools(
            service,
            store,
            self._catalog,
            self._author,
            clock=self._clock,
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

    def run(self, message: str, *, client_id: str, thread_id: str) -> DigitalResult:
        """Обрабатывает новый запрос цифрового рубля и при необходимости готовит черновик."""
        safe_message = sanitize_wallet_text(message) or ""
        token = _TRANSIENT_DIGITAL_INPUT.set(message)
        try:
            return self._invoke(
                {
                    "mode": "request",
                    "message": safe_message,
                    "client_id": validate_identifier(client_id, field_name="client_id"),
                    "thread_id": validate_identifier(thread_id, field_name="thread_id"),
                }
            )
        finally:
            _TRANSIENT_DIGITAL_INPUT.reset(token)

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
        """Исполняет подграф без наследования трассировки и изолирует сбои SQLite."""
        try:
            with tracing_context(enabled=False, parent=False):
                return self._graph.invoke(state)["outcome"]
        except (OSError, sqlite3.Error):
            return _result("digital_error", "Локальное хранилище цифрового рубля недоступно.", state["thread_id"])

    def _request(self, state: _State) -> _State:
        """Разбирает намерение и выполняет чтение, уточнение или подготовку черновика."""
        thread_id = state["thread_id"]
        client_id = state["client_id"]
        if self._model is None:
            return {"outcome": _result("digital_error", "Модель ветки цифрового рубля недоступна.", thread_id)}

        pending_context = self._store.get_dialog_context(thread_id, client_id)
        transient_raw = _TRANSIENT_DIGITAL_INPUT.get()
        user_message = (
            transient_raw if isinstance(transient_raw, str) and transient_raw.strip() else state["message"]
        )
        safe_user_message, wallet_references = mask_wallet_references(user_message)
        model_input = safe_user_message
        if pending_context:
            model_input = canonical_json(
                {
                    "user_message": safe_user_message,
                    "pending_context": _sanitize_context_for_model(pending_context),
                }
            )
        try:
            raw = self._model.generate_structured(DIGITAL_INSTRUCTION, model_input, response_schema=_INTENT_SCHEMA)
            if not isinstance(raw, str) or len(raw) > 16_384:
                raise ModelCallError
            intent = DigitalIntent.model_validate_json(raw)
        except ModelCallError:
            return {"outcome": _result("model_error", "Модель ветки цифрового рубля недоступна.", thread_id)}
        except ValidationError:
            return {"outcome": _result("digital_clarify", "Уточни запрос по цифровому рублю.", thread_id)}

        intent = _resolve_wallet_destination(intent, wallet_references, pending_context=pending_context)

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
            question = (
                sanitize_wallet_text(intent.clarification_question)
                or "Уточни параметры операции с цифровым рублём."
            )
            return {"outcome": _result("digital_clarify", question, thread_id)}

        try:
            outcome = self._dispatch(intent, client_id=client_id, thread_id=thread_id)
        except _CatalogFailureBridge as error:
            outcome = _result(
                "digital_error",
                "Поиск шаблона контракта недоступен из-за ошибки каталога.",
                thread_id,
                {"catalog_outcome": "catalog_error", "error": str(error)},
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

    def _dispatch(self, intent: DigitalIntent, *, client_id: str, thread_id: str) -> DigitalResult:
        """Маршрутизирует проверенное намерение в чтение, сверку контракта или подготовку черновика."""
        action = intent.action
        now = self._clock()
        if action in MUTATING_ACTIONS:
            if not self._allow_drafts:
                raise DigitalRejectedError("Для операций цифрового рубля настрой постоянное хранилище SQLite.")
            details, contract_hash = self._tools.prepare_details(intent, client_id=client_id, thread_id=thread_id)
            return self._draft(
                action,
                details,
                client_id=client_id,
                thread_id=thread_id,
                now=now,
                contract_hash=contract_hash,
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
        for contract in self._service.get_smart_contracts(wallet["id"]):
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

    def _call_get_settlement(
        self,
        contract: dict[str, Any],
        *,
        require_local_hash: bool,
    ) -> dict[str, Any] | None:
        """Вызывает сверку квитанции расчёта с учётом совместимости тестовых адаптеров."""
        if require_local_hash:
            return self._service.get_contract_settlement(contract)
        try:
            return self._service.get_contract_settlement(contract, require_local_hash=False)
        except TypeError:
            return self._service.get_contract_settlement(contract)

    def _sync_contract(self, contract_id: str, *, client_id: str, thread_id: str) -> DigitalResult:
        """Сверяет контракт со шлюзом, проверяет владельца и обновляет локальный статус."""
        stored_local = self._store.get_contract(contract_id, client_id=client_id)
        if stored_local is not None:
            if stored_local["client_id"] != client_id:
                raise DigitalRejectedError("Доступ к чужому смарт-контракту запрещён.")
            if stored_local["connection_id"] != self._service.connection_id:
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
        remote = self._service.get_smart_contract(contract_id)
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
            if is_creator:
                if stored_local is None or not stored_local.get("contract_hash"):
                    return _result(
                        "operation_uncertain",
                        "Итог расчёта смарт-контракта пока не подтверждён локальной записью активации.",
                        thread_id,
                        {"contract_id": contract_id, "settlement_verified": False},
                    )
                settlement_query = {**stored_local, "expected_status": remote["status"]}
                evidence = self._call_get_settlement(settlement_query, require_local_hash=True)
            else:
                settlement_query = {
                    "client_id": client_id,
                    "contract_id": contract_id,
                    "creator_wallet_id": remote["creator_wallet_id"],
                    "receiver_wallet_id": remote["receiver_wallet_id"],
                    "amount": remote["amount"],
                    "expected_status": remote["status"],
                    "contract_hash": remote.get("contract_hash"),
                }
                evidence = self._call_get_settlement(settlement_query, require_local_hash=False)
            if evidence is None:
                return _result(
                    "operation_uncertain",
                    "Итог расчёта смарт-контракта пока не подтверждён.",
                    thread_id,
                    {"contract_id": contract_id, "settlement_verified": False},
                )
            settlement_verified = True
            contract_state = evidence["contract_status"]
            remote = {**remote, **evidence}

        if stored_local is not None:
            updated = self._store.update_contract_status(
                contract_id,
                client_id=client_id,
                connection_id=self._service.connection_id,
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
        """Исполняет операции чтения кошелька, транзакций, счетов и возможностей."""
        action = intent.action
        if action == "capabilities":
            return {
                "simulation": True,
                "actions": sorted(MUTATING_ACTIONS),
                "capabilities": {
                    "supports_wallet": self._service.capabilities.supports_wallet,
                    "supports_fund": self._service.capabilities.supports_fund,
                    "supports_withdraw": self._service.capabilities.supports_withdraw,
                    "supports_transfer": self._service.capabilities.supports_transfer,
                    "supports_smart_contracts": self._service.capabilities.supports_smart_contracts,
                    "supports_cancel_contract": self._service.capabilities.supports_cancel_contract,
                },
                "durable_writes_enabled": self._allow_drafts,
            }
        if action == "get_wallet":
            wallet_view = dict(self._tools.wallet(client_id, require_active=False))
            wallet_view["wallet_number"] = mask_wallet_number(wallet_view.get("wallet_number"))
            return {"wallet": wallet_view}
        if action == "get_funding_accounts":
            return {"accounts": self._service.get_funding_accounts(client_id)}
        if action == "lookup_wallet":
            if intent.receiver_identifier is None:
                raise DigitalClarification("Укажи идентификатор или номер кошелька для поиска.")
            clean_identifier = normalize_wallet_identifier(intent.receiver_identifier)
            if "*" in clean_identifier:
                raise DigitalClarification("Укажи полный номер или идентификатор кошелька для поиска.")
            recipient = dict(self._service.lookup_wallet(clean_identifier))
            recipient["wallet_number"] = mask_wallet_number(recipient.get("wallet_number"))
            return {"recipient": recipient}
        wallet = self._tools.wallet(client_id, require_active=False)
        if action == "get_transactions":
            return {"transactions": self._service.get_transactions(wallet["id"])}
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
    ) -> DigitalResult:
        """Сохраняет черновик в SQLite и возвращает данные согласования пользователю."""
        if previous is None and replace_pending:
            previous = self._store.find(thread_id, client_id)
        operation = DigitalOperation(
            operation_id=str(uuid4()),
            thread_id=thread_id,
            client_id=client_id,
            action=action,
            connection_id=self._service.connection_id,
            draft_hash="",
            prepared_at=now,
            expires_at=now + _DRAFT_TTL,
            details=details,
            contract_hash=contract_hash,
        )
        operation = replace(operation, draft_hash=draft_digest(operation))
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
        if operation.connection_id != self._service.connection_id:
            return {"outcome": _result("digital_rejected", "Исходное подключение изменилось.", thread_id)}

        now = self._clock()
        if now >= operation.expires_at:
            self._store.finish(operation.operation_id, ("draft",), "rejected", {"reason": "Срок согласия истёк."})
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
        """Выполняет один сетевой запрос и сохраняет итоговую квитанцию или неопределённость."""
        try:
            if self._clock() >= operation.expires_at:
                raise DigitalRejectedError("Срок согласия истёк до отправки операции.")
            outcome = self._service.execute(operation)
            self._record_success(operation, outcome)
        except DigitalProvenRejectionError as error:
            self._store.finish(
                operation.operation_id,
                ("sending", "uncertain"),
                "rejected",
                dict(error.evidence, reason=str(error)),
            )
        except DigitalRejectedError as error:
            self._store.finish(operation.operation_id, ("sending",), "rejected", {"reason": str(error)})
        except (DigitalUncertainError, DigitalReadError, OSError, sqlite3.Error):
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
            or operation.connection_id != self._service.connection_id
        ):
            return _result(
                "operation_uncertain",
                "Сверка возможна только по исходному подключению и черновику.",
                operation.thread_id,
                _operation_data(operation),
            )
        try:
            outcome = self._service.reconcile(operation)
            if outcome is not None:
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

    def _record_success(self, operation: DigitalOperation, outcome: dict[str, Any]) -> None:
        """Фиксирует завершение операции и обновляет локальный журнал смарт-контрактов."""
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
    """Восстанавливает результат операции по её состоянию в SQLite."""
    if operation.status == "draft":
        return _draft_result(operation)
    status, message = _RESULT_MESSAGES[operation.status]
    if operation.status == "rejected" and isinstance(operation.result, dict):
        message = operation.result.get("reason", message)
    return _result(status, message, operation.thread_id, _operation_data(operation))


def _preflight_failure(error: Exception, thread_id: str) -> DigitalResult:
    """Преобразует проверенные исключения подготовки в безопасный статус подграфа."""
    safe_message = sanitize_wallet_text(str(error)) or ""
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


def _sanitize_context_for_model(context: dict[str, Any]) -> dict[str, Any]:
    """Удаляет внутренние идентификаторы и маскирует строки контекста перед вызовом модели."""
    sanitized: dict[str, Any] = {}
    for key, value in context.items():
        if key == "resolved_receiver_wallet_id":
            continue
        sanitized[key] = _sanitize_error_data(value)
    return sanitized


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


def _resolve_wallet_destination(
    intent: DigitalIntent,
    references: dict[str, str | None],
    *,
    pending_context: dict[str, Any] | None = None,
) -> DigitalIntent:
    """Восстанавливает однозначный номер кошелька из маски и санитизирует текстовые поля."""
    updates: dict[str, Any] = {}
    safe_question = sanitize_wallet_text(intent.clarification_question)
    if safe_question != intent.clarification_question:
        updates["clarification_question"] = safe_question
    safe_reason = sanitize_wallet_text(intent.reason)
    if safe_reason != intent.reason:
        updates["reason"] = safe_reason

    for field in ("amount", "condition_type", "timezone", "scheduled_at", "expires_at"):
        val = getattr(intent, field)
        if isinstance(val, str):
            sanitized_val = sanitize_wallet_text(val)
            if sanitized_val != val:
                updates[field] = sanitized_val

    dest = intent.receiver_identifier
    if dest is not None:
        if dest in references:
            raw_digits = references[dest]
            if raw_digits is None:
                return DigitalIntent(
                    action="clarify",
                    clarification_question="Укажи один однозначный номер или идентификатор кошелька получателя.",
                )
            updates["receiver_identifier"] = raw_digits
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
                return DigitalIntent(
                    action="clarify",
                    clarification_question="Укажи полный номер или идентификатор кошелька получателя без маскировки.",
                )
        else:
            normalized = normalize_wallet_identifier(dest)
            is_compact_digits = normalized.isascii() and normalized.isdigit() and 13 <= len(normalized) <= 19
            if not is_compact_digits and sanitize_wallet_text(dest) != dest:
                return DigitalIntent(
                    action="clarify",
                    clarification_question="Укажи один номер или идентификатор кошелька получателя.",
                )
            if normalized != dest:
                updates["receiver_identifier"] = normalized

    return intent.model_copy(update=updates) if updates else intent
