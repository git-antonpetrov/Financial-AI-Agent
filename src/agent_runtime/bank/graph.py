"""Реализует банковский подграф LangGraph с паузой подтверждения и сверкой статуса."""

from __future__ import annotations

import copy
from dataclasses import dataclass
import datetime as dt
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import json
import secrets
import threading
from typing import Any, Literal, TypedDict
import weakref

from langgraph.graph import END, START, StateGraph
from langgraph.runtime import Runtime
from langgraph.types import interrupt
from pydantic import ValidationError

from ..digital.models import mask_wallet_number
from ..privacy.engine import PrivacyEngine, get_active_privacy_context
from ..privacy.errors import PrivacyAuthSecretInputError, PrivacyBindingError, PrivacyError
from ..privacy.models import SAFE_PLACEHOLDERS, TOKEN_REGEX, EntityCategory, PrivacyPrincipal, PrivacyScope, TrustZone
from ..privacy.policies import REDACTED_TAG_REGEX, TAG_TO_CATEGORY, UNTRUSTED_REF_PLACEHOLDER, permits_tool_token
from ..privacy.validator import sanitize_exception_message
from ..shared.models import ModelCallError, mask_account_number, validate_approval, validate_identifier
from .instructions import BANK_AGENT_INSTRUCTION
from .models import (
    _CARD_SEPARATOR_PATTERN,
    BANK_INTENT_JSON_SCHEMA,
    BANK_TOOL_REGISTRY,
    BankIntent,
    BankModel,
    BankOperationRecord,
    BankService,
    BankServiceAmbiguousError,
    BankServiceReadError,
    BankServiceRejectionError,
    BankStatus,
    format_money,
    mask_card_number,
    sanitize_card_text,
    sanitize_signed_receipt,
)
from .store import BankOperationStore
from .tools import (
    admit_bank_operation,
    draft_hash_matches,
    prepare_bank_action,
    serialize_account,
    serialize_card,
)

_MAX_INTENT_LENGTH = 16_384
_NON_RETRYABLE_UNCERTAIN_STATUS_CODES = (401, 403, 408, 429)


@dataclass(frozen=True, slots=True)
class BankRuntimeContext:
    """Передаёт банковскому подграфу доверенного клиента, адаптеры и журнал операций."""

    client_id: str
    bank_service: BankService
    bank_model: BankModel | None
    operation_store: BankOperationStore
    draft_ttl_seconds: int = 300
    concurrent_wait_seconds: float = 5.0
    execution_lease_seconds: float = 310.0
    transient_message: str | None = None
    privacy_engine: PrivacyEngine | None = None


class _BankInput(TypedDict):
    """Передаёт подграфу только текст запроса и идентификатор потока."""

    bank_input: dict[str, Any]


class _BankOutput(TypedDict):
    """Возвращает корневому графу итоговый статус, сообщение и безопасные данные."""

    bank_output: dict[str, Any]


class _BankState(_BankInput, _BankOutput, total=False):
    """Хранит внутреннее состояние банковского подграфа строго в JSON-примитивах."""

    intent_data: dict[str, Any] | None
    operation_id: str | None
    draft_hash: str | None
    confirmation_payload: dict[str, Any] | None
    resume_payload: dict[str, Any] | None
    admit_action: str | None
    bank_status: str | None
    bank_message: str | None
    bank_data: dict[str, Any] | None


class BankGraph:
    """Исполняет банковские чтения, подтверждаемые мутации и сверку незавершённых операций."""

    def __init__(
        self,
        *,
        context_schema: type[Any] = BankRuntimeContext,
        privacy_engine: PrivacyEngine | None = None,
    ) -> None:
        """Компилирует подграф с узлами prepare, pause, admit, send, reconcile и reply.

        Аргументы:
            context_schema: Необязательная схема runtime-контекста для встраивания в Supervisor.
            privacy_engine: Необязательный движок ПДн и привязок §13.
        """
        self._privacy_engine = privacy_engine
        self._store_engines_lock = threading.Lock()
        self._store_engines: dict[int, PrivacyEngine] = {}
        self._finalizer = weakref.finalize(self, _close_cached_engines, self._store_engines)

        graph = StateGraph(
            _BankState,
            context_schema=context_schema,
            input_schema=_BankInput,
            output_schema=_BankOutput,
        )
        graph.add_node("prepare", self._prepare)
        graph.add_node("pause", self._pause)
        graph.add_node("admit", self._admit)
        graph.add_node("send", self._send)
        graph.add_node("reconcile", self._reconcile)
        graph.add_node("reply", self._reply)

        graph.add_edge(START, "prepare")
        graph.add_conditional_edges("prepare", _route_after_prepare, ["pause", "reply"])
        graph.add_edge("pause", "admit")
        graph.add_conditional_edges("admit", _route_after_admit, ["send", "reconcile", "reply"])
        graph.add_edge("send", "reconcile")
        graph.add_edge("reconcile", "reply")
        graph.add_edge("reply", END)
        self._compiled = graph.compile()

    def close(self) -> None:
        """Закрывает внутренние движки ПДн, созданные для автономных запусков."""
        self._finalizer()

    def _resolve_privacy_engine(self, context: BankRuntimeContext) -> PrivacyEngine:
        """Возвращает общий либо привязанный к хранилищу ``PrivacyEngine`` для операций и §13."""
        if context.privacy_engine is not None:
            return context.privacy_engine
        if self._privacy_engine is not None:
            return self._privacy_engine
        active = get_active_privacy_context()
        if active is not None:
            return active.engine
        store_key = id(context.operation_store)
        with self._store_engines_lock:
            cached = self._store_engines.get(store_key)
            if cached is not None:
                return cached
            db_path = getattr(context.operation_store, "db_path", None)
            engine = PrivacyEngine.from_db_path(db_path) if db_path is not None else PrivacyEngine.ephemeral()
            self._store_engines[store_key] = engine
            return engine

    @property
    def compiled(self) -> Any:
        """Возвращает скомпилированный подграф для включения в корневой граф Supervisor."""
        return self._compiled

    def reconcile_operation(self, operation_id: str, *, context: BankRuntimeContext) -> dict[str, Any]:
        """Сверяет зависшую банковскую операцию по сохранённому подключению и правилам адаптера.

        Аргументы:
            operation_id: Идентификатор банковской операции в журнале.
            context: Доверенный контекст запуска с ``client_id``, адаптером и хранилищем.

        Возвращает:
            Словарь с полями ``status``, ``message`` и ``bank_data``.
        """
        try:
            clean_op_id = validate_identifier(operation_id, field_name="operation_id")
            clean_client_id = validate_identifier(context.client_id, field_name="client_id")
        except ValueError as error:
            return {"status": "bank_rejected", "message": sanitize_exception_message(error), "bank_data": None}

        record = context.operation_store.get(clean_op_id)
        if record is None:
            return {"status": "bank_rejected", "message": "Операция не найдена.", "bank_data": None}
        if record.client_id != clean_client_id:
            return {"status": "bank_rejected", "message": "Доступ к чужой операции запрещён.", "bank_data": None}

        if record.status in ("completed", "rejected"):
            status, message, data = outcome_from_record(record)
            return {"status": status, "message": message, "bank_data": data}

        if record.status == "draft":
            return {
                "status": "bank_rejected",
                "message": "Операция ещё не подтверждена и не отправлялась в банк.",
                "bank_data": record_to_bank_data(record),
            }

        if record.connection_id != context.bank_service.connection_id or (
            record.environment != context.bank_service.environment
        ):
            target = self._wait_if_fresh_in_progress(record, context=context)
            if target.status in ("completed", "rejected"):
                status, message, data = outcome_from_record(target)
                return {"status": status, "message": message, "bank_data": data}
            return {
                "status": "operation_uncertain",
                "message": (
                    "Статус уточняется: банковское подключение изменилось, поэтому сверка разрешена "
                    "только через исходное подключение."
                ),
                "bank_data": record_to_bank_data(target),
            }

        if not draft_hash_matches(record):
            return {
                "status": "bank_rejected",
                "message": "Параметры сохранённой операции не совпадают с её контрольным хэшем.",
                "bank_data": record_to_bank_data(record),
            }

        spec = BANK_TOOL_REGISTRY.get(record.action)
        non_reconcilable = (
            spec is None
            or record.action in ("issue_card", "reissue_card")
            or not (record.supports_idempotency or record.supports_reconcile)
            or not context.bank_service.capabilities.supports_tool(spec)
        )
        if non_reconcilable:
            target = self._wait_if_fresh_in_progress(record, context=context)
            if target.status in ("completed", "rejected"):
                status, message, data = outcome_from_record(target)
                return {"status": status, "message": message, "bank_data": data}
            reason = (
                "Статус уточняется: операция не поддерживает безопасный автоматический повтор или сверку. "
                "Проверь фактический результат в банковской выписке."
            )
            if target.status in ("executing", "reconciling") and _is_lease_expired(
                target,
                lease_seconds=context.execution_lease_seconds,
            ):
                target = (
                    context.operation_store.mark_uncertain(
                        clean_op_id,
                        reason=reason,
                        expected_attempt=target.attempt_count,
                    )
                    or target
                )
            return {
                "status": "operation_uncertain",
                "message": target.error_message or reason,
                "bank_data": record_to_bank_data(target),
            }

        if not _can_reconcile_with_capabilities(record.action, context.bank_service):
            target = self._wait_if_fresh_in_progress(record, context=context)
            if target.status in ("completed", "rejected"):
                status, message, data = outcome_from_record(target)
                return {"status": status, "message": message, "bank_data": data}
            reason = "Статус уточняется: текущий адаптер отключил сверку для этой операции."
            if target.status in ("executing", "reconciling") and _is_lease_expired(
                target,
                lease_seconds=context.execution_lease_seconds,
            ):
                target = (
                    context.operation_store.mark_uncertain(
                        clean_op_id,
                        reason=reason,
                        expected_attempt=target.attempt_count,
                    )
                    or target
                )
            return {
                "status": "operation_uncertain",
                "message": target.error_message or reason,
                "bank_data": record_to_bank_data(target),
            }

        acquired, current = context.operation_store.try_begin_reconcile(
            clean_op_id,
            client_id=clean_client_id,
            connection_id=context.bank_service.connection_id,
            stale_after_seconds=context.execution_lease_seconds,
        )
        if not acquired or current is None:
            target = current or record
            if target.status in ("executing", "reconciling"):
                settled = context.operation_store.wait_until_settled(
                    clean_op_id,
                    timeout=context.concurrent_wait_seconds,
                )
                target = settled or context.operation_store.get(clean_op_id) or target
                if target.status == "uncertain" or (
                    target.status in ("executing", "reconciling")
                    and _is_lease_expired(target, lease_seconds=context.execution_lease_seconds)
                ):
                    acquired_retry, current_retry = context.operation_store.try_begin_reconcile(
                        clean_op_id,
                        client_id=clean_client_id,
                        connection_id=context.bank_service.connection_id,
                        stale_after_seconds=context.execution_lease_seconds,
                    )
                    if acquired_retry and current_retry is not None:
                        detached_memory = (
                            context.privacy_engine is None
                            and self._privacy_engine is None
                            and get_active_privacy_context() is None
                            and getattr(context.operation_store, "db_path", None) is None
                        )
                        updated = _run_reconcile_for_record(
                            current_retry,
                            context=context,
                            privacy_engine=None if detached_memory else self._resolve_privacy_engine(context),
                        )
                        status, message, data = outcome_from_record(updated)
                        return {"status": status, "message": message, "bank_data": data}
                    target = current_retry or target
            status, message, data = outcome_from_record(target)
            return {"status": status, "message": message, "bank_data": data}

        detached_memory = (
            context.privacy_engine is None
            and self._privacy_engine is None
            and get_active_privacy_context() is None
            and getattr(context.operation_store, "db_path", None) is None
        )
        updated = _run_reconcile_for_record(
            current,
            context=context,
            privacy_engine=None if detached_memory else self._resolve_privacy_engine(context),
        )
        status, message, data = outcome_from_record(updated)
        return {"status": status, "message": message, "bank_data": data}

    def resume_draft(
        self,
        operation_id: str,
        *,
        approved: bool,
        draft_hash: str | None = None,
        context: BankRuntimeContext,
    ) -> dict[str, Any]:
        """Повторно проверяет и исполняет или отклоняет сохранённый черновик вне графового прерывания.

        Аргументы:
            operation_id: Идентификатор операции в статусе ``draft`` (или изменившегося статуса).
            approved: Явное согласие (``True``) или отказ (``False``) пользователя.
            draft_hash: Необязательный контрольный SHA-256 хэш проекта операции.
            context: Доверенный контекст запуска банковского подграфа.

        Возвращает:
            Словарь с полями ``status``, ``message`` и ``bank_data``.
        """
        try:
            clean_op_id = validate_identifier(operation_id, field_name="operation_id")
            validate_identifier(context.client_id, field_name="client_id")
        except ValueError as error:
            return {"status": "bank_rejected", "message": sanitize_exception_message(error), "bank_data": None}

        admit_result = self._admit_operation(
            operation_id=clean_op_id,
            reference_hash=None,
            expected_op_id=None,
            expected_hash=draft_hash,
            approved=validate_approval(approved),
            context=context,
        )
        action = admit_result.get("admit_action")
        if action == "send":
            updated = self._send_operation(clean_op_id, context=context)
            if updated is None:
                return {
                    "status": "bank_error",
                    "message": "Запись операции не найдена после отправки.",
                    "bank_data": None,
                }
            status, message, data = outcome_from_record(updated)
            return {"status": status, "message": message, "bank_data": data}
        if action == "reconcile":
            return self.reconcile_operation(clean_op_id, context=context)
        return {
            "status": admit_result.get("bank_status") or "bank_error",
            "message": admit_result.get("bank_message") or "Не удалось обработать банковский запрос.",
            "bank_data": admit_result.get("bank_data"),
        }

    def _wait_if_fresh_in_progress(
        self,
        record: BankOperationRecord,
        *,
        context: BankRuntimeContext,
    ) -> BankOperationRecord:
        """Ожидает завершения операции в ``executing``/``reconciling``, если lease не истёк."""
        if record.status not in ("executing", "reconciling"):
            return record
        if _is_lease_expired(record, lease_seconds=context.execution_lease_seconds):
            return record
        settled = context.operation_store.wait_until_settled(
            record.operation_id,
            timeout=context.concurrent_wait_seconds,
        )
        return settled or context.operation_store.get(record.operation_id) or record

    def _resolve_intent(
        self,
        state: _BankState,
        runtime: Runtime[BankRuntimeContext],
        *,
        reset: dict[str, Any],
    ) -> tuple[BankIntent | None, dict[str, Any] | None, tuple[str, ...]]:
        """Обезличивает сообщение, счета и карты, запрашивает LLM и разрешает токены намерения."""
        bank_model = runtime.context.bank_model
        if bank_model is None:
            return None, {
                **reset,
                "bank_status": "bank_error",
                "bank_message": "Модель банковского подграфа не настроена.",
            }, ()

        client_id = runtime.context.client_id
        bank_service = runtime.context.bank_service
        raw_thread_id = str(state["bank_input"]["thread_id"])
        try:
            clean_client_id = validate_identifier(client_id, field_name="client_id")
            clean_thread_id = validate_identifier(raw_thread_id, field_name="thread_id")
            accounts = bank_service.get_accounts(clean_client_id)
            if any(account.client_id != clean_client_id for account in accounts):
                raise BankServiceReadError("Несоответствие владельца счетов.")
            cards = []
            if bank_service.capabilities.supports_cards:
                for account in accounts:
                    cards.extend(bank_service.get_cards(account.id))
        except (BankServiceReadError, ValueError):
            return None, {
                **reset,
                "bank_status": "bank_error",
                "bank_message": "Не удалось получить данные счетов из банковского сервиса.",
            }, ()

        privacy_engine = self._resolve_privacy_engine(runtime.context)
        dialog_principal = PrivacyPrincipal(clean_client_id, PrivacyScope.DIALOG, clean_thread_id)
        active = get_active_privacy_context()
        from_supervisor = (
            active is not None
            and active.engine is privacy_engine
            and active.principal == dialog_principal
        )

        raw_transient = runtime.context.transient_message
        message = (
            raw_transient
            if isinstance(raw_transient, str) and raw_transient.strip()
            else str(state["bank_input"]["message"])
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
            return None, {
                **reset,
                "bank_status": "bank_rejected",
                "bank_message": error.safe_message,
            }, ()

        model_accounts = [
            _tokenize_account_for_model(
                serialize_account(account),
                account_id=account.id,
                privacy_engine=privacy_engine,
                principal=dialog_principal,
            )
            for account in accounts
        ]
        model_cards = [
            _tokenize_card_for_model(
                serialize_card(card),
                card_id=card.id,
                privacy_engine=privacy_engine,
                principal=dialog_principal,
            )
            for card in cards
        ]
        prompt_payload = json.dumps(
            {
                "user_message": dep_res.text,
                "accounts": model_accounts,
                "cards": model_cards,
            },
            ensure_ascii=False,
        )
        try:
            with privacy_engine.use_principal(dialog_principal):
                raw = bank_model.generate_structured(
                    BANK_AGENT_INSTRUCTION,
                    prompt_payload,
                    response_schema=BANK_INTENT_JSON_SCHEMA,
                )
            if not isinstance(raw, str) or len(raw) > _MAX_INTENT_LENGTH:
                raise ValueError("Недопустимый размер ответа модели.")
            intent = BankIntent.model_validate_json(raw)
        except ModelCallError:
            return None, {
                **reset,
                "bank_status": "model_error",
                "bank_message": "Модель банковского подграфа недоступна.",
            }, ()
        except (ValidationError, TypeError, ValueError):
            return None, {
                **reset,
                "bank_status": "bank_error",
                "bank_message": "Не удалось распознать банковский запрос с помощью модели.",
            }, ()
        resolved_intent, used_tokens = _resolve_intent_tokens(
            intent,
            privacy_engine=privacy_engine,
            principal=dialog_principal,
        )
        return resolved_intent, None, used_tokens

    def _prepare(self, state: _BankState, runtime: Runtime[BankRuntimeContext]) -> dict[str, Any]:
        """Разбирает намерение, проверяет правила и сохраняет проект с привязкой §13 без PAN в checkpoint."""
        reset: dict[str, Any] = {
            "intent_data": None,
            "operation_id": None,
            "draft_hash": None,
            "confirmation_payload": None,
            "resume_payload": None,
            "admit_action": None,
            "bank_status": None,
            "bank_message": None,
            "bank_data": None,
        }
        intent, error_update, used_tokens = self._resolve_intent(state, runtime, reset=reset)
        if error_update is not None or intent is None:
            return error_update or {
                **reset,
                "bank_status": "bank_error",
                "bank_message": "Не удалось распознать банковский запрос с помощью модели.",
            }
        thread_id = str(state["bank_input"]["thread_id"])
        prepared = prepare_bank_action(
            client_id=runtime.context.client_id,
            thread_id=thread_id,
            intent=intent,
            bank_service=runtime.context.bank_service,
            draft_ttl_seconds=runtime.context.draft_ttl_seconds,
        )
        if prepared.outcome == "confirm" and prepared.record is not None:
            privacy_engine = self._resolve_privacy_engine(runtime.context)
            try:
                privacy_engine.create_draft_binding(
                    operation_id=prepared.record.operation_id,
                    client_id=prepared.record.client_id,
                    thread_id=prepared.record.thread_id,
                    domain="bank",
                    draft_hash=prepared.record.draft_hash,
                    resolved_details=prepared.record.execution_params,
                    tokens=used_tokens,
                    expires_at=prepared.record.expires_at,
                )
            except PrivacyBindingError as error:
                return {
                    **reset,
                    "bank_status": "bank_rejected",
                    "bank_message": error.safe_message,
                }
            runtime.context.operation_store.save_draft(prepared.record)
            return {
                **reset,
                "operation_id": prepared.record.operation_id,
                "draft_hash": prepared.record.draft_hash,
                "confirmation_payload": prepared.confirmation,
                "bank_status": "awaiting_confirmation",
                "bank_message": prepared.message,
                "bank_data": prepared.bank_data,
            }
        return {
            **reset,
            "bank_status": prepared.status,
            "bank_message": prepared.message,
            "bank_data": prepared.bank_data,
        }

    def _pause(self, state: _BankState) -> dict[str, Any]:
        """Останавливает выполнение графа до явного решения пользователя."""
        decision = interrupt(state["confirmation_payload"])
        if isinstance(decision, dict):
            return {"resume_payload": decision}
        return {"resume_payload": {"approved": validate_approval(decision)}}

    def _admit(self, state: _BankState, runtime: Runtime[BankRuntimeContext]) -> dict[str, Any]:
        """Повторно проверяет согласие, владельца, допуск и захватывает отправку."""
        resume_payload = state.get("resume_payload") or {}
        operation_id = state.get("operation_id")
        if not isinstance(operation_id, str) or not operation_id:
            return {
                "admit_action": "reply",
                "bank_status": "bank_error",
                "bank_message": "Идентификатор операции отсутствует в состоянии графа.",
            }
        raw_graph_hash = state.get("draft_hash")
        reference_hash = raw_graph_hash if isinstance(raw_graph_hash, str) else ""
        return self._admit_operation(
            operation_id=operation_id,
            reference_hash=reference_hash,
            expected_op_id=resume_payload.get("operation_id"),
            expected_hash=resume_payload.get("draft_hash"),
            approved=validate_approval(resume_payload.get("approved")),
            context=runtime.context,
        )

    def _admit_operation(
        self,
        *,
        operation_id: str,
        reference_hash: str | None,
        expected_op_id: object,
        expected_hash: object,
        approved: bool,
        context: BankRuntimeContext,
    ) -> dict[str, Any]:
        """Проверяет согласие, владельца, актуальный допуск и захватывает отправку без дублирования логики."""
        store = context.operation_store
        record = store.get(operation_id)
        if record is None:
            return {
                "admit_action": "reply",
                "bank_status": "bank_error",
                "bank_message": "Запись операции не найдена в хранилище.",
            }
        if record.client_id != context.client_id:
            return {
                "admit_action": "reply",
                "bank_status": "bank_rejected",
                "bank_message": "Доступ к чужой операции запрещён.",
            }

        target_hash = record.draft_hash if reference_hash is None else reference_hash
        if expected_op_id is not None and expected_op_id != operation_id:
            return {
                "admit_action": "reply",
                "bank_status": "bank_error",
                "bank_message": "Идентификатор подтверждённой операции не совпадает с проектом.",
            }
        if expected_hash is not None and (
            not isinstance(expected_hash, str)
            or not target_hash
            or not secrets.compare_digest(expected_hash, target_hash)
        ):
            return {
                "admit_action": "reply",
                "bank_status": "bank_error",
                "bank_message": "Хэш подтверждённой операции не совпадает с проектом.",
            }

        if not approved:
            return self._reject_draft_or_return_outcome(
                store=store,
                record=record,
                reason="Операция отклонена пользователем.",
                wait_timeout=context.concurrent_wait_seconds,
            )

        if record.status != "draft":
            if record.status in ("uncertain", "executing", "reconciling"):
                return {"admit_action": "reconcile"}
            status, message, data = outcome_from_record(record)
            return {
                "admit_action": "reply",
                "bank_status": status,
                "bank_message": message,
                "bank_data": data,
            }

        admission = admit_bank_operation(
            record,
            client_id=context.client_id,
            bank_service=context.bank_service,
        )
        if not admission.allowed:
            if admission.status == "bank_error":
                latest = store.get(operation_id) or record
                if latest.status in ("executing", "reconciling"):
                    latest = (
                        store.wait_until_settled(
                            operation_id,
                            timeout=context.concurrent_wait_seconds,
                        )
                        or latest
                    )
                if latest.status != "draft":
                    status, message, data = outcome_from_record(latest)
                    return {
                        "admit_action": "reply",
                        "bank_status": status,
                        "bank_message": message,
                        "bank_data": data,
                    }
                return {
                    "admit_action": "reply",
                    "bank_status": "bank_error",
                    "bank_message": admission.message,
                    "bank_data": record_to_bank_data(latest, extra=admission.bank_data),
                }

            updated = store.mark_rejected(
                operation_id,
                reason=admission.message,
                expected_statuses=("draft",),
            )
            target = updated or store.get(operation_id) or record
            if target.status in ("executing", "reconciling"):
                target = (
                    store.wait_until_settled(
                        operation_id,
                        timeout=context.concurrent_wait_seconds,
                    )
                    or target
                )
            if target.status != "rejected":
                status, message, data = outcome_from_record(target)
                return {
                    "admit_action": "reply",
                    "bank_status": status,
                    "bank_message": message,
                    "bank_data": data,
                }
            return {
                "admit_action": "reply",
                "bank_status": admission.status,
                "bank_message": admission.message,
                "bank_data": record_to_bank_data(target, extra=admission.bank_data),
            }

        privacy_engine = self._resolve_privacy_engine(context)
        try:
            privacy_engine.verify_draft_binding(
                operation_id=record.operation_id,
                client_id=context.client_id,
                thread_id=record.thread_id,
                domain="bank",
                draft_hash=record.draft_hash,
                resolved_details=record.execution_params,
                consume=False,
            )
        except PrivacyBindingError as error:
            updated = store.mark_rejected(
                operation_id,
                reason=error.safe_message,
                expected_statuses=("draft",),
            )
            target = updated or store.get(operation_id) or record
            if target.status in ("executing", "reconciling"):
                target = (
                    store.wait_until_settled(
                        operation_id,
                        timeout=context.concurrent_wait_seconds,
                    )
                    or target
                )
            if target.status != "rejected":
                status, message, data = outcome_from_record(target)
                return {
                    "admit_action": "reply",
                    "bank_status": status,
                    "bank_message": message,
                    "bank_data": data,
                }
            return {
                "admit_action": "reply",
                "bank_status": "bank_rejected",
                "bank_message": error.safe_message,
                "bank_data": record_to_bank_data(target),
            }

        acquired, current = store.try_begin_execution(
            operation_id,
            client_id=context.client_id,
            draft_hash=record.draft_hash,
            connection_id=context.bank_service.connection_id,
        )
        if not acquired:
            settled = store.wait_until_settled(
                operation_id,
                timeout=context.concurrent_wait_seconds,
            )
            target = settled or current
            if target is None:
                return {
                    "admit_action": "reply",
                    "bank_status": "bank_error",
                    "bank_message": "Операция не найдена.",
                }
            status, message, data = outcome_from_record(target)
            return {
                "admit_action": "reply",
                "bank_status": status,
                "bank_message": message,
                "bank_data": data,
            }
        return {"admit_action": "send"}

    def _reject_draft_or_return_outcome(
        self,
        *,
        store: BankOperationStore,
        record: BankOperationRecord,
        reason: str,
        wait_timeout: float,
    ) -> dict[str, Any]:
        """Отклоняет запись только в статусе ``draft``, иначе ждёт и возвращает фактический статус."""
        operation_id = record.operation_id
        target = record
        if record.status == "draft":
            updated = store.mark_rejected(
                operation_id,
                reason=reason,
                expected_statuses=("draft",),
            )
            target = updated or store.get(operation_id) or record
        if target.status in ("executing", "reconciling"):
            target = store.wait_until_settled(operation_id, timeout=wait_timeout) or target
        if target.status == "rejected":
            return {
                "admit_action": "reply",
                "bank_status": "bank_rejected",
                "bank_message": reason
                if record.status == "draft" and target.error_message == reason
                else (target.error_message or reason),
                "bank_data": record_to_bank_data(target),
            }
        status, message, data = outcome_from_record(target)
        return {
            "admit_action": "reply",
            "bank_status": status,
            "bank_message": message,
            "bank_data": data,
        }

    def _send_operation(self, operation_id: str, *, context: BankRuntimeContext) -> BankOperationRecord | None:
        """Выполняет захваченную отправку с проверкой §13 и fencing-токена ``expected_attempt``."""
        store = context.operation_store
        record = store.get(operation_id)
        if record is None or record.status != "executing":
            return record
        attempt = record.attempt_count
        privacy_engine = self._resolve_privacy_engine(context)
        try:
            privacy_engine.verify_draft_binding(
                operation_id=record.operation_id,
                client_id=record.client_id,
                thread_id=record.thread_id,
                domain="bank",
                draft_hash=record.draft_hash,
                resolved_details=record.execution_params,
                consume=False,
            )
        except PrivacyBindingError as error:
            updated = store.mark_rejected(
                operation_id,
                reason=error.safe_message,
                expected_statuses=("executing",),
                expected_attempt=attempt,
            )
            return _finalize_fenced_outcome(
                store,
                updated,
                fallback=record,
                expected_attempt=attempt,
                wait_timeout=context.concurrent_wait_seconds,
            )
        if not store.try_record_post(operation_id, expected_attempt=attempt):
            return _finalize_fenced_outcome(
                store,
                None,
                fallback=record,
                expected_attempt=attempt,
                wait_timeout=context.concurrent_wait_seconds,
            )
        try:
            external_id, result_payload = _execute_bank_call(
                record,
                bank_service=context.bank_service,
                operation_store=store,
                is_retry=False,
                receipt_not_before=_receipt_not_before(record),
            )
            updated = store.mark_completed(
                operation_id,
                external_id=external_id,
                result_payload=result_payload,
                expected_attempt=attempt,
            )
            if updated is not None and updated.status == "completed" and updated.attempt_count == attempt:
                _consume_binding_on_completion(privacy_engine, record)
        except BankServiceRejectionError as error:
            updated = store.mark_rejected(
                operation_id,
                reason=str(error),
                expected_statuses=("executing",),
                expected_attempt=attempt,
            )
        except BankServiceAmbiguousError:
            updated = store.mark_uncertain(
                operation_id,
                reason="Статус уточняется: не удалось однозначно подтвердить результат операции в банке.",
                expected_attempt=attempt,
            )
        except Exception:
            updated = store.mark_uncertain(
                operation_id,
                reason="Статус уточняется: выполнение банковской операции прервалось с внутренней ошибкой.",
                expected_attempt=attempt,
            )
        return _finalize_fenced_outcome(
            store,
            updated,
            fallback=record,
            expected_attempt=attempt,
            wait_timeout=context.concurrent_wait_seconds,
        )

    def _send(self, state: _BankState, runtime: Runtime[BankRuntimeContext]) -> dict[str, Any]:
        """Выполняет единственный допущенный вызов банковской мутации и сохраняет итог."""
        operation_id = state.get("operation_id")
        if not isinstance(operation_id, str) or not operation_id:
            return {"admit_action": "send"}
        self._send_operation(operation_id, context=runtime.context)
        return {"admit_action": "send"}

    def _reconcile(self, state: _BankState, runtime: Runtime[BankRuntimeContext]) -> dict[str, Any]:
        """Устанавливает итог операции после отправки либо выполняет сверку при повторном входе."""
        operation_id = state.get("operation_id")
        if not isinstance(operation_id, str) or not operation_id:
            return {
                "bank_status": "bank_error",
                "bank_message": "Идентификатор операции отсутствует.",
            }
        if state.get("admit_action") == "reconcile":
            outcome = self.reconcile_operation(operation_id, context=runtime.context)
            return {
                "bank_status": outcome["status"],
                "bank_message": outcome["message"],
                "bank_data": outcome.get("bank_data"),
            }

        record = runtime.context.operation_store.get(operation_id)
        if record is None:
            return {
                "bank_status": "bank_error",
                "bank_message": "Запись операции не найдена после отправки.",
            }
        status, message, data = outcome_from_record(record)
        return {
            "bank_status": status,
            "bank_message": message,
            "bank_data": data,
        }

    def _reply(self, state: _BankState) -> _BankOutput:
        """Возвращает корневому графу итоговый контракт подграфа в JSON-словаре."""
        return {
            "bank_output": {
                "status": state.get("bank_status") or "bank_error",
                "message": state.get("bank_message") or "Не удалось обработать банковский запрос.",
                "bank_data": state.get("bank_data"),
            }
        }


def _close_cached_engines(engines: dict[int, PrivacyEngine]) -> None:
    """Закрывает все кэшированные экземпляры ``PrivacyEngine`` при уничтожении графа."""
    for engine in list(engines.values()):
        engine.close()
    engines.clear()


def _consume_binding_on_completion(privacy_engine: PrivacyEngine, record: BankOperationRecord) -> None:
    """Однократно погашает криптографическую привязку §13 при терминальном завершении операции."""
    privacy_engine.consume_draft_binding(
        operation_id=record.operation_id,
        client_id=record.client_id,
        thread_id=record.thread_id,
        domain="bank",
        draft_hash=record.draft_hash,
        resolved_details=record.execution_params,
    )


def _tokenize_account_for_model(
    account_data: dict[str, Any],
    *,
    account_id: str,
    privacy_engine: PrivacyEngine,
    principal: PrivacyPrincipal,
) -> dict[str, Any]:
    """Заменяет номер счёта на токен ``[ACCOUNT_...]`` и очищает прочие текстовые поля для LLM."""
    tokenized = dict(account_data)
    if "account_number" in tokenized and isinstance(tokenized["account_number"], str):
        tokenized["account_number"] = privacy_engine.tokenize_value(
            tokenized["account_number"],
            category=EntityCategory.ACCOUNT,
            principal=principal,
            field_path="accounts.account_number",
            canonical_hint=account_id,
        )
    return privacy_engine.depersonalize_structured(
        tokenized,
        principal=principal,
        trust_zone=TrustZone.TRUSTED_TOOL,
        allow_existing_tokens=True,
        field_path="accounts",
    )


def _tokenize_card_for_model(
    card_data: dict[str, Any],
    *,
    card_id: str,
    privacy_engine: PrivacyEngine,
    principal: PrivacyPrincipal,
) -> dict[str, Any]:
    """Заменяет номер карты на токен ``[CARD_...]`` и очищает прочие текстовые поля для LLM."""
    tokenized = dict(card_data)
    if "card_number" in tokenized and isinstance(tokenized["card_number"], str):
        tokenized["card_number"] = privacy_engine.tokenize_value(
            tokenized["card_number"],
            category=EntityCategory.CARD,
            principal=principal,
            field_path="cards.card_number",
            canonical_hint=card_id,
        )
    return privacy_engine.depersonalize_structured(
        tokenized,
        principal=principal,
        trust_zone=TrustZone.TRUSTED_TOOL,
        allow_existing_tokens=True,
        field_path="cards",
    )


def _contains_untrusted_placeholder(text: str) -> bool:
    """Проверяет наличие защитных плейсхолдеров или символов маски в параметре реквизита."""
    if "*" in text or "•" in text:
        return True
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
    return sanitize_card_text(replaced) or replaced


def _resolve_intent_tokens(
    intent: BankIntent,
    *,
    privacy_engine: PrivacyEngine,
    principal: PrivacyPrincipal,
) -> tuple[BankIntent, tuple[str, ...]]:
    """Восстанавливает подтверждённые токены в ``BankIntent`` или требует уточнение при подмене/маске."""
    updates: dict[str, Any] = {}
    used_tokens: list[str] = []

    if intent.clarification_question is not None:
        updates["clarification_question"] = _resolve_display_text_tokens(
            intent.clarification_question,
            privacy_engine=privacy_engine,
            principal=principal,
        )

    if intent.description and (
        TOKEN_REGEX.search(intent.description) or REDACTED_TAG_REGEX.search(intent.description)
        or any(marker in intent.description for marker in SAFE_PLACEHOLDERS)
    ):
        return BankIntent(action="clarify", clarification_question="Уточни назначение без персональных данных."), ()

    destination = intent.destination
    if intent.action == "transfer" and intent.transfer_type == "card":
        if destination is None or _contains_untrusted_placeholder(destination):
            return BankIntent(
                action="clarify",
                clarification_question="Укажи один номер карты получателя подряд, без пробелов и дефисов.",
            ), ()
        stripped_dest = destination.strip()
        if not permits_tool_token(stripped_dest, EntityCategory.CARD):
            return BankIntent(
                action="clarify",
                clarification_question="Укажи один номер карты получателя подряд, без пробелов и дефисов.",
            ), ()
        try:
            resolved_raw = privacy_engine.resolve_token(stripped_dest, principal=principal, strict=True)
        except PrivacyBindingError:
            return BankIntent(
                action="clarify",
                clarification_question="Укажи один номер карты получателя подряд, без пробелов и дефисов.",
            ), ()
        if "*" in resolved_raw or "•" in resolved_raw:
            return BankIntent(
                action="clarify",
                clarification_question="Укажи один номер карты получателя подряд, без пробелов и дефисов.",
            ), ()
        digits = _CARD_SEPARATOR_PATTERN.sub("", resolved_raw).strip()
        if not (digits.isascii() and digits.isdigit() and 13 <= len(digits) <= 19):
            return BankIntent(
                action="clarify",
                clarification_question="Укажи один номер карты получателя подряд, без пробелов и дефисов.",
            ), ()
        used_tokens.append(stripped_dest)
        updates["destination"] = digits
    elif destination is not None:
        if _contains_untrusted_placeholder(destination):
            return BankIntent(
                action="clarify",
                clarification_question="Уточни однозначный реквизит получателя.",
            ), ()
        if TOKEN_REGEX.search(destination):
            stripped_dest = destination.strip()
            expected = {"phone": EntityCategory.PHONE, "account": EntityCategory.ACCOUNT}.get(intent.transfer_type)
            if intent.action != "transfer" or expected is None or not permits_tool_token(stripped_dest, expected):
                return BankIntent(action="clarify", clarification_question="Уточни реквизит получателя."), ()
            try:
                resolved_dest = privacy_engine.resolve_token(stripped_dest, principal=principal, strict=True)
            except PrivacyBindingError:
                return BankIntent(
                    action="clarify",
                    clarification_question="Уточни однозначный реквизит получателя.",
                ), ()
            if "*" in resolved_dest or "•" in resolved_dest:
                return BankIntent(
                    action="clarify",
                    clarification_question="Уточни полный реквизит получателя без маскировки.",
                ), ()
            used_tokens.append(stripped_dest)
            updates["destination"] = resolved_dest.strip()
        elif sanitize_card_text(destination) != destination:
            return BankIntent(
                action="clarify",
                clarification_question="Уточни однозначный реквизит получателя.",
            ), ()

    recipient = intent.recipient
    if recipient is not None:
        if _contains_untrusted_placeholder(recipient):
            return BankIntent(
                action="clarify",
                clarification_question="Уточни однозначного получателя автоплатежа.",
            ), ()
        if TOKEN_REGEX.search(recipient):
            if intent.action != "create_autopayment" or not permits_tool_token(
                recipient, EntityCategory.ORG, EntityCategory.PERSON
            ):
                return BankIntent(action="clarify", clarification_question="Уточни получателя автоплатежа."), ()
            try:
                resolved_rec = privacy_engine.resolve_token(recipient.strip(), principal=principal, strict=True)
            except PrivacyBindingError:
                return BankIntent(
                    action="clarify",
                    clarification_question="Уточни однозначного получателя автоплатежа.",
                ), ()
            if "*" in resolved_rec or "•" in resolved_rec:
                return BankIntent(
                    action="clarify",
                    clarification_question="Уточни получателя автоплатежа без маскировки.",
                ), ()
            used_tokens.append(recipient.strip())
            updates["recipient"] = resolved_rec
        elif sanitize_card_text(recipient) != recipient:
            return BankIntent(
                action="clarify",
                clarification_question="Уточни однозначного получателя автоплатежа.",
            ), ()

    for field_name in ("account_id", "card_id", "to_account_id", "amount", "currency", "schedule"):
        raw_val = getattr(intent, field_name)
        if isinstance(raw_val, str) and (
            TOKEN_REGEX.search(raw_val) is not None or _contains_untrusted_placeholder(raw_val)
        ):
            return BankIntent(
                action="clarify",
                clarification_question="Уточни параметры банковской операции.",
            ), ()

    resolved_intent = intent.model_copy(update=updates) if updates else intent
    deduped_tokens = tuple(dict.fromkeys(used_tokens))
    return resolved_intent, deduped_tokens


def outcome_from_record(record: BankOperationRecord) -> tuple[BankStatus, str, dict[str, Any]]:
    """Преобразует сохранённую запись ``BankOperationRecord`` в статус, сообщение и данные.

    Аргументы:
        record: Запись операции из журнала ``BankOperationStore``.

    Возвращает:
        Кортеж ``(статус_банка, сообщение_пользователю, словарь_данных)``.
    """
    if record.status == "completed":
        return (
            "operation_completed",
            _completed_message(record),
            record_to_bank_data(record),
        )
    if record.status == "rejected":
        return (
            "bank_rejected",
            record.error_message or "Банковская операция отклонена.",
            record_to_bank_data(record),
        )
    if record.status in ("uncertain", "executing", "reconciling"):
        return (
            "operation_uncertain",
            record.error_message or "Статус уточняется.",
            record_to_bank_data(record),
        )
    return (
        "awaiting_confirmation",
        "Операция ожидает подтверждения.",
        record_to_bank_data(record),
    )


def record_to_bank_data(
    record: BankOperationRecord,
    *,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Формирует безопасный JSON-словарь метаданных операции без раскрытия сырых секретов.

    Аргументы:
        record: Запись банковской операции.
        extra: Необязательные дополнительные поля метаданных.

    Возвращает:
        Глубокую копию безопасного словаря метаданных для ответа графа.
    """
    payload: dict[str, Any] = {
        "operation_id": record.operation_id,
        "draft_hash": record.draft_hash,
        "action": record.action,
        "operation_status": record.status,
        "environment": record.environment,
        "connection_id": record.connection_id,
        "external_id": record.external_id,
        "display": copy.deepcopy(record.display),
    }
    if record.result_payload is not None:
        payload["result"] = copy.deepcopy(record.result_payload)
    if extra:
        payload.update(extra)
    return payload


def _is_lease_expired(record: BankOperationRecord, *, lease_seconds: float) -> bool:
    """Проверяет, истёк ли период аренды активного выполнения или сверки операции."""
    try:
        updated_at = datetime.fromisoformat(record.updated_at)
    except ValueError:
        return False
    updated_utc = updated_at.astimezone(UTC) if updated_at.tzinfo is not None else updated_at.replace(tzinfo=UTC)
    return (datetime.now(UTC) - updated_utc) >= timedelta(seconds=max(0.0, lease_seconds))


def _receipt_not_before(record: BankOperationRecord) -> datetime | None:
    """Вычисляет нижнюю границу допустимого времени квитанции по времени создания черновика."""
    try:
        created_at = datetime.fromisoformat(record.created_at)
    except ValueError:
        return None
    created_utc = created_at.astimezone(UTC) if created_at.tzinfo is not None else created_at.replace(tzinfo=UTC)
    return created_utc - timedelta(seconds=5)


def _route_after_prepare(state: _BankState) -> Literal["pause", "reply"]:
    """Направляет граф в паузу подтверждения для допустимых мутаций или сразу в ответ."""
    if state.get("confirmation_payload") is not None:
        return "pause"
    return "reply"


def _route_after_admit(state: _BankState) -> Literal["send", "reconcile", "reply"]:
    """Выбирает отправку, сверку или немедленный отказ после проверки допуска."""
    action = state.get("admit_action")
    if action == "send":
        return "send"
    if action == "reconcile":
        return "reconcile"
    return "reply"


def _can_reconcile_with_capabilities(action: str, bank_service: BankService) -> bool:
    """Проверяет поддержку идемпотентности или сверки для конкретного действия у адаптера."""
    caps = bank_service.capabilities
    if action == "transfer":
        return caps.supports_idempotent_transfers and caps.supports_reconcile_transfers
    if action == "create_autopayment":
        return caps.supports_idempotent_autopayments and caps.supports_reconcile_autopayments
    if action in ("freeze_card", "block_card"):
        return caps.supports_cards
    if action == "close_account":
        return caps.supports_reconcile_account_close and caps.supports_accounts
    return False


def _finalize_fenced_outcome(
    store: BankOperationStore,
    updated: BankOperationRecord | None,
    *,
    fallback: BankOperationRecord,
    expected_attempt: int,
    wait_timeout: float,
) -> BankOperationRecord:
    """При перехвате попытки другим воркером ожидает расчёта победителя и возвращает его итог."""
    current = updated or store.get(fallback.operation_id) or fallback
    if current.attempt_count != expected_attempt and current.status in ("executing", "reconciling"):
        settled = store.wait_until_settled(fallback.operation_id, timeout=wait_timeout)
        current = settled or store.get(fallback.operation_id) or current
    return current


def _run_reconcile_for_record(
    record: BankOperationRecord,
    *,
    context: BankRuntimeContext,
    privacy_engine: PrivacyEngine | None = None,
) -> BankOperationRecord:
    """Выполняет идемпотентный повтор или чтение фактического состояния для сверяемых операций."""
    store = context.operation_store
    bank_service = context.bank_service
    op_id = record.operation_id
    attempt = record.attempt_count
    wait_timeout = context.concurrent_wait_seconds

    if record.action in ("transfer", "create_autopayment"):
        # Сверка повторяет изменяющий POST. Первая попытка уже могла пройти у провайдера.
        try:
            if privacy_engine is None:
                raise PrivacyBindingError()
            privacy_engine.verify_draft_binding(
                operation_id=op_id,
                client_id=record.client_id,
                thread_id=record.thread_id,
                domain="bank",
                draft_hash=record.draft_hash,
                resolved_details=record.execution_params,
            )
        except PrivacyError:
            updated = store.mark_uncertain(
                op_id,
                reason="Статус уточняется: реквизиты для повтора не подтверждены. Проверь выписку.",
                expected_attempt=attempt,
            )
            return _finalize_fenced_outcome(
                store, updated, fallback=record, expected_attempt=attempt, wait_timeout=wait_timeout,
            )
        if not store.try_record_post(op_id, expected_attempt=attempt):
            return _finalize_fenced_outcome(
                store,
                None,
                fallback=record,
                expected_attempt=attempt,
                wait_timeout=wait_timeout,
            )
        try:
            external_id, result_payload = _execute_bank_call(
                record,
                bank_service=bank_service,
                operation_store=store,
                is_retry=True,
                receipt_not_before=_receipt_not_before(record),
            )
            updated = store.mark_completed(
                op_id,
                external_id=external_id,
                result_payload=result_payload,
                expected_attempt=attempt,
            )
            if (
                privacy_engine is not None
                and updated is not None
                and updated.status == "completed"
                and updated.attempt_count == attempt
            ):
                _consume_binding_on_completion(privacy_engine, record)
        except BankServiceRejectionError as error:
            if error.status_code in _NON_RETRYABLE_UNCERTAIN_STATUS_CODES:
                reason = (
                    "Статус уточняется: банковский шлюз временно отклонил запрос сверки "
                    "из-за ограничений доступа или превышения лимита."
                )
            elif record.action == "create_autopayment" and error.status_code == 409:
                reason = "Статус уточняется: конфликт ключа не подтвердил результат создания автоплатежа."
            elif _previous_post_maybe_pending(record):
                reason = "Статус уточняется: прежний запрос ещё может обрабатываться банком."
            else:
                reason = "Статус уточняется. Отказ на повторный запрос не подтверждает исход первой отправки."
            updated = store.mark_uncertain(
                op_id,
                reason=reason,
                expected_attempt=attempt,
                previous_pending_request_until=record.pending_request_until if error.status_code != 408 else None,
            )
        except BankServiceAmbiguousError:
            updated = store.mark_uncertain(
                op_id,
                reason="Статус уточняется: повторный запрос не дал однозначного подтверждения.",
                expected_attempt=attempt,
            )
        except Exception:
            updated = store.mark_uncertain(
                op_id,
                reason="Статус уточняется: повторная сверка операции завершилась с внутренней ошибкой.",
                expected_attempt=attempt,
            )
        return _finalize_fenced_outcome(
            store,
            updated,
            fallback=record,
            expected_attempt=attempt,
            wait_timeout=wait_timeout,
        )

    params = record.execution_params
    if record.action in ("freeze_card", "block_card"):
        try:
            cards = bank_service.get_cards(params["account_id"])
            card = next((item for item in cards if item.id == params["card_id"]), None)
        except BankServiceReadError:
            updated = store.mark_uncertain(
                op_id,
                reason="Статус уточняется: не удалось проверить текущее состояние карты.",
                expected_attempt=attempt,
            )
            return _finalize_fenced_outcome(
                store,
                updated,
                fallback=record,
                expected_attempt=attempt,
                wait_timeout=wait_timeout,
            )
        except Exception:
            updated = store.mark_uncertain(
                op_id,
                reason="Статус уточняется: проверка состояния карты завершилась с внутренней ошибкой.",
                expected_attempt=attempt,
            )
            return _finalize_fenced_outcome(
                store,
                updated,
                fallback=record,
                expected_attempt=attempt,
                wait_timeout=wait_timeout,
            )
        if card is None:
            updated = store.mark_uncertain(
                op_id,
                reason="Статус уточняется: карта не найдена при проверке состояния.",
                expected_attempt=attempt,
            )
            return _finalize_fenced_outcome(
                store,
                updated,
                fallback=record,
                expected_attempt=attempt,
                wait_timeout=wait_timeout,
            )
        expected_status = "frozen" if record.action == "freeze_card" else "blocked"
        if card.status == expected_status:
            result_payload = {
                "action": record.action,
                "status": "completed",
                "card_id": card.id,
                "card_status": card.status,
                "reconciled_from_card_state": True,
                "display": record.display,
            }
            updated = store.mark_completed(
                op_id,
                external_id=card.id,
                result_payload=result_payload,
                expected_attempt=attempt,
            )
            if (
                privacy_engine is not None
                and updated is not None
                and updated.status == "completed"
                and updated.attempt_count == attempt
            ):
                _consume_binding_on_completion(privacy_engine, record)
        else:
            reason = (
                "Статус уточняется. Банк ещё может обрабатывать операцию с картой."
                if _previous_post_maybe_pending(record)
                else f"Статус уточняется. Текущее состояние карты ({card.status}) не подтверждает исход операции."
            )
            updated = store.mark_uncertain(
                op_id,
                reason=reason,
                expected_attempt=attempt,
            )
        return _finalize_fenced_outcome(
            store,
            updated,
            fallback=record,
            expected_attempt=attempt,
            wait_timeout=wait_timeout,
        )

    if record.action == "close_account":
        try:
            accounts = bank_service.get_accounts(context.client_id)
            account = next((item for item in accounts if item.id == params["account_id"]), None)
        except BankServiceReadError:
            updated = store.mark_uncertain(
                op_id,
                reason="Статус уточняется: не удалось проверить текущее состояние счёта.",
                expected_attempt=attempt,
            )
            return _finalize_fenced_outcome(
                store,
                updated,
                fallback=record,
                expected_attempt=attempt,
                wait_timeout=wait_timeout,
            )
        except Exception:
            updated = store.mark_uncertain(
                op_id,
                reason="Статус уточняется: проверка состояния счёта завершилась с внутренней ошибкой.",
                expected_attempt=attempt,
            )
            return _finalize_fenced_outcome(
                store,
                updated,
                fallback=record,
                expected_attempt=attempt,
                wait_timeout=wait_timeout,
            )
        if account is None:
            updated = store.mark_uncertain(
                op_id,
                reason="Статус уточняется: счёт не найден при проверке состояния.",
                expected_attempt=attempt,
            )
            return _finalize_fenced_outcome(
                store,
                updated,
                fallback=record,
                expected_attempt=attempt,
                wait_timeout=wait_timeout,
            )
        if account.status == "closed":
            result_payload = {
                "action": "close_account",
                "status": "closed",
                "account_id": account.id,
                "reconciled_from_account_state": True,
                "display": record.display,
            }
            updated = store.mark_completed(
                op_id,
                external_id=account.id,
                result_payload=result_payload,
                expected_attempt=attempt,
            )
            if (
                privacy_engine is not None
                and updated is not None
                and updated.status == "completed"
                and updated.attempt_count == attempt
            ):
                _consume_binding_on_completion(privacy_engine, record)
        else:
            reason = (
                "Статус уточняется. Банк ещё может обрабатывать закрытие счёта."
                if _previous_post_maybe_pending(record)
                else f"Статус уточняется. Текущее состояние счёта ({account.status}) не подтверждает его закрытие."
            )
            updated = store.mark_uncertain(
                op_id,
                reason=reason,
                expected_attempt=attempt,
            )
        return _finalize_fenced_outcome(
            store,
            updated,
            fallback=record,
            expected_attempt=attempt,
            wait_timeout=wait_timeout,
        )

    updated = store.mark_uncertain(
        op_id,
        reason="Статус уточняется: операция не поддерживает автоматическую сверку.",
        expected_attempt=attempt,
    )
    return _finalize_fenced_outcome(
        store,
        updated,
        fallback=record,
        expected_attempt=attempt,
        wait_timeout=wait_timeout,
    )


def _previous_post_maybe_pending(record: BankOperationRecord) -> bool:
    """Проверяет окно отправки, сохранённое до текущей попытки сверки."""
    deadline = record.pending_request_until
    return deadline is not None and datetime.now(UTC) < datetime.fromisoformat(deadline)


def _execute_bank_call(
    record: BankOperationRecord,
    *,
    bank_service: BankService,
    operation_store: BankOperationStore | None = None,
    is_retry: bool,
    receipt_not_before: datetime | None = None,
) -> tuple[str | None, dict[str, Any]]:
    """Выполняет конкретный мутирующий вызов ``BankService`` и нормализует результат."""
    if operation_store is not None:
        binder = getattr(bank_service, "bind_nonce_store", None)
        if callable(binder):
            binder(operation_store)
    params = record.execution_params
    if record.action == "transfer":
        res = bank_service.transfer(
            from_account_id=params["from_account_id"],
            amount=Decimal(str(params["amount"])),
            transfer_type=params["transfer_type"],
            destination=params["destination"],
            idempotency_key=record.idempotency_key,
            to_account_id=params.get("to_account_id"),
            description=params.get("description"),
            is_retry=is_retry,
            receipt_not_before=receipt_not_before,
        )
        sanitized_receipt = sanitize_signed_receipt(
            res.signed_receipt,
            transfer_type=str(params["transfer_type"]),
        )
        return res.transaction_id, {
            "action": "transfer",
            "status": "completed",
            "transaction_id": res.transaction_id,
            "receipt_id": res.receipt_id,
            "receipt_verified": res.receipt_verified,
            "signed_receipt": sanitized_receipt,
            "display": copy.deepcopy(record.display),
        }

    if record.action == "create_autopayment":
        res = bank_service.create_autopayment(
            account_id=params["account_id"],
            amount=Decimal(str(params["amount"])),
            recipient=params["recipient"],
            schedule=params["schedule"],
            next_payment_date=dt.date.fromisoformat(params["next_payment_date"]),
            idempotency_key=record.idempotency_key,
            is_retry=is_retry,
            receipt_not_before=receipt_not_before,
        )
        return res.id, {
            "action": "create_autopayment",
            "status": "completed",
            "autopayment_id": res.id,
            "account_id": res.account_id,
            "amount": format_money(res.amount),
            "schedule": res.schedule,
            "next_payment_date": res.next_payment_date.isoformat(),
            "is_active": res.is_active,
            "display": copy.deepcopy(record.display),
        }

    if record.action == "issue_card":
        card = bank_service.issue_card(params["account_id"])
        return card.id, {
            "action": "issue_card",
            "status": "completed",
            "card": {
                "id": card.id,
                "account_id": card.account_id,
                "card_number": card.card_number,
                "status": card.status,
            },
            "display": copy.deepcopy(record.display),
        }

    if record.action == "freeze_card":
        action_res = bank_service.freeze_card(params["card_id"])
        return params["card_id"], {
            "action": "freeze_card",
            "status": "completed",
            "card_id": params["card_id"],
            "card_status": "frozen",
            "bank_message": action_res.message,
            "display": copy.deepcopy(record.display),
        }

    if record.action == "block_card":
        action_res = bank_service.block_card(params["card_id"])
        return params["card_id"], {
            "action": "block_card",
            "status": "completed",
            "card_id": params["card_id"],
            "card_status": "blocked",
            "bank_message": action_res.message,
            "display": copy.deepcopy(record.display),
        }

    if record.action == "reissue_card":
        card = bank_service.reissue_card(params["card_id"], account_id=params["account_id"])
        return card.id, {
            "action": "reissue_card",
            "status": "completed",
            "card": {
                "id": card.id,
                "account_id": card.account_id,
                "card_number": card.card_number,
                "status": card.status,
            },
            "display": copy.deepcopy(record.display),
        }

    if record.action == "close_account":
        close_res = bank_service.close_account(
            params["account_id"],
            is_retry=is_retry,
            receipt_not_before=receipt_not_before,
            idempotency_key=record.idempotency_key,
        )
        return close_res.account_id, {
            "action": "close_account",
            "status": close_res.status,
            "account_id": close_res.account_id,
            "receipt_id": close_res.receipt_id,
            "receipt_verified": close_res.receipt_verified,
            "signed_receipt": copy.deepcopy(close_res.signed_receipt),
            "display": copy.deepcopy(record.display),
        }

    raise BankServiceRejectionError("Неизвестный тип банковской операции.")


def _completed_message(record: BankOperationRecord) -> str:
    """Формирует итоговое сообщение подтверждённой операции с учётом режима подключения."""
    env_label = "учебного банковского подключения" if record.environment == "simulation" else "банковского подключения"
    if record.action == "transfer":
        return f"Перевод подтверждён банком ({env_label}, ID транзакции: {record.external_id})."
    if record.action == "create_autopayment":
        return f"Автоплатёж создан ({env_label}, ID: {record.external_id})."
    if record.action == "issue_card":
        card_info = (record.result_payload or {}).get("card", {})
        return f"Новая карта выпущена ({card_info.get('card_number', '****')})."
    if record.action == "freeze_card":
        return f"Карта {record.display.get('recipient', '****')} заморожена."
    if record.action == "block_card":
        return f"Карта {record.display.get('recipient', '****')} заблокирована."
    if record.action == "reissue_card":
        card_info = (record.result_payload or {}).get("card", {})
        return f"Карта перевыпущена. Новый номер: {card_info.get('card_number', '****')}."
    if record.action == "close_account":
        return f"Счёт {record.display.get('masked_from_account', '****')} закрыт."
    return "Банковская операция выполнена."
