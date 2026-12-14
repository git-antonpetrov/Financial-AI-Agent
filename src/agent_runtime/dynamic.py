"""Исполняет одобренные описания внешних инструментов через штатный диалог и очередь."""

from __future__ import annotations

from contextlib import closing
from datetime import UTC, datetime, timedelta
import hashlib
import json
import secrets
from typing import Any
from uuid import uuid4

from src.common.connector_wire import ExternalTool, WireResult, canonical_json, validate_payload

from .external import ExternalDenied, ExternalGateway, ExternalUncertain
from .privacy import TOKEN_REGEX, PrivacyEngine, PrivacyError, PrivacyPrincipal, PrivacyScope, TrustZone
from .privacy.models import SAFE_PLACEHOLDERS, EntityCategory
from .privacy.policies import permits_tool_token
from .shared.sqlite_utils import _open_sqlite

_TABLE = "runtime_connector_operations"
_PENDING = frozenset({"sending", "uncertain", "pending"})
_MESSAGES = {
    "succeeded": ("operation_completed", "Внешний сервис подтвердил выполнение."),
    "pending": ("operation_uncertain", "Операция принята. Ожидается окончательный статус."),
    "uncertain": ("operation_uncertain", "Исход операции уточняется. Повторная отправка запрещена."),
    "rejected": ("operation_rejected", "Операция отклонена."),
    "cancelled": ("operation_cancelled", "Операция отменена."),
}


def _failure() -> dict[str, Any]:
    """Сообщает об отказе без аргументов, адресов и текста внешних ошибок."""
    return {"status": "operation_rejected", "message": "Вызов не разрешён или условия операции изменились."}


def _result(tool_id: str, operation_id: str, status: str, data: dict, *, read: bool = False) -> dict[str, Any]:
    """Отделяет данные коннектора от текста модели и признака исполнения."""
    code, message = _MESSAGES[status]
    if read and status == "succeeded":
        code, message = "external_result", "Получены данные внешнего инструмента."
    return {
        "status": code, "message": message,
        "external_data": {"tool_id": tool_id, "operation_id": operation_id, "status": status, "data": data},
    }


def _owner(principal: PrivacyPrincipal) -> str:
    """Связывает зашифрованную запись с владельцем и диалогом без открытых идентификаторов."""
    scope = {"owner": principal.owner_client_id, "thread": principal.scope_id}
    return hashlib.sha256(canonical_json(scope)).hexdigest()


class _Changed(ValueError):
    """Другая обработка успела изменить состояние операции."""


class DynamicRuntime:
    """Использует общий SQLite рантайма и ключ состояния privacy. Каждая отправка однократна."""

    def __init__(self, gateway: ExternalGateway, privacy: PrivacyEngine, path: str) -> None:
        """Создаёт журнал без сохранения открытых реквизитов и моделей провайдера."""
        self.gateway = gateway
        self.privacy = privacy
        self.path = path
        with closing(_open_sqlite(path)) as db:
            db.execute("""CREATE TABLE IF NOT EXISTS runtime_connector_operations (
                operation_id TEXT PRIMARY KEY, owner TEXT NOT NULL, payload BLOB NOT NULL
            )""")

    def available(self, client_id: str) -> dict[str, ExternalTool]:
        """Получает свежий каталог владельца для одного решения Supervisor."""
        try:
            return self.gateway.available(client_id)
        except (ExternalDenied, ExternalUncertain):
            return {}

    def _read(self, operation_id: str, principal: PrivacyPrincipal) -> tuple[dict, bytes] | None:
        """Проверяет владельца и подлинность записи до использования её реквизитов."""
        owner = _owner(principal)
        with closing(_open_sqlite(self.path)) as db:
            row = db.execute(
                "SELECT owner, payload FROM runtime_connector_operations WHERE operation_id=?", (operation_id,),
            ).fetchone()
        if row is None:
            return None
        if row[0] != owner:
            raise PermissionError("Операция недоступна в этом диалоге.")
        value = self.privacy.state_cipher.decrypt_bytes(row[1], table=_TABLE, row_key=operation_id, client_id=owner)
        return json.loads(value), row[1]

    def _save(self, state: dict, principal: PrivacyPrincipal, previous: bytes | None = None) -> bytes:
        """Атомарно меняет только прочитанную версию. Фиксирует отправку до сетевого запроса."""
        owner = _owner(principal)
        operation_id = state["draft"]["operation_id"]
        payload = self.privacy.state_cipher.encrypt_bytes(
            canonical_json(state), table=_TABLE, row_key=operation_id, client_id=owner,
        )
        with closing(_open_sqlite(self.path)) as db:
            db.execute("PRAGMA synchronous=FULL")
            if previous is None:
                db.execute("INSERT INTO runtime_connector_operations VALUES (?, ?, ?)", (operation_id, owner, payload))
            else:
                cursor = db.execute(
                    "UPDATE runtime_connector_operations SET payload=? WHERE operation_id=? AND owner=? AND payload=?",
                    (payload, operation_id, owner, previous),
                )
                if cursor.rowcount != 1:
                    raise _Changed("Операция уже обработана.")
        return payload

    def _resolve(
        self, tool: ExternalTool, arguments: dict, principal: PrivacyPrincipal, tokens: tuple[str, ...],
    ) -> dict:
        """Восстанавливает только разрешённые одиночные токены текущего сообщения."""
        resolved = dict(arguments)
        for field, value in arguments.items():
            if field in tool.disclose:
                if (
                    not isinstance(value, str) or value not in tokens or tool.effect != "write"
                    or not permits_tool_token(value, EntityCategory(tool.disclose[field]))
                ):
                    raise ExternalDenied("Нет разрешения на раскрытие реквизитов.")
                resolved[field] = self.privacy.resolve_token(value, principal=principal, strict=True)
            else:
                self._check_plain(value, principal)
        validate_payload(tool.input_schema, resolved)
        return resolved

    def _check_plain(self, value: Any, principal: PrivacyPrincipal) -> None:
        """Запрещает секреты, сырые ПДн и токены в произвольных полях модели."""
        if isinstance(value, dict):
            for item in value.values():
                self._check_plain(item, principal)
        elif isinstance(value, list):
            for item in value:
                self._check_plain(item, principal)
        elif isinstance(value, int) and not isinstance(value, bool):
            self.privacy.validate_llm_egress(instruction="", message=str(value), principal=principal)
        elif isinstance(value, str):
            if TOKEN_REGEX.search(value) or any(tag in value for tag in SAFE_PLACEHOLDERS):
                raise ExternalDenied("Не разрешено раскрытие реквизитов.")
            self.privacy.validate_llm_egress(instruction="", message=value, principal=principal)

    def _safe_data(self, reply: WireResult, principal: PrivacyPrincipal) -> dict:
        """Обезличивает недоверенные значения результата в отдельной области."""
        scope = PrivacyPrincipal(principal.owner_client_id, PrivacyScope.TOOL_RESULT, reply.operation_id)
        data = self.privacy.depersonalize_structured(
            reply.data, principal=scope, trust_zone=TrustZone.TRUSTED_TOOL, allow_existing_tokens=False,
        )
        self.privacy.validate_llm_egress(instruction="", message=json.dumps(data, ensure_ascii=False), principal=scope)
        return data

    def run(
        self, tool: ExternalTool, *, principal: PrivacyPrincipal, arguments: dict,
        allowed_tokens: tuple[str, ...], cancel_operation_id: str | None = None,
    ) -> dict[str, Any]:
        """Выполняет чтение или создаёт проект с точной версией каталога и параметрами."""
        operation_id = str(uuid4())
        client_id = principal.owner_client_id
        try:
            if cancel_operation_id:
                original = self._read(cancel_operation_id, principal)
                if arguments or not tool.supports_cancel or original is None:
                    return _failure()
                source = original[0]
                if (
                    source["draft"]["tool_id"] != tool.tool_id or source["draft"]["digest"] != tool.digest
                    or source["draft"]["cancel_operation_id"] or source["status"] not in _PENDING
                ):
                    return _failure()
                resolved = {}
            else:
                resolved = self._resolve(tool, arguments, principal, allowed_tokens)
            if tool.effect == "read":
                reply = self.gateway.call(tool, client_id=client_id, arguments=resolved, operation_id=operation_id)
                return _result(tool.tool_id, operation_id, reply.status, self._safe_data(reply, principal), read=True)

            expiry = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
            draft = {
                "operation_id": operation_id, "tool_id": tool.tool_id, "version": tool.version, "digest": tool.digest,
                "connection_id": tool.connection_id, "provider_id": tool.provider_id, "kind": tool.kind,
                "domain": tool.domain, "arguments": arguments, "expires_at": expiry,
                "cancel_operation_id": cancel_operation_id,
            }
            draft_hash = hashlib.sha256(canonical_json(draft)).hexdigest()
            tokens = [arguments[key] for key in tool.disclose if key in arguments]
            self.privacy.create_draft_binding(
                operation_id=operation_id, client_id=client_id, thread_id=principal.scope_id, domain=tool.domain,
                draft_hash=draft_hash, resolved_details=resolved, tokens=tokens, expires_at=expiry,
                allowed_principals=(principal,),
            )
            self._save({"draft": draft, "status": "draft", "tokens": tokens}, principal)
            return {
                "status": "awaiting_confirmation", "requires_confirmation": True,
                "message": "Подтверди отмену операции." if cancel_operation_id else "Подтверди операцию.",
                "confirmation": {**draft, "draft_hash": draft_hash, "disclose": tool.disclose},
            }
        except (ValueError, PrivacyError, PermissionError):
            return _failure()
        except ExternalUncertain:
            return _result(tool.tool_id, operation_id, "uncertain", {})

    def _reject(self, state: dict, principal: PrivacyPrincipal, previous: bytes) -> dict:
        """Закрывает проверенный проект необратимо, не перезаписывая конкурентное решение."""
        draft = state["draft"]
        result = _result(draft["tool_id"], draft["operation_id"], "rejected", {})
        self._save(dict(state, status="rejected", result=result), principal, previous)
        return result

    def resume(
        self, operation_id: str, *, principal: PrivacyPrincipal, draft_hash: str | None, approved: bool,
    ) -> dict[str, Any] | None:
        """Обрабатывает явное решение. Повтор одобрения допускает только сверку статуса."""
        try:
            saved = self._read(operation_id, principal)
            if saved is None:
                return None
            state, previous = saved
            draft = state["draft"]
            expected_hash = hashlib.sha256(canonical_json(draft)).hexdigest()
            if not draft_hash or not secrets.compare_digest(expected_hash, draft_hash):
                return _failure()
            if state["status"] not in _PENDING and state["status"] != "draft":
                return state["result"]
            tool_id = draft["tool_id"]
            checking = state["status"] in _PENDING
            if not approved and not checking:
                return self._reject(state, principal, previous)
            client_id = principal.owner_client_id
            tool = self.available(client_id).get(tool_id)
            uncertain = _result(tool_id, operation_id, "uncertain", {})
            identity = ("digest", "kind", "version", "provider_id", "connection_id", "domain")
            if tool is None or tool.effect != "write" or any(getattr(tool, key) != draft[key] for key in identity):
                return uncertain if checking else self._reject(state, principal, previous)
            target_id = draft["cancel_operation_id"] or operation_id
            if checking:
                if not approved or not tool.supports_status:
                    return uncertain
                method, arguments = "get_status", {}
            else:
                if draft["cancel_operation_id"]:
                    source = self._read(target_id, principal)
                    if not tool.supports_cancel or source is None or source[0]["status"] not in _PENDING:
                        return self._reject(state, principal, previous)
                    method, arguments = "cancel", {}
                else:
                    method = "execute"
                    arguments = self._resolve(tool, draft["arguments"], principal, tuple(state["tokens"]))
                previous = self._save(dict(state, status="sending"), principal, previous)
                try:
                    self.privacy.consume_draft_binding(
                        operation_id=operation_id, client_id=client_id, thread_id=principal.scope_id,
                        domain=tool.domain, draft_hash=draft_hash, resolved_details=arguments,
                    )
                except (ValueError, PrivacyError):
                    return self._reject(state, principal, previous)
            try:
                reply = self.gateway.call(
                    tool, client_id=client_id, arguments=arguments, operation_id=target_id,
                    method=method, confirmed=not checking,
                )
                status = reply.status
                data = self._safe_data(reply, principal)
                if draft["cancel_operation_id"] and status in {"cancelled", "succeeded"}:
                    source = self._read(target_id, principal)
                    if source and source[0]["status"] in _PENDING:
                        original = _result(tool_id, target_id, status, data)
                        self._save(dict(source[0], status=status, result=original), principal, source[1])
                    elif not source:
                        return uncertain
                    else:
                        status, data = source[0]["status"], {}
                    if status != "cancelled":
                        return self._reject(state, principal, previous)
                result = _result(tool_id, operation_id, status, data)
                self._save(dict(state, status=status, result=result), principal, previous)
                return result
            except ExternalDenied:
                if checking:
                    return uncertain
                return self._reject(state, principal, previous)
            except _Changed:
                raise
            except (ExternalUncertain, PrivacyError, ValueError):
                return uncertain
        except _Changed:
            current = self._read(operation_id, principal)
            if current and current[0]["status"] not in _PENDING and current[0]["status"] != "draft":
                return current[0]["result"]
            return _result(tool_id, operation_id, "uncertain", {})
        except (ValueError, PrivacyError):
            return _failure()
