"""Задаёт протокол v1 для подписанных каталогов и вызовов внешних финансовых инструментов."""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import re
import time
from typing import Annotated, Any, Literal, Self

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, model_validator

MAX_WIRE_BYTES = 512 * 1024
KINDS = ("api", "mcp", "browser")
ConnectorKind = Literal["api", "mcp", "browser"]
KnowledgeAction = Literal["rag_search", "rag_read", "rag_history", "rag_relations", "web_search", "web_extract"]
Identifier = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$")]
Provider = Annotated[str, Field(pattern=r"^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,47}$")]
Digest = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
Revision = Annotated[int, Field(ge=1, le=2**63 - 1)]
Disclosure = Literal["card", "account", "wallet", "phone", "email", "person", "org", "address", "bic", "inn"]
_FIELD = re.compile(r"[a-zA-Z][a-zA-Z0-9_]{0,63}")
_RESERVED = frozenset({
    "owner", "client_id", "owner_client_id", "connection_id", "provider_id", "tool_id", "confirmed", "operation_id",
    "idempotency_key", "permissions", "authorization", "password", "pin", "otp", "cookie", "access_token",
})


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Исключает неоднозначные JSON-объекты с повторяющимися ключами."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Повтор ключа в сообщении коннектора.")
    return result


def _reject_fraction(_: str) -> None:
    """Запрещает нечисловые константы и потерю точности при передаче денежных сумм."""
    raise ValueError("Дробные величины передаются строками.")


def decode_json(raw: bytes) -> dict[str, Any]:
    """Ограничивает размер сообщения и разбирает ровно один объект UTF-8."""
    if not 0 < len(raw) <= MAX_WIRE_BYTES:
        raise ValueError("Недопустимый размер сообщения коннектора.")
    try:
        data = json.loads(
            raw.decode("utf-8"), object_pairs_hook=_unique_object, parse_constant=_reject_fraction,
            parse_float=_reject_fraction,
        )
        if not isinstance(data, dict):
            raise ValueError("Ожидался JSON-объект.")
        canonical_json(data)  # Проверяет также экранированные непарные суррогаты Unicode.
        return data
    except RecursionError:
        raise ValueError("Превышен предел вложенности сообщения.") from None


def canonical_json(data: dict[str, Any]) -> bytes:
    """Получает канонические байты подписываемого объекта без подстановки значений по умолчанию."""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _bounds(schema: dict, minimum: str, maximum: str, limits: tuple[int, int]) -> tuple[int, int]:
    """Проверяет целочисленные пределы значений и размеров."""
    low = schema.get(minimum, limits[0])
    high = schema.get(maximum, limits[1])
    if type(low) is not int or type(high) is not int or not limits[0] <= low <= high <= limits[1]:
        raise ValueError("Некорректный диапазон схемы.")
    return low, high


_UNSET = object()


def _check(schema: dict, value: Any = _UNSET, *, depth: int = 0, input_fields: bool = False) -> None:
    """Проверяет ограниченное подмножество JSON Schema без ссылок, кода и внешних регулярных выражений."""
    if depth > 6 or type(schema) is not dict:
        raise ValueError("Неверная структура схемы.")
    kind = schema.get("type")
    allowed = {"type"}
    if kind == "object":
        allowed.update(("properties", "required", "additionalProperties"))
        props, required = schema.get("properties"), schema.get("required", [])
        if (
            schema.get("additionalProperties") is not False or type(props) is not dict or len(props) > 64
            or type(required) is not list or not all(isinstance(k, str) and k in props for k in required)
            or len(set(required)) != len(required)
        ):
            raise ValueError("Требуется закрытая схема объекта.")
        if value is not _UNSET and (
            type(value) is not dict or value.keys() - props.keys() or set(required) - value.keys()
        ):
            raise ValueError("Состав полей отличается от схемы.")
        for name, child in props.items():
            if not _FIELD.fullmatch(name) or (input_fields and name.lower() in _RESERVED):
                raise ValueError("Недопустимое имя поля инструмента.")
            _check(child, value.get(name, _UNSET) if value is not _UNSET else _UNSET,
                   depth=depth + 1, input_fields=input_fields)
    elif kind == "array":
        allowed.update(("items", "minItems", "maxItems"))
        low, high = _bounds(schema, "minItems", "maxItems", (0, 1000))
        child = schema.get("items")
        if value is not _UNSET and (type(value) is not list or not low <= len(value) <= high):
            raise ValueError("Ожидался массив допустимого размера.")
        if value is _UNSET or not value:
            _check(child, depth=depth + 1, input_fields=input_fields)
        else:
            for item in value:
                _check(child, item, depth=depth + 1, input_fields=input_fields)
    elif kind == "string":
        allowed.update(("minLength", "maxLength", "enum"))
        low, high = _bounds(schema, "minLength", "maxLength", (0, 16_384))
        if "enum" in schema:
            choices = schema["enum"]
            if type(choices) is not list or not 1 <= len(choices) <= 128 or not all(
                type(item) is str and low <= len(item) <= high for item in choices
            ):
                raise ValueError("Недопустимый набор строковых значений.")
        if value is not _UNSET and (
            type(value) is not str or not low <= len(value) <= high
            or ("enum" in schema and value not in schema["enum"])
        ):
            raise ValueError("Строка не соответствует схеме.")
    elif kind == "integer":
        allowed.update(("minimum", "maximum"))
        low, high = _bounds(schema, "minimum", "maximum", (-(2**63), 2**63 - 1))
        if value is not _UNSET and (type(value) is not int or not low <= value <= high):
            raise ValueError("Ожидалось целое число в допустимом диапазоне.")
    elif kind == "boolean":
        if value is not _UNSET and type(value) is not bool:
            raise ValueError("Ожидалось логическое значение.")
    else:
        raise ValueError("Неизвестный тип схемы.")
    if schema.keys() - allowed:
        raise ValueError("Схема содержит неподдерживаемые ограничения.")


def validate_payload(schema: dict, value: dict) -> None:
    """Проверяет данные без неявного приведения типов и игнорирования неизвестных полей."""
    _check(schema, value)


def knowledge_schemas(action: KnowledgeAction) -> tuple[dict, dict]:
    """Возвращает закрытые схемы чтения независимо от имени и адреса поставщика."""
    def string(size: int) -> dict:
        return {"type": "string", "minLength": 1, "maxLength": size}

    def record(properties: dict, *required: str) -> dict:
        return {"type": "object", "properties": properties, "required": list(required), "additionalProperties": False}

    url = string(2048)
    offset = {"type": "integer", "minimum": 0, "maximum": 1_048_576}
    reference = {"source_url": url, "document_id": string(36), "version": string(64)}
    inputs = {
        "rag_search": record({"query": string(8192), "category": string(32), "as_of": string(10)}, "query"),
        "rag_read": record({**reference, "offset": offset}),
        "rag_history": record({"source_url": url}, "source_url"),
        "rag_relations": record({"source_url": url}, "source_url"),
        "web_search": record({"query": string(400)}, "query"),
        "web_extract": record({"url": url}, "url"),
    }
    hit = record({
        **reference, "title": string(160), "snippet": string(8192),
        "path": string(2048), "locator": string(2048), "revision_date": string(10),
        "page": {"type": "integer", "minimum": 1},
    }, "title", "snippet", "source_url")
    return inputs[action], record({
        "status": {"type": "string", "enum": ["ok", "partial", "empty"]},
        "hits": {"type": "array", "items": hit, "maxItems": 5},
        "next_offset": offset,
    }, "status", "hits")


class _StrictModel(BaseModel):
    """Запрещает неявные преобразования, неизвестные поля и запись в модель."""

    model_config = ConfigDict(strict=True, extra="forbid", frozen=True, hide_input_in_errors=True)


class DeclaredTool(_StrictModel):
    """Описывает разрешённый инструмент и владельцев его подключения."""

    tool_id: Identifier
    domain: Literal["bank", "invest", "digital", "analytics", "knowledge"]
    knowledge_action: KnowledgeAction | None = None
    version: Revision
    description: str = Field(min_length=1, max_length=512)
    effect: Literal["read", "write"]
    input_schema: dict[str, Any]
    output_schema: dict[str, Any]
    disclose: dict[str, Disclosure] = Field(default_factory=dict)
    connection_id: Identifier
    provider_id: Provider
    supports_status: bool = False
    supports_cancel: bool = False
    enabled: bool = True
    owners: list[Identifier] = Field(min_length=1, max_length=256)

    @model_validator(mode="after")
    def _validate_contract(self) -> Self:
        """Отклоняет неисполняемые или несовместимые с политикой ядра спецификации."""
        for schema in (self.input_schema, self.output_schema):
            if schema.get("type") != "object":
                raise ValueError("Вход и результат должны быть объектами.")
        _check(self.input_schema, input_fields=True)
        _check(self.output_schema)
        if self.domain == "knowledge":
            if self.effect != "read" or self.supports_status or self.knowledge_action is None:
                raise ValueError("Поиск знаний допускает только чтение с указанным назначением.")
            if (self.input_schema, self.output_schema) != knowledge_schemas(self.knowledge_action):
                raise ValueError("Схемы не соответствуют назначению поиска знаний.")
        elif self.knowledge_action is not None:
            raise ValueError("Назначение поиска допустимо только в домене знаний.")
        if self.effect == "write" and (self.domain == "analytics" or not self.supports_status):
            raise ValueError("Для записи необходима возможность сверки вне домена аналитики.")
        if self.effect == "read" and (self.disclose or self.supports_cancel):
            raise ValueError("Чтение не разрешает восстановление реквизитов и отмену.")
        for field in self.disclose:
            if self.input_schema["properties"].get(field, {}).get("type") != "string":
                raise ValueError("Раскрытие разрешено только в объявленных строковых полях верхнего уровня.")
        return self


class ExternalTool(DeclaredTool):
    """Привязывает инструмент к неизменяемому отпечатку каталога при принятии решения."""

    kind: ConnectorKind
    digest: Digest


class Catalog(_StrictModel):
    """Объединяет инструменты одного типа коннектора в атомарный снимок."""

    protocol: Literal[1]
    kind: ConnectorKind
    revision: Revision
    expires_at: Revision
    tools: list[DeclaredTool] = Field(max_length=256)

    @model_validator(mode="after")
    def _unique_ids(self) -> Self:
        """Исключает конфликт идентификаторов в пределах снимка."""
        if len({tool.tool_id for tool in self.tools}) != len(self.tools):
            raise ValueError("Конфликт идентификаторов в каталоге.")
        return self


@dataclass(frozen=True, slots=True)
class VerifiedCatalog:
    """Содержит проверенный снимок и SHA-256 подписанного тела."""

    catalog: Catalog
    digest: str


def _signed_snapshot(raw: bytes, kind: str, key: str) -> VerifiedCatalog:
    """Проверяет подлинность снимка, включая архивные версии для сравнения ревизий."""
    envelope = decode_json(raw)
    if envelope.keys() != {"catalog", "signature"} or type(envelope["signature"]) is not str:
        raise ValueError("Неверный конверт каталога.")
    body = envelope["catalog"]
    if type(body) is not dict or type(body.get("protocol")) is not int:
        raise ValueError("Неизвестный протокол каталога.")
    canonical = canonical_json(body)
    try:
        public = Ed25519PublicKey.from_public_bytes(base64.b64decode(key, validate=True))
        public.verify(base64.b64decode(envelope["signature"], validate=True), canonical)
    except (InvalidSignature, ValueError):
        raise ValueError("Подпись каталога не подтверждена.") from None
    catalog = Catalog.model_validate(body)
    if catalog.kind != kind:
        raise ValueError("Канал каталога не соответствует запросу.")
    return VerifiedCatalog(catalog, hashlib.sha256(canonical).hexdigest())


def published_revision(raw: bytes, kind: str, key: str) -> int:
    """Учитывает ревизию ранее опубликованного каталога даже после истечения срока действия."""
    return _signed_snapshot(raw, kind, key).catalog.revision


def verify_catalog(raw: bytes, kind: str, key: str) -> VerifiedCatalog:
    """Разрешает использование только действующего подписанного каталога нужного канала."""
    snapshot = _signed_snapshot(raw, kind, key)
    if snapshot.catalog.expires_at <= time.time():
        raise ValueError("Срок действия каталога истёк.")
    return snapshot


class WireRequest(_StrictModel):
    """Передаёт идентификатор операции и утверждённый контекст без полномочий регистрации."""

    tool_id: Identifier
    client_id: Identifier
    provider_id: Provider
    connection_id: Identifier
    digest: Digest
    operation_id: Identifier
    arguments: dict[str, Any]
    confirmed: bool


class WireResult(_StrictModel):
    """Возвращает нормализованный исход без передачи технических ошибок провайдера."""

    operation_id: Identifier
    status: Literal["succeeded", "pending", "rejected", "uncertain", "cancelled"]
    data: dict[str, Any]


def verify_request(verified: VerifiedCatalog, request: WireRequest, method: str) -> ExternalTool:
    """Сверяет запрос с действующим снимком непосредственно перед вызовом драйвера."""
    tool = next((item for item in verified.catalog.tools if item.tool_id == request.tool_id), None)
    if (
        not tool or not tool.enabled or request.digest != verified.digest or verified.catalog.expires_at <= time.time()
        or request.client_id not in tool.owners or tool.connection_id != request.connection_id
        or tool.provider_id != request.provider_id
    ):
        raise ValueError("Контекст запроса не разрешён.")
    if method == "execute":
        if (tool.effect == "write") != request.confirmed:
            raise ValueError("Операция не соответствует подтверждению.")
        validate_payload(tool.input_schema, request.arguments)
        if tool.knowledge_action == "rag_read" and request.arguments.keys() - {"offset"} not in (
            {"source_url"}, {"document_id", "version"},
        ):
            raise ValueError("Нужна ссылка или пара идентификатора и редакции.")
    elif method == "get_status":
        if request.arguments or not tool.supports_status:
            raise ValueError("Сверка недоступна.")
    elif method == "cancel":
        if request.arguments or not tool.supports_cancel or not request.confirmed:
            raise ValueError("Отмена недоступна.")
    else:
        raise ValueError("Метод протокола не разрешён.")
    return ExternalTool(**tool.model_dump(), kind=verified.catalog.kind, digest=verified.digest)
