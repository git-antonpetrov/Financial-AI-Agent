"""Определяет подписанный протокол передачи оригиналов и результатов обработки."""

import base64
import hashlib
from typing import Annotated, Literal, Self

from pydantic import Field, field_validator, model_validator

from .document import Result
from .primitives import Digest, Label, Record, Source

PIPELINE_VERSION = "1.3"
UPLOAD_PATH = "/api/v2/rag/uploads"
SIGNATURE_PREFIX = f"POST {UPLOAD_PATH}\n".encode()
CHUNK_SIZE = 2 * 1024 * 1024
MAX_BODY = 3 * 1024 * 1024
MAX_MANUAL_REASON_LENGTH = 500
MAX_ORIGIN_REQUEST_IDS = 100
ORIGIN_CAPABILITY_HEADER = "X-Document-Origins-Version"
ORIGIN_CAPABILITY_VERSION = "1"
Identifier = Annotated[str, Field(pattern=r"^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$")]


class UploadOrigin(Record):
    """Описывает основание загрузки документа для сохранения в реестре."""

    source_type: Literal["manual", "agent_request"]
    request_ids: tuple[int, ...] = ()
    reason: str | None = None
    reason_language: Literal["ru", "en"] | None = None
    operator_comment: str | None = None

    @field_validator("reason", "operator_comment", mode="before")
    @classmethod
    def normalize_optional_text(cls, value: object) -> str | None:
        """Обрезает пробелы, переводит пустые строки в None и ограничивает длину."""
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("Текст основания и комментария должен быть строкой")
        cleaned = value.strip()
        if not cleaned:
            return None
        if len(cleaned) > MAX_MANUAL_REASON_LENGTH:
            raise ValueError(f"Длина текста не должна превышать {MAX_MANUAL_REASON_LENGTH} символов")
        return cleaned

    @field_validator("request_ids", mode="before")
    @classmethod
    def check_request_ids(cls, value: object) -> tuple[int, ...]:
        """Проверяет целочисленные положительные идентификаторы заявок без дублей."""
        if value is None:
            return ()
        if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
            raise ValueError("Идентификаторы заявок должны передаваться списком")
        result: list[int] = []
        seen: set[int] = set()
        for item in value:
            if type(item) is not int or item <= 0:
                raise ValueError("Идентификатор заявки должен быть положительным целым числом")
            if item in seen:
                raise ValueError("Идентификаторы заявок не должны повторяться")
            seen.add(item)
            result.append(item)
        if len(result) > MAX_ORIGIN_REQUEST_IDS:
            raise ValueError(f"В одной загрузке допускается не более {MAX_ORIGIN_REQUEST_IDS} заявок")
        return tuple(result)

    @model_validator(mode="after")
    def check_origin_rules(self) -> Self:
        """Сверяет согласованность полей с типом основания загрузки."""
        if self.source_type == "manual":
            if self.request_ids:
                raise ValueError("Для ручной загрузки идентификаторы заявок не передаются")
            if self.reason is not None and self.reason_language not in ("ru", "en"):
                raise ValueError("Для ручного основания с текстом требуется язык ru или en")
            if self.reason is None and self.reason_language is not None:
                raise ValueError("Язык основания указывается только при наличии текста")
        else:
            if not self.request_ids:
                raise ValueError("Для загрузки по заявке требуется хотя бы один идентификатор заявки")
            if self.reason is not None or self.reason_language is not None:
                raise ValueError("Для загрузки по заявке текст основания задаётся на сервере")
        return self


class Manifest(Source):
    """Фиксирует состав одной загрузки до отправки первой части."""

    upload_id: Identifier
    schema_version: Literal[2]
    processing_state: Literal["RAW", "PROCESSED"]
    original_size: int = Field(gt=0, le=256 * 1024 * 1024)
    document_id: Identifier | None = None
    artifact_sha256: Digest | None = None
    artifact_size: int | None = Field(default=None, gt=0, le=512 * 1024 * 1024)
    pipeline_version: Label | None = None
    quality_report: Result | None = None
    origin: UploadOrigin | None = None

    @field_validator("schema_version", mode="before")
    @classmethod
    def check_version_type(cls, value: object) -> object:
        """Отклоняет дробные номера, даже если численно они равны версии контракта."""
        if type(value) is not int:
            raise ValueError("Версия должна быть целым числом")
        return value

    @model_validator(mode="after")
    def check_contents(self) -> Self:
        """Сверяет состояние с составом файлов и отчёта."""
        fields = self.artifact_sha256, self.artifact_size, self.pipeline_version, self.quality_report
        if self.processing_state == "PROCESSED":
            if self.document_id is None or None in fields:
                raise ValueError("Для PROCESSED нужен полный результат обработки")
        elif any(value is not None for value in fields):
            raise ValueError("RAW принимает только оригинал")
        if len(self.model_dump_json().encode()) > 65536:
            raise ValueError("Манифест превышает 64 КиБ")
        return self

    def compatible(self) -> bool:
        """Сохраняет совместимость версии 1.0 для форматов без постраничной проверки PDF."""
        return self.pipeline_version == PIPELINE_VERSION or (
            self.pipeline_version == "1.0" and self.actual_format != "pdf"
        )

    def digest(self) -> str:
        """Возвращает хеш неизменяемых параметров для сверки с квитанцией."""
        if self.origin is None:
            return hashlib.sha256(self.model_dump_json(exclude={"origin"}).encode()).hexdigest()
        return hashlib.sha256(self.model_dump_json().encode()).hexdigest()


class Request(Record):
    """Передаёт одну операцию в пределах подписанного тела запроса."""

    operation: Literal["begin", "chunk", "status", "finish"]
    upload_id: Identifier
    manifest: Manifest | None = None
    kind: Literal["original", "artifact"] | None = None
    offset: int | None = Field(default=None, ge=0, le=512 * 1024 * 1024)
    data: str | None = None

    def chunk_bytes(self) -> bytes:
        """Декодирует одну ограниченную по размеру часть файла."""
        raw = base64.b64decode(self.data or "", validate=True)
        if not 0 < len(raw) <= CHUNK_SIZE:
            raise ValueError("Недопустимый размер части")
        return raw

    @model_validator(mode="after")
    def check_operation(self) -> Self:
        """Исключает смешение операций и несовпадение идентификаторов."""
        if (self.operation == "begin") != (self.manifest is not None):
            raise ValueError("Манифест требуется только для начала загрузки")
        if self.manifest and self.upload_id != self.manifest.upload_id:
            raise ValueError("Идентификаторы загрузки не совпадают")
        if any((value is not None) != (self.operation == "chunk") for value in (self.kind, self.offset, self.data)):
            raise ValueError("Для каждой части требуются вид файла, смещение и данные")
        if self.operation == "chunk":
            self.chunk_bytes()
        return self


class Receipt(Record):
    """Связывает подтверждённые смещения и состояние задачи с исходным манифестом."""

    upload_id: Identifier
    receipt_id: Identifier
    manifest_sha256: Digest
    status: Literal["uploading", "queued", "running", "needs_review", "completed", "failed", "cancelled"]
    original_offset: int = Field(ge=0)
    artifact_offset: int = Field(ge=0)
    route: Literal["extraction", "metadata"]
    reason: Literal["obsolete_pipeline"] | None = None
    document_id: Identifier
    revision_id: Identifier
    result_id: Identifier | None = None
    origin_ids: tuple[Identifier, ...] | None = None


class SignedReceipt(Record):
    """Привязывает подтверждение сервера к конкретному запросу."""

    receipt: Receipt
    timestamp: int
    nonce: Label
    request_sha256: Digest


class Envelope(Record):
    """Переносит квитанцию, подпись и сведения о проверочном ключе."""

    receipt: SignedReceipt
    signature: Label
    server_key_fingerprint: Label
    server_cert: str | None = None
