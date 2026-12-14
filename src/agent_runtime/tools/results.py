"""Определяет структурированные результаты и безопасный аудит выполнения инструментов."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from .contracts import OperationKind, OperationLifecycleState, ToolDomain
from .errors import ToolErrorCode, ToolExecutionError, sanitize_error_details, sanitize_tool_error_message


class ToolAuditRecord(BaseModel):
    """Фиксирует безопасные метаданные вызова финансового инструмента без ПДн и секретов."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    timestamp_utc: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    correlation_id: str = Field(min_length=1, max_length=128)
    tool_id: str = Field(min_length=1, max_length=128)
    domain: str = Field(min_length=1, max_length=32)
    operation_kind: str = Field(min_length=1, max_length=32)
    connection_id: str | None = Field(default=None, max_length=128)
    provider_id: str | None = Field(default=None, max_length=128)
    ok: bool
    lifecycle_state: OperationLifecycleState
    financial_effect_occurred: bool = False
    permission_checked: bool = False
    confirmation_checked: bool = False
    external_called: bool = False
    reconcile_supported: bool = False
    retry_prevented: bool = False
    duration_ms: float = Field(default=0.0, ge=0.0)
    error_code: str | None = Field(default=None, max_length=64)

    @field_validator(
        "correlation_id",
        "tool_id",
        "domain",
        "operation_kind",
        "connection_id",
        "provider_id",
        "error_code",
        mode="before",
    )
    @classmethod
    def _sanitize_audit_text(cls, value: object) -> str | None:
        """Санитизирует текстовые метаданные аудита от любых фрагментов ПДн и путей."""
        if value is None:
            return None
        cleaned = sanitize_tool_error_message(str(value), default="")
        return cleaned or None


class ToolErrorView(BaseModel):
    """Представляет безопасное описание ошибки в ``ToolExecutionResult``."""

    model_config = ConfigDict(extra="forbid", frozen=True, str_strip_whitespace=True)

    code: ToolErrorCode
    message: str = Field(min_length=1, max_length=360)
    retryable: bool = False
    requires_user_action: bool = False
    safe_reconcile_supported: bool = False
    details: dict[str, Any] = Field(default_factory=dict)

    @field_validator("message", mode="before")
    @classmethod
    def _sanitize_message(cls, value: object) -> str:
        """Гарантирует санитизацию текста ошибки в сериализуемом результате."""
        return sanitize_tool_error_message(value, default="Ошибка выполнения финансового инструмента.")

    @field_validator("details", mode="before")
    @classmethod
    def _sanitize_details(cls, value: object) -> dict[str, Any]:
        """Очищает дополнительные поля ошибки от запрещённых ключей и значений."""
        if not isinstance(value, dict):
            return {}
        return sanitize_error_details(value)

    @classmethod
    def from_exception(cls, exc: ToolExecutionError) -> "ToolErrorView":
        """Создаёт ``ToolErrorView`` из типизированного исключения ``ToolExecutionError``."""
        return cls(
            code=exc.code,
            message=exc.safe_message,
            retryable=exc.retryable,
            requires_user_action=exc.requires_user_action,
            safe_reconcile_supported=exc.safe_reconcile_supported,
            details=dict(exc.details),
        )


class ToolExecutionResult(BaseModel):
    """Возвращает унифицированный результат вызова финансового инструмента и аудит."""

    model_config = ConfigDict(extra="forbid", frozen=True, arbitrary_types_allowed=True)

    ok: bool
    tool_id: str = Field(min_length=1, max_length=128)
    domain: ToolDomain
    operation_kind: OperationKind
    lifecycle_state: OperationLifecycleState
    financial_effect_occurred: bool = False
    operation_id: str | None = Field(default=None, max_length=128)
    external_id: str | None = Field(default=None, max_length=128)
    connection_id: str | None = Field(default=None, max_length=128)
    provider_id: str | None = Field(default=None, max_length=128)
    safe_reconcile_supported: bool = False
    requires_user_action: bool = False
    is_partial: bool = False
    freshness: str | None = Field(default=None, max_length=64)
    data: BaseModel | dict[str, Any] | None = None
    error: ToolErrorView | None = None
    audit: ToolAuditRecord | None = None
    untrusted_external_data: bool = True

    @model_validator(mode="after")
    def _validate_outcome_consistency(self) -> "ToolExecutionResult":
        """Проверяет согласованность флага ``ok`` с наличием ошибки."""
        if self.ok and self.error is not None:
            raise ValueError("Успешный результат инструмента не должен содержать описание ошибки.")
        if not self.ok and self.error is None:
            raise ValueError("Неуспешный результат инструмента обязан содержать описание ошибки.")
        return self


__all__ = [
    "ToolAuditRecord",
    "ToolErrorView",
    "ToolExecutionResult",
]
