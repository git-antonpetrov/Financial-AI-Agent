"""Определяет контракты, модели намерений, функции санитизации и плоские JSON-схемы аналитики."""

from __future__ import annotations

import json
import re
from typing import Any, Literal, Protocol, Required, TypedDict, runtime_checkable

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ...shared.models import mask_account_number, sanitize_card_text, sanitize_wallet_text

AnalyticsDomain = Literal["bank", "invest", "digital"]
AnalyticsStatus = Literal["analytics_read", "analytics_clarify", "analytics_rejected", "analytics_error"]
AnalyticsScenario = Literal["summary", "period_report", "clarify"]
AnalyticsDataMode = Literal["auto", "live", "snapshots_only"]
AnalyticsPeriodPreset = Literal[
    "custom",
    "today",
    "yesterday",
    "last_7_days",
    "last_30_days",
    "current_month",
    "previous_month",
    "current_quarter",
    "current_year",
]
CoverageStatus = Literal[
    "fresh",
    "confirmed_zero",
    "empty",
    "stale_snapshot",
    "partial",
    "insufficient_history",
    "unavailable",
]

ALL_ANALYTICS_DOMAINS: tuple[AnalyticsDomain, ...] = ("bank", "invest", "digital")

_NUMBER_SEPARATORS = r" \t\u00a0\u2000-\u200a\u202f\u205f\u3000\-\u00ad\u2010-\u2015\u2212\ufe63\uff0d"
_ACCOUNT_20_DIGITS_PATTERN = re.compile(rf"(?<!\d)\d(?:[{_NUMBER_SEPARATORS}]*\d){{19}}(?!\d)")


class AnalyticsResult(TypedDict, total=False):
    """Определяет сериализуемый итог работы аналитического подграфа."""

    status: Required[AnalyticsStatus]
    message: Required[str]
    analytics_data: dict[str, Any] | None


@runtime_checkable
class AnalyticsModel(Protocol):
    """Определяет модель с принудительным структурированным JSON-выводом для аналитики."""

    def generate_structured(
        self,
        instruction: str,
        message: str,
        *,
        response_schema: dict[str, Any],
    ) -> str:
        """Возвращает JSON-строку, соответствующую схеме, либо вызывает ``ModelCallError``."""


def sanitize_analytics_text(text: str | None) -> str | None:
    """Маскирует номера карт, кошельков и 20-значные номера счетов в текстовых полях."""
    if text is None:
        return None
    masked_accounts = _ACCOUNT_20_DIGITS_PATTERN.sub(
        lambda match: mask_account_number("".join(filter(str.isdecimal, match.group()))),
        text,
    )
    return sanitize_wallet_text(sanitize_card_text(masked_accounts))


def canonical_json(payload: Any) -> str:
    """Кодирует JSON-примитивы в каноническую детерминированную строку UTF-8."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


class AnalyticsIntent(BaseModel):
    """Проверяет структурированное намерение пользователя для аналитического подграфа."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    scenario: AnalyticsScenario
    data_mode: AnalyticsDataMode = "auto"
    period_preset: AnalyticsPeriodPreset | None = None
    start_date: str | None = Field(default=None, max_length=64)
    end_date: str | None = Field(default=None, max_length=64)
    timezone: str | None = Field(default=None, max_length=64)
    domains: list[AnalyticsDomain] | None = Field(default=None, max_length=3)
    clarification_question: str | None = Field(default=None, max_length=500)

    @model_validator(mode="before")
    @classmethod
    def _normalize_blank_strings(cls, data: Any) -> Any:
        """Преобразует пустые строки в опциональных полях в ``None``."""
        if not isinstance(data, dict):
            return data
        normalized = dict(data)
        for key in ("period_preset", "start_date", "end_date", "timezone", "clarification_question"):
            val = normalized.get(key)
            if isinstance(val, str) and not val.strip():
                normalized[key] = None
        if normalized.get("domains") == []:
            normalized["domains"] = None
        if normalized.get("data_mode") is None:
            normalized["data_mode"] = "auto"
        return normalized


ANALYTICS_INTENT_JSON_SCHEMA: dict[str, Any] = {
    "type": "object",
    "required": ["scenario"],
    "properties": {
        "scenario": {"type": "string", "enum": ["summary", "period_report", "clarify"]},
        "data_mode": {"type": "string", "enum": ["auto", "live", "snapshots_only"]},
        "period_preset": {
            "type": "string",
            "enum": [
                "custom",
                "today",
                "yesterday",
                "last_7_days",
                "last_30_days",
                "current_month",
                "previous_month",
                "current_quarter",
                "current_year",
            ],
        },
        "start_date": {"type": "string"},
        "end_date": {"type": "string"},
        "timezone": {"type": "string"},
        "domains": {
            "type": "array",
            "items": {"type": "string", "enum": ["bank", "invest", "digital"]},
        },
        "clarification_question": {"type": "string"},
    },
    "additionalProperties": False,
}
