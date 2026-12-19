"""Реализует локальный версионируемый каталог шаблонов смарт-контрактов и поиск по условиям."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from ...shared.models import validate_money
from .dates import parse_contract_datetime
from .models import (
    CatalogSearchOutcome,
    DeclarativeContractSpec,
    DigitalCatalogError,
    StructuredDealConditions,
    validate_contract_token,
)

_DEFAULT_CATALOG_PATH = Path(__file__).with_name("catalog.json")
_DEFAULT_SCHEDULE_EXPIRY_WINDOW = timedelta(days=7)


class CatalogTemplate(BaseModel):
    """Описывает валидированную запись шаблона смарт-контракта в каталоге."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    template_id: str = Field(min_length=1, max_length=64)
    version: str = Field(min_length=1, max_length=32)
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=600)
    trigger_kind: Literal["schedule", "single_event"]
    required_params: list[str] = Field(min_length=1)
    supported_events: list[str] = Field(default_factory=list)
    min_events: int = Field(ge=0, le=8)
    max_events: int = Field(ge=0, le=8)
    trusted_oracles: list[str] = Field(min_length=1)
    on_execute: Literal["transfer_to_receiver"]
    on_expire: Literal["refund_to_creator"]
    allowed_cancel_values: list[bool] = Field(min_length=1)
    default_allow_cancel: bool
    supports_schedule: bool
    supports_expiry: bool

    @field_validator("template_id")
    @classmethod
    def _validate_template_id(cls, value: str) -> str:
        """Проверяет идентификатор шаблона."""
        return validate_contract_token(value, field_name="template_id")

    @field_validator("required_params")
    @classmethod
    def _validate_required_params(cls, values: list[str]) -> list[str]:
        """Отклоняет поля каталога, которые поиск не может проверить."""
        valid_fields = {"receiver_wallet_id", *StructuredDealConditions.model_fields}
        if not set(values).issubset(valid_fields):
            raise ValueError("Каталог требует неизвестные параметры сделки.")
        return values

    @field_validator("supported_events", "trusted_oracles")
    @classmethod
    def _validate_tokens(cls, values: list[str]) -> list[str]:
        """Проверяет имена событий и доверенных оракулов."""
        return [validate_contract_token(item, field_name="catalog_token") for item in values]


class CatalogDocument(BaseModel):
    """Проверяет корневую структуру локального JSON-каталога шаблонов."""

    model_config = ConfigDict(strict=True, extra="forbid", str_strip_whitespace=True)

    catalog_version: str = Field(min_length=1, max_length=32)
    templates: list[CatalogTemplate] = Field(min_length=1)


@dataclass(frozen=True, slots=True)
class CatalogSearchResult:
    """Хранит исход поиска по каталогу, непокрытые условия и заполненную спецификацию."""

    outcome: CatalogSearchOutcome
    template: CatalogTemplate | None = None
    spec: DeclarativeContractSpec | None = None
    uncovered_conditions: tuple[str, ...] = ()
    proposed_adjustments: dict[str, Any] | None = None
    message: str = ""
    error: str | None = None


class TemplateCatalog:
    """Читает локальный каталог шаблонов и подбирает шаблон под условия сделки."""

    def __init__(self, path: Path | str | None = None) -> None:
        """Сохраняет путь к JSON-каталогу для ленивой и воспроизводимой проверки."""
        self._path = Path(path) if path is not None else _DEFAULT_CATALOG_PATH

    @property
    def path(self) -> Path:
        """Возвращает путь к файлу каталога шаблонов."""
        return self._path

    def load(self) -> CatalogDocument:
        """Читает и проверяет JSON-каталог шаблонов или вызывает DigitalCatalogError."""
        try:
            raw_text = self._path.read_text(encoding="utf-8")
            parsed = json.loads(raw_text)
            return CatalogDocument.model_validate(parsed)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValidationError, ValueError) as exc:
            raise DigitalCatalogError(f"Ошибка доступа или формата каталога шаблонов: {exc}") from None

    def search(
        self,
        conditions: StructuredDealConditions,
        *,
        receiver_wallet_id: str,
    ) -> CatalogSearchResult:
        """Выполняет поиск подходящего шаблона и различает 4 исхода поиска."""
        try:
            doc = self.load()
        except DigitalCatalogError as exc:
            return CatalogSearchResult(
                outcome="catalog_error",
                message="Поиск по каталогу шаблонов не выполнен из-за ошибки каталога.",
                error=str(exc),
            )

        req_events = tuple(conditions.required_events)
        scheduled_dt = parse_contract_datetime(conditions.scheduled_at, conditions.timezone)
        expires_dt = parse_contract_datetime(conditions.expires_at, conditions.timezone)
        amount = validate_money(conditions.amount, require_positive=True)

        partial_candidates: list[tuple[CatalogTemplate, tuple[str, ...], dict[str, Any]]] = []

        for template in doc.templates:
            if not _matches_trigger_structure(template, req_events=req_events):
                continue

            uncovered, adjustments = _check_template_coverage(
                template,
                conditions=conditions,
                receiver_wallet_id=receiver_wallet_id,
                scheduled_dt=scheduled_dt,
                expires_dt=expires_dt,
            )
            if not uncovered:
                spec = _build_spec_from_template(
                    template,
                    conditions=conditions,
                    amount=amount,
                    scheduled_dt=scheduled_dt,
                    expires_dt=expires_dt,
                )
                return CatalogSearchResult(
                    outcome="exact_match",
                    template=template,
                    spec=spec,
                    message=f"Подобран шаблон «{template.title}» (v{template.version}).",
                )
            partial_candidates.append((template, uncovered, adjustments))

        if partial_candidates:
            template, uncovered, adjustments = partial_candidates[0]
            return CatalogSearchResult(
                outcome="partial_match",
                template=template,
                uncovered_conditions=uncovered,
                proposed_adjustments=adjustments,
                message=(
                    f"Шаблон «{template.title}» (v{template.version}) подходит частично. "
                    f"Непокрытые условия: {', '.join(uncovered)}."
                ),
            )

        return CatalogSearchResult(
            outcome="no_match",
            message="Подходящий готовый шаблон в каталоге не найден.",
        )


def _matches_trigger_structure(
    template: CatalogTemplate,
    *,
    req_events: tuple[str, ...],
) -> bool:
    """Проверяет базовое структурное соответствие типа триггера и числа событий."""
    event_count = len(req_events)
    if event_count < template.min_events or event_count > template.max_events:
        return False
    if template.trigger_kind == "schedule":
        return event_count == 0
    return event_count == 1 and req_events[0] in template.supported_events


def _check_template_coverage(
    template: CatalogTemplate,
    *,
    conditions: StructuredDealConditions,
    receiver_wallet_id: str,
    scheduled_dt: datetime | None,
    expires_dt: datetime | None,
) -> tuple[tuple[str, ...], dict[str, Any]]:
    """Проверяет политики и ограничения кандидата шаблона и готовит корректировки."""
    values = conditions.model_dump()
    values.update(
        receiver_wallet_id=receiver_wallet_id.strip(),
        scheduled_at=scheduled_dt,
        expires_at=expires_dt,
        trusted_oracles=conditions.trusted_oracles or template.trusted_oracles,
        allow_cancel=template.default_allow_cancel if conditions.allow_cancel is None else conditions.allow_cancel,
    )
    required = dict.fromkeys(template.required_params)
    required.setdefault("scheduled_at" if template.trigger_kind == "schedule" else "expires_at")
    uncovered = [f"{field}_required" for field in required if values[field] in (None, "", [], {})]
    adjustments: dict[str, Any] = {}

    if scheduled_dt is not None and not template.supports_schedule:
        uncovered.append("scheduled_at_not_supported")
        adjustments["scheduled_at"] = None

    if expires_dt is not None and not template.supports_expiry:
        uncovered.append("expires_at_not_supported")
        if "expires_at" not in required:
            adjustments["expires_at"] = None

    if conditions.allow_cancel is not None and conditions.allow_cancel not in template.allowed_cancel_values:
        uncovered.append("allow_cancel_policy_mismatch")
        adjustments["allow_cancel"] = template.default_allow_cancel

    if conditions.on_execute != template.on_execute:
        uncovered.append("on_execute_mismatch")
        adjustments["on_execute"] = template.on_execute

    if conditions.on_expire != template.on_expire:
        uncovered.append("on_expire_mismatch")
        adjustments["on_expire"] = template.on_expire

    requested_oracles = tuple(conditions.trusted_oracles)
    if requested_oracles and not set(requested_oracles).issubset(template.trusted_oracles):
        uncovered.append("trusted_oracles_mismatch")
        adjustments["trusted_oracles"] = [template.trusted_oracles[0]]

    effective_oracles = set(conditions.trusted_oracles or template.trusted_oracles)
    for event, ev_oracles in conditions.event_oracles.items():
        if event not in conditions.required_events or not ev_oracles or not set(ev_oracles).issubset(effective_oracles):
            if "trusted_oracles_mismatch" not in uncovered:
                uncovered.append("trusted_oracles_mismatch")
            adjustments["trusted_oracles"] = [template.trusted_oracles[0]]
            adjustments["event_oracles"] = {}

    return tuple(uncovered), adjustments


def _build_spec_from_template(
    template: CatalogTemplate,
    *,
    conditions: StructuredDealConditions,
    amount: Decimal,
    scheduled_dt: datetime | None,
    expires_dt: datetime | None,
) -> DeclarativeContractSpec:
    """Заполняет декларативную спецификацию из совпавшего каталожного шаблона."""
    effective_allow_cancel = (
        conditions.allow_cancel if conditions.allow_cancel is not None else template.default_allow_cancel
    )
    effective_oracles = tuple(conditions.trusted_oracles) if conditions.trusted_oracles else tuple(
        template.trusted_oracles
    )
    effective_events = tuple(conditions.required_events)
    effective_event_oracles: dict[str, tuple[str, ...]] = {}
    if effective_events:
        for ev in effective_events:
            mapped = conditions.event_oracles.get(ev)
            effective_event_oracles[ev] = tuple(mapped) if mapped else effective_oracles

    resolved_expires = expires_dt
    if (
        resolved_expires is None
        and template.trigger_kind == "schedule"
        and template.supports_expiry
        and scheduled_dt is not None
    ):
        resolved_expires = scheduled_dt + _DEFAULT_SCHEDULE_EXPIRY_WINDOW

    condition_type = conditions.condition_type or (
        "scheduled_transfer" if template.trigger_kind == "schedule" else effective_events[0]
    )
    return DeclarativeContractSpec(
        template_id=template.template_id,
        template_version=template.version,
        condition_type=condition_type,
        amount=amount,
        timezone=conditions.timezone.strip(),
        scheduled_at=scheduled_dt,
        expires_at=resolved_expires,
        required_events=effective_events,
        allowed_events=effective_events,
        trusted_oracles=effective_oracles,
        event_oracles=effective_event_oracles,
        on_execute=template.on_execute,
        on_expire=template.on_expire,
        allow_cancel=effective_allow_cancel,
        source="catalog_template",
    )
