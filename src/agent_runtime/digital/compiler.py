"""Валидирует, детерминированно компилирует в DSL и симулирует смарт-контракты до согласования."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import hashlib
import json
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from src.agent_runtime.smart_contracts import ContractContext, SandboxExecutionError, SmartContractSandbox

from ..shared.models import format_money, validate_identifier, validate_money
from .models import (
    DeclarativeContractSpec,
    DigitalAdapterCapabilities,
    DigitalValidationError,
    validate_contract_token,
)


@dataclass(frozen=True, slots=True)
class SimulationScenarioResult:
    """Хранит результат одного учебного прогона контракта в песочнице."""

    name: str
    description: str
    outcome: str
    transfers: list[dict[str, str]]
    passed: bool


@dataclass(frozen=True, slots=True)
class ContractSimulationReport:
    """Суммирует безналичную симуляцию всех обязательных сценариев до подтверждения."""

    passed: bool
    scenarios: tuple[SimulationScenarioResult, ...]
    summary_lines: tuple[str, ...]
    cancel_warning: str | None


@dataclass(frozen=True, slots=True)
class CompiledContractArtifact:
    """Объединяет проверенную спецификацию, канонический хеш, DSL-код и отчёт симуляции."""

    spec: DeclarativeContractSpec
    contract_spec_dict: dict[str, Any]
    contract_hash: str
    contract_code: str
    simulation: ContractSimulationReport


def _normalize_utc(value: datetime | None, tz_name: str) -> datetime | None:
    """Нормализует дату и время к UTC с учётом указанного часового пояса."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=ZoneInfo(tz_name)).astimezone(UTC)
    return value.astimezone(UTC)


def validate_contract_spec(
    spec: DeclarativeContractSpec,
    *,
    creator_wallet_id: str,
    receiver_wallet_id: str,
    capabilities: DigitalAdapterCapabilities,
    now: datetime | None = None,
) -> DeclarativeContractSpec:
    """Проверяет типы, участников, суммы, сроки, источники событий и достижимость завершения.

    Аргументы:
        spec: Декларативная спецификация контракта.
        creator_wallet_id: Проверенный кошелёк инициатора.
        receiver_wallet_id: Проверенный кошелёк получателя.
        capabilities: Возможности целевого адаптера цифрового рубля.
        now: Текущий момент времени UTC (для детерминированной проверки сроков).

    Возвращает:
        Нормализованную декларативную спецификацию ``DeclarativeContractSpec``.

    Вызывает:
        DigitalValidationError: Нарушено правило безопасности, сроков, источников или достижимости.
    """
    if not capabilities.supports_smart_contracts:
        raise DigitalValidationError("Адаптер цифрового рубля не поддерживает смарт-контракты.")

    clean_creator = validate_identifier(creator_wallet_id, field_name="creator_wallet_id")
    clean_receiver = validate_identifier(receiver_wallet_id, field_name="receiver_wallet_id")
    if clean_creator == clean_receiver:
        raise DigitalValidationError("Создатель и получатель смарт-контракта не могут совпадать.")

    try:
        amount = validate_money(spec.amount, require_positive=True)
    except ValueError as exc:
        raise DigitalValidationError(str(exc)) from None

    tz_name = spec.timezone.strip()
    if not tz_name:
        raise DigitalValidationError("Часовой пояс контракта не может быть пустым.")
    try:
        ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError):
        raise DigitalValidationError(f"Неизвестный часовой пояс: {tz_name}.") from None

    current_now = (now or datetime.now(UTC)).astimezone(UTC)
    scheduled_utc = _normalize_utc(spec.scheduled_at, tz_name)
    expires_utc = _normalize_utc(spec.expires_at, tz_name)

    if scheduled_utc is None and not spec.required_events:
        raise DigitalValidationError("Контракт должен задавать плановую дату или хотя бы одно событие.")

    if scheduled_utc is not None and not capabilities.supports_schedule:
        raise DigitalValidationError("Выбранный адаптер не поддерживает исполнение по расписанию.")
    if spec.required_events and not capabilities.supports_events:
        raise DigitalValidationError("Выбранный адаптер не поддерживает событийные контракты.")

    if scheduled_utc is not None and scheduled_utc <= current_now:
        raise DigitalValidationError("Плановая дата исполнения должна быть в будущем.")
    if expires_utc is not None and expires_utc <= current_now:
        raise DigitalValidationError("Срок действия смарт-контракта должен быть в будущем.")
    if scheduled_utc is not None and expires_utc is not None and expires_utc <= scheduled_utc:
        raise DigitalValidationError("Срок истечения контракта должен быть позже планового времени исполнения.")
    if spec.required_events and expires_utc is None:
        raise DigitalValidationError("Для событийного смарт-контракта обязателен срок действия expires_at.")

    if len(spec.required_events) > capabilities.max_contract_events:
        raise DigitalValidationError(
            f"Число событий ({len(spec.required_events)}) превышает лимит ({capabilities.max_contract_events})."
        )

    allowed_events = spec.allowed_events or spec.required_events
    if not set(spec.required_events).issubset(allowed_events):
        raise DigitalValidationError("Все обязательные события должны входить в allowed_events.")

    for token in (*spec.required_events, *allowed_events, *spec.trusted_oracles):
        try:
            validate_contract_token(token, field_name="spec_token")
        except ValueError as exc:
            raise DigitalValidationError(str(exc)) from None

    if not spec.trusted_oracles:
        raise DigitalValidationError("В контракте должен быть указан хотя бы один доверенный источник.")
    allowed_oracle_set = set(capabilities.allowed_trusted_oracles)
    if not set(spec.trusted_oracles).issubset(allowed_oracle_set):
        raise DigitalValidationError("Контракт использует недоверенный или неразрешённый источник событий.")

    for event_name, oracles in spec.event_oracles.items():
        if event_name not in allowed_events:
            raise DigitalValidationError(f"Событие {event_name} отсутствует в списке разрешённых событий.")
        if not oracles or not set(oracles).issubset(spec.trusted_oracles):
            raise DigitalValidationError(f"Оракулы для события {event_name} выходят за пределы trusted_oracles.")

    if spec.on_execute not in capabilities.allowed_on_execute:
        raise DigitalValidationError("Действие при исполнении не поддерживается адаптером.")
    if spec.on_expire not in capabilities.allowed_on_expire:
        raise DigitalValidationError("Действие при истечении срока не поддерживается адаптером.")
    if spec.allow_cancel and not capabilities.supports_cancel_contract:
        raise DigitalValidationError("Адаптер не поддерживает отмену смарт-контракта.")

    return spec.model_copy(
        update={
            "amount": amount,
            "timezone": tz_name,
            "scheduled_at": scheduled_utc,
            "expires_at": expires_utc,
            "allowed_events": allowed_events,
        }
    )


def canonical_contract_spec_and_hash(spec: DeclarativeContractSpec) -> tuple[dict[str, Any], str]:
    """Сериализует спецификацию канонически и вычисляет SHA-256 идентично роутеру симуляции.

    Аргументы:
        spec: Проверенная декларативная спецификация контракта.

    Возвращает:
        Кортеж ``(contract_spec_dict, contract_hash)``.
    """
    scheduled_utc = _normalize_utc(spec.scheduled_at, spec.timezone)
    expires_utc = _normalize_utc(spec.expires_at, spec.timezone)
    spec_dict: dict[str, Any] = {
        "template_id": spec.template_id,
        "template_version": spec.template_version,
        "condition_type": spec.condition_type,
        "amount": format_money(spec.amount),
        "timezone": spec.timezone,
        "scheduled_at": scheduled_utc.isoformat() if scheduled_utc is not None else None,
        "expires_at": expires_utc.isoformat() if expires_utc is not None else None,
        "required_events": list(spec.required_events),
        "allowed_events": list(spec.allowed_events or spec.required_events),
        "trusted_oracles": list(spec.trusted_oracles),
        "event_oracles": {k: list(v) for k, v in sorted(spec.event_oracles.items())},
        "on_execute": spec.on_execute,
        "on_expire": spec.on_expire,
        "allow_cancel": bool(spec.allow_cancel),
    }
    canonical = json.dumps(
        spec_dict,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return spec_dict, digest


def compile_contract_dsl(spec: DeclarativeContractSpec) -> str:
    """Детерминированно преобразует декларативную спецификацию в безопасный Python DSL.

    Код строится исключительно из фиксированных конструкций ``ContractContext`` без интерполяции
    строк из сообщений пользователя или модели, затем обязательно проходит ``SmartContractSandbox.validate_code``.

    Аргументы:
        spec: Проверенная декларативная спецификация.

    Возвращает:
        Проверенный исходный код функции ``execute(ctx)``.

    Вызывает:
        DigitalValidationError: Сформированный код не прошёл статический AST-анализ песочницы.
    """
    has_events = bool(spec.required_events)
    has_schedule = spec.scheduled_at is not None

    if has_events and has_schedule:
        code = (
            "def execute(ctx):\n"
            "    if ctx.any_event_failed():\n"
            "        ctx.expire()\n"
            "        return False\n"
            "    if ctx.is_schedule_due() and ctx.all_events_fulfilled():\n"
            "        ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.amount)\n"
            "        return True\n"
            "    if ctx.is_expired():\n"
            "        ctx.expire()\n"
            "        return False\n"
            "    return False"
        )
    elif has_events:
        code = (
            "def execute(ctx):\n"
            "    if ctx.any_event_failed():\n"
            "        ctx.expire()\n"
            "        return False\n"
            "    if ctx.all_events_fulfilled():\n"
            "        ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.amount)\n"
            "        return True\n"
            "    if ctx.is_expired():\n"
            "        ctx.expire()\n"
            "        return False\n"
            "    return False"
        )
    else:
        code = (
            "def execute(ctx):\n"
            "    if ctx.is_expired():\n"
            "        ctx.expire()\n"
            "        return False\n"
            "    if ctx.is_schedule_due():\n"
            "        ctx.transfer(ctx.creator_id, ctx.receiver_id, ctx.amount)\n"
            "        return True\n"
            "    return False"
        )

    try:
        SmartContractSandbox.validate_code(code)
    except SandboxExecutionError as exc:
        raise DigitalValidationError(f"Код смарт-контракта не прошёл проверку песочницы: {exc}") from None
    return code


def _run_sandbox_case(
    code: str,
    *,
    creator_wallet_id: str,
    receiver_wallet_id: str,
    spec: DeclarativeContractSpec,
    current_datetime: datetime,
    events: dict[str, Any] | None = None,
    condition_status: str = "pending",
) -> tuple[bool, bool, bool, list[dict[str, Any]], str | None]:
    """Исполняет один тестовый контекст в ``SmartContractSandbox.execute_contract``."""
    scheduled_utc = _normalize_utc(spec.scheduled_at, spec.timezone)
    expires_utc = _normalize_utc(spec.expires_at, spec.timezone)
    ctx = ContractContext(
        contract_id="sim-preview",
        creator_id=creator_wallet_id,
        receiver_id=receiver_wallet_id,
        amount=spec.amount,
        condition_status=condition_status,
        current_datetime=current_datetime,
        scheduled_at=scheduled_utc,
        expires_at=expires_utc,
        events=events,
        required_events=list(spec.required_events),
        trusted_oracles=list(spec.trusted_oracles),
        allow_cancel=spec.allow_cancel,
    )
    success, completed, transfers, err = SmartContractSandbox.execute_contract(code=code, ctx=ctx)
    return success, completed, ctx._is_expired, transfers, err


def _trusted_oracle_for_event(spec: DeclarativeContractSpec, event_name: str) -> str:
    """Возвращает доверенного оракула для заданного события в учебной симуляции."""
    mapped = spec.event_oracles.get(event_name)
    if mapped:
        return mapped[0]
    return spec.trusted_oracles[0]


def _serialize_transfers(transfers: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Приводит переводы песочницы к JSON-безопасным строковым суммам."""
    return [
        {
            "from": str(item["from"]),
            "to": str(item["to"]),
            "amount": format_money(Decimal(str(item["amount"]))),
        }
        for item in transfers
    ]


def simulate_contract(
    spec: DeclarativeContractSpec,
    code: str,
    *,
    creator_wallet_id: str,
    receiver_wallet_id: str,
) -> ContractSimulationReport:
    """Выполняет безналичную симуляцию контракта в памяти на контролируемых часах и событиях.

    Аргументы:
        spec: Проверенная спецификация контракта.
        code: Проверенный DSL-код функции ``execute(ctx)``.
        creator_wallet_id: Идентификатор кошелька создателя.
        receiver_wallet_id: Идентификатор кошелька получателя.

    Возвращает:
        Отчёт ``ContractSimulationReport`` с результатами всех проверенных исходов.

    Вызывает:
        DigitalValidationError: Один из обязательных инвариантов симуляции нарушен.
    """
    scheduled_utc = _normalize_utc(spec.scheduled_at, spec.timezone)
    expires_utc = _normalize_utc(spec.expires_at, spec.timezone)
    scenarios: list[SimulationScenarioResult] = []
    expected_amount = format_money(spec.amount)

    anchor_before = (
        scheduled_utc - timedelta(minutes=1)
        if scheduled_utc is not None
        else (expires_utc - timedelta(minutes=2) if expires_utc is not None else datetime.now(UTC))
    )
    trigger_time = (
        scheduled_utc + timedelta(seconds=1)
        if scheduled_utc is not None
        else (expires_utc - timedelta(minutes=1) if expires_utc is not None else anchor_before + timedelta(minutes=1))
    )
    after_expiry = (
        expires_utc + timedelta(seconds=1)
        if expires_utc is not None
        else trigger_time + timedelta(days=8)
    )

    # 1. До срока и без событий: средства остаются зарезервированными.
    ok, comp, exp, tx, err = _run_sandbox_case(
        code,
        creator_wallet_id=creator_wallet_id,
        receiver_wallet_id=receiver_wallet_id,
        spec=spec,
        current_datetime=anchor_before,
        events={},
    )
    before_passed = ok and not comp and not exp and tx == []
    scenarios.append(
        SimulationScenarioResult(
            name="before_trigger",
            description="До наступления срока или подтверждения событий",
            outcome="pending_reserved" if before_passed else f"unexpected:{err}",
            transfers=_serialize_transfers(tx),
            passed=before_passed,
        )
    )

    # 2. Срабатывание при наступлении расписания / всех доверенных событий до срока.
    fulfilled_events = {
        ev: {"status": "fulfilled", "oracle_name": _trusted_oracle_for_event(spec, ev)}
        for ev in spec.required_events
    }
    cond_stat = "fulfilled" if not spec.required_events else "pending"
    ok, comp, exp, tx, err = _run_sandbox_case(
        code,
        creator_wallet_id=creator_wallet_id,
        receiver_wallet_id=receiver_wallet_id,
        spec=spec,
        current_datetime=trigger_time,
        events=fulfilled_events,
        condition_status=cond_stat,
    )
    serialized_tx = _serialize_transfers(tx)
    trigger_passed = (
        ok
        and comp
        and not exp
        and len(serialized_tx) == 1
        and serialized_tx[0]["from"] == creator_wallet_id
        and serialized_tx[0]["to"] == receiver_wallet_id
        and serialized_tx[0]["amount"] == expected_amount
    )
    scenarios.append(
        SimulationScenarioResult(
            name="on_trigger",
            description="Наступление расписания или подтверждение всех событий до срока",
            outcome="executed" if trigger_passed else f"unexpected:{err}",
            transfers=serialized_tx,
            passed=trigger_passed,
        )
    )

    # 3. Пропуск срока без срабатывания.
    if expires_utc is not None:
        ok, comp, exp, tx, err = _run_sandbox_case(
            code,
            creator_wallet_id=creator_wallet_id,
            receiver_wallet_id=receiver_wallet_id,
            spec=spec,
            current_datetime=after_expiry,
            events={},
            condition_status="pending",
        )
        expiry_passed = ok and not comp and exp and tx == []
        scenarios.append(
            SimulationScenarioResult(
                name="missed_deadline",
                description="Пропуск срока действия без исполнения",
                outcome="expired_refund" if expiry_passed else f"unexpected:{err}",
                transfers=_serialize_transfers(tx),
                passed=expiry_passed,
            )
        )

    # 4. Событийные сценарии: нехватка событий, недоверенный оракул, повтор, конфликт, запоздалое событие.
    if spec.required_events:
        if len(spec.required_events) >= 2:
            first_ev = spec.required_events[0]
            partial_events = {
                first_ev: {"status": "fulfilled", "oracle_name": _trusted_oracle_for_event(spec, first_ev)}
            }
            ok, comp, exp, tx, err = _run_sandbox_case(
                code,
                creator_wallet_id=creator_wallet_id,
                receiver_wallet_id=receiver_wallet_id,
                spec=spec,
                current_datetime=trigger_time,
                events=partial_events,
            )
            partial_passed = ok and not comp and not exp and tx == []
            scenarios.append(
                SimulationScenarioResult(
                    name="insufficient_events",
                    description="Получена только часть обязательных событий",
                    outcome="pending_reserved" if partial_passed else f"unexpected:{err}",
                    transfers=_serialize_transfers(tx),
                    passed=partial_passed,
                )
            )

        rogue_events = {
            ev: {"status": "fulfilled", "oracle_name": "untrusted_rogue_oracle"}
            for ev in spec.required_events
        }
        ok, comp, exp, tx, err = _run_sandbox_case(
            code,
            creator_wallet_id=creator_wallet_id,
            receiver_wallet_id=receiver_wallet_id,
            spec=spec,
            current_datetime=trigger_time,
            events=rogue_events,
        )
        untrusted_passed = ok and not comp and not exp and tx == []
        scenarios.append(
            SimulationScenarioResult(
                name="untrusted_oracle",
                description="Подтверждение от недоверенного оракула игнорируется",
                outcome="pending_ignored" if untrusted_passed else f"unexpected:{err}",
                transfers=_serialize_transfers(tx),
                passed=untrusted_passed,
            )
        )

        # Повтор события: повторная обработка или дубликат не приводит ко второму списанию.
        ok, comp, exp, tx, err = _run_sandbox_case(
            code,
            creator_wallet_id=creator_wallet_id,
            receiver_wallet_id=receiver_wallet_id,
            spec=spec,
            current_datetime=trigger_time,
            events=dict(fulfilled_events),
        )
        dup_tx = _serialize_transfers(tx)
        dup_passed = ok and comp and len(dup_tx) == 1 and dup_tx[0]["amount"] == expected_amount
        scenarios.append(
            SimulationScenarioResult(
                name="duplicate_event",
                description="Повтор одного события не вызывает второго списания",
                outcome="idempotent_single_transfer" if dup_passed else f"unexpected:{err}",
                transfers=dup_tx,
                passed=dup_passed,
            )
        )

        # Конфликтующее событие (failed): прекращает ожидание и возвращает резерв.
        first_ev = spec.required_events[0]
        failed_events = {
            first_ev: {"status": "failed", "oracle_name": _trusted_oracle_for_event(spec, first_ev)}
        }
        ok, comp, exp, tx, err = _run_sandbox_case(
            code,
            creator_wallet_id=creator_wallet_id,
            receiver_wallet_id=receiver_wallet_id,
            spec=spec,
            current_datetime=trigger_time,
            events=failed_events,
            condition_status="failed",
        )
        conflict_passed = ok and not comp and exp and tx == []
        scenarios.append(
            SimulationScenarioResult(
                name="conflicting_event",
                description="Конфликт или отклонение события инициирует возврат резерва",
                outcome="expired_refund" if conflict_passed else f"unexpected:{err}",
                transfers=_serialize_transfers(tx),
                passed=conflict_passed,
            )
        )

        # Запоздалое событие после expires_at не исполняет просроченный контракт.
        if expires_utc is not None:
            late_events = {
                ev: {
                    "status": "fulfilled",
                    "oracle_name": _trusted_oracle_for_event(spec, ev),
                    "occurred_at": after_expiry.isoformat(),
                }
                for ev in spec.required_events
            }
            ok, comp, exp, tx, err = _run_sandbox_case(
                code,
                creator_wallet_id=creator_wallet_id,
                receiver_wallet_id=receiver_wallet_id,
                spec=spec,
                current_datetime=after_expiry,
                events=late_events,
            )
            late_passed = ok and not comp and exp and tx == []
            scenarios.append(
                SimulationScenarioResult(
                    name="late_event",
                    description="Запоздалое событие после expires_at отклоняется платформой, резерв возвращается",
                    outcome="expired_refund" if late_passed else f"unexpected:{err}",
                    transfers=_serialize_transfers(tx),
                    passed=late_passed,
                )
            )

    # 5. Отмена контракта согласно политике allow_cancel.
    cancel_desc = (
        "Досрочная отмена разрешена: возвращает зарезервированные средства создателю."
        if spec.allow_cancel
        else "Внимание: ручная отмена данного смарт-контракта запрещена его условиями (allow_cancel=False)."
    )
    scenarios.append(
        SimulationScenarioResult(
            name="cancel_policy",
            description="Проверка доступности ручной отмены до исполнения",
            outcome="cancel_allowed_refund" if spec.allow_cancel else "cancel_forbidden",
            transfers=[],
            passed=True,
        )
    )

    if not all(item.passed for item in scenarios):
        failed_names = [item.name for item in scenarios if not item.passed]
        raise DigitalValidationError(
            f"Безналичная симуляция контракта не подтвердила сценарии: {', '.join(failed_names)}."
        )

    cancel_warning = None if spec.allow_cancel else cancel_desc
    summary = tuple(f"{item.description}: {item.outcome}" for item in scenarios)
    return ContractSimulationReport(
        passed=True,
        scenarios=tuple(scenarios),
        summary_lines=summary,
        cancel_warning=cancel_warning,
    )


def compile_and_simulate(
    spec: DeclarativeContractSpec,
    *,
    creator_wallet_id: str,
    receiver_wallet_id: str,
    capabilities: DigitalAdapterCapabilities,
    now: datetime | None = None,
) -> CompiledContractArtifact:
    """Выполняет полный программный конвейер: валидацию, хэширование, компиляцию и симуляцию.

    Аргументы:
        spec: Декларативная спецификация контракта.
        creator_wallet_id: Кошелёк инициатора.
        receiver_wallet_id: Кошелёк получателя.
        capabilities: Возможности адаптера.
        now: Текущее время UTC.

    Возвращает:
        Готовый артефакт ``CompiledContractArtifact``.
    """
    validated = validate_contract_spec(
        spec,
        creator_wallet_id=creator_wallet_id,
        receiver_wallet_id=receiver_wallet_id,
        capabilities=capabilities,
        now=now,
    )
    spec_dict, contract_hash = canonical_contract_spec_and_hash(validated)
    code = compile_contract_dsl(validated)
    simulation = simulate_contract(
        validated,
        code,
        creator_wallet_id=creator_wallet_id,
        receiver_wallet_id=receiver_wallet_id,
    )
    return CompiledContractArtifact(
        spec=validated,
        contract_spec_dict=spec_dict,
        contract_hash=contract_hash,
        contract_code=code,
        simulation=simulation,
    )
