"""Реализует детерминированный расчёт сводок, отчётов за период, межкнижных связок и переоценки."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, time, timedelta
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from ..bank.models import BankAccount, BankTransaction
from ..shared.models import format_money, mask_account_number
from .models import (
    ALL_ANALYTICS_DOMAINS,
    AnalyticsDomain,
    AnalyticsIntent,
    CoverageStatus,
    sanitize_analytics_text,
)

DEFAULT_TIMEZONE = "Europe/Moscow"
MOSCOW_TZ = ZoneInfo(DEFAULT_TIMEZONE)
_ZERO = Decimal("0.00")
_QUANT = Decimal("0.01")

_INVEST_OUT_TYPES = frozenset({"transfer_out_invest", "transfer_out_savings", "transfer_out_broker"})
_INVEST_IN_TYPES = frozenset({"transfer_in_invest", "transfer_in_savings", "transfer_in_broker", "eod_deposit_return"})
_RUBLE_BANK_TYPES = frozenset({"transfer_out_ruble", "transfer_in_ruble"})
_LEGACY_BANK_TRANSFER_TYPES = frozenset({"bank_transfer", "transfer_sbp", "transfer_non_sbp"})
_INVEST_KIND_BY_SUFFIX = {"invest": "deposit", "savings": "savings", "broker": "broker"}
_PARTIAL_COVERAGE = frozenset({"unavailable", "stale_snapshot", "partial", "insufficient_history"})


class PeriodClarificationError(ValueError):
    """Обозначает необходимость уточнить период или часовой пояс у пользователя."""


@dataclass(frozen=True, slots=True)
class ResolvedPeriod:
    """Хранит нормализованные закрытые границы отчётного периода в целевом поясе."""

    preset: str
    start_at: datetime
    end_at: datetime
    timezone: str


@dataclass(frozen=True, slots=True)
class DomainDataset:
    """Хранит загруженный срез одного домена со статусом охвата и метаданными снимка."""

    source: AnalyticsDomain
    status: CoverageStatus
    snapshot_at: str | None
    history_from: str | None = None
    history_to: str | None = None
    connection_id: str | None = None
    payload: dict[str, Any] | None = None
    error: str | None = None
    gap_ranges: list[dict[str, str]] = field(default_factory=list)
    from_snapshot: bool = False
    provider_id: str | None = None
    environment: str | None = None
    source_connections: list[dict[str, Any]] = field(default_factory=list)


def _d(value: object) -> Decimal:
    """Преобразует число или строку в конечный ``Decimal`` с точностью до копейки."""
    if isinstance(value, bool) or value is None:
        raise ValueError("Денежное значение отсутствует.")
    if isinstance(value, Decimal):
        dec = value
    elif isinstance(value, int):
        dec = Decimal(value)
    elif isinstance(value, str):
        dec = Decimal(value.strip())
    else:
        raise ValueError("Неподдерживаемый тип денежной суммы.")
    if not dec.is_finite():
        raise ValueError("Денежная сумма должна быть конечной.")
    return dec.quantize(_QUANT, rounding=ROUND_HALF_UP)


def _fmt(amount: Decimal) -> str:
    """Форматирует ``Decimal`` в строку с двумя знаками по правилу ROUND_HALF_UP."""
    return format_money(amount.quantize(_QUANT, rounding=ROUND_HALF_UP))


def _parse_iso_dt(raw: object, *, default_tz: ZoneInfo = MOSCOW_TZ) -> datetime | None:
    """Разбирает ISO-дату или отметку времени; наивные значения трактует в ``default_tz``."""
    if isinstance(raw, datetime):
        dt_val = raw
    elif isinstance(raw, str) and raw.strip():
        text = raw.strip()
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        try:
            dt_val = datetime.fromisoformat(text)
        except ValueError:
            return None
    else:
        return None
    if dt_val.tzinfo is None:
        return dt_val.replace(tzinfo=default_tz)
    return dt_val


def _parse_utc(raw: object) -> datetime | None:
    """Разбирает отметку времени и переводит её в UTC."""
    parsed = _parse_iso_dt(raw, default_tz=UTC)
    if parsed is None:
        return None
    return parsed.astimezone(UTC)


def _parse_boundary(raw: str, *, tz: ZoneInfo, is_end: bool) -> datetime:
    """Разбирает границу периода (дату или ISO-отметку времени) в целевом часовом поясе."""
    text = raw.strip()
    if len(text) == 10:
        try:
            parsed_date = date.fromisoformat(text)
        except ValueError:
            raise PeriodClarificationError(
                "Не удалось распознать дату периода. Укажи даты в формате ГГГГ-ММ-ДД."
            ) from None
        boundary_time = time.max if is_end else time.min
        return datetime.combine(parsed_date, boundary_time, tzinfo=tz)

    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        parsed_dt = datetime.fromisoformat(text)
    except ValueError:
        raise PeriodClarificationError(
            "Не удалось распознать дату и время периода. Укажи даты в формате ГГГГ-ММ-ДД."
        ) from None
    if parsed_dt.tzinfo is None:
        return parsed_dt.replace(tzinfo=tz)
    return parsed_dt.astimezone(tz)


def resolve_period_bounds(intent: AnalyticsIntent, *, now_utc: datetime) -> ResolvedPeriod | None:
    """Определяет закрытые границы периода и часовой пояс либо требует уточнения."""
    tz_name = (intent.timezone or DEFAULT_TIMEZONE).strip() or DEFAULT_TIMEZONE
    try:
        tz = ZoneInfo(tz_name)
    except (ZoneInfoNotFoundError, ValueError):
        raise PeriodClarificationError(
            "Указан неизвестный часовой пояс. Укажи пояс в формате IANA, например Europe/Moscow."
        ) from None

    if intent.scenario == "summary":
        return None
    if intent.scenario == "clarify":
        question = sanitize_analytics_text(intent.clarification_question) or (
            "Уточни, за какой период составить аналитический отчёт."
        )
        raise PeriodClarificationError(question)

    preset = intent.period_preset
    if intent.start_date is not None or intent.end_date is not None:
        if intent.start_date is None or intent.end_date is None:
            raise PeriodClarificationError("Укажи как начальную, так и конечную дату периода в формате ГГГГ-ММ-ДД.")
        start_at = _parse_boundary(intent.start_date, tz=tz, is_end=False)
        end_at = _parse_boundary(intent.end_date, tz=tz, is_end=True)
        resolved_preset = preset or "custom"
    elif preset is not None and preset != "custom":
        local_today = now_utc.astimezone(tz).date()
        if preset == "today":
            d_start, d_end = local_today, local_today
        elif preset == "yesterday":
            d_start = local_today - timedelta(days=1)
            d_end = d_start
        elif preset == "last_7_days":
            d_start, d_end = local_today - timedelta(days=6), local_today
        elif preset == "last_30_days":
            d_start, d_end = local_today - timedelta(days=29), local_today
        elif preset == "current_month":
            d_start, d_end = local_today.replace(day=1), local_today
        elif preset == "previous_month":
            first_curr = local_today.replace(day=1)
            d_end = first_curr - timedelta(days=1)
            d_start = d_end.replace(day=1)
        elif preset == "current_quarter":
            q_month = ((local_today.month - 1) // 3) * 3 + 1
            d_start, d_end = date(local_today.year, q_month, 1), local_today
        elif preset == "current_year":
            d_start, d_end = date(local_today.year, 1, 1), local_today
        else:
            raise PeriodClarificationError("Уточни границы периода отчёта.")
        start_at = datetime.combine(d_start, time.min, tzinfo=tz)
        end_at = datetime.combine(d_end, time.max, tzinfo=tz)
        resolved_preset = preset
    else:
        question = sanitize_analytics_text(intent.clarification_question) or (
            "Уточни, за какой период составить аналитический отчёт."
        )
        raise PeriodClarificationError(question)

    if start_at.astimezone(UTC) > end_at.astimezone(UTC):
        raise PeriodClarificationError(
            "Дата начала периода не может быть позже даты окончания. Уточни границы периода."
        )
    return ResolvedPeriod(preset=resolved_preset, start_at=start_at, end_at=end_at, timezone=tz_name)


def _ordered_domains(domains: list[AnalyticsDomain] | None) -> tuple[AnalyticsDomain, ...]:
    """Возвращает запрошенные домены без дублей в каноническом порядке."""
    if not domains:
        return ALL_ANALYTICS_DOMAINS
    selected = set(domains)
    ordered = tuple(dom for dom in ALL_ANALYTICS_DOMAINS if dom in selected)
    return ordered or ALL_ANALYTICS_DOMAINS


def _serialize_source_meta(dataset: DomainDataset) -> dict[str, Any]:
    """Формирует публичную сводку охвата, свежести и происхождения доменного источника."""
    meta: dict[str, Any] = {
        "status": dataset.status,
        "snapshot_at": dataset.snapshot_at,
        "from_snapshot": dataset.from_snapshot,
    }
    if dataset.connection_id is not None:
        meta["source_connection_id"] = dataset.connection_id
    if dataset.provider_id is not None:
        meta["provider_id"] = dataset.provider_id
    if dataset.environment is not None:
        meta["environment"] = dataset.environment
    if dataset.source_connections:
        meta["connections"] = list(dataset.source_connections)
    if dataset.history_from is not None:
        meta["history_from"] = dataset.history_from
    if dataset.history_to is not None:
        meta["history_to"] = dataset.history_to
    if dataset.error:
        meta["reason"] = dataset.error
    if dataset.gap_ranges:
        meta["gap_ranges"] = list(dataset.gap_ranges)
    return meta


def compute_summary(
    *,
    datasets: dict[AnalyticsDomain, DomainDataset],
    requested_domains: list[AnalyticsDomain] | None = None,
    data_mode: str = "auto",
) -> dict[str, Any]:
    """Вычисляет текущую сводку остатков и резервов по валютам без двойного учёта."""
    domains_order = _ordered_domains(requested_domains)
    totals: dict[str, dict[str, Decimal]] = {}
    sources_out: dict[str, Any] = {}
    domains_out: dict[str, Any] = {}
    warnings: list[str] = []

    def _bucket(currency: str) -> dict[str, Decimal]:
        """Создаёт отдельный накопитель для валюты при первом остатке."""
        cur = currency.strip().upper() or "RUB"
        return totals.setdefault(cur, {"available": _ZERO, "reserved": _ZERO, "restricted": _ZERO, "investment": _ZERO})

    for dom in domains_order:
        ds = datasets.get(dom)
        if ds is None:
            ds = DomainDataset(source=dom, status="unavailable", snapshot_at=None, error="Источник не настроен.")

        if ds.status == "unavailable" or ds.payload is None:
            sources_out[dom] = _serialize_source_meta(ds)
            domains_out[dom] = None
            continue

        if dom == "bank":
            accounts = list(ds.payload.get("accounts") or [])
            bank_by_currency: dict[str, dict[str, Decimal]] = {}
            safe_accounts: list[dict[str, Any]] = []
            for acc in accounts:
                cur = str(acc.get("currency") or "RUB").strip().upper() or "RUB"
                bal = _d(acc.get("balance", "0.00"))
                status = str(acc.get("status") or "unknown")
                bucket = "available" if status == "active" else "restricted"
                bank_by_currency.setdefault(cur, {"available": _ZERO, "restricted": _ZERO})[bucket] += bal
                _bucket(cur)[bucket] += bal
                safe_accounts.append(
                    {
                        "account_number": mask_account_number(acc.get("account_number")),
                        "currency": cur,
                        "balance": _fmt(bal),
                        "status": status,
                    }
                )
            eff_status = ds.status
            if ds.status == "fresh":
                if not accounts:
                    eff_status = "empty"
                elif all(val == _ZERO for balances in bank_by_currency.values() for val in balances.values()):
                    eff_status = "confirmed_zero"
            resolved_ds = replace(ds, status=eff_status)
            sources_out[dom] = _serialize_source_meta(resolved_ds)
            domains_out[dom] = {
                "accounts_count": len(safe_accounts),
                "accounts": safe_accounts,
                "by_currency": {
                    cur: {
                        "available": _fmt(balances["available"]), "restricted": _fmt(balances["restricted"]),
                        "reserved": "0.00", "investment": "0.00",
                        "total": _fmt(balances["available"] + balances["restricted"]),
                    }
                    for cur, balances in sorted(bank_by_currency.items())
                },
            }

        elif dom == "invest":
            deposits = list(ds.payload.get("deposits") or [])
            savings = list(ds.payload.get("savings_accounts") or [])
            brokers = list(ds.payload.get("broker_accounts") or [])
            local_state = ds.payload.get("local_state") if isinstance(ds.payload.get("local_state"), dict) else {}
            strategies = list(local_state.get("strategies") or [])
            orders = list(local_state.get("orders") or [])

            invest_by_currency: dict[str, Decimal] = {}
            safe_products: dict[str, list[dict[str, Any]]] = {
                "deposits": [],
                "savings_accounts": [],
                "broker_accounts": [],
            }
            for section, rows in (("deposits", deposits), ("savings_accounts", savings), ("broker_accounts", brokers)):
                for row in rows:
                    cur = str(row.get("currency") or "RUB").strip().upper() or "RUB"
                    status = str(row.get("status") or "active")
                    bal = _ZERO if status == "unfunded" else _d(row.get("balance", "0.00"))
                    invest_by_currency[cur] = invest_by_currency.get(cur, _ZERO) + bal
                    _bucket(cur)["investment"] += bal
                    safe_item: dict[str, Any] = {
                        "account_number": mask_account_number(row.get("account_number")),
                        "currency": cur,
                        "balance": _fmt(bal),
                        "status": status,
                    }
                    if row.get("interest_rate") is not None:
                        safe_item["interest_rate"] = _fmt(_d(row["interest_rate"]))
                    if row.get("term_months") is not None:
                        safe_item["term_months"] = int(row["term_months"])
                    if row.get("monthly_income") is not None:
                        safe_item["monthly_income"] = _fmt(_d(row["monthly_income"]))
                    safe_products[section].append(safe_item)

            total_products = len(deposits) + len(savings) + len(brokers)
            eff_status = ds.status
            if ds.status == "fresh":
                if total_products == 0 and not strategies and not orders:
                    eff_status = "empty"
                elif all(val == _ZERO for val in invest_by_currency.values()):
                    eff_status = "confirmed_zero"
            resolved_ds = replace(ds, status=eff_status)
            sources_out[dom] = _serialize_source_meta(resolved_ds)

            reserved = sum((_d(o.get("reserved_amount", "0.00")) for o in orders), _ZERO)
            executed = sum((_d(o.get("executed_amount", "0.00")) for o in orders), _ZERO)
            domains_out[dom] = {
                "products_count": total_products,
                "deposits": safe_products["deposits"],
                "savings_accounts": safe_products["savings_accounts"],
                "broker_accounts": safe_products["broker_accounts"],
                "by_currency": {
                    cur: {"available": "0.00", "reserved": "0.00", "investment": _fmt(val), "total": _fmt(val)}
                    for cur, val in sorted(invest_by_currency.items())
                },
                # Сохраняет ключ ранее опубликованного формата аналитической сводки.
                "paper_trading": None if "local_state" not in ds.payload else {
                    "note": "Заявки и стратегии показаны справочно, отдельно от баланса брокерских счетов.",
                    "strategies_count": len(strategies),
                    "orders_count": len(orders),
                    "reserved_amount": _fmt(reserved),
                    "executed_amount": _fmt(executed),
                },
            }

        elif dom == "digital":
            wallets_multi = ds.payload.get("wallets")
            if isinstance(wallets_multi, list) and len(wallets_multi) > 1:
                contracts = list(ds.payload.get("smart_contracts") or [])
                wallet_ids = {str(w.get("id") or "") for w in wallets_multi if isinstance(w, dict)}
                available = _ZERO
                restricted = _ZERO
                reserved = _ZERO
                for w in wallets_multi:
                    if not isinstance(w, dict):
                        continue
                    w_bal = _d(w.get("balance", "0.00"))
                    w_avail = w_bal if str(w.get("status") or "unknown") == "active" else _ZERO
                    available += w_avail
                    restricted += w_bal - w_avail
                    reserved += _d(w.get("frozen_balance", "0.00"))
                total_rub = available + restricted + reserved
                _bucket("RUB")["available"] += available
                _bucket("RUB")["restricted"] += restricted
                _bucket("RUB")["reserved"] += reserved
                outgoing_active = [
                    c
                    for c in contracts
                    if str(c.get("creator_wallet_id") or "") in wallet_ids and c.get("status") == "active"
                ]
                incoming_active = [
                    c
                    for c in contracts
                    if str(c.get("receiver_wallet_id") or "") in wallet_ids
                    and str(c.get("creator_wallet_id") or "") not in wallet_ids
                    and c.get("status") == "active"
                ]
                outgoing_sum = sum((_d(c.get("amount", "0.00")) for c in outgoing_active), _ZERO)
                incoming_sum = sum((_d(c.get("amount", "0.00")) for c in incoming_active), _ZERO)
                eff_status = ds.status
                if ds.status == "fresh" and total_rub == _ZERO:
                    eff_status = "confirmed_zero"
                resolved_ds = replace(ds, status=eff_status)
                sources_out[dom] = _serialize_source_meta(resolved_ds)
                first_w = wallets_multi[0] if isinstance(wallets_multi[0], dict) else {}
                domains_out[dom] = {
                    "has_wallet": True,
                    "wallets_count": len(wallets_multi),
                    "wallet": {
                        "wallet_number": str(first_w.get("wallet_number") or "****"),
                        "status": str(first_w.get("status") or "unknown"),
                        "currency": "RUB",
                        "available": _fmt(available),
                        "reserved": _fmt(reserved),
                        "restricted": _fmt(restricted),
                        "total": _fmt(total_rub),
                    },
                    "by_currency": {
                        "RUB": {
                            "available": _fmt(available),
                            "reserved": _fmt(reserved),
                            "restricted": _fmt(restricted),
                            "investment": "0.00",
                            "total": _fmt(total_rub),
                        }
                    },
                    "outgoing_active_contracts": None if "smart_contracts" not in ds.payload else {
                        "count": len(outgoing_active),
                        "amount": _fmt(outgoing_sum),
                        "already_included_in_reserved": True,
                    },
                    "incoming_pending_contracts": None if "smart_contracts" not in ds.payload else {
                        "count": len(incoming_active),
                        "amount": _fmt(incoming_sum),
                        "included_in_balance": False,
                    },
                }
                continue

            wallet = ds.payload.get("wallet")
            contracts = list(ds.payload.get("smart_contracts") or [])
            if wallet is None:
                eff_status = "empty" if ds.status == "fresh" else ds.status
                resolved_ds = replace(ds, status=eff_status)
                sources_out[dom] = _serialize_source_meta(resolved_ds)
                domains_out[dom] = {
                    "has_wallet": False,
                    "by_currency": {},
                }
                continue

            wallet_id = str(wallet.get("id") or "")
            status = str(wallet.get("status") or "unknown")
            balance = _d(wallet.get("balance", "0.00"))
            available = balance if status == "active" else _ZERO
            restricted = balance - available
            reserved = _d(wallet.get("frozen_balance", "0.00"))
            total_rub = balance + reserved
            _bucket("RUB")["available"] += available
            _bucket("RUB")["restricted"] += restricted
            _bucket("RUB")["reserved"] += reserved

            outgoing_active = [
                c
                for c in contracts
                if str(c.get("creator_wallet_id") or "") == wallet_id and c.get("status") == "active"
            ]
            incoming_active = [
                c
                for c in contracts
                if str(c.get("receiver_wallet_id") or "") == wallet_id
                and str(c.get("creator_wallet_id") or "") != wallet_id
                and c.get("status") == "active"
            ]
            outgoing_sum = sum((_d(c.get("amount", "0.00")) for c in outgoing_active), _ZERO)
            incoming_sum = sum((_d(c.get("amount", "0.00")) for c in incoming_active), _ZERO)
            if outgoing_sum > reserved:
                warnings.append(
                    "Сумма активных исходящих смарт-контрактов превышает зарезервированный остаток кошелька."
                )

            eff_status = ds.status
            if ds.status == "fresh" and total_rub == _ZERO:
                eff_status = "confirmed_zero"
            resolved_ds = replace(ds, status=eff_status)
            sources_out[dom] = _serialize_source_meta(resolved_ds)
            domains_out[dom] = {
                "has_wallet": True,
                "wallet": {
                    "wallet_number": str(wallet.get("wallet_number") or "****"),
                    "status": status,
                    "currency": "RUB",
                    "available": _fmt(available),
                    "reserved": _fmt(reserved),
                    "restricted": _fmt(restricted),
                    "total": _fmt(total_rub),
                },
                "by_currency": {
                    "RUB": {
                        "available": _fmt(available),
                        "reserved": _fmt(reserved),
                        "restricted": _fmt(restricted),
                        "investment": "0.00",
                        "total": _fmt(total_rub),
                    }
                },
                "outgoing_active_contracts": None if "smart_contracts" not in ds.payload else {
                    "count": len(outgoing_active),
                    "amount": _fmt(outgoing_sum),
                    "already_included_in_reserved": True,
                },
                "incoming_pending_contracts": None if "smart_contracts" not in ds.payload else {
                    "count": len(incoming_active),
                    "amount": _fmt(incoming_sum),
                    "included_in_balance": False,
                },
            }

    totals_out = {
        cur: {
            "available_total": _fmt(vals["available"]),
            "reserved_total": _fmt(vals["reserved"]),
            "restricted_total": _fmt(vals["restricted"]),
            "investment_total": _fmt(vals["investment"]),
            "total": _fmt(sum(vals.values(), _ZERO)),
        }
        for cur, vals in sorted(totals.items())
    }
    is_partial = any(src["status"] in _PARTIAL_COVERAGE for src in sources_out.values())
    coverage_note = (
        "Итог рассчитан по доступным источникам." if is_partial else "Все запрошенные источники актуальны."
    )
    return {
        "scenario": "summary",
        "data_mode": data_mode,
        "is_atomic": sum(payload is not None for payload in domains_out.values()) == 1,
        "is_partial": is_partial,
        "coverage_note": coverage_note,
        "sources": sources_out,
        "totals_by_currency": totals_out,
        "domains": domains_out,
        "warnings": warnings,
    }


def _evaluate_period_dataset(
    dataset: DomainDataset,
    *,
    period: ResolvedPeriod,
    now_utc: datetime,
) -> DomainDataset:
    """Проверяет установленные границы живой и сохранённой истории относительно отчёта."""
    start_utc = period.start_at.astimezone(UTC)
    end_utc = period.end_at.astimezone(UTC)
    if dataset.status == "unavailable" or dataset.payload is None:
        return replace(
            dataset,
            status="unavailable",
            payload=None,
            error=dataset.error or "Источник недоступен.",
            gap_ranges=[{"from": start_utc.isoformat(), "to": end_utc.isoformat(), "reason": "source_unavailable"}],
        )
    if start_utc > now_utc:
        return replace(
            dataset, status="insufficient_history", payload=None, error="Запрошенный период ещё не наступил.",
            gap_ranges=[{"from": start_utc.isoformat(), "to": end_utc.isoformat(), "reason": "future_period"}],
        )
    if dataset.payload.get("history_requested") is False:
        return replace(
            dataset, status="insufficient_history", payload=None,
            error="Сохранённый снимок содержит остатки без истории операций.",
            gap_ranges=[{"from": start_utc.isoformat(), "to": end_utc.isoformat(), "reason": "no_snapshot_history"}],
        )
    if dataset.status == "fresh" and dataset.source == "digital" and dataset.payload.get("wallet") is None:
        return replace(dataset, status="empty")
    history_from_utc = _parse_utc(dataset.history_from)
    history_to_utc = _parse_utc(dataset.history_to)
    captured_utc = _parse_utc(dataset.snapshot_at)
    last_known_at = history_to_utc or captured_utc
    if last_known_at is not None and last_known_at < start_utc:
        return replace(
            dataset,
            status="insufficient_history",
            payload=None,
            error="Снимок сделан до начала запрошенного периода.",
            gap_ranges=[{"from": start_utc.isoformat(), "to": end_utc.isoformat(), "reason": "snapshot_before_period"}],
        )
    gaps = list(dataset.gap_ranges)
    if history_from_utc is None or history_to_utc is None:
        gaps.append({"from": start_utc.isoformat(), "to": end_utc.isoformat(), "reason": "unknown_history_coverage"})
    if history_from_utc is not None and history_from_utc > start_utc:
        gaps.append(
            {
                "from": start_utc.isoformat(),
                "to": min(end_utc, history_from_utc).isoformat(),
                "reason": "history_starts_after_period_start",
            }
        )
    if history_to_utc is not None and history_to_utc < end_utc:
        gaps.append(
            {
                "from": max(start_utc, history_to_utc).isoformat(),
                "to": end_utc.isoformat(),
                "reason": "history_ends_before_period_end",
            }
        )

    if gaps:
        return replace(
            dataset,
            status="insufficient_history",
            error=dataset.error or "История не покрывает весь запрошенный период.",
            gap_ranges=gaps,
        )
    if dataset.status == "fresh" and dataset.source in ("bank", "digital"):
        period_rows = []
        for row in dataset.payload.get("transactions") or []:
            occurred_at = _bank_tx_datetime(row) if dataset.source == "bank" else _ruble_tx_datetime(row)
            if occurred_at is None or start_utc <= occurred_at <= end_utc:
                period_rows.append(row)
        if not period_rows:
            return replace(dataset, status="empty")
    return dataset


def _bank_tx_datetime(tx: dict[str, Any] | BankTransaction) -> datetime | None:
    """Преобразует дату и время банковской транзакции из Europe/Moscow в UTC."""
    raw_date = tx.date if isinstance(tx, BankTransaction) else tx.get("date")
    raw_time = tx.time if isinstance(tx, BankTransaction) else tx.get("time")
    if raw_date is None:
        return None
    if isinstance(raw_date, date) and not isinstance(raw_date, datetime):
        parsed_date = raw_date
    elif isinstance(raw_date, str) and raw_date.strip():
        try:
            parsed_date = date.fromisoformat(raw_date.strip())
        except ValueError:
            return None
    else:
        return None

    if not isinstance(raw_time, str) or not raw_time.strip():
        return None
    try:
        parsed_time = time.fromisoformat(raw_time.strip())
    except ValueError:
        return None
    moscow_dt = datetime.combine(parsed_date, parsed_time, tzinfo=MOSCOW_TZ)
    return moscow_dt.astimezone(UTC)


def _ruble_tx_datetime(tx: dict[str, Any]) -> datetime | None:
    """Преобразует отметку времени транзакции цифрового рубля в UTC."""
    parsed = _parse_iso_dt(tx.get("timestamp"), default_tz=MOSCOW_TZ)
    if parsed is None:
        return None
    return parsed.astimezone(UTC)


def _norm_bank_tx(tx: dict[str, Any] | BankTransaction) -> dict[str, Any]:
    """Приводит ``BankTransaction`` или словарь снимка к единому обезличенному представлению."""
    if isinstance(tx, BankTransaction):
        return {
            "id": tx.id,
            "account_id": tx.account_id,
            "category": tx.category,
            "operation_type": tx.operation_type,
            "amount": _d(tx.amount),
            "commission": _d(tx.commission),
            "status": tx.status,
            "date": tx.date.isoformat() if tx.date is not None else None,
            "time": tx.time,
            "client_id": tx.client_id,
            "idempotency_key": tx.idempotency_key,
            "counterparty_account_id": tx.counterparty_account_id,
            "counterparty_scope": tx.counterparty_scope,
        }
    return {
        "id": str(tx.get("id") or ""),
        "account_id": str(tx.get("account_id") or ""),
        "category": str(tx.get("category") or ""),
        "operation_type": str(tx.get("operation_type") or ""),
        "amount": _d(tx.get("amount", "0.00")),
        "commission": _d(tx.get("commission", "0.00")),
        "status": str(tx.get("status") or "unknown"),
        "date": tx.get("date"),
        "time": tx.get("time"),
        "client_id": tx.get("client_id"),
        "idempotency_key": tx.get("idempotency_key"),
        "counterparty_account_id": tx.get("counterparty_account_id"),
        "counterparty_scope": tx.get("counterparty_scope"),
    }


def _norm_bank_acc(acc: dict[str, Any] | BankAccount) -> dict[str, Any]:
    """Приводит ``BankAccount`` или словарь снимка к единому представлению."""
    if isinstance(acc, BankAccount):
        return {
            "id": acc.id,
            "client_id": acc.client_id,
            "account_number": mask_account_number(acc.account_number),
            "balance": _d(acc.balance),
            "currency": str(acc.currency or "RUB").strip().upper() or "RUB",
            "status": acc.status,
        }
    return {
        "id": str(acc.get("id") or ""),
        "client_id": str(acc.get("client_id") or ""),
        "account_number": mask_account_number(acc.get("account_number")),
        "balance": _d(acc.get("balance", "0.00")),
        "currency": str(acc.get("currency") or "RUB").strip().upper() or "RUB",
        "status": str(acc.get("status") or "active"),
    }


def _infer_ruble_op_type(tx: dict[str, Any], wallet_id: str) -> tuple[str, bool]:
    """Определяет тип операции цифрового рубля и проверяет согласованность с кошельками."""
    sender = tx.get("sender_wallet_id")
    receiver = tx.get("receiver_wallet_id")
    sc_id = tx.get("smart_contract_id")
    if sc_id is not None:
        inferred = "smart_contract"
    elif sender is None and receiver == wallet_id:
        inferred = "fund"
    elif sender == wallet_id and receiver == wallet_id:
        inferred = "withdraw"
    else:
        inferred = "transfer"

    explicit = tx.get("operation_type")
    if explicit is not None:
        clean_exp = str(explicit).strip()
        return clean_exp, clean_exp == inferred
    return inferred, True


def _deduplicate_records(rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    """Схлопывает точные копии и помечает идентификаторы с разными подтверждениями."""
    unique: dict[str, dict[str, Any]] = {}
    conflicting: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        row_id = str(row.get("id") or "")
        if row_id not in unique:
            unique[row_id] = row
        elif row != unique[row_id]:
            group = conflicting.setdefault(row_id, [unique[row_id]])
            if row not in group:
                group.append(row)
    return list(unique.values()), conflicting


def _conflicting_keys(conflicts: dict[str, list[dict[str, Any]]]) -> set[str]:
    """Выявляет ключи, для которых конфликт записей делает сопоставление невозможным."""
    return {
        row["idempotency_key"]
        for group in conflicts.values()
        for row in group
        if row.get("idempotency_key")
    }


def _is_bank_transfer_pair(first: dict[str, Any], second: dict[str, Any]) -> bool:
    """Требует одинаковый вид перевода на исходящей и входящей проводках."""
    debit, credit = (first, second) if first["category"] == "expense" else (second, first)
    outgoing_type = debit["operation_type"]
    return outgoing_type.startswith("transfer_out_") and (
        credit["operation_type"] == f"transfer_in_{outgoing_type.removeprefix('transfer_out_')}"
    )


def _positions_map(raw_positions: Any) -> tuple[dict[tuple[str, str], dict[str, Any]], bool]:
    """Индексирует позиции по (instrument, currency) и отслеживает дубликаты."""
    result: dict[tuple[str, str], dict[str, Any]] = {}
    if not isinstance(raw_positions, list):
        return result, False
    for item in raw_positions:
        if not isinstance(item, dict):
            return {}, True
        instrument = str(item.get("instrument") or item.get("symbol") or item.get("id") or "").strip()
        currency = str(item.get("currency") or "RUB").strip().upper() or "RUB"
        raw_val = item.get("valuation")
        if raw_val is None:
            raw_val = item.get("market_value")
        if raw_val is None:
            raw_val = item.get("value")
        if not instrument or raw_val is None or item.get("quantity") is None:
            return {}, True
        try:
            valuation = _d(raw_val)
            qty = Decimal(str(item["quantity"]))
        except (InvalidOperation, ValueError):
            return {}, True
        if not qty.is_finite():
            return {}, True
        key = (instrument, currency)
        if key in result:
            return {}, True
        result[key] = {"instrument": instrument, "currency": currency, "valuation": valuation, "quantity": qty}
    return result, False


def _positions_at(
    observations: list[tuple[str | None, dict[str, Any]]], boundary: datetime
) -> list[dict[str, Any]] | None:
    """Берёт оценку с подтверждённой датой ровно на границе, без подстановки текущей цены."""
    for captured_at, payload in reversed(observations):
        positions = payload.get("positions")
        if not isinstance(positions, list) or not positions:
            continue
        if all(
            isinstance(item, dict) and _parse_utc(item.get("as_of") or captured_at) == boundary
            for item in positions
        ):
            return positions
    return None


def compute_market_revaluation(
    *,
    period: ResolvedPeriod,
    invest_dataset: DomainDataset | None,
    invest_snapshots: list[dict[str, Any]],
) -> dict[str, Any]:
    """Считает рыночную переоценку отдельно от потоков только при сопоставимых оценках на обе даты."""
    if invest_dataset is None or invest_dataset.status == "unavailable" or invest_dataset.payload is None:
        return {
            "status": "unavailable",
            "amount": None,
            "by_currency": {},
            "reason": "Данные инвестиций недоступны для оценки переоценки.",
        }

    start_utc = period.start_at.astimezone(UTC)
    end_utc = period.end_at.astimezone(UTC)

    observations = [
        (item.get("captured_at"), item["payload"])
        for item in invest_snapshots
        if isinstance(item.get("payload"), dict)
    ]
    observations.append((invest_dataset.snapshot_at, invest_dataset.payload))
    if not any(payload.get("positions") for _, payload in observations):
        return {
            "status": "unavailable",
            "amount": None,
            "by_currency": {},
            "reason": "Позиции с рыночными оценками отсутствуют.",
        }

    start_positions = _positions_at(observations, start_utc)
    end_positions = _positions_at(observations, end_utc)
    if start_positions is None or end_positions is None:
        return {
            "status": "insufficient_history",
            "amount": None,
            "by_currency": {},
            "reason": "Недостаточно оценок позиций на начальную и конечную даты периода.",
        }

    start_map, start_conflict = _positions_map(start_positions)
    end_map, end_conflict = _positions_map(end_positions)
    if start_conflict or end_conflict or not start_map or not end_map:
        return {
            "status": "insufficient_history",
            "amount": None,
            "by_currency": {},
            "reason": "Оценки позиций на границах периода некорректны или неоднозначны.",
        }

    if set(start_map.keys()) != set(end_map.keys()):
        return {
            "status": "insufficient_history",
            "amount": None,
            "by_currency": {},
            "reason": "Состав инструментов или валют позиций на границах периода не сопоставим.",
        }

    by_currency: dict[str, Decimal] = {}
    details: list[dict[str, Any]] = []
    for key, s_item in sorted(start_map.items()):
        e_item = end_map[key]
        if s_item["quantity"] != e_item["quantity"]:
            return {
                "status": "insufficient_history",
                "amount": None,
                "by_currency": {},
                "reason": "Количество бумаг изменилось внутри периода; переоценка требует одинаковых лотов.",
            }
        delta = e_item["valuation"] - s_item["valuation"]
        cur = s_item["currency"]
        by_currency[cur] = by_currency.get(cur, _ZERO) + delta
        details.append(
            {
                "instrument": s_item["instrument"],
                "currency": cur,
                "start_valuation": _fmt(s_item["valuation"]),
                "end_valuation": _fmt(e_item["valuation"]),
                "revaluation": _fmt(delta),
            }
        )

    formatted_by_currency = {cur: _fmt(val) for cur, val in sorted(by_currency.items())}
    single_amount = next(iter(formatted_by_currency.values())) if len(formatted_by_currency) == 1 else None
    return {
        "status": "stale_snapshot" if invest_dataset.from_snapshot else "fresh",
        "start_at": period.start_at.isoformat(),
        "end_at": period.end_at.isoformat(),
        "amount": single_amount,
        "by_currency": formatted_by_currency,
        "positions": details,
        "reason": None,
    }


def compute_period_report(
    *,
    client_id: str,
    period: ResolvedPeriod,
    datasets: dict[AnalyticsDomain, DomainDataset],
    invest_snapshots: list[dict[str, Any]] | None = None,
    requested_domains: list[AnalyticsDomain] | None = None,
    data_mode: str = "auto",
    now_utc: datetime | None = None,
) -> dict[str, Any]:
    """Вычисляет подтверждённые потоки, внутренние переводы, комиссии и переоценку за период."""
    ref_now = now_utc or datetime.now(UTC)
    period_start = period.start_at.astimezone(UTC)
    effective_end = min(period.end_at.astimezone(UTC), ref_now)
    domains_order = _ordered_domains(requested_domains)

    evaluated: dict[AnalyticsDomain, DomainDataset] = {
        dom: _evaluate_period_dataset(
            datasets.get(dom)
            or DomainDataset(source=dom, status="unavailable", snapshot_at=None, error="Источник не настроен."),
            period=period,
            now_utc=ref_now,
        )
        for dom in domains_order
    }

    income_by_cur: dict[str, Decimal] = {}
    expense_by_cur: dict[str, Decimal] = {}
    commissions_by_cur: dict[str, Decimal] = {}
    internal_by_cur: dict[str, Decimal] = {}
    internal_breakdown: dict[str, dict[str, Decimal]] = {}
    non_completed: dict[str, dict[str, dict[str, Any]]] = {}
    unclassified: list[dict[str, Any]] = []
    warnings: list[str] = []

    def _add_money(target: dict[str, Decimal], cur: str, val: Decimal) -> None:
        """Прибавляет подтверждённую сумму к соответствующей валюте."""
        target[cur] = target.get(cur, _ZERO) + val

    def _add_internal(cur: str, kind: str, val: Decimal) -> None:
        """Добавляет подтверждённое внутреннее движение и его вид."""
        _add_money(internal_by_cur, cur, val)
        kind_map = internal_breakdown.setdefault(cur, {})
        kind_map[kind] = kind_map.get(kind, _ZERO) + val

    def _add_non_completed(cur: str, status: str, amount: Decimal) -> None:
        """Учитывает незавершённое движение вне подтверждённых потоков."""
        cur_map = non_completed.setdefault(cur, {})
        entry = cur_map.setdefault(status, {"count": 0, "amount": _ZERO})
        entry["count"] += 1
        entry["amount"] += amount

    def _add_unclassified(
        *,
        source: str,
        reason: str,
        currency: str,
        amount: Decimal | None,
        operation_type: str,
        count_key: str | None = None,
    ) -> None:
        """Отмечает движение с неподтверждённой суммой или назначением."""
        item: dict[str, Any] = {
            "source": source,
            "reason": reason,
            "currency": currency,
            "amount": _fmt(amount) if amount is not None else None,
            "operation_type": operation_type,
        }
        if count_key:
            item["reference_kind"] = count_key
        unclassified.append(item)

    # 1. Подготовка банковских данных.
    bank_ds = evaluated.get("bank")
    bank_usable = bank_ds is not None and bank_ds.payload is not None and bank_ds.status != "unavailable"
    bank_accounts: dict[str, dict[str, Any]] = {}
    all_bank_completed_by_key: dict[str, list[dict[str, Any]]] = {}
    bank_period_completed: list[dict[str, Any]] = []
    conflicting_bank_keys: set[str] = set()

    if bank_usable and bank_ds is not None and bank_ds.payload is not None:
        for raw_acc in bank_ds.payload.get("accounts") or []:
            norm_acc = _norm_bank_acc(raw_acc)
            if norm_acc["client_id"] == client_id:
                bank_accounts[norm_acc["id"]] = norm_acc

        raw_txs = [_norm_bank_tx(tx) for tx in (bank_ds.payload.get("transactions") or [])]
        owner_txs = [
            tx for tx in raw_txs if tx["client_id"] in (None, client_id) and tx["account_id"] in bank_accounts
        ]
        bank_txs, conflicting_bank_ids = _deduplicate_records(owner_txs)
        conflicting_bank_keys = _conflicting_keys(conflicting_bank_ids)
        for tx in bank_txs:
            acc = bank_accounts.get(tx["account_id"])
            if acc is None:
                continue
            cur = acc["currency"]
            tx_dt = _bank_tx_datetime(tx)
            if tx["id"] in conflicting_bank_ids:
                dates = (_bank_tx_datetime(row) for row in conflicting_bank_ids[tx["id"]])
                if any(value is None or period_start <= value <= effective_end for value in dates):
                    _add_unclassified(
                        source="bank", reason="conflicting_transaction_id", currency=cur,
                        amount=None, operation_type=tx["operation_type"],
                    )
                continue

            if tx_dt is None:
                if tx["status"] == "completed":
                    _add_unclassified(
                        source="bank",
                        reason="missing_transaction_date",
                        currency=cur,
                        amount=tx["amount"],
                        operation_type=tx["operation_type"],
                    )
                continue

            in_period = period_start <= tx_dt <= effective_end
            tx_with_meta = dict(tx, currency=cur, dt=tx_dt, in_period=in_period)
            if tx["status"] == "completed":
                if tx["idempotency_key"]:
                    all_bank_completed_by_key.setdefault(tx["idempotency_key"], []).append(tx_with_meta)
                if in_period:
                    bank_period_completed.append(tx_with_meta)
            elif in_period:
                _add_non_completed(cur, tx["status"], tx["amount"])

    # 2. Подготовка данных цифрового рубля.
    digital_ds = evaluated.get("digital")
    digital_usable = (
        digital_ds is not None
        and digital_ds.payload is not None
        and digital_ds.status != "unavailable"
        and digital_ds.payload.get("wallet") is not None
    )
    digital_wallet_id = (
        str(digital_ds.payload["wallet"].get("id") or "")
        if digital_usable and digital_ds is not None and digital_ds.payload is not None
        else ""
    )
    digital_cross_by_key: dict[str, list[dict[str, Any]]] = {}
    digital_period_cross: list[dict[str, Any]] = []
    digital_period_external: list[dict[str, Any]] = []
    contract_movements: dict[str, list[dict[str, Any]]] = {}
    conflicting_digital_keys: set[str] = set()

    if digital_usable and digital_ds is not None and digital_ds.payload is not None:
        raw_dtxs = [
            row for row in digital_ds.payload.get("transactions") or []
            if digital_wallet_id in (row.get("sender_wallet_id"), row.get("receiver_wallet_id"))
        ]
        digital_txs, conflicting_digital_ids = _deduplicate_records(raw_dtxs)
        conflicting_digital_keys = _conflicting_keys(conflicting_digital_ids)

        for dtx in digital_txs:
            d_id = str(dtx.get("id") or "")
            amount = _d(dtx.get("amount", "0.00"))
            op_type, op_valid = _infer_ruble_op_type(dtx, digital_wallet_id)
            d_dt = _ruble_tx_datetime(dtx)
            if d_id in conflicting_digital_ids:
                dates = (_ruble_tx_datetime(row) for row in conflicting_digital_ids[d_id])
                if any(value is None or period_start <= value <= effective_end for value in dates):
                    _add_unclassified(
                        source="digital", reason="conflicting_ruble_transaction_id", currency="RUB",
                        amount=None, operation_type=op_type,
                    )
                continue

            if d_dt is None:
                if dtx.get("status") == "completed":
                    _add_unclassified(
                        source="digital",
                        reason="missing_timestamp",
                        currency="RUB",
                        amount=amount,
                        operation_type=op_type,
                    )
                continue

            in_period = period_start <= d_dt <= effective_end
            status = str(dtx.get("status") or "unknown")
            if status != "completed":
                if in_period:
                    _add_non_completed("RUB", status, amount)
                continue

            if not op_valid:
                if in_period:
                    _add_unclassified(
                        source="digital",
                        reason="inconsistent_ruble_operation_type",
                        currency="RUB",
                        amount=amount,
                        operation_type=op_type,
                    )
                continue

            sc_id = dtx.get("smart_contract_id")
            entry = dict(dtx, amount_dec=amount, op_type=op_type, dt=d_dt, in_period=in_period)
            if sc_id is not None:
                contract_movements.setdefault(str(sc_id), []).append(entry)

            if op_type in ("fund", "withdraw"):
                if dtx.get("idempotency_key"):
                    digital_cross_by_key.setdefault(str(dtx["idempotency_key"]), []).append(entry)
                if in_period:
                    digital_period_cross.append(entry)
            elif in_period:
                digital_period_external.append(entry)

    # Проверка согласованности исполненных смарт-контрактов.
    verified_contract_ids: set[str] = set()
    if digital_usable and digital_ds is not None and digital_ds.payload is not None:
        for sc in digital_ds.payload.get("smart_contracts") or []:
            if sc.get("status") != "executed":
                continue
            sc_id = str(sc.get("id") or "")
            verified = sc.get("verified_settlement")
            if not isinstance(verified, dict):
                continue
            paid = _d(verified["paid_amount"])
            refunded = _d(verified["refunded_amount"])
            creator, receiver = sc["creator_wallet_id"], sc["receiver_wallet_id"]
            movements = contract_movements.get(sc_id, [])
            same_parties = all(
                row.get("sender_wallet_id") == creator and row.get("receiver_wallet_id") in (creator, receiver)
                for row in movements
            )
            actual_paid = sum((row["amount_dec"] for row in movements if row["receiver_wallet_id"] == receiver), _ZERO)
            explicit_refunds = sum(
                (row["amount_dec"] for row in movements if row["receiver_wallet_id"] == creator), _ZERO
            )
            if same_parties and paid == actual_paid and explicit_refunds <= refunded:
                verified_contract_ids.add(sc_id)
                continue
            warnings.append("Обнаружено расхождение между расчётом смарт-контракта и историей транзакций.")
            settled_at = _parse_iso_dt(sc.get("executed_at"), default_tz=MOSCOW_TZ)
            if (
                settled_at is not None and period_start <= settled_at.astimezone(UTC) <= effective_end
                and not any(row["in_period"] for row in movements)
            ):
                _add_unclassified(
                    source="digital", reason="smart_contract_settlement_mismatch", currency="RUB",
                    amount=paid, operation_type="smart_contract",
                )

    # 3. Подготовка инвестиционных продуктов для сопоставления bank <-> invest.
    invest_ds = evaluated.get("invest")
    invest_usable = invest_ds is not None and invest_ds.payload is not None and invest_ds.status != "unavailable"
    invest_open_by_key: dict[str, list[dict[str, Any]]] = {}
    invest_close_by_key: dict[str, list[dict[str, Any]]] = {}
    if invest_usable and invest_ds is not None and invest_ds.payload is not None:
        for kind, section in (
            ("deposit", "deposits"),
            ("savings", "savings_accounts"),
            ("broker", "broker_accounts"),
        ):
            for row in invest_ds.payload.get(section) or []:
                if row.get("client_id") != client_id:
                    continue
                item = dict(row, product_kind=kind)
                open_key = item.get("idempotency_key")
                if isinstance(open_key, str) and open_key.strip():
                    invest_open_by_key.setdefault(open_key.strip(), []).append(item)
                seen_close_keys: set[str] = set()
                for ck_field in ("close_idempotency_key", "payout_key"):
                    ck = item.get(ck_field)
                    if isinstance(ck, str) and ck.strip() and ck.strip() not in seen_close_keys:
                        seen_close_keys.add(ck.strip())
                        invest_close_by_key.setdefault(ck.strip(), []).append(item)

    # 4. Строгая классификация банковских и межкнижных операций.
    matched_bank_ids: set[str] = set()
    matched_digital_ids: set[str] = set()
    cross_keys = {
        row["idempotency_key"] for row in bank_period_completed
        if row["operation_type"] in _RUBLE_BANK_TYPES and row["idempotency_key"]
    } | {row["idempotency_key"] for row in digital_period_cross if row.get("idempotency_key")}
    cross_conflicts = {
        key for key in cross_keys
        if len(all_bank_completed_by_key.get(key, ())) > 1 or len(digital_cross_by_key.get(key, ())) > 1
        or key in conflicting_bank_keys or key in conflicting_digital_keys
    }
    for key in sorted(cross_conflicts):
        _add_unclassified(
            source="bank" if key in all_bank_completed_by_key else "digital",
            reason="idempotency_key_conflict", currency="RUB", amount=None,
            operation_type="bank_digital_transfer", count_key="bank_digital",
        )

    for row in bank_period_completed:
        key = row["idempotency_key"]
        if key not in cross_conflicts and key not in conflicting_bank_keys and row["commission"] > _ZERO:
            _add_money(commissions_by_cur, row["currency"], row["commission"])

    for btx in bank_period_completed:
        if btx["id"] in matched_bank_ids or btx["idempotency_key"] in cross_conflicts:
            continue
        op_type = btx["operation_type"]
        cur = btx["currency"]
        amt = btx["amount"]
        key = btx["idempotency_key"]

        if key in conflicting_bank_keys:
            _add_unclassified(
                source="bank", reason="idempotency_key_conflict", currency=cur,
                amount=None, operation_type=op_type,
            )
            continue

        if op_type == "service_fee" and btx["category"] == "expense":
            _add_money(commissions_by_cur, cur, amt)
            continue

        if op_type.startswith("compensation_"):
            matched_bank_ids.add(btx["id"])
            _add_unclassified(
                source="bank",
                reason="compensation_operation",
                currency=cur,
                amount=amt,
                operation_type=op_type,
            )
            continue

        # Bank <-> Digital (fund / withdraw)
        if op_type in _RUBLE_BANK_TYPES:
            matched_bank_ids.add(btx["id"])
            expected_cat = "expense" if op_type == "transfer_out_ruble" else "income"
            expected_ruble_op = "fund" if op_type == "transfer_out_ruble" else "withdraw"
            internal_kind = "bank_to_digital" if op_type == "transfer_out_ruble" else "digital_to_bank"

            if not digital_usable:
                _add_unclassified(
                    source="bank",
                    reason="counterpart_source_unavailable",
                    currency=cur,
                    amount=amt,
                    operation_type=op_type,
                )
                continue
            if not key:
                _add_unclassified(
                    source="bank",
                    reason="missing_idempotency_key",
                    currency=cur,
                    amount=amt,
                    operation_type=op_type,
                )
                continue
            bank_group = all_bank_completed_by_key.get(key, [])
            digital_group = digital_cross_by_key.get(key, [])
            if len(bank_group) != 1 or len(digital_group) != 1:
                _add_unclassified(
                    source="bank",
                    reason="missing_counterpart",
                    currency=cur,
                    amount=amt,
                    operation_type=op_type,
                )
                continue
            dtx = digital_group[0]
            matched_digital_ids.add(str(dtx["id"]))
            if (
                cur == "RUB"
                and btx["category"] == expected_cat
                and dtx["op_type"] == expected_ruble_op
                and dtx.get("bank_account_id") == btx["account_id"]
                and dtx.get("client_id") == client_id
                and dtx["amount_dec"] == amt
            ):
                if dtx["in_period"]:
                    _add_internal("RUB", internal_kind, amt)
                else:
                    _add_unclassified(
                        source="bank", reason="counterpart_outside_period", currency=cur,
                        amount=amt, operation_type=op_type,
                    )
            else:
                _add_unclassified(
                    source="bank",
                    reason="counterpart_mismatch",
                    currency=cur,
                    amount=amt,
                    operation_type=op_type,
                )
            continue

        # Bank <-> Invest (open / close)
        if op_type in _INVEST_OUT_TYPES or op_type in _INVEST_IN_TYPES:
            matched_bank_ids.add(btx["id"])
            is_open = op_type in _INVEST_OUT_TYPES
            expected_cat = "expense" if is_open else "income"
            internal_kind = "bank_to_invest" if is_open else "invest_to_bank"

            if not invest_usable:
                _add_unclassified(
                    source="bank",
                    reason="counterpart_source_unavailable",
                    currency=cur,
                    amount=amt,
                    operation_type=op_type,
                )
                continue
            if not key:
                _add_unclassified(
                    source="bank",
                    reason="missing_idempotency_key",
                    currency=cur,
                    amount=amt,
                    operation_type=op_type,
                )
                continue
            bank_group = all_bank_completed_by_key.get(key, [])
            candidates = (invest_open_by_key if is_open else invest_close_by_key).get(key, [])
            if len(bank_group) != 1 or len(candidates) > 1:
                _add_unclassified(
                    source="bank",
                    reason="idempotency_key_conflict",
                    currency=cur,
                    amount=amt,
                    operation_type=op_type,
                )
                continue
            if not candidates:
                _add_unclassified(
                    source="bank",
                    reason="missing_counterpart",
                    currency=cur,
                    amount=amt,
                    operation_type=op_type,
                )
                continue
            prod = candidates[0]
            if is_open:
                link_acc = prod.get("source_bank_account_id")
                raw_prod_amt = prod.get("initial_amount")
                link_time = _parse_iso_dt(prod.get("opened_at"))
            else:
                link_acc = prod.get("payout_account_id")
                raw_prod_amt = prod.get("returned_amount")
                link_time = _parse_iso_dt(prod.get("closed_at"))
            if link_acc is None or raw_prod_amt is None or link_time is None:
                _add_unclassified(
                    source="bank",
                    reason="missing_link_metadata",
                    currency=cur,
                    amount=amt,
                    operation_type=op_type,
                )
                continue
            if (
                btx["category"] == expected_cat and link_acc == btx["account_id"] and _d(raw_prod_amt) == amt
                and prod["product_kind"] == _INVEST_KIND_BY_SUFFIX.get(op_type.rsplit("_", 1)[-1], "deposit")
                and prod.get("status") not in ("unfunded", "cancelled", "failed")
                and (is_open or prod.get("status") in ("closed", "matured"))
                and cur == prod.get("currency", "RUB")
                and period_start <= link_time.astimezone(UTC) <= effective_end
            ):
                _add_internal(cur, internal_kind, amt)
            else:
                _add_unclassified(
                    source="bank",
                    reason="counterpart_mismatch",
                    currency=cur,
                    amount=amt,
                    operation_type=op_type,
                )
            continue

        # Bank <-> Bank (внутрибанковский перевод между счетами одного клиента)
        if key:
            bank_group = all_bank_completed_by_key.get(key, [])
            if len(bank_group) > 2:
                matched_bank_ids.add(btx["id"])
                _add_unclassified(
                    source="bank",
                    reason="idempotency_key_conflict",
                    currency=cur,
                    amount=amt,
                    operation_type=op_type,
                )
                continue
            if len(bank_group) == 2:
                other = bank_group[1] if bank_group[0]["id"] == btx["id"] else bank_group[0]
                cats_ok = {btx["category"], other["category"]} == {"expense", "income"}
                diff_acc = btx["account_id"] != other["account_id"]
                same_cur = cur == other["currency"]
                same_amt = amt == other["amount"]
                cp_self = btx["counterparty_account_id"]
                cp_other = other["counterparty_account_id"]
                cp_ok = (cp_self is None or cp_self == other["account_id"]) and (
                    cp_other is None or cp_other == btx["account_id"]
                ) and "external" not in (btx["counterparty_scope"], other["counterparty_scope"])
                if diff_acc and cats_ok and same_cur and same_amt and cp_ok and _is_bank_transfer_pair(btx, other):
                    matched_bank_ids.add(btx["id"])
                    if other["in_period"]:
                        matched_bank_ids.add(other["id"])
                        _add_internal(cur, "bank_to_bank", amt)
                    else:
                        _add_unclassified(
                            source="bank",
                            reason="counterpart_outside_period",
                            currency=cur,
                            amount=amt,
                            operation_type=op_type,
                        )
                    continue
                matched_bank_ids.add(btx["id"])
                _add_unclassified(
                    source="bank",
                    reason="counterpart_mismatch",
                    currency=cur,
                    amount=amt,
                    operation_type=op_type,
                )
                continue

        # Если указан собственный counterparty_account_id, но пара не нашлась -> нельзя считать внешним потоком.
        if btx["counterparty_scope"] == "own" or btx["counterparty_account_id"] in bank_accounts:
            matched_bank_ids.add(btx["id"])
            _add_unclassified(
                source="bank",
                reason="missing_own_counterpart",
                currency=cur,
                amount=amt,
                operation_type=op_type,
            )
            continue

        if (
            op_type in _LEGACY_BANK_TRANSFER_TYPES or op_type.startswith(("transfer_out_", "transfer_in_"))
        ) and btx["counterparty_scope"] != "external":
            _add_unclassified(
                source="bank", reason="unconfirmed_counterparty", currency=cur,
                amount=amt, operation_type=op_type,
            )
            continue

        # Обычная подтверждённая внешняя банковская операция.
        matched_bank_ids.add(btx["id"])
        if op_type == "unknown" or not op_type:
            _add_unclassified(
                source="bank", reason="unknown_operation_type", currency=cur, amount=amt, operation_type=op_type,
            )
        elif btx["category"] == "income":
            _add_money(income_by_cur, cur, amt)
        elif btx["category"] == "expense":
            _add_money(expense_by_cur, cur, amt)
        else:
            _add_unclassified(
                source="bank",
                reason="unknown_category",
                currency=cur,
                amount=amt,
                operation_type=op_type,
            )

    # Не сопоставленные с банком межкнижные операции цифрового рубля в периоде.
    for dtx in digital_period_cross:
        d_id = str(dtx["id"])
        if d_id in matched_digital_ids or dtx.get("idempotency_key") in cross_conflicts:
            continue
        op_type = dtx["op_type"]
        amt = dtx["amount_dec"]
        if not bank_usable:
            reason = "counterpart_source_unavailable"
        elif not dtx.get("idempotency_key"):
            reason = "missing_idempotency_key"
        elif not dtx.get("bank_account_id"):
            reason = "missing_link_metadata"
        else:
            reason = "missing_counterpart"
        _add_unclassified(
            source="digital",
            reason=reason,
            currency="RUB",
            amount=amt,
            operation_type=op_type,
        )

    # Внешние операции цифрового рубля (P2P переводы и исполненные смарт-контракты).
    for dtx in digital_period_external:
        amt = dtx["amount_dec"]
        op_type = dtx["op_type"]
        sc_id = dtx.get("smart_contract_id")
        if sc_id is not None and str(sc_id) not in verified_contract_ids:
            _add_unclassified(
                source="digital",
                reason="smart_contract_settlement_unverified",
                currency="RUB",
                amount=amt,
                operation_type=op_type,
            )
            continue
        sender = dtx.get("sender_wallet_id")
        receiver = dtx.get("receiver_wallet_id")
        if sc_id is not None and sender == receiver:
            continue
        if sender == digital_wallet_id and receiver == digital_wallet_id:
            _add_unclassified(
                source="digital",
                reason="self_wallet_transfer",
                currency="RUB",
                amount=amt,
                operation_type=op_type,
            )
        elif sender == digital_wallet_id:
            _add_money(expense_by_cur, "RUB", amt)
        elif receiver == digital_wallet_id:
            _add_money(income_by_cur, "RUB", amt)
        else:
            _add_unclassified(
                source="digital",
                reason="foreign_wallet_transaction",
                currency="RUB",
                amount=amt,
                operation_type=op_type,
            )

    all_currencies = sorted(
        set(income_by_cur) | set(expense_by_cur) | set(commissions_by_cur) | set(internal_by_cur)
    )
    flows_by_currency: dict[str, dict[str, Any]] = {}
    for cur in all_currencies:
        inc = income_by_cur.get(cur, _ZERO)
        exp = expense_by_cur.get(cur, _ZERO)
        comm = commissions_by_cur.get(cur, _ZERO)
        internal = internal_by_cur.get(cur, _ZERO)
        net = inc - exp - comm
        flows_by_currency[cur] = {
            "income": _fmt(inc),
            "expense": _fmt(exp),
            "internal_transfers": _fmt(internal),
            "commissions": _fmt(comm),
            "net_cash_flow": _fmt(net),
            "internal_breakdown": {k: _fmt(v) for k, v in sorted(internal_breakdown.get(cur, {}).items())},
        }

    non_completed_out = {
        cur: {
            st: {"count": data["count"], "amount": _fmt(data["amount"])}
            for st, data in sorted(statuses.items())
        }
        for cur, statuses in sorted(non_completed.items())
    }

    market_revaluation = compute_market_revaluation(
        period=period,
        invest_dataset=evaluated.get("invest"),
        invest_snapshots=invest_snapshots or [],
    )

    sources_out = {dom: _serialize_source_meta(ds) for dom, ds in evaluated.items()}
    is_partial = bool(unclassified) or any(src["status"] in _PARTIAL_COVERAGE for src in sources_out.values())
    coverage_note = (
        "Итог рассчитан по доступным источникам." if is_partial else "Все запрошенные источники покрывают период."
    )

    return {
        "scenario": "period_report",
        "data_mode": data_mode,
        "period": {
            "preset": period.preset,
            "start_at": period.start_at.isoformat(),
            "end_at": period.end_at.isoformat(),
            "timezone": period.timezone,
        },
        "is_partial": is_partial,
        "coverage_note": coverage_note,
        "sources": sources_out,
        "flows_by_currency": flows_by_currency,
        "non_completed_operations": non_completed_out,
        "unclassified": unclassified,
        "market_revaluation": market_revaluation,
        "warnings": warnings,
    }
