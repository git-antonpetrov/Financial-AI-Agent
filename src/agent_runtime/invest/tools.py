"""Проверяет данные симуляции и строит снимки условий для инвестиционных черновиков."""

from __future__ import annotations

from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import re
from typing import Any
from uuid import uuid4

from ..shared.models import format_money, validate_identifier, validate_money
from .models import OPEN_ACTIONS, InvestClarification, InvestIntent, InvestRejectedError, InvestService, TradingAdapter
from .store import InvestStore
from .trading import _quote_is_acceptable


class InvestTools:
    """Обращается к адаптерам и проверяет предложения модели без изменения финансовых данных."""

    def __init__(self, service: InvestService, store: InvestStore, paper: TradingAdapter) -> None:
        """Связывает проверки с конкретной симуляцией и локальным журналом."""
        self.service = service
        self.store = store
        self.paper = paper

    def remote_details(self, intent: InvestIntent, client_id: str) -> dict[str, Any]:
        """Готовит тело подтверждаемой команды из проверенных условий и реквизитов."""
        if intent.action in OPEN_ACTIONS:
            return self._open(intent, client_id)
        if intent.action in ("close_deposit", "close_savings"):
            return self._close(intent, client_id)
        return self._catalog(intent, client_id)

    def _open(self, intent: InvestIntent, client_id: str) -> dict[str, Any]:
        """Выбирает рублёвый счёт и фиксирует действующие условия открытия."""
        if intent.amount is None:
            raise InvestClarification("Укажи сумму открытия продукта в рублях.")
        amount = validate_money(intent.amount)
        account = self.funding_account(client_id, intent.bank_account_id)
        if validate_money(account["balance"], require_positive=False) < amount:
            raise InvestRejectedError("На выбранном счёте недостаточно средств.")

        request = {"initial_amount": format_money(amount), "from_bank_account_id": account["id"]}
        if intent.action == "open_deposit":
            rates = self.service.get_product_terms()["deposit_rates"]
            term = intent.term_months
            if term is None or str(term) not in rates:
                raise InvestClarification("Выбери доступный срок вклада.", {"deposit_rates": rates})
            request.update(term_months=term, expected_rate=rates[str(term)])
        elif intent.action == "open_savings":
            request["expected_rate"] = self.service.get_product_terms()["savings_account_rate"]
        return {"request": request, "funding_account": _summary(account)}

    def _close(self, intent: InvestIntent, client_id: str) -> dict[str, Any]:
        """Сверяет активный продукт, счёт возврата и отображаемую сумму."""
        category = "deposits" if intent.action == "close_deposit" else "savings_accounts"
        product = self.product(client_id, category, intent.product_id)
        account = self.funding_account(client_id, intent.bank_account_id)
        amount = format_money(validate_money(product["balance"], require_positive=False))
        return {
            "product_id": product["id"], "funding_account": _summary(account),
            "request": {"to_bank_account_id": account["id"], "expected_returned_amount": amount},
        }

    def _catalog(self, intent: InvestIntent, client_id: str) -> dict[str, Any]:
        """Сверяет текущую подписку счёта и состояние выбранной каталожной записи."""
        broker = self.product(client_id, "broker_accounts", intent.broker_account_id)
        previous = broker.get("strategy_id")
        request: dict[str, Any] = {"previous_strategy_id": previous}
        if intent.action == "subscribe_catalog_strategy":
            catalog = self.service.get_strategies()
            if intent.catalog_strategy_id is None:
                raise InvestClarification("Укажи идентификатор стратегии из каталога.", {"strategies": catalog})
            selected = next((item for item in catalog if item["id"] == intent.catalog_strategy_id), None)
            if selected is None:
                raise InvestRejectedError("Стратегия каталога не найдена.")
            if previous == selected["id"]:
                raise InvestRejectedError("Брокерский счёт уже подписан на эту стратегию.")
            terms = {
                field: selected.get(field)
                for field in ("id", "name", "risk_level", "instruments", "commission_fee", "expected_yield")
            }
            request.update(strategy_id=selected["id"], expected_strategy_terms=terms)
        elif previous is None:
            raise InvestRejectedError("У брокерского счёта нет действующей каталожной подписки.")
        return {"broker_account_id": broker["id"], "request": request}

    def funding_account(self, client_id: str, account_id: str | None) -> dict[str, Any]:
        """Выбирает активный рублёвый счёт владельца, уточняя неоднозначный выбор."""
        accounts = self.service.get_funding_accounts(client_id)
        eligible = [
            item for item in accounts
            if item["status"] == "active" and item.get("currency") == "RUB" and item["client_id"] == client_id
        ]
        return _select(eligible, account_id, "банковского счёта")

    def product(self, client_id: str, category: str, product_id: str | None) -> dict[str, Any]:
        """Выбирает активный продукт только среди продуктов доверенного владельца."""
        eligible = [
            item for item in self.service.get_portfolio(client_id)[category]
            if item["status"] == "active" and item["client_id"] == client_id
        ]
        return _select(eligible, product_id, "инвестиционного продукта")

    def strategy_details(self, intent: InvestIntent, client_id: str, now: datetime) -> dict[str, Any]:
        """Формирует версию стратегии с детерминированными правилами и условиями остановки."""
        previous = None
        if intent.action != "design_strategy":
            previous = self.strategy(client_id, intent.strategy_id)
        if intent.action in ("resume_strategy", "complete_strategy"):
            assert previous is not None
            if intent.action == "complete_strategy":
                if previous["status"] not in ("active", "paused"):
                    raise InvestRejectedError("Стратегия уже завершена.")
                return dict(previous)
            if previous["status"] != "paused":
                raise InvestRejectedError("Возобновить можно только приостановленную стратегию.")
            self._assert_broker_connection(previous)
            self.product(client_id, "broker_accounts", previous["broker_account_id"])
            if now >= datetime.fromisoformat(previous["horizon_ends_at"]):
                raise InvestRejectedError("Срок стратегии истёк. Подготовь новую версию.")
            return {key: value for key, value in previous.items() if key != "status"}
        context = intent.strategy
        if context is None:
            raise InvestClarification("Укажи цель, горизонт, ликвидность, инструменты, бюджет и допустимый риск.")
        broker_id = intent.broker_account_id or (previous["broker_account_id"] if previous else None)
        broker = self.product(client_id, "broker_accounts", broker_id)
        if previous and broker["id"] != previous["broker_account_id"]:
            raise InvestRejectedError("Для другого брокерского счёта создай отдельную стратегию.")
        instruments = sorted({item.upper() for item in context.instruments})
        if not set(instruments).issubset(self.paper.supported_instruments):
            raise InvestClarification("Выбери инструменты из учебного каталога.",
                                      {"instruments": list(self.paper.supported_instruments)})
        budget = validate_money(context.budget)
        risk_fraction = {"low": Decimal("0.25"), "medium": Decimal("0.70"), "high": Decimal("1.00")}
        max_order = format_money(budget * risk_fraction[context.risk])
        if Decimal(max_order) <= 0:
            raise InvestClarification("Бюджет стратегии слишком мал для поручений.")
        goal = re.sub(r"(?<!\d)(?:\d[ -]?){13,18}\d(?!\d)", "[номер скрыт]", context.goal)
        specifications = {
            "goal": goal, "horizon_months": context.horizon_months, "liquidity": context.liquidity,
            "instruments": instruments, "budget": format_money(budget), "risk": context.risk,
            "broker_account_id": broker["id"], "broker_connection_id": self.service.connection_id,
        }
        if previous and all(previous.get(key) == value for key, value in specifications.items()):
            raise InvestRejectedError("Условия стратегии совпадают с текущей версией.")
        return {
            **specifications,
            "strategy_id": previous["strategy_id"] if previous else str(uuid4()),
            "version": previous["version"] + 1 if previous else 1,
            "horizon_ends_at": (now + timedelta(days=30 * context.horizon_months)).isoformat(),
            "rules": {"max_order_amount": max_order, "side": "buy", "order_type": "limit", "require_approval": True},
            "stop_conditions": ["paused", "expired_horizon", "insufficient_budget", "unavailable_quote"],
        }

    def strategy(self, client_id: str, strategy_id: str | None) -> dict[str, Any]:
        """Требует однозначного идентификатора актуальной версии стратегии."""
        strategy_id = _required_id(strategy_id, "пользовательской стратегии")
        strategy = self.store.strategy(client_id, strategy_id)
        if strategy is None:
            raise InvestRejectedError("Стратегия владельца не найдена.")
        return strategy

    def order_details(self, intent: InvestIntent, client_id: str, now: datetime) -> dict[str, Any]:
        """Готовит цену и количество поручения по разрешённому инструменту и лимиту стратегии."""
        strategy = self.strategy(client_id, intent.strategy_id)
        self._assert_trade_strategy(strategy, client_id, now)
        instrument = _required_id(intent.instrument, "учебного инструмента").upper()
        if instrument not in strategy["instruments"]:
            raise InvestRejectedError("Инструмент отсутствует в подтверждённой версии стратегии.")
        if intent.quantity is None:
            raise InvestClarification("Укажи количество бумаг учебного поручения.")
        quote = self.paper.quote(instrument, now=now)
        if not quote.quoted_at <= now < quote.expires_at:
            raise InvestRejectedError("Учебная котировка недоступна или просрочена.")
        if intent.quantity % quote.lot_size:
            raise InvestClarification("Количество бумаг должно быть кратно размеру лота.", {"lot_size": quote.lot_size})
        cost = quote.price * intent.quantity
        if cost > Decimal(strategy["rules"]["max_order_amount"]):
            raise InvestRejectedError("Сумма превышает лимит одного поручения по стратегии.")
        return {
            "strategy_id": strategy["strategy_id"], "version": strategy["version"], "instrument": instrument,
            "broker_account_id": strategy["broker_account_id"], "quantity": intent.quantity,
            "side": "buy", "order_type": "limit", "lot_size": quote.lot_size, "limit_price": format_money(quote.price),
            "cost": format_money(cost), "quoted_at": quote.quoted_at.isoformat(),
            "quote_expires_at": quote.expires_at.isoformat(),
        }

    def order_current(self, order: dict[str, Any], client_id: str, now: datetime) -> bool:
        """Перепроверяет владельца, версию, цену, лот и лимиты непосредственно перед резервом."""
        strategy = self.strategy(client_id, order["strategy_id"])
        self._assert_trade_strategy(strategy, client_id, now)
        if strategy["version"] != order["version"] or strategy["broker_account_id"] != order["broker_account_id"]:
            raise InvestRejectedError("Версия стратегии изменилась. Подготовь новое поручение.")
        if order["instrument"] not in strategy["instruments"] or (
            Decimal(order["cost"]) > Decimal(strategy["rules"]["max_order_amount"])
        ):
            raise InvestRejectedError("Поручение выходит за пределы подтверждённых правил.")
        quote = self.paper.quote(order["instrument"], now=now)
        return _quote_is_acceptable(quote, order, now)

    def _assert_trade_strategy(self, strategy: dict[str, Any], client_id: str, now: datetime) -> None:
        """Разрешает новые поручения только в активной версии с действующим счётом и горизонтом."""
        if strategy["status"] != "active":
            raise InvestRejectedError("Стратегия приостановлена или версия уже недействительна.")
        if now >= datetime.fromisoformat(strategy["horizon_ends_at"]):
            raise InvestRejectedError("Горизонт подтверждённой стратегии истёк.")
        self._assert_broker_connection(strategy)
        self.product(client_id, "broker_accounts", strategy["broker_account_id"])

    def _assert_broker_connection(self, strategy: dict[str, Any]) -> None:
        """Требует действующее подключение, по которому был подтверждён брокерский счёт."""
        if strategy["broker_connection_id"] != self.service.connection_id:
            raise InvestRejectedError("Изменилось исходное брокерское подключение. Подготовь новую версию стратегии.")

    def quote_data(self, instrument: str | None) -> dict[str, Any]:
        """Возвращает учебную цену и время действия котировки в JSON."""
        quote = self.paper.quote(_required_id(instrument, "учебного инструмента").upper(), now=datetime.now(UTC))
        return dict(asdict(quote), price=format_money(quote.price), quoted_at=quote.quoted_at.isoformat(),
                    expires_at=quote.expires_at.isoformat())


def _required_id(value: str | None, label: str) -> str:
    """Требует идентификатор указанного предмета и проверяет его пригодность."""
    if value is None:
        raise InvestClarification(f"Укажи идентификатор {label}.")
    return validate_identifier(value)


def _select(rows: list[dict[str, Any]], row_id: str | None, label: str) -> dict[str, Any]:
    """Выбирает ровно одну подходящую запись или возвращает уточнение."""
    if row_id is not None:
        clean_id = validate_identifier(row_id)
        match = next((item for item in rows if item["id"] == clean_id), None)
        if match is None:
            raise InvestRejectedError(f"Активной записи {label} для этого клиента нет.")
        return match
    if len(rows) == 1:
        return rows[0]
    if not rows:
        raise InvestRejectedError(f"Активных записей {label} для этого клиента нет.")
    raise InvestClarification(f"Выбери идентификатор {label}.", {"options": [_summary(item) for item in rows]})


def _summary(row: dict[str, Any]) -> dict[str, Any]:
    """Возвращает идентификатор и уже замаскированный номер для подтверждения."""
    return {"id": row["id"], "account_number": row.get("account_number", "****")}
