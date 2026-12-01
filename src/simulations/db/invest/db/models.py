import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from sqlalchemy import Column, DateTime, ForeignKey, Numeric, String
from sqlalchemy.orm import relationship

from src.simulations.core.crypto.at_rest import EncryptedDecimal, EncryptedText
from src.simulations.db.invest.db.database import Base


def generate_uuid():
    return str(uuid.uuid4())


def get_moscow_now():
    return (datetime.now(timezone.utc) + timedelta(hours=3)).replace(tzinfo=None)


class InvestmentStrategy(Base):
    __tablename__ = "investment_strategies"
    id = Column(String, primary_key=True, default=generate_uuid)
    name = Column(String, nullable=False)
    expected_yield = Column(Numeric(5, 2), default=Decimal("0.00"))  # %
    risk_level = Column(String, nullable=False)  # Уровень риска: Low, Medium, High
    instruments = Column(String, nullable=False)
    commission_fee = Column(Numeric(5, 2), default=Decimal("0.00"))  # % комиссии (от 5 до 25)

    broker_accounts = relationship("BrokerAccount", back_populates="strategy")


class SavingsAccount(Base):
    """Хранит накопительный счёт и зафиксированные реквизиты выплаты."""

    __tablename__ = "savings_accounts"
    id = Column(String, primary_key=True, default=generate_uuid)
    client_id = Column(String, nullable=False, index=True)
    account_number = Column(EncryptedText(deterministic=True), unique=True, nullable=False)
    balance = Column(EncryptedDecimal, default=Decimal("0.00"))
    interest_rate = Column(Numeric(5, 2), default=Decimal("0.00"))
    status = Column(String, default="active", index=True)  # Возможные значения: active, closed
    next_payment_date = Column(DateTime, nullable=True, index=True)
    next_payment_amount = Column(EncryptedDecimal, default=Decimal("0.00"))
    opened_at = Column(DateTime, default=get_moscow_now)
    idempotency_key = Column(String, nullable=True, unique=True, index=True)
    response_payload = Column(EncryptedText, nullable=True)
    close_idempotency_key = Column(String, nullable=True, unique=True, index=True)
    close_response_payload = Column(EncryptedText, nullable=True)
    payout_key = Column(String, nullable=True, index=True)
    payout_amount = Column(EncryptedDecimal, nullable=True)
    payout_account_id = Column(String, nullable=True)
    payout_nonce = Column(String, nullable=True)


class Deposit(Base):
    """Хранит вклад и зафиксированные реквизиты выплаты."""

    __tablename__ = "deposits"
    id = Column(String, primary_key=True, default=generate_uuid)
    client_id = Column(String, nullable=False, index=True)
    account_number = Column(EncryptedText(deterministic=True), unique=True, nullable=False)
    balance = Column(EncryptedDecimal, default=Decimal("0.00"))
    interest_rate = Column(Numeric(5, 2), default=Decimal("0.00"))
    term_months = Column(Numeric(5, 0), default=12)
    status = Column(String, default="active", index=True)  # Возможные значения: active, closed
    next_payment_date = Column(DateTime, nullable=True, index=True)
    next_payment_amount = Column(EncryptedDecimal, default=Decimal("0.00"))
    opened_at = Column(DateTime, default=get_moscow_now)
    idempotency_key = Column(String, nullable=True, unique=True, index=True)
    response_payload = Column(EncryptedText, nullable=True)
    close_idempotency_key = Column(String, nullable=True, unique=True, index=True)
    close_response_payload = Column(EncryptedText, nullable=True)
    payout_key = Column(String, nullable=True, index=True)
    payout_amount = Column(EncryptedDecimal, nullable=True)
    payout_account_id = Column(String, nullable=True)
    payout_nonce = Column(String, nullable=True)


class BrokerAccount(Base):
    __tablename__ = "broker_accounts"
    id = Column(String, primary_key=True, default=generate_uuid)
    client_id = Column(String, nullable=False, index=True)
    account_number = Column(EncryptedText(deterministic=True), unique=True, nullable=False)
    balance = Column(EncryptedDecimal, default=Decimal("0.00"))
    monthly_income = Column(EncryptedDecimal, default=Decimal("0.00"))  # Доход за месяц (для расчета комиссии)
    strategy_id = Column(String, ForeignKey("investment_strategies.id"), nullable=True, index=True)
    status = Column(String, default="active", index=True)  # Возможные значения: active, blocked, closed
    next_commission_date = Column(DateTime, nullable=True, index=True)  # Дата списания комиссии
    opened_at = Column(DateTime, default=get_moscow_now)
    idempotency_key = Column(String, nullable=True, unique=True, index=True)
    response_payload = Column(EncryptedText, nullable=True)

    strategy = relationship("InvestmentStrategy", back_populates="broker_accounts")


class StrategyOperation(Base):
    """Хранит точный результат отдельной операции каталожной подписки."""

    __tablename__ = "strategy_operations"
    idempotency_key = Column(String, primary_key=True)
    client_id = Column(String, index=True, nullable=False)
    response_payload = Column(EncryptedText, nullable=False)


class InvestmentOpenIntent(Base):
    """Фиксирует согласованные условия до списания из отдельной банковской базы."""

    __tablename__ = "investment_open_intents"
    idempotency_key = Column(String, primary_key=True)
    request_payload = Column(EncryptedText, nullable=False)
    request_nonce = Column(String, nullable=False)


class InvestmentCloseAttempt(Base):
    """Резервирует ключ подписанного закрытия и хранит окончательный отказ.

    После подтверждённого отказа ключ остаётся занятым, а продукт снова доступен.
    """

    __tablename__ = "investment_close_attempts"
    idempotency_key = Column(String, primary_key=True)
    client_id = Column(String, nullable=False)
    product_id = Column(String, nullable=False)
    action = Column(String, nullable=False)
    rejection_payload = Column(EncryptedText, nullable=True)
