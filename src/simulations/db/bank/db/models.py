"""Описывает таблицы счетов, операций и справочников банковской симуляции."""

import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from sqlalchemy import (
    Boolean,
    Column,
    Date,
    DateTime,
    ForeignKey,
    Numeric,
    String,
    Time,
)
from sqlalchemy.orm import relationship

from src.simulations.core.crypto.at_rest import EncryptedDecimal, EncryptedText
from src.simulations.db.bank.db.database import Base


def generate_uuid():
    return str(uuid.uuid4())


def get_moscow_now():
    return (datetime.now(timezone.utc) + timedelta(hours=3)).replace(tzinfo=None)


def get_moscow_date():
    return (datetime.now(timezone.utc) + timedelta(hours=3)).date()


def get_moscow_time():
    return (datetime.now(timezone.utc) + timedelta(hours=3)).time()


class Tariff(Base):
    __tablename__ = "tariffs"
    id = Column(String, primary_key=True, default=generate_uuid)
    name = Column(String, unique=True, nullable=False)  # 'Базовый', 'Зарплатный', 'Льготный'
    service_cost = Column(Numeric(12, 2), default=Decimal("0.00"))
    non_sbp_limit = Column(Numeric(12, 2), default=Decimal("0.00"))
    sbp_limit = Column(Numeric(12, 2), default=Decimal("30000000.00"))
    cash_withdrawal_limit = Column(Numeric(12, 2), default=Decimal("0.00"))
    cash_withdrawal_fee = Column(Numeric(12, 2), default=Decimal("100.00"))
    transfer_over_limit_fee_percent = Column(Numeric(5, 2), default=Decimal("2.00"))
    deposit_fee = Column(Numeric(12, 2), default=Decimal("0.00"))

    accounts = relationship("Account", back_populates="tariff")


class Account(Base):
    __tablename__ = "accounts"
    id = Column(String, primary_key=True, default=generate_uuid)
    client_id = Column(String, nullable=False, index=True)
    account_number = Column(EncryptedText(deterministic=True), unique=True, nullable=False)
    balance = Column(EncryptedDecimal, default=Decimal("0.00"))
    currency = Column(String, default="RUB")
    tariff_id = Column(String, ForeignKey("tariffs.id"), nullable=False, index=True)
    status = Column(String, default="active", index=True)  # Возможные значения: active, closed
    created_at = Column(DateTime, default=get_moscow_now)

    tariff = relationship("Tariff", back_populates="accounts")
    cards = relationship("Card", back_populates="account")
    transactions = relationship("Transaction", back_populates="account")
    auto_payments = relationship("AutoPayment", back_populates="account")


class Card(Base):
    __tablename__ = "cards"
    id = Column(String, primary_key=True, default=generate_uuid)
    account_id = Column(String, ForeignKey("accounts.id"), nullable=False, index=True)
    card_number = Column(EncryptedText(deterministic=True), unique=True, nullable=False)
    status = Column(String, default="active", index=True)  # Возможные значения: active, blocked, frozen
    created_at = Column(DateTime, default=get_moscow_now)

    account = relationship("Account", back_populates="cards")


class Transaction(Base):
    __tablename__ = "transactions"
    id = Column(String, primary_key=True, default=generate_uuid)
    account_id = Column(String, ForeignKey("accounts.id"), nullable=False, index=True)
    category = Column(String, nullable=False)  # Категория операции: 'income', 'expense'
    operation_type = Column(
        String, nullable=False
    )  # Тип: 'transfer_sbp', 'transfer_non_sbp', 'purchase', 'top_up', 'salary' и др.
    amount = Column(EncryptedDecimal, nullable=False)
    commission = Column(EncryptedDecimal, default=Decimal("0.00"))
    description = Column(EncryptedText)
    status = Column(String, default="completed")  # Статус: 'completed', 'failed', 'pending'
    date = Column(Date, default=get_moscow_date, index=True)
    time = Column(Time, default=get_moscow_time)
    idempotency_key = Column(String, nullable=True, index=True)

    account = relationship("Account", back_populates="transactions")


class AutoPayment(Base):
    """Хранит неизменяемые условия поручения и текущую дату исполнения расписания."""

    __tablename__ = "auto_payments"
    id = Column(String, primary_key=True, default=generate_uuid)
    account_id = Column(String, ForeignKey("accounts.id"), nullable=False, index=True)
    amount = Column(EncryptedDecimal, nullable=False)
    recipient = Column(EncryptedText, nullable=False)
    schedule = Column(String, nullable=False)  # Периодичность: 'monthly', 'weekly'
    first_payment_date = Column(Date, nullable=True)
    next_payment_date = Column(Date, nullable=False, index=True)
    is_active = Column(Boolean, default=True, index=True)
    idempotency_key = Column(String, nullable=True, unique=True, index=True)

    account = relationship("Account", back_populates="auto_payments")


class BankIdempotencyClaim(Base):
    """Фиксирует одну банковскую операцию на ключ идемпотентности.

    Проводки не являются носителем идемпотентности: у перевода один ключ
    стоит и на расходе, и на приходе. Повтор с другим типом, счётом или
    суммой не считается успехом.
    """

    __tablename__ = "bank_idempotency_claims"
    key = Column(String, primary_key=True)
    operation_type = Column(String, nullable=False)
    account_id = Column(String, nullable=False)
    amount = Column(EncryptedDecimal, nullable=False)
    direction = Column(String, nullable=False)


class IdempotencyRecord(Base):
    """Хранит запись дедупликации и кэшированный подписанный ответ идемпотентной операции."""

    __tablename__ = "idempotency_records"
    id = Column(String, primary_key=True, default=generate_uuid)
    key = Column(String, unique=True, nullable=False, index=True)
    operation_type = Column(String, nullable=True, default="bank_transfer")
    from_account_id = Column(String, ForeignKey("accounts.id"), nullable=False, index=True)
    to_account_id = Column(String, ForeignKey("accounts.id"), nullable=False, index=True)
    amount = Column(EncryptedDecimal, nullable=False)
    transaction_id = Column(String, ForeignKey("transactions.id"), nullable=True, index=True)
    response_payload = Column(EncryptedText, nullable=True)
    created_at = Column(DateTime, default=get_moscow_now)

