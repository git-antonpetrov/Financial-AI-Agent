"""Описывает ORM-модели базы данных цифрового рубля."""

import uuid
from datetime import datetime, timedelta, timezone
from decimal import Decimal

from sqlalchemy import Boolean, Column, DateTime, ForeignKey, String, UniqueConstraint
from sqlalchemy.orm import relationship

from src.simulations.core.crypto.at_rest import EncryptedDecimal, EncryptedText
from src.simulations.db.digital_ruble.db.database import Base


def generate_uuid() -> str:
    """Генерирует строковый идентификатор UUID4."""
    return str(uuid.uuid4())


def get_moscow_now() -> datetime:
    """Возвращает текущее время по московскому поясу без tzinfo."""
    return (datetime.now(timezone.utc) + timedelta(hours=3)).replace(tzinfo=None)


class Wallet(Base):
    """Описывает кошелёк цифрового рубля клиента."""

    __tablename__ = "wallets"
    id = Column(String, primary_key=True, default=generate_uuid)
    client_id = Column(String, unique=True, nullable=False, index=True)  # 1 кошелек = 1 гражданин
    wallet_number = Column(EncryptedText(deterministic=True), unique=True, nullable=False)
    balance = Column(EncryptedDecimal, default=Decimal("0.00"))
    frozen_balance = Column(EncryptedDecimal, default=Decimal("0.00"))
    status = Column(String, default="active", index=True)  # Возможные значения: active, blocked
    opened_at = Column(DateTime, default=get_moscow_now)

    sent_transactions = relationship(
        "RubleTransaction",
        foreign_keys="[RubleTransaction.sender_wallet_id]",
        back_populates="sender",
    )
    received_transactions = relationship(
        "RubleTransaction",
        foreign_keys="[RubleTransaction.receiver_wallet_id]",
        back_populates="receiver",
    )

    created_contracts = relationship(
        "SmartContract",
        foreign_keys="[SmartContract.creator_wallet_id]",
        back_populates="creator",
    )
    received_contracts = relationship(
        "SmartContract",
        foreign_keys="[SmartContract.receiver_wallet_id]",
        back_populates="receiver",
    )


class RubleTransaction(Base):
    """Описывает операцию с цифровыми рублями и её идемпотентный ответ."""

    __tablename__ = "ruble_transactions"
    id = Column(String, primary_key=True, default=generate_uuid)
    sender_wallet_id = Column(String, ForeignKey("wallets.id"), nullable=True, index=True)
    receiver_wallet_id = Column(String, ForeignKey("wallets.id"), nullable=False, index=True)
    amount = Column(EncryptedDecimal, nullable=False)
    status = Column(String, default="completed", index=True)  # Возможные значения: completed, failed
    smart_contract_id = Column(String, ForeignKey("smart_contracts.id"), nullable=True, index=True)
    signature = Column(String, nullable=True)
    idempotency_key = Column(String, nullable=True, unique=True, index=True)
    response_payload = Column(EncryptedText, nullable=True)
    timestamp = Column(DateTime, default=get_moscow_now, index=True)

    sender = relationship("Wallet", foreign_keys=[sender_wallet_id], back_populates="sent_transactions")
    receiver = relationship(
        "Wallet",
        foreign_keys=[receiver_wallet_id],
        back_populates="received_transactions",
    )
    smart_contract = relationship("SmartContract", back_populates="transactions")


class RubleCrossLedgerIntent(Base):
    """Хранит реквизиты межкнижного запроса до первой проводки и квитанцию отказа."""

    __tablename__ = "ruble_cross_ledger_intents"
    idempotency_key = Column(String, primary_key=True)
    intent_payload = Column(EncryptedText, nullable=False)
    response_payload = Column(EncryptedText, nullable=True)


class SmartContract(Base):
    """Описывает смарт-контракт цифрового рубля с эскроу и метаданными исполнения."""

    __tablename__ = "smart_contracts"
    id = Column(String, primary_key=True, default=generate_uuid)
    creator_wallet_id = Column(String, ForeignKey("wallets.id"), nullable=False, index=True)
    receiver_wallet_id = Column(String, ForeignKey("wallets.id"), nullable=False, index=True)
    amount = Column(EncryptedDecimal, nullable=False)

    condition_type = Column(String, nullable=False)  # "приемка_квартиры", "наступление_даты"
    contract_code = Column(String, nullable=True)  # Python DSL код контракта
    contract_spec = Column(EncryptedText, nullable=True)
    contract_hash = Column(String, nullable=True, index=True)
    template_id = Column(String, nullable=True, index=True)
    template_version = Column(String, nullable=True)
    timezone = Column(String, nullable=True)
    scheduled_at = Column(DateTime(timezone=True), nullable=True, index=True)
    expires_at = Column(DateTime(timezone=True), nullable=True, index=True)
    cancelled_at = Column(DateTime, nullable=True)
    settled_paid_amount = Column(EncryptedDecimal, nullable=True)
    settled_refund_amount = Column(EncryptedDecimal, nullable=True)
    allow_cancel = Column(Boolean, nullable=False, default=True)
    condition_status = Column(String, default="pending", index=True)  # Возможные значения: pending, fulfilled, failed
    status = Column(
        String, default="active", index=True
    )  # Возможные значения: active, executed, cancelled, expired, failed
    error_message = Column(String, nullable=True)  # Полный текст ошибки при сбое контракта
    idempotency_key = Column(String, nullable=True, unique=True, index=True)
    response_payload = Column(EncryptedText, nullable=True)
    cancel_idempotency_key = Column(String, nullable=True, unique=True, index=True)
    cancel_response_payload = Column(EncryptedText, nullable=True)
    created_at = Column(DateTime, default=get_moscow_now)
    executed_at = Column(DateTime, nullable=True)

    creator = relationship("Wallet", foreign_keys=[creator_wallet_id], back_populates="created_contracts")
    receiver = relationship("Wallet", foreign_keys=[receiver_wallet_id], back_populates="received_contracts")
    transactions = relationship("RubleTransaction", back_populates="smart_contract")
    events = relationship(
        "SmartContractEvent",
        back_populates="smart_contract",
        order_by="SmartContractEvent.occurred_at",
    )


class SmartContractEvent(Base):
    """Хранит подтверждённое внешнее событие оракула для смарт-контракта."""

    __tablename__ = "smart_contract_events"
    __table_args__ = (UniqueConstraint("contract_id", "event_type", name="uq_smart_contract_event_type"),)

    id = Column(String, primary_key=True, default=generate_uuid)
    contract_id = Column(String, ForeignKey("smart_contracts.id"), nullable=False, index=True)
    event_type = Column(String, nullable=False, index=True)
    status = Column(String, nullable=False)  # Возможные значения: fulfilled, failed
    oracle_name = Column(String, nullable=False)
    reason = Column(EncryptedText, nullable=True)
    nonce = Column(String, nullable=True)
    signature = Column(String, nullable=True)
    occurred_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(timezone.utc))

    smart_contract = relationship("SmartContract", back_populates="events")
