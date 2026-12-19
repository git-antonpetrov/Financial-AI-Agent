"""Предоставляет изолированный DSL-контекст выполнения смарт-контрактов цифрового рубля."""

from datetime import UTC, date, datetime
from decimal import Decimal, InvalidOperation
from typing import Any


def _normalize_utc_datetime(value: datetime | None) -> datetime | None:
    """Нормализует дату и время в часовой пояс UTC, считая naive datetime временем UTC."""
    if value is None:
        return None
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def _parse_occurred_at_utc(value: Any) -> datetime | None:
    """Разбирает метку времени события из datetime или ISO-строки и приводит к UTC."""
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            return None
        return _normalize_utc_datetime(parsed)
    if isinstance(value, datetime):
        return _normalize_utc_datetime(value)
    return None


def _normalize_events(
    events: dict[str, Any] | None,
    trusted_oracles: tuple[str, ...],
    *,
    current_datetime: datetime | None = None,
    expires_at: datetime | None = None,
) -> dict[str, str]:
    """Приводит карту событий контракта к статусам с учётом оракулов и времени наступления."""
    normalized: dict[str, str] = {}
    if not events:
        return normalized
    norm_current = _normalize_utc_datetime(current_datetime)
    norm_expires = _normalize_utc_datetime(expires_at)

    for raw_type, raw_val in events.items():
        clean_type = str(raw_type).strip()
        if not clean_type:
            continue
        oracle_name: str | None = None
        raw_occurred_at: Any = None
        if isinstance(raw_val, str):
            status = raw_val.strip().lower()
        elif isinstance(raw_val, dict):
            status = str(raw_val.get("status") or "pending").strip().lower()
            raw_oracle = raw_val.get("oracle_name")
            oracle_name = str(raw_oracle).strip() if raw_oracle is not None and str(raw_oracle).strip() else None
            raw_occurred_at = raw_val.get("occurred_at")
        elif hasattr(raw_val, "status"):
            status = str(getattr(raw_val, "status") or "pending").strip().lower()
            raw_oracle = getattr(raw_val, "oracle_name", None)
            oracle_name = str(raw_oracle).strip() if raw_oracle is not None and str(raw_oracle).strip() else None
            raw_occurred_at = getattr(raw_val, "occurred_at", None)
        else:
            status = "pending"

        if trusted_oracles and (oracle_name is None or oracle_name not in trusted_oracles):
            status = "pending"

        if raw_occurred_at is not None:
            occurred_utc = _parse_occurred_at_utc(raw_occurred_at)
            if occurred_utc is None:
                status = "pending"
            elif norm_current is not None and occurred_utc > norm_current:
                status = "pending"
            elif norm_expires is not None and occurred_utc >= norm_expires:
                status = "pending"

        if status not in ("fulfilled", "failed", "pending"):
            status = "pending"
        normalized[clean_type] = status
    return normalized


class ContractContext:
    """Изолированный DSL-контекст безопасного исполнения смарт-контракта цифрового рубля."""

    _PROTECTED_ATTRS = frozenset(
        {
            "contract_id",
            "creator_id",
            "receiver_id",
            "amount",
            "condition_status",
            "current_date",
            "current_datetime",
            "scheduled_at",
            "expires_at",
            "allow_cancel",
        }
    )

    def __init__(
        self,
        contract_id: str,
        creator_id: str,
        receiver_id: str,
        amount: float | Decimal,
        condition_status: str,
        *,
        current_datetime: datetime | None = None,
        scheduled_at: datetime | None = None,
        expires_at: datetime | None = None,
        events: dict[str, Any] | None = None,
        required_events: tuple[str, ...] | list[str] | None = None,
        trusted_oracles: tuple[str, ...] | list[str] | None = None,
        allow_cancel: bool = True,
    ):
        self._contract_id = str(contract_id)
        self._creator_id = str(creator_id)
        self._receiver_id = str(receiver_id)
        self._amount = Decimal(str(amount))
        self._condition_status = str(condition_status)
        self._current_datetime = _normalize_utc_datetime(current_datetime) or datetime.now(UTC)
        self._current_date = self._current_datetime.date()
        self._scheduled_at = _normalize_utc_datetime(scheduled_at)
        self._expires_at = _normalize_utc_datetime(expires_at)
        self._trusted_oracles = (
            tuple(str(o).strip() for o in trusted_oracles if str(o).strip()) if trusted_oracles else ()
        )
        self._required_events = (
            tuple(str(e).strip() for e in required_events if str(e).strip()) if required_events else ()
        )
        self._events = _normalize_events(
            events,
            self._trusted_oracles,
            current_datetime=self._current_datetime,
            expires_at=self._expires_at,
        )
        self._allow_cancel = bool(allow_cancel)

        # Внутреннее состояние песочницы для регистрации запросов на перевод и статуса завершения
        self._requested_transfers: list[dict[str, Any]] = []
        self._is_completed: bool = False
        self._is_expired: bool = False
        self._initialized: bool = True

    @property
    def contract_id(self) -> str:
        """Возвращает идентификатор смарт-контракта."""
        return self._contract_id

    @property
    def creator_id(self) -> str:
        """Возвращает идентификатор кошелька создателя контракта."""
        return self._creator_id

    @property
    def receiver_id(self) -> str:
        """Возвращает идентификатор кошелька получателя контракта."""
        return self._receiver_id

    @property
    def amount(self) -> Decimal:
        """Возвращает заблокированную сумму контракта."""
        return self._amount

    @property
    def condition_status(self) -> str:
        """Возвращает агрегированный статус условия контракта."""
        return self._condition_status

    @property
    def current_date(self) -> date:
        """Возвращает текущую дату расчёта в UTC."""
        return self._current_datetime.date()

    @property
    def current_datetime(self) -> datetime:
        """Возвращает текущие дату и время расчёта в UTC."""
        return self._current_datetime

    @property
    def scheduled_at(self) -> datetime | None:
        """Возвращает плановое время исполнения в UTC либо None."""
        return self._scheduled_at

    @property
    def expires_at(self) -> datetime | None:
        """Возвращает срок истечения контракта в UTC либо None."""
        return self._expires_at

    @property
    def allow_cancel(self) -> bool:
        """Возвращает признак допустимости ручной отмены контракта."""
        return self._allow_cancel

    FORBIDDEN_ATTRS = {
        "__class__",
        "__init__",
        "__globals__",
        "__subclasses__",
        "__bases__",
        "__base__",
        "__mro__",
        "__dict__",
        "__code__",
        "__func__",
        "__closure__",
    }

    def __setattr__(self, name: str, value: Any) -> None:
        if getattr(self, "_initialized", False):
            if name.startswith("_") or name in self._PROTECTED_ATTRS:
                raise AttributeError(f"Модификация защищенного атрибута '{name}' контекста запрещена")
        super().__setattr__(name, value)

    def __getattribute__(self, name: str) -> Any:
        if name in ContractContext.FORBIDDEN_ATTRS:
            raise AttributeError(
                f"Доступ к приватному dunder-атрибуту '{name}' объекта ContractContext категорически запрещен (SEC-05)"
            )
        return super().__getattribute__(name)

    def __format__(self, format_spec: str) -> str:
        return "ContractContext"

    def get_condition_status(self) -> str:
        """Возвращает статус внешнего условия контракта ('pending', 'fulfilled', 'failed')."""
        return self.condition_status

    def get_event_status(self, event_type: str) -> str:
        """Возвращает статус конкретного события ('fulfilled', 'failed' или 'pending')."""
        clean_type = str(event_type).strip()
        if not clean_type:
            return "pending"
        return self._events.get(clean_type, "pending")

    def has_event(self, event_type: str, expected_status: str = "fulfilled") -> bool:
        """Проверяет совпадение статуса указанного события с ожидаемым."""
        target = str(expected_status).strip().lower()
        return self.get_event_status(event_type) == target

    def all_events_fulfilled(self, event_types: list[str] | tuple[str, ...] | None = None) -> bool:
        """Проверяет, что все требуемые события достигли статуса 'fulfilled'."""
        if event_types is not None:
            targets = tuple(str(e).strip() for e in event_types if str(e).strip())
            if not targets:
                return False
            return all(self.get_event_status(ev) == "fulfilled" for ev in targets)
        if self._required_events:
            return all(self.get_event_status(ev) == "fulfilled" for ev in self._required_events)
        if self._events:
            return all(status == "fulfilled" for status in self._events.values())
        return self.condition_status == "fulfilled"

    def any_event_failed(self, event_types: list[str] | tuple[str, ...] | None = None) -> bool:
        """Проверяет, что хотя бы одно отслеживаемое событие получило статус 'failed'."""
        if event_types is not None:
            targets = tuple(str(e).strip() for e in event_types if str(e).strip())
            return any(self.get_event_status(ev) == "failed" for ev in targets)
        if self._required_events or self._events:
            combined = set(self._required_events) | set(self._events.keys())
            return any(self.get_event_status(ev) == "failed" for ev in combined)
        return self.condition_status == "failed"

    def is_schedule_due(self) -> bool:
        """Сообщает, наступило ли плановое время исполнения контракта в UTC."""
        return self._scheduled_at is not None and self._current_datetime >= self._scheduled_at

    def is_expired(self) -> bool:
        """Сообщает, истёк ли срок действия контракта."""
        return self._is_expired or (self._expires_at is not None and self._current_datetime >= self._expires_at)

    def expire(self) -> None:
        """Помечает контракт как просроченный для возврата зарезервированных средств создателю."""
        super().__setattr__("_is_expired", True)

    def transfer(self, from_wallet: str, to_wallet: str, amount: float | Decimal | str) -> None:
        """Запрашивает перевод средств из резерва создателя в рамках смарт-контракта.

        Аргументы:
            from_wallet: Идентификатор кошелька списания.
            to_wallet: Идентификатор кошелька получателя.
            amount: Сумма перевода с точностью до копейки.

        Вызывает:
            ValueError: Нарушено правило безопасности, кратности или лимита резерва.
        """
        try:
            num_amount = Decimal(str(amount))
        except InvalidOperation as exc:
            raise ValueError("Некорректный формат суммы перевода") from exc

        if not num_amount.is_finite() or num_amount <= Decimal("0.00"):
            raise ValueError("Сумма перевода должна быть конечной и строго больше нуля")

        if from_wallet != self.creator_id:
            raise ValueError("Списание средств возможно только из заблокированного депозита создателя контракта")

        if to_wallet not in (self.creator_id, self.receiver_id):
            raise ValueError("Получателем средств может быть только участник смарт-контракта")

        if from_wallet == to_wallet:
            raise ValueError("Счет списания и счет зачисления не могут совпадать")

        current_total = sum(
            (Decimal(str(t["amount"])) for t in self._requested_transfers),
            Decimal("0.00"),
        )
        if current_total + num_amount > self.amount:
            raise ValueError(
                f"Суммарный объем переводов ({current_total + num_amount:.2f}) "
                f"превышает лимит средств смарт-контракта ({self.amount:.2f})"
            )

        exact_amount = num_amount.quantize(Decimal("0.01"))
        if exact_amount != num_amount:
            raise ValueError("Сумма перевода должна быть кратна копейке")

        self._requested_transfers.append(
            {
                "from": from_wallet,
                "to": to_wallet,
                "amount": exact_amount,
            }
        )

    def complete(self) -> None:
        """Помечает контракт как завершенный (готов к расчету)."""
        super().__setattr__("_is_completed", True)


__all__ = [
    "ContractContext",
    "_normalize_events",
    "_normalize_utc_datetime",
]
