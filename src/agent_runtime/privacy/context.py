"""Определяет контекст обнаружения и интерфейс поставщика атрибутов клиента."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol, runtime_checkable

from .models import PrivacyPrincipal, TrustZone


@runtime_checkable
class UserAttributeProvider(Protocol):
    """Предоставляет известные атрибуты клиента без прямой привязки к способу хранения."""

    def get_user_attributes(self, client_id: str) -> dict[str, str]:
        """Возвращает словарь известных атрибутов клиента для усиления распознавания.

        Аргументы:
            client_id: Идентификатор клиента-владельца контекста.

        Возвращает:
            Словарь вида ``{имя_атрибута: значение}``.
        """


class EmptyUserAttributeProvider:
    """Реализует пустой поставщик атрибутов клиента по умолчанию."""

    def get_user_attributes(self, client_id: str) -> dict[str, str]:
        """Возвращает пустой словарь атрибутов для любого клиента.

        Аргументы:
            client_id: Идентификатор клиента.

        Возвращает:
            Пустой словарь ``{}``.
        """
        _ = client_id
        return {}


@dataclass(frozen=True)
class DetectionContext:
    """Передаёт детектору и классификатору сведения о зоне доверия, поле и владельце."""

    principal: PrivacyPrincipal | None = None
    trust_zone: TrustZone = TrustZone.USER_INPUT
    field_path: str | None = None
    known_attributes: dict[str, str] = field(default_factory=dict)
    structured_hint: str | None = None
