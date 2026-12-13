"""Выполняет безопасное восстановление псевдонимизированных токенов с проверкой владельца."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from .depersonalizer import _collect_token_candidates
from .errors import PrivacyBindingError, PrivacyStorageError
from .models import PrivacyPrincipal
from .policies import UNTRUSTED_REF_PLACEHOLDER
from .store import PrivacyStore


class Personalizer:
    """Восстанавливает токены обратно в исходные значения при подтверждении прав и области."""

    def __init__(self, store: PrivacyStore) -> None:
        """Инициализирует восстановитель на базе изолированного хранилища соответствий.

        Аргументы:
            store: Экземпляр ``PrivacyStore`` для криптографической проверки токенов.
        """
        self._store = store

    def resolve_token(
        self,
        token: str,
        *,
        principal: PrivacyPrincipal,
        allowed_principals: Sequence[PrivacyPrincipal] = (),
        strict: bool = False,
    ) -> str:
        """Восстанавливает исходное значение для одного токена с проверкой владельца, области и TTL.

        Аргументы:
            token: Токен вида ``[TAG_seq_hex]``.
            principal: Основной владелец данных и область видимости.
            allowed_principals: Дополнительные допустимые области того же клиента.
            strict: При ``True`` выбрасывает ``PrivacyBindingError`` для невалидных или чужих токенов.

        Возвращает:
            Исходное значение из расшифрованной записи либо ``[UNTRUSTED_REF]`` при ``strict=False``.

        Вызывает:
            PrivacyBindingError: Токен не найден, просрочен, подделан или принадлежит другому клиенту
                (при ``strict=True``).
        """
        if not isinstance(token, str) or not token:
            if strict:
                raise PrivacyBindingError("Передан пустой или некорректный токен ПДн.")
            return UNTRUSTED_REF_PLACEHOLDER

        record = self._store.verify_token(
            token,
            principal=principal,
            allowed_principals=allowed_principals,
        )
        if record is None:
            if strict:
                raise PrivacyBindingError("Токен ПДн отсутствует, просрочен или не принадлежит текущему владельцу.")
            return UNTRUSTED_REF_PLACEHOLDER
        return record.original_value

    def personalize_text(
        self,
        text: str,
        *,
        principal: PrivacyPrincipal,
        allowed_principals: Sequence[PrivacyPrincipal] = (),
        strict: bool = False,
    ) -> str:
        """Заменяет подтверждённые токены в тексте на исходные значения.

        Аргументы:
            text: Текст с возможными токенами вида ``[TAG_seq_hex]``.
            principal: Основной владелец данных и область видимости.
            allowed_principals: Дополнительные допустимые области того же клиента.
            strict: При ``True`` любая подделка, просрочка или чужой токен вызывает ``PrivacyBindingError``.

        Возвращает:
            Восстановленный текст с заменой невалидных ссылок на ``[UNTRUSTED_REF]`` (при ``strict=False``).

        Вызывает:
            PrivacyBindingError: Встречен невалидный, обфусцированный или чужой токен при ``strict=True``.
            PrivacyStorageError: Передано нестроковое значение.
        """
        if not isinstance(text, str):
            raise PrivacyStorageError("Для персонализации текста ожидается строка str.")
        if not text:
            return ""

        candidates = _collect_token_candidates(text)
        if not candidates:
            return text

        parts: list[str] = []
        cursor = 0
        for start, end, token_text, is_obfuscated in candidates:
            parts.append(text[cursor:start])
            if is_obfuscated:
                if strict:
                    raise PrivacyBindingError("Обнаружен обфусцированный токен ПДн.")
                parts.append(UNTRUSTED_REF_PLACEHOLDER)
            else:
                parts.append(
                    self.resolve_token(
                        token_text,
                        principal=principal,
                        allowed_principals=allowed_principals,
                        strict=strict,
                    )
                )
            cursor = end
        parts.append(text[cursor:])
        return "".join(parts)

    def personalize_structured(
        self,
        data: Any,
        *,
        principal: PrivacyPrincipal,
        allowed_principals: Sequence[PrivacyPrincipal] = (),
        strict: bool = False,
    ) -> Any:
        """Рекурсивно восстанавливает подтверждённые токены в словарях, списках и кортежах.

        Аргументы:
            data: Структурированные данные с токенами ПДн.
            principal: Основной владелец данных.
            allowed_principals: Дополнительные области того же клиента.
            strict: Режим строгого отклонения при невалидных токенах.

        Возвращает:
            Копию структуры данных с восстановленными значениями токенов.
        """
        if isinstance(data, Mapping):
            return {
                key: self.personalize_structured(
                    value,
                    principal=principal,
                    allowed_principals=allowed_principals,
                    strict=strict,
                )
                for key, value in data.items()
            }
        if isinstance(data, list):
            return [
                self.personalize_structured(
                    item,
                    principal=principal,
                    allowed_principals=allowed_principals,
                    strict=strict,
                )
                for item in data
            ]
        if isinstance(data, tuple):
            return tuple(
                self.personalize_structured(
                    item,
                    principal=principal,
                    allowed_principals=allowed_principals,
                    strict=strict,
                )
                for item in data
            )
        if isinstance(data, str):
            return self.personalize_text(
                data,
                principal=principal,
                allowed_principals=allowed_principals,
                strict=strict,
            )
        return data
