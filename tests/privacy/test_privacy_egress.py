"""Проверяет дополнительные текстовые и структурированные каналы исходящих данных."""

import pytest

from src.agent_runtime.privacy.detector import PrivacyDetector
from src.agent_runtime.privacy.errors import PrivacyEgressViolationError
from src.agent_runtime.privacy.validator import EgressValidator, sanitize_log_text


@pytest.mark.parametrize("text", [
    "Мой код из SMS: 585218", "Мой код от банка: 934843",
    '{"password":"synthetic-test"}', '{"pin":"3333"}', '{"pin":3333}',
    "Мой токен доступа abc123def456",
    "СМС: 585218", "SMS: 555555", "мой СМС: 34498", "Код из сообщения: 123456",
])
def test_secret_inputs_blocked_before_storage_and_egress(text: str) -> None:
    """Проверяет ранний фильтр и отдельную последнюю границу SDK."""
    secrets = PrivacyDetector().detect_auth_secrets(text)
    assert secrets
    assert all(span.raw_text not in sanitize_log_text(text) for span in secrets)
    with pytest.raises(PrivacyEgressViolationError):
        EgressValidator().validate_llm_egress(instruction="Ответь", message=text)


@pytest.mark.parametrize("text", ["Мой адрес test@пример.рф", "Меня зовут алексей сидоров"])
def test_non_ascii_and_lowercase_egress(text: str) -> None:
    """Отсекает адреса с кириллическим доменом и строчные ФИО."""
    with pytest.raises(PrivacyEgressViolationError):
        EgressValidator().validate_llm_egress(instruction=text, message="Запрос")


@pytest.mark.parametrize("schema", [
    {"properties": {"test@example.org": {"type": "string"}}},
    {"enum": [4111111111111111]},
])
def test_schema_keys_and_numbers_are_validated(schema: dict) -> None:
    """Проверяет имена полей и числовые литералы в JSON Schema."""
    with pytest.raises(PrivacyEgressViolationError):
        EgressValidator().validate_llm_egress(instruction="Ответь", message="Запрос", response_schema=schema)
