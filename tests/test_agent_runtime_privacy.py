"""Проверяет подсистему защиты ПДн, секретов, ключей, шифрования SQLite, egress LLM и привязок §13."""

from __future__ import annotations

from contextlib import closing
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import json
import logging
import os
from pathlib import Path
import re
import sqlite3
import stat
from types import SimpleNamespace
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
import pytest

from src.agent_runtime import execution
from src.agent_runtime.bank.graph import BankGraph, BankRuntimeContext
from src.agent_runtime.bank.models import BankAccount, BankAdapterCapabilities, BankCard, BankTransferResult
from src.agent_runtime.bank.store import SqliteBankOperationStore
from src.agent_runtime.digital.graph import DigitalRuntime
from src.agent_runtime.digital.models import DigitalAdapterCapabilities, DigitalConfirmationError
from src.agent_runtime.digital.store import DigitalStore, _encode_operation as _encode_digital_op
from src.agent_runtime.invest.graph import InvestRuntime
from src.agent_runtime.invest.models import InvestConfirmationError, InvestOperation
from src.agent_runtime.invest.store import InvestStore, _encode_operation as _encode_invest_op
from src.agent_runtime.privacy import (
    DetectionContext,
    EgressValidator,
    EntityCategory,
    PrivacyAuthSecretInputError,
    PrivacyBindingError,
    PrivacyClassifier,
    PrivacyDetector,
    PrivacyEgressViolationError,
    PrivacyEngine,
    PrivacyKeyError,
    PrivacyLogFilter,
    PrivacyPrincipal,
    PrivacyScope,
    PrivacyStorageError,
    StateCipher,
    TrustZone,
    sanitize_exception_message,
    sanitize_log_text,
)
from src.agent_runtime.rag.graph import RagGraph, RagHit
from src.agent_runtime.shared.sqlite_checkpointer import SqliteCheckpointSaver
from src.agent_runtime.shared.sqlite_utils import resolve_state_cipher
from src.agent_runtime.shared.vertex import VertexModel, VertexModelConfig
from src.agent_runtime.supervisor import Supervisor


class _CapturingSupervisorModel:
    """Фиксирует вызовы маршрутизатора и прерывает тест при непредвиденном обращении к LLM."""

    def __init__(self, *, reply: str = '{"route":"answer","text":"Готово."}') -> None:
        """Инициализирует журнал вызовов и фиксированный JSON-ответ модели."""
        self.calls: list[tuple[str, str]] = []
        self._reply = reply

    def generate(self, instruction: str, message: str) -> str:
        """Сохраняет переданные инструкцию и сообщение и возвращает ответ."""
        self.calls.append((instruction, message))
        return self._reply


class _StaticAttributeProvider:
    """Возвращает заданные известные атрибуты клиента для проверки расширения детектора."""

    def __init__(self, mapping: dict[str, dict[str, str]]) -> None:
        """Сохраняет карту атрибутов по идентификатору клиента."""
        self._mapping = mapping

    def get_user_attributes(self, client_id: str) -> dict[str, str]:
        """Возвращает словарь известных атрибутов для указанного клиента."""
        return dict(self._mapping.get(client_id, {}))


class _FakeRagSearch:
    """Возвращает подготовленные фрагменты базы знаний для проверки редактирования RAG."""

    def __init__(self, hits: tuple[RagHit, ...] | list[RagHit]) -> None:
        """Сохраняет кортеж фрагментов документа."""
        self._hits = tuple(hits)
        self.queries: list[str] = []

    def search(self, query: str) -> tuple[RagHit, ...]:
        """Фиксирует запрос к внешнему RAG и возвращает подготовленные выдержки."""
        self.queries.append(query)
        return self._hits


class _StrictBankModel:
    """Записывает банковский контекст и подставляет токен карты из полученного промпта."""

    def __init__(self, *, route: str = "bank") -> None:
        """Инициализирует журналы вызовов маршрутизатора и банковской модели."""
        self._route = route
        self.supervisor_calls: list[str] = []
        self.structured_calls: list[str] = []

    def generate(self, instruction: str, message: str) -> str:
        """Фиксирует вход маршрутизатора и выбирает банковскую ветку."""
        self.supervisor_calls.append(message)
        return json.dumps({"route": self._route})

    def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
        """Извлекает токен карты из промпта и формирует намерение перевода."""
        _ = instruction, response_schema
        self.structured_calls.append(message)
        match = re.search(r"\[CARD_\d+_[0-9a-f]{8}\]", message)
        dest = match.group(0) if match is not None else "4276********1111"
        return json.dumps(
            {
                "action": "transfer",
                "account_id": "acc-1",
                "transfer_type": "card",
                "destination": dest,
                "amount": "100.00",
            }
        )


class _PrivacyBankService:
    """Минимальный банковский сервис для проверки привязки §13 и исполнения перевода."""

    connection_id = "privacy-bank:1"
    environment = "simulation"
    capabilities = BankAdapterCapabilities(supports_tariff=False, supports_autopayments=False)

    def __init__(self) -> None:
        """Инициализирует один счёт, карту и счётчик отправленных переводов."""
        self.transfer_calls: list[dict[str, Any]] = []

    def get_accounts(self, client_id: str) -> tuple[BankAccount, ...]:
        """Возвращает активный рублёвый счёт указанного клиента."""
        return (
            BankAccount(
                id="acc-1",
                client_id=client_id,
                account_number="40817810000000000001",
                balance=Decimal("5000.00"),
                currency="RUB",
                tariff_id="tariff-1",
                status="active",
            ),
        )

    def get_cards(self, account_id: str) -> tuple[BankCard, ...]:
        """Возвращает одну активную карту счёта."""
        _ = account_id
        return (
            BankCard(
                id="card-1",
                account_id="acc-1",
                card_number="4276123456789012",
                status="active",
            ),
        )

    def transfer(self, **params: Any) -> BankTransferResult:
        """Регистрирует подтверждённый перевод без обращения к внешнему сервису."""
        self.transfer_calls.append(dict(params))
        return BankTransferResult(
            transaction_id="tx-privacy-1",
            status="completed",
            amount=Decimal(str(params["amount"])),
            currency="RUB",
            balance=Decimal("4900.00"),
        )


class _FixedInvestModel:
    """Возвращает заранее заданное инвестиционное намерение."""

    def __init__(self, intent: dict[str, Any]) -> None:
        """Сохраняет шаблон ответа модели."""
        self._intent = intent
        self.inputs: list[str] = []

    def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
        """Сохраняет вход модели и сериализует намерение."""
        _ = instruction, response_schema
        self.inputs.append(message)
        return json.dumps(self._intent)


class _PrivacyInvestService:
    """Минимальный инвестиционный адаптер для проверки привязки §13."""

    connection_id = "privacy-invest:1"

    def __init__(self) -> None:
        """Инициализирует счётчик реальных отправок и управляемый результат сверки."""
        self.execute_calls = 0
        self.reconcile_calls = 0
        self.reconcile_result: dict[str, Any] | None = None

    def get_portfolio(self, client_id: str) -> dict[str, list[dict[str, Any]]]:
        """Возвращает пустой портфель указанного клиента."""
        _ = client_id
        return {"deposits": [], "savings_accounts": [], "broker_accounts": []}

    def get_product_terms(self) -> dict[str, Any]:
        """Возвращает фиксированные ставки учебных продуктов."""
        return {"deposit_rates": {"6": "15.00"}, "savings_account_rate": "10.00"}

    def get_funding_accounts(self, client_id: str) -> list[dict[str, Any]]:
        """Возвращает активный рублёвый счёт указанного клиента."""
        return [
            {
                "id": "bank-1",
                "client_id": client_id,
                "status": "active",
                "balance": "10000.00",
                "currency": "RUB",
            }
        ]

    def get_strategies(self) -> list[dict[str, Any]]:
        """Возвращает пустой каталог стратегий."""
        return []

    def execute(self, operation: InvestOperation) -> dict[str, Any]:
        """Фиксирует вызов исполнения вклада."""
        _ = operation
        self.execute_calls += 1
        return {"deposit_id": "dep-1", "rate": "15.00"}

    def read_receipt(self, operation: InvestOperation) -> dict[str, Any] | None:
        """Читает ранее полученный результат без восстановления платежа."""
        self.reconcile_calls += 1
        return self.reconcile_result

    def reconcile(self, operation: InvestOperation) -> dict[str, Any] | None:
        """Возвращает настроенную квитанцию сверки."""
        _ = operation
        self.reconcile_calls += 1
        return self.reconcile_result


class _DigitalTokenModel:
    """Возвращает намерение перевода ЦР с подстановкой токена кошелька из промпта."""

    def __init__(self) -> None:
        """Инициализирует журнал входов модели."""
        self.inputs: list[str] = []

    def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
        """Подставляет найденный токен кошелька в ответ модели."""
        _ = instruction, response_schema
        self.inputs.append(message)
        match = re.search(r"\[(?:WALLET|CARD)_\d+_[0-9a-f]{8}\]", message)
        receiver = match.group(0) if match is not None else "bob"
        return json.dumps({"action": "transfer", "receiver_identifier": receiver, "amount": "150.00"})


class _PrivacyDigitalService:
    """Минимальный сервис цифрового рубля для проверки привязки §13."""

    connection_id = "privacy-digital:1"
    capabilities = DigitalAdapterCapabilities()

    def __init__(self) -> None:
        """Инициализирует счётчик выполненных операций."""
        self.execute_calls = 0

    def get_wallet(self, client_id: str) -> dict[str, Any]:
        """Возвращает активный кошелёк отправителя."""
        return {
            "id": "wallet-alice",
            "client_id": client_id,
            "wallet_number": "5123456789014321",
            "balance": "5000.00",
            "status": "active",
        }

    def get_transactions(self, wallet_id: str) -> list[dict[str, Any]]:
        """Возвращает пустую историю операций."""
        _ = wallet_id
        return []

    def get_smart_contracts(self, wallet_id: str) -> list[dict[str, Any]]:
        """Возвращает пустой список смарт-контрактов."""
        _ = wallet_id
        return []

    def get_smart_contract(self, contract_id: str) -> dict[str, Any]:
        """Возвращает заглушку карточки контракта."""
        return {"id": contract_id, "status": "active"}

    def get_contract_settlement(
        self,
        contract: dict[str, Any],
        *,
        require_local_hash: bool = True,
    ) -> dict[str, Any] | None:
        """Возвращает отсутствие расчётной квитанции."""
        _ = contract, require_local_hash
        return None

    def get_funding_accounts(self, client_id: str) -> list[dict[str, Any]]:
        """Возвращает рублёвый счёт финансирования клиента."""
        return [
            {
                "id": "bank-alice-1",
                "client_id": client_id,
                "account_number": "40817810000000000001",
                "balance": "10000.00",
                "currency": "RUB",
                "status": "active",
            }
        ]

    def lookup_wallet(self, identifier: str) -> dict[str, Any]:
        """Возвращает публичные данные кошелька получателя."""
        _ = identifier
        return {
            "id": "wallet-bob",
            "client_id": "bob",
            "wallet_number": "5987654321098765",
            "status": "active",
        }

    def execute(self, operation: Any) -> dict[str, Any]:
        """Фиксирует вызов исполнения операции цифрового рубля."""
        _ = operation
        self.execute_calls += 1
        return {"transaction_id": "dtx-1", "status": "completed"}

    def reconcile(self, operation: Any) -> dict[str, Any] | None:
        """Возвращает отсутствие квитанции при сверке."""
        _ = operation
        return None


def _run_privacy_binding_tamper_suite(
    *,
    prepare_draft: Any,
    confirm_draft: Any,
    tamper_details: Any,
    get_execute_count: Any,
    privacy_engine: PrivacyEngine,
    operation_id_fn: Any,
    client_id: str,
    thread_id: str,
    domain: str,
    draft_hash_fn: Any,
    token_needed: bool,
) -> None:
    """Проверяет все 6 сценариев срыва §13 привязки для заданного транзакционного домена."""
    # 1. Подмена подтверждаемых деталей после создания черновика -> исполнение заблокировано.
    draft1 = prepare_draft("t1")
    op1 = operation_id_fn(draft1)
    tamper_details(op1)
    confirm_draft(draft1, client_id=client_id)
    assert get_execute_count() == 0

    # 2. Подмена draft_hash или чужой client_id -> блокировка без вызова адаптера.
    draft2 = prepare_draft("t2")
    with pytest.raises((ValueError, PermissionError, InvestConfirmationError, DigitalConfirmationError)):
        confirm_draft(draft2, client_id="foreign-attacker")
    tampered_hash_draft = replace_draft_hash(draft2, "0" * 64)
    with pytest.raises((ValueError, InvestConfirmationError, DigitalConfirmationError)):
        confirm_draft(tampered_hash_draft, client_id=client_id)
    assert get_execute_count() == 0

    # 3. Удаление записи токена в privacy_mappings (для доменов с токенами ПДн).
    if token_needed:
        draft3 = prepare_draft("t3")
        with privacy_engine.store._write_tx() as db:
            db.execute("DELETE FROM privacy_mappings WHERE owner_client_id = ?", (client_id,))
        confirm_draft(draft3, client_id=client_id)
        assert get_execute_count() == 0

    # 4. Удаление записи из privacy_draft_bindings -> блокировка исполнения.
    draft4 = prepare_draft("t4")
    op4 = operation_id_fn(draft4)
    with privacy_engine.store._write_tx() as db:
        db.execute("DELETE FROM privacy_draft_bindings WHERE operation_id = ?", (op4,))
    confirm_draft(draft4, client_id=client_id)
    assert get_execute_count() == 0

    # 5. Просрочка expires_at в privacy_draft_bindings -> блокировка исполнения.
    draft5 = prepare_draft("t5")
    op5 = operation_id_fn(draft5)
    past_iso = (datetime.now(UTC) - timedelta(minutes=10)).isoformat()
    with privacy_engine.store._write_tx() as db:
        db.execute(
            "UPDATE privacy_draft_bindings SET expires_at = ? WHERE operation_id = ?",
            (past_iso, op5),
        )
    confirm_draft(draft5, client_id=client_id)
    assert get_execute_count() == 0

    # 6. Повторное использование после consumed=1 -> блокировка через verify_draft_binding.
    draft6 = prepare_draft("t6")
    op6 = operation_id_fn(draft6)
    with privacy_engine.store._write_tx() as db:
        db.execute("UPDATE privacy_draft_bindings SET consumed = 1 WHERE operation_id = ?", (op6,))
    confirm_draft(draft6, client_id=client_id)
    assert get_execute_count() == 0
    _ = thread_id, domain, draft_hash_fn


def replace_draft_hash(draft: dict[str, Any], new_hash: str) -> dict[str, Any]:
    """Возвращает копию результата черновика с подменённым ``draft_hash``."""
    copy_draft = json.loads(json.dumps(draft))
    copy_draft["confirmation"]["draft_hash"] = new_hash
    return copy_draft


def test_detector_categories_homoglyphs_false_positives_and_attribute_provider() -> None:
    """Проверяет распознавание RU/EN категорий ПДн, обфускации, подавление шума и провайдера."""
    detector = PrivacyDetector()
    samples: list[tuple[str, EntityCategory]] = [
        ("карта 4276 9999 0000 1111", EntityCategory.CARD),
        ("карта 4000 1111 2222 3333", EntityCategory.CARD),
        ("счёт 40817810000000000001", EntityCategory.ACCOUNT),
        ("IBAN DE89370400440532013000", EntityCategory.ACCOUNT),
        ("кошелёк 5987654321098765", EntityCategory.WALLET),
        ("телефон +7 999 123-45-67", EntityCategory.PHONE),
        ("почта alice.ivanova@example.test", EntityCategory.EMAIL),
        ("получатель Иванову Петру Сергеевичу", EntityCategory.PERSON),
        ("recipient John Smith", EntityCategory.PERSON),
        ("паспорт 4510 123456", EntityCategory.PASSPORT),
        ("СНИЛС 112-233-445 95", EntityCategory.SNILS),
        ("ИНН 7707083893 и 500100732259", EntityCategory.INN),
        ("ОГРН 1027700132195", EntityCategory.OGRN),
        ("БИК 044525225", EntityCategory.BIC),
        ("адрес г. Москва, ул. Ленина, д. 10, кв. 5", EntityCategory.ADDRESS),
        ("ООО \"Ромашка Плюс\"", EntityCategory.ORG),
        ("ip 203.0.113.42", EntityCategory.IP_ADDR),
        ("pаssw0rd: secret123", EntityCategory.AUTH_SECRET),
        ("CВV: 731", EntityCategory.AUTH_SECRET),
        ("получатель Ивaнoв Иван", EntityCategory.PERSON),
        ("карта 4276\u200b9999\u200b0000\u200b1111", EntityCategory.CARD),
    ]
    for text, expected_cat in samples:
        found = {span.category for span in detector.detect(text, context=DetectionContext())}
        assert expected_cat in found, f"Ожидалась категория {expected_cat.value} в '{text}', получено {found}"

    clean_text = (
        "Переведи 250.50 RUB 2025-02-06 и 1 000 000 рублей в Сбербанк или ВТБ "
        "по тикерам SBER, GAZP, LKOH, AAPL, OFZ26238 со счёта acc-1 на карту card-1"
    )
    assert detector.detect(clean_text, context=DetectionContext()) == []
    assert detector.detect("OFZ26238", context=DetectionContext()) == []
    assert detector.detect("acc-1", context=DetectionContext()) == []
    assert all(
        span.category != EntityCategory.AUTH_SECRET
        for span in detector.detect("код операции 4829", context=DetectionContext())
    )

    engine = PrivacyEngine.ephemeral(
        attribute_provider=_StaticAttributeProvider({"alice": {"person_name": "Зильберштейн Акакий"}})
    )
    try:
        principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "t-attr")
        dep = engine.depersonalize_text("Подарок для Зильберштейн Акакий", principal=principal)
        assert "Зильберштейн Акакий" not in dep.text
        assert "[PERSON_" in dep.text
        assert engine.personalize_text(dep.text, principal=principal, strict=True) == (
            "Подарок для Зильберштейн Акакий"
        )
    finally:
        engine.close()


def test_token_isolation_forged_and_obfuscated_tokens_across_principals_and_rag() -> None:
    """Проверяет стабильность токенов внутри диалога, изоляцию между клиентами/потоками и RAG."""
    engine = PrivacyEngine.ephemeral()
    try:
        p_alice_1 = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "t1")
        p_alice_2 = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "t2")
        p_bob_1 = PrivacyPrincipal("bob", PrivacyScope.DIALOG, "t1")

        dep1 = engine.depersonalize_text("Карта 4276 9999 0000 1111", principal=p_alice_1)
        dep1_repeat = engine.depersonalize_text("Повтор 4276999900001111", principal=p_alice_1)
        dep2 = engine.depersonalize_text("Карта 4276 9999 0000 1111", principal=p_alice_2)
        dep_bob = engine.depersonalize_text("Карта 4276 9999 0000 1111", principal=p_bob_1)

        tok_a1 = re.search(r"\[CARD_\d+_[0-9a-f]{8}\]", dep1.text)
        tok_a1_repeat = re.search(r"\[CARD_\d+_[0-9a-f]{8}\]", dep1_repeat.text)
        tok_a2 = re.search(r"\[CARD_\d+_[0-9a-f]{8}\]", dep2.text)
        tok_b1 = re.search(r"\[CARD_\d+_[0-9a-f]{8}\]", dep_bob.text)
        assert tok_a1 and tok_a1_repeat and tok_a2 and tok_b1
        assert tok_a1.group(0) == tok_a1_repeat.group(0)
        assert len({tok_a1.group(0), tok_a2.group(0), tok_b1.group(0)}) == 3

        assert engine.resolve_token(tok_a1.group(0), principal=p_alice_1, strict=True) == "4276 9999 0000 1111"
        assert engine.resolve_token(tok_a1.group(0), principal=p_bob_1, strict=False) == "[UNTRUSTED_REF]"
        with pytest.raises(PrivacyBindingError):
            engine.resolve_token(tok_a1.group(0), principal=p_bob_1, strict=True)
        with pytest.raises(PrivacyBindingError):
            engine.resolve_token(tok_a1.group(0), principal=p_alice_2, strict=True)

        forged = engine.depersonalize_text(
            "Подделка [CARD_1_deadbeef] и обфускация [\u200bCARD_1_deadbeef]",
            principal=p_alice_1,
            allow_existing_tokens=True,
        )
        assert "[CARD_1_deadbeef]" not in forged.text
        assert forged.text.count("[UNTRUSTED_REF]") == 2
        assert forged.neutralized_forged_count == 2

        rag = RagGraph(
            _FakeRagSearch(
                [
                    RagHit(
                        document_id="doc-1",
                        version="v1",
                        title="Тариф для [CARD_1_deadbeef]",
                        snippet="Секрет AIzaFakeTestKey1234567890abcd и Иванов Пётр",
                        source_url="https://docs.example.test/doc-1",
                    )
                ]
            ),
            privacy_engine=engine,
        )
        rag_res = rag.run("Тарифы")
        assert rag_res.status == "rag_results"
        assert "[UNTRUSTED_REF]" in rag_res.hits[0].title
        assert "[REDACTED_SECRET]" in rag_res.hits[0].snippet
        assert "AIzaFakeTestKey1234567890abcd" not in rag_res.hits[0].snippet
        assert "Иванов Пётр" not in rag_res.hits[0].snippet
    finally:
        engine.close()


@pytest.mark.parametrize(
    "secret_message",
    [
        "Мой пароль SecretPass123! для входа",
        "Пин-код 4829",
        "Пин-код карты 4829",
        "Код CVV 731 на обороте",
        "CVV от карты 731",
        "пароль от входа Qwerty123!",
        "Одноразовый код из смс 918273",
        "код из смс для входа 654321",
        "Ключ доступа AIzaFakeTestKey1234567890abcd",
        "Токен sk-test-fake0123456789abcdef",
        "Authorization: Bearer fake_token_abc1234567890",
        "JWT eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc123signature456789",
        "-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----",
        "Строка postgresql://svc:s3cr3tPass@db.example.test:5432/app",
    ],
)
def test_auth_secret_input_rejected_before_llm_and_checkpoint_and_redacted_in_rag(
    tmp_path: Path,
    secret_message: str,
) -> None:
    """Блокирует секреты аутентификации до вызова модели и checkpointer и редактирует их в RAG."""
    db_path = tmp_path / "secrets.sqlite3"
    cp = SqliteCheckpointSaver(db_path)
    model = _CapturingSupervisorModel()
    sup = Supervisor(model, checkpointer=cp)
    try:
        res = sup.run(secret_message, client_id="alice", thread_id="t-secret")
        assert res.status == "privacy_rejected"
        assert res.status not in execution.ERROR_STATUSES
        assert model.calls == []
        assert cp.get_tuple({"configurable": {"thread_id": "t-secret"}}) is None
        with closing(sqlite3.connect(db_path)) as conn:
            assert conn.execute("SELECT count(*) FROM checkpoints").fetchone()[0] == 0
            assert conn.execute("SELECT count(*) FROM checkpoint_blobs").fetchone()[0] == 0

        redacted = sup._privacy_engine.redact_rag_text(secret_message)
        assert "[REDACTED_SECRET]" in redacted
    finally:
        sup.close()
        cp.close()


def test_secret_phrase_connectors_non_secret_operation_code_and_wrapped_digits() -> None:
    """Проверяет связки секретов, исключение кода операции, обёрнутые реквизиты и подавление шума."""
    engine = PrivacyEngine.ephemeral()
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "t-wrap")
    try:
        for secret_phrase in (
            "Пин-код карты 4829",
            "CVV от карты 731",
            "пароль от входа Qwerty123!",
            "код из смс для входа 654321",
        ):
            with pytest.raises(PrivacyAuthSecretInputError):
                engine.scan_user_input_or_raise(secret_phrase, principal=principal)

        engine.scan_user_input_or_raise("код операции 4829", principal=principal)
        op_code_dep = engine.depersonalize_text("код операции 4829", principal=principal)
        assert "[REDACTED_SECRET]" not in op_code_dep.text
        assert "4829" in op_code_dep.text

        sup_model = _CapturingSupervisorModel()
        sup = Supervisor(sup_model)
        try:
            op_res = sup.run("код операции 4829", client_id="alice", thread_id="t-op-code")
            assert op_res.status == "answer"
            assert len(sup_model.calls) == 1
        finally:
            sup.close()

        wallet_dep = engine.depersonalize_text(
            "Переведи 25 ЦР на w5987--6543  2109\u20148765z срочно",
            principal=principal,
        )
        assert re.fullmatch(r"Переведи 25 ЦР на w\[WALLET_\d+_[0-9a-f]{8}\]z срочно", wallet_dep.text)
        assert "5987" not in wallet_dep.text and "8765" not in wallet_dep.text

        card_dep = engine.depersonalize_text("c4276123456789012x", principal=principal)
        assert re.fullmatch(r"c\[CARD_\d+_[0-9a-f]{8}\]x", card_dep.text)
        assert "4276" not in card_dep.text and "9012" not in card_dep.text

        clean_dep = engine.depersonalize_text("OFZ26238 и acc-1", principal=principal)
        assert clean_dep.text == "OFZ26238 и acc-1"
        assert clean_dep.had_entities is False
    finally:
        engine.close()


def test_privacy_key_lifecycle_memory_mode_aad_and_pickle_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверяет ключевые файлы, отказ без тихой перезаписи, :memory:, AAD и блокировку pickle."""
    custom_key = tmp_path / "keys" / "custom.privacy.key"
    db_custom = tmp_path / "custom.sqlite3"
    monkeypatch.setenv("AGENT_RUNTIME_PRIVACY_KEY_FILE", str(custom_key))
    engine = PrivacyEngine.from_db_path(db_custom)
    try:
        assert custom_key.exists()
        if os.name == "posix":
            assert stat.S_IMODE(custom_key.stat().st_mode) == 0o600
        cipher = engine.state_cipher
        sealed = cipher.encrypt_bytes(b"secret-payload", table="t", row_key="r1", client_id="alice")
        assert sealed.startswith(b"PENC1\x00")
        assert cipher.decrypt_bytes(sealed, table="t", row_key="r1", client_id="alice") == b"secret-payload"
        with pytest.raises(PrivacyStorageError):
            cipher.decrypt_bytes(sealed, table="other", row_key="r1", client_id="alice")
        with pytest.raises(PrivacyStorageError):
            cipher.decrypt_bytes(sealed, table="t", row_key="r2", client_id="alice")
        with pytest.raises(PrivacyStorageError):
            cipher.decrypt_bytes(sealed, table="t", row_key="r1", client_id="bob")
    finally:
        engine.close()

    # Режим :memory: не должен создавать файл ключа даже при AGENT_RUNTIME_PRIVACY_KEY_FILE.
    mem_key = tmp_path / "keys" / "never_created.key"
    monkeypatch.setenv("AGENT_RUNTIME_PRIVACY_KEY_FILE", str(mem_key))
    mem_cipher = resolve_state_cipher(":memory:")
    assert isinstance(mem_cipher, StateCipher)
    assert not mem_key.exists()

    # Дефолтный путь <db_path>.privacy.key и fail-closed при подмене/удалении/неверном размере.
    monkeypatch.delenv("AGENT_RUNTIME_PRIVACY_KEY_FILE", raising=False)
    default_db = tmp_path / "default_state.sqlite3"
    default_key = Path(f"{default_db}.privacy.key")
    e_def = PrivacyEngine.from_db_path(default_db)
    e_def.close()
    assert default_key.exists()
    original_key_bytes = default_key.read_bytes()

    # Подмена другим 32-байтным ключом -> PrivacyKeyError без перезаписи.
    wrong_bytes = bytes((original_key_bytes[0] ^ 0xFF,)) + original_key_bytes[1:]
    default_key.write_bytes(wrong_bytes)
    with pytest.raises(PrivacyKeyError):
        PrivacyEngine.from_db_path(default_db)
    assert default_key.read_bytes() == wrong_bytes

    # Повреждённый размер ключа -> PrivacyKeyError.
    default_key.write_bytes(b"short-key")
    with pytest.raises(PrivacyKeyError):
        PrivacyEngine.from_db_path(default_db)
    assert default_key.read_bytes() == b"short-key"

    # Отсутствующий ключ для существующей БД -> PrivacyKeyError без создания нового файла.
    default_key.unlink()
    with pytest.raises(PrivacyKeyError):
        PrivacyEngine.from_db_path(default_db)
    assert not default_key.exists()

    # Проверка симлинка в конфигурации.
    if hasattr(os, "symlink"):
        sym_key = tmp_path / "sym.key"
        real_target = tmp_path / "real.key"
        real_target.write_bytes(original_key_bytes)
        real_target.chmod(0o600)
        try:
            os.symlink(real_target, sym_key)
        except OSError:
            pass
        else:
            monkeypatch.setenv("AGENT_RUNTIME_PRIVACY_KEY_FILE", str(sym_key))
            monkeypatch.setenv("AGENT_RUNTIME_STATE_DB", str(default_db))
            with pytest.raises(PrivacyKeyError):
                execution.validate_configuration(require_model=False)

    # Возвращаем корректный ключ и проверяем pickle/нешифрованное состояние в SqliteCheckpointSaver.
    monkeypatch.delenv("AGENT_RUNTIME_PRIVACY_KEY_FILE", raising=False)
    default_key.write_bytes(original_key_bytes)
    if os.name == "posix":
        default_key.chmod(0o644)
        with pytest.raises(PrivacyKeyError):
            PrivacyEngine.from_db_path(default_db)
        default_key.chmod(0o600)
    cp = SqliteCheckpointSaver(default_db)
    try:
        with closing(sqlite3.connect(default_db)) as raw_conn:
            raw_conn.execute(
                """
                INSERT INTO checkpoints (
                    thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id,
                    type, checkpoint, metadata_type, metadata
                ) VALUES ('t-plain', '', '1', NULL, 'json', X'7b7d', 'json', X'7b7d')
                """
            )
            raw_conn.execute(
                """
                INSERT INTO checkpoints (
                    thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id,
                    type, checkpoint, metadata_type, metadata
                ) VALUES ('t-pkl', '', '1', NULL, 'pickle', X'800495', 'json', X'7b7d')
                """
            )
            raw_conn.commit()
        with pytest.raises(PrivacyStorageError):
            cp.get_tuple({"configurable": {"thread_id": "t-plain"}})
        with pytest.raises(ValueError, match="pickle"):
            cp.get_tuple({"configurable": {"thread_id": "t-pkl"}})
        with pytest.raises(ValueError, match="pickle"):
            list(cp.list({"configurable": {"thread_id": "t-pkl"}}))
    finally:
        cp.close()


def test_draft_binding_invariants_across_bank_invest_and_digital(tmp_path: Path) -> None:
    """Проверяет неизменность §13 привязки и блокировку подмены/просрочки/повтора в 3 доменах."""
    # 1. Банковская ветка.
    bank_db = tmp_path / "bank_sec13.sqlite3"
    bank_engine = PrivacyEngine.from_db_path(bank_db)
    bank_cp = SqliteCheckpointSaver(bank_db, state_cipher=bank_engine.state_cipher)
    bank_store = SqliteBankOperationStore(bank_db, state_cipher=bank_engine.state_cipher)
    bank_service = _PrivacyBankService()
    sup = Supervisor(
        _StrictBankModel(),
        bank_service=bank_service,
        checkpointer=bank_cp,
        operation_store=bank_store,
        privacy_engine=bank_engine,
    )
    try:
        def _prep_bank(tid: str) -> dict[str, Any]:
            """Создаёт банковский черновик для проверки §13 привязки."""
            res = sup.run(
                "Переведи 100 на карту 4276999900001111",
                client_id="alice",
                thread_id=tid,
            )
            assert res.status == "awaiting_confirmation"
            assert res.confirmation is not None
            return {"thread_id": tid, "confirmation": res.confirmation}

        def _confirm_bank(draft: dict[str, Any], *, client_id: str) -> None:
            """Подтверждает черновик и проверяет блокировку исполнения."""
            res = sup.resume(
                thread_id=draft["thread_id"],
                client_id=client_id,
                approved=True,
                operation_id=draft["confirmation"]["operation_id"],
                draft_hash=draft["confirmation"]["draft_hash"],
            )
            assert res.status == "bank_rejected"

        def _tamper_bank(op_id: str) -> None:
            """Подменяет реквизит получателя в зашифрованной записи операции."""
            rec = bank_store.get(op_id)
            assert rec is not None
            bad_params = dict(rec.execution_params)
            bad_params["destination"] = "4276000011112222"
            enc_params = bank_engine.state_cipher.encrypt_json(
                bad_params,
                table="bank_operations.execution_params_json",
                row_key=op_id,
                client_id=rec.client_id,
            )
            with closing(sqlite3.connect(bank_db)) as conn:
                conn.execute(
                    "UPDATE bank_operations SET execution_params_json = ? WHERE operation_id = ?",
                    (enc_params, op_id),
                )
                conn.commit()

        _run_privacy_binding_tamper_suite(
            prepare_draft=_prep_bank,
            confirm_draft=_confirm_bank,
            tamper_details=_tamper_bank,
            get_execute_count=lambda: len(bank_service.transfer_calls),
            privacy_engine=bank_engine,
            operation_id_fn=lambda d: d["confirmation"]["operation_id"],
            client_id="alice",
            thread_id="t-bank",
            domain="bank",
            draft_hash_fn=lambda d: d["confirmation"]["draft_hash"],
            token_needed=True,
        )
        # Дополнительная проверка прямого BankGraph.resume_draft после consume_draft_binding.
        bank_graph = BankGraph(privacy_engine=bank_engine)
        d_consume = _prep_bank("t-consume")
        op_c = d_consume["confirmation"]["operation_id"]
        rec_c = bank_store.get(op_c)
        assert rec_c is not None
        bank_engine.consume_draft_binding(
            operation_id=op_c,
            client_id="alice",
            thread_id="t-consume",
            domain="bank",
            draft_hash=rec_c.draft_hash,
            resolved_details=rec_c.execution_params,
        )
        ctx_c = BankRuntimeContext(
            client_id="alice",
            bank_service=bank_service,
            bank_model=_StrictBankModel(),
            operation_store=bank_store,
            privacy_engine=bank_engine,
        )
        with bank_engine.use_principal(PrivacyPrincipal("alice", PrivacyScope.DIALOG, "t-consume")):
            out_c = bank_graph.resume_draft(op_c, approved=True, draft_hash=rec_c.draft_hash, context=ctx_c)
        assert out_c["status"] == "bank_rejected"
        assert len(bank_service.transfer_calls) == 0
    finally:
        sup.close()
        bank_store.close()
        bank_cp.close()
        bank_engine.close()

    # 2. Инвестиционная ветка.
    invest_db = tmp_path / "invest_sec13.sqlite3"
    invest_engine = PrivacyEngine.from_db_path(invest_db)
    invest_store = InvestStore(invest_db, state_cipher=invest_engine.state_cipher)
    invest_service = _PrivacyInvestService()
    invest_rt = InvestRuntime(
        invest_service,
        invest_store,
        _FixedInvestModel({"action": "open_deposit", "bank_account_id": "bank-1", "amount": "1200.00", "term_months": 6}),
        privacy_engine=invest_engine,
    )
    try:
        def _prep_invest(tid: str) -> dict[str, Any]:
            """Создаёт инвестиционный черновик для проверки §13 привязки."""
            res = invest_rt.run("Открой вклад 1200 на 6 месяцев", client_id="alice", thread_id=tid)
            assert res["status"] == "awaiting_confirmation"
            return res

        def _confirm_invest(draft: dict[str, Any], *, client_id: str) -> None:
            """Подтверждает черновик и проверяет отклонение операции."""
            res = invest_rt.resume(
                client_id=client_id,
                thread_id=draft["thread_id"],
                approved=True,
                operation_id=draft["confirmation"]["operation_id"],
                draft_hash=draft["confirmation"]["draft_hash"],
            )
            assert res["status"] == "operation_rejected"

        def _tamper_invest(op_id: str) -> None:
            """Подменяет сумму вклада в сохранённом черновике."""
            op = invest_store.get(op_id)
            assert op is not None
            new_details = json.loads(json.dumps(op.details))
            new_details["request"]["amount"] = "9999.00"
            tampered_op = replace(op, details=new_details)
            from src.agent_runtime.invest.models import draft_digest as invest_digest

            tampered_op = replace(tampered_op, draft_hash=invest_digest(tampered_op))
            encoded = _encode_invest_op(tampered_op, state_cipher=invest_engine.state_cipher)
            with closing(sqlite3.connect(invest_db)) as conn:
                conn.execute(
                    "UPDATE invest_operations SET draft_hash = ?, payload = ? WHERE operation_id = ?",
                    (tampered_op.draft_hash, encoded, op_id),
                )
                conn.commit()

        # Обновлённый draft_hash хранится в store, но передадим актуальный для проверки срыва в confirm.
        def _confirm_invest_after_tamper(draft: dict[str, Any], *, client_id: str) -> None:
            """Повторно отправляет актуальный draft_hash при подмене деталей в БД."""
            op = invest_store.get(draft["confirmation"]["operation_id"])
            assert op is not None
            current_draft = replace_draft_hash(draft, op.draft_hash)
            _confirm_invest(current_draft, client_id=client_id)

        _run_privacy_binding_tamper_suite(
            prepare_draft=_prep_invest,
            confirm_draft=lambda d, client_id: (
                _confirm_invest_after_tamper(d, client_id=client_id)
                if client_id == "alice" and d["confirmation"]["draft_hash"] != "0" * 64
                else _confirm_invest(d, client_id=client_id)
            ),
            tamper_details=_tamper_invest,
            get_execute_count=lambda: invest_service.execute_calls,
            privacy_engine=invest_engine,
            operation_id_fn=lambda d: d["confirmation"]["operation_id"],
            client_id="alice",
            thread_id="t-inv",
            domain="invest",
            draft_hash_fn=lambda d: d["confirmation"]["draft_hash"],
            token_needed=False,
        )
    finally:
        invest_rt.close()
        invest_store.close()
        invest_engine.close()

    # 3. Ветка цифрового рубля.
    digital_db = tmp_path / "digital_sec13.sqlite3"
    digital_engine = PrivacyEngine.from_db_path(digital_db)
    digital_store = DigitalStore(digital_db, state_cipher=digital_engine.state_cipher)
    digital_service = _PrivacyDigitalService()
    digital_rt = DigitalRuntime(
        digital_service,
        digital_store,
        _DigitalTokenModel(),
        privacy_engine=digital_engine,
    )
    try:
        def _prep_digital(tid: str) -> dict[str, Any]:
            """Создаёт черновик цифрового рубля для проверки §13 привязки."""
            res = digital_rt.run("Переведи 150 ЦР на 5987654321098765", client_id="alice", thread_id=tid)
            assert res["status"] == "awaiting_confirmation"
            return res

        def _confirm_digital(draft: dict[str, Any], *, client_id: str) -> None:
            """Подтверждает черновик и проверяет отклонение операции."""
            res = digital_rt.resume(
                client_id=client_id,
                thread_id=draft["thread_id"],
                approved=True,
                operation_id=draft["confirmation"]["operation_id"],
                draft_hash=draft["confirmation"]["draft_hash"],
            )
            assert res["status"] == "operation_rejected"

        def _tamper_digital(op_id: str) -> None:
            """Подменяет сумму перевода ЦР в сохранённом черновике."""
            op = digital_store.get(op_id)
            assert op is not None
            new_details = json.loads(json.dumps(op.details))
            new_details["amount"] = "9999.00"
            from src.agent_runtime.digital.models import draft_digest as digital_digest

            tampered = replace(op, details=new_details)
            tampered = replace(tampered, draft_hash=digital_digest(tampered))
            encoded = _encode_digital_op(tampered, state_cipher=digital_engine.state_cipher)
            with closing(sqlite3.connect(digital_db)) as conn:
                conn.execute(
                    "UPDATE digital_operations SET draft_hash = ?, payload = ? WHERE operation_id = ?",
                    (tampered.draft_hash, encoded, op_id),
                )
                conn.commit()

        def _confirm_digital_after_tamper(draft: dict[str, Any], *, client_id: str) -> None:
            """Повторно отправляет актуальный draft_hash при подмене деталей в БД."""
            op = digital_store.get(draft["confirmation"]["operation_id"])
            assert op is not None
            current_draft = replace_draft_hash(draft, op.draft_hash)
            _confirm_digital(current_draft, client_id=client_id)

        _run_privacy_binding_tamper_suite(
            prepare_draft=_prep_digital,
            confirm_draft=lambda d, client_id: (
                _confirm_digital_after_tamper(d, client_id=client_id)
                if client_id == "alice" and d["confirmation"]["draft_hash"] != "0" * 64
                else _confirm_digital(d, client_id=client_id)
            ),
            tamper_details=_tamper_digital,
            get_execute_count=lambda: digital_service.execute_calls,
            privacy_engine=digital_engine,
            operation_id_fn=lambda d: d["confirmation"]["operation_id"],
            client_id="alice",
            thread_id="t-dig",
            domain="digital",
            draft_hash_fn=lambda d: d["confirmation"]["draft_hash"],
            token_needed=True,
        )
    finally:
        digital_rt.close()
        digital_store.close()
        digital_engine.close()


def test_vertex_model_egress_boundary_blocks_leaks_before_sdk(monkeypatch: pytest.MonkeyPatch) -> None:
    """Гарантирует, что EgressValidator блокирует ПДн/маски/секреты/схемы до вызова Vertex SDK."""
    for env_key in ("VERTEXAI_CREDENTIALS", "VERTEXAI_API_BASE", "VERTEX_CREDENTIALS", "VERTEX_API_BASE"):
        monkeypatch.delenv(env_key, raising=False)

    engine = PrivacyEngine.ephemeral()
    sdk_calls: list[dict[str, Any]] = []
    model = VertexModel(
        VertexModelConfig(project="test-proj", model="vertex_ai/gemini-4-neon", location="global"),
        egress_validator=EgressValidator(engine.store),
    )

    def _fake_complete(*args: Any, **kwargs: Any) -> Any:
        """Фиксирует реальное обращение к транспорту модели и возвращает валидный ответ."""
        sdk_calls.append({"args": args, "kwargs": kwargs})
        return SimpleNamespace(
            choices=[
                SimpleNamespace(
                    finish_reason="stop",
                    message=SimpleNamespace(
                        role="assistant",
                        content='{"route":"answer","text":"ok"}',
                        tool_calls=None,
                        function_call=None,
                    ),
                )
            ]
        )

    monkeypatch.setattr(model, "_complete", _fake_complete)

    try:
        principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "t-egress")
        dep = engine.depersonalize_text(
            "Переведи на карту 4276 9999 0000 1111 для Иванова Петра",
            principal=principal,
        )
        clean_schema = {
            "type": "object",
            "required": ["route"],
            "properties": {"route": {"type": "string", "enum": ["answer"]}},
        }
        with engine.use_principal(principal):
            out1 = model.generate_structured("Маршрутизируй запрос", dep.text, response_schema=clean_schema)
            out2 = model.generate("Маршрутизируй запрос", "Покажи баланс за 2025-02-06")
        assert '"route":"answer"' in out1 and '"route":"answer"' in out2
        assert len(sdk_calls) == 2

        blocked_cases = [
            ("Инструкция", "Переведи на карту 4276 9999 0000 1111", clean_schema),
            ("Инструкция", "Переведи Иванову Петру Сергеевичу", clean_schema),
            ("Инструкция", "Позвони +7 999 123-45-67", clean_schema),
            ("Инструкция", "Код CVV 731", clean_schema),
            ("Инструкция", "Ключ sk-test-fake0123456789abcdef", clean_schema),
            ("Инструкция", "Карта 4276********1111", clean_schema),
            ("Инструкция", "Счёт ****0001", clean_schema),
            ("Инструкция", "Кошелёк 5987********8765", clean_schema),
            ("Инструкция", "Токен [CARD_1_deadbeef]", clean_schema),
            ("Подсказка 4276********1111", "Чистый запрос", clean_schema),
            (
                "Инструкция",
                "Чистый запрос",
                {
                    "type": "object",
                    "properties": {"dst": {"type": "string", "description": "Карта 4276 9999 0000 1111"}},
                },
            ),
        ]
        with engine.use_principal(principal):
            for instr, msg, schema in blocked_cases:
                with pytest.raises(PrivacyEgressViolationError):
                    model.generate_structured(instr, msg, response_schema=schema)
            with pytest.raises(PrivacyEgressViolationError):
                model.generate("Инструкция", "Карта 4276 9999 0000 1111")
        # Ни одна заблокированная попытка не дошла до _complete.
        assert len(sdk_calls) == 2
    finally:
        engine.close()


def test_privacy_log_filter_and_validation_error_sanitization() -> None:
    """Фильтрует ПДн/секреты в логах без дублей и скрывает input_value Pydantic ValidationError."""
    class _StrictPayload(BaseModel):
        """Проверяет строгий тип суммы для генерации реальной ValidationError."""

        model_config = ConfigDict(strict=True)
        amount: int = Field(gt=0)

    secret_val = "AIzaFakeTestKey1234567890abcd"
    raw_card = "4276999900001111"
    with pytest.raises(ValidationError) as exc_info:
        _StrictPayload.model_validate({"amount": f"{raw_card}-{secret_val}"})

    raw_error_text = str(exc_info.value)
    assert raw_card in raw_error_text and secret_val in raw_error_text

    safe_err = sanitize_exception_message(exc_info.value)
    assert raw_card not in safe_err
    assert secret_val not in safe_err
    assert "input_value" not in safe_err
    assert "amount" in safe_err

    safe_log = sanitize_log_text(f"Ошибка карты {raw_card} и 4276********1111 с {secret_val}")
    assert raw_card not in safe_log
    assert "4276********1111" not in safe_log
    assert secret_val not in safe_log
    assert "[REDACTED_SECRET]" in safe_log

    logger = logging.getLogger("src.agent_runtime.test_privacy_log")
    logger.handlers.clear()
    logger.filters.clear()
    records: list[str] = []

    class _ListHandler(logging.Handler):
        """Собирает отформатированные сообщения журнала."""

        def emit(self, record: logging.LogRecord) -> None:
            """Сохраняет строку отформатированного события журнала."""
            records.append(self.format(record))

    handler = _ListHandler()
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.addFilter(PrivacyLogFilter())

    execution.install_privacy_log_filter()
    execution.install_privacy_log_filter()
    runtime_logger = logging.getLogger("src.agent_runtime")
    assert sum(isinstance(f, PrivacyLogFilter) for f in runtime_logger.filters) == 1

    try:
        raise ValueError(f"Пароль {secret_val} карты {raw_card}")
    except ValueError:
        logger.exception("Сбой на %s и %s", raw_card, secret_val)

    assert len(records) == 1
    rendered = records[0]
    assert raw_card not in rendered
    assert secret_val not in rendered
    assert "[REDACTED_SECRET]" in rendered


def test_invest_reconcile_after_consumed_binding_and_tamper_protection(tmp_path: Path) -> None:
    """Допускает повторную сверку уже погашенной привязки и блокирует подмену или повторный запуск."""
    invest_db = tmp_path / "invest_reconcile_consumed.sqlite3"
    invest_engine = PrivacyEngine.from_db_path(invest_db)
    invest_store = InvestStore(invest_db, state_cipher=invest_engine.state_cipher)
    invest_service = _PrivacyInvestService()
    invest_service.reconcile_result = {"deposit_id": "dep-1", "rate": "15.00"}
    invest_rt = InvestRuntime(
        invest_service,
        invest_store,
        _FixedInvestModel({"action": "open_deposit", "bank_account_id": "bank-1", "amount": "1200.00", "term_months": 6}),
        privacy_engine=invest_engine,
    )
    try:
        draft = invest_rt.run("Открой вклад 1200 на 6 месяцев", client_id="alice", thread_id="t-rec-ok")
        assert draft["status"] == "awaiting_confirmation"
        op_id = draft["confirmation"]["operation_id"]
        draft_hash = draft["confirmation"]["draft_hash"]

        completed = invest_rt.resume(
            client_id="alice",
            thread_id="t-rec-ok",
            approved=True,
            operation_id=op_id,
            draft_hash=draft_hash,
        )
        assert completed["status"] == "operation_completed"
        assert invest_service.execute_calls == 1

        stored_done = invest_store.get(op_id)
        assert stored_done is not None

        # 1. При allow_consumed=False (по умолчанию) повторное подтверждение или проверка запрещены.
        with pytest.raises(PrivacyBindingError):
            invest_engine.verify_draft_binding(
                operation_id=op_id,
                client_id="alice",
                thread_id="t-rec-ok",
                domain="invest",
                draft_hash=draft_hash,
                resolved_details=stored_done.details,
                consume=False,
            )

        reverted = replace(stored_done, status="draft")
        reverted_enc = _encode_invest_op(reverted, state_cipher=invest_engine.state_cipher)
        with closing(sqlite3.connect(invest_db)) as conn:
            conn.execute(
                "UPDATE invest_operations SET status = 'draft', payload = ? WHERE operation_id = ?",
                (reverted_enc, op_id),
            )
            conn.commit()
        blocked_resume = invest_rt.resume(
            client_id="alice",
            thread_id="t-rec-ok",
            approved=True,
            operation_id=op_id,
            draft_hash=draft_hash,
        )
        assert blocked_resume["status"] == "operation_rejected"
        assert invest_service.execute_calls == 1

        # 2. Возврат завершённой операции в uncertain: повторная сверка проходит, execute не повторяется.
        uncertain_op = replace(stored_done, status="uncertain")
        uncertain_enc = _encode_invest_op(uncertain_op, state_cipher=invest_engine.state_cipher)
        with closing(sqlite3.connect(invest_db)) as conn:
            conn.execute(
                "UPDATE invest_operations SET status = 'uncertain', payload = ? WHERE operation_id = ?",
                (uncertain_enc, op_id),
            )
            conn.commit()

        reconciled = invest_rt.reconcile_operation(op_id, client_id="alice")
        assert reconciled["status"] == "operation_completed"
        assert invest_service.execute_calls == 1
        assert invest_service.reconcile_calls == 1

        # 3. Подмена details в БД при возврате в uncertain по-прежнему отклоняется при сверке.
        tampered_details = json.loads(json.dumps(stored_done.details))
        tampered_details["request"]["amount"] = "9999.00"
        from src.agent_runtime.invest.models import draft_digest as invest_digest

        tampered_op = replace(stored_done, status="uncertain", details=tampered_details)
        tampered_op = replace(tampered_op, draft_hash=invest_digest(tampered_op))
        tampered_enc = _encode_invest_op(tampered_op, state_cipher=invest_engine.state_cipher)
        with closing(sqlite3.connect(invest_db)) as conn:
            conn.execute(
                "UPDATE invest_operations SET status = 'uncertain', draft_hash = ?, payload = ? WHERE operation_id = ?",
                (tampered_op.draft_hash, tampered_enc, op_id),
            )
            conn.commit()

        rejected_reconcile = invest_rt.reconcile_operation(op_id, client_id="alice")
        assert rejected_reconcile["status"] == "operation_rejected"
        assert invest_service.reconcile_calls == 1
    finally:
        invest_rt.close()
        invest_store.close()
        invest_engine.close()


def test_detector_sentence_boundaries_preposition_fio_and_legacy_stage1_upgrade(tmp_path: Path) -> None:
    """Проверяет границы предложений для ПДн, падежные ФИО после предлогов и совместимость с БД этапа 1."""
    detector = PrivacyDetector()
    clf = PrivacyClassifier()
    text = (
        "Для Марии Сергеевне Кузнецовой на кошелёк цр 5987654321098765; "
        "ОГРН 1027700132195. СНИЛС 112-233-445 95, email test.user@example.org. IP 192.168.10.25."
    )
    spans = clf.classify_and_resolve(detector.detect(text, context=DetectionContext()), text=text)
    by_cat = [(s.category, s.raw_text) for s in spans]
    assert (EntityCategory.PERSON, "Марии Сергеевне Кузнецовой") in by_cat
    assert (EntityCategory.WALLET, "5987654321098765") in by_cat
    assert (EntityCategory.OGRN, "1027700132195") in by_cat
    assert (EntityCategory.SNILS, "112-233-445 95") in by_cat
    assert (EntityCategory.EMAIL, "test.user@example.org") in by_cat
    assert (EntityCategory.IP_ADDR, "192.168.10.25") in by_cat

    # Унаследованная БД этапа 1 (plaintext checkpoints и operations до создания privacy_keys) -> чтение без потери данных.
    legacy_db = tmp_path / "legacy_stage1.sqlite3"
    ckpt_blob = json.dumps(
        {"v": 1, "ts": "2026-10-01T00:00:00Z", "id": "1", "channel_versions": {"message": "1"}, "versions_seen": {}}
    ).encode("utf-8")
    meta_blob = json.dumps({"source": "input", "step": 0, "parents": {}}).encode("utf-8")
    msg_blob = json.dumps("Привет из этапа 1", ensure_ascii=False).encode("utf-8")
    with closing(sqlite3.connect(legacy_db)) as raw:
        raw.executescript(
            """
            CREATE TABLE checkpoints (
                thread_id TEXT NOT NULL,
                checkpoint_ns TEXT NOT NULL DEFAULT '',
                checkpoint_id TEXT NOT NULL,
                parent_checkpoint_id TEXT,
                type TEXT NOT NULL,
                checkpoint BLOB NOT NULL,
                metadata_type TEXT NOT NULL,
                metadata BLOB NOT NULL,
                PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id)
            );
            CREATE TABLE checkpoint_blobs (
                thread_id TEXT NOT NULL,
                checkpoint_ns TEXT NOT NULL DEFAULT '',
                channel TEXT NOT NULL,
                version TEXT NOT NULL,
                type TEXT NOT NULL,
                blob BLOB,
                PRIMARY KEY (thread_id, checkpoint_ns, channel, version)
            );
            CREATE TABLE checkpoint_writes (
                thread_id TEXT NOT NULL,
                checkpoint_ns TEXT NOT NULL DEFAULT '',
                checkpoint_id TEXT NOT NULL,
                task_id TEXT NOT NULL,
                idx INTEGER NOT NULL,
                channel TEXT NOT NULL,
                type TEXT NOT NULL,
                blob BLOB NOT NULL,
                task_path TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (thread_id, checkpoint_ns, checkpoint_id, task_id, idx)
            );
            CREATE TABLE digital_dialog_context (
                thread_id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                payload TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );
            """
        )
        raw.execute(
            """
            INSERT INTO checkpoints (
                thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id,
                type, checkpoint, metadata_type, metadata
            ) VALUES ('legacy-thr', '', '1', NULL, 'json', ?, 'json', ?)
            """,
            (ckpt_blob, meta_blob),
        )
        raw.execute(
            """
            INSERT INTO checkpoint_blobs (thread_id, checkpoint_ns, channel, version, type, blob)
            VALUES ('legacy-thr', '', 'message', '1', 'json', ?)
            """,
            (msg_blob,),
        )
        raw.execute(
            """
            INSERT INTO digital_dialog_context (thread_id, client_id, payload, updated_at)
            VALUES ('legacy-thr', 'alice', '{"receiver_identifier":"Иван Петров +7 999 123-45-67"}', '2026-10-01T00:00:00Z')
            """
        )
        raw.commit()

    cp = SqliteCheckpointSaver(legacy_db)
    dig_store = DigitalStore(legacy_db, state_cipher=cp._state_cipher)
    try:
        assert cp._state_cipher.legacy_compat is True
        restored = cp.get_tuple({"configurable": {"thread_id": "legacy-thr"}})
        assert restored is not None
        assert restored.checkpoint["channel_values"]["message"] == "Привет из этапа 1"
        ctx = dig_store.get_dialog_context("legacy-thr", "alice")
        assert ctx == {"receiver_identifier": "Иван Петров +7 999 123-45-67"}

        # Повторное сохранение и чтение legacy ПДн перед моделью использует PENC1: и токенизацию.
        engine = PrivacyEngine.from_db_path(legacy_db)
        try:
            dep_ctx = engine.depersonalize_structured(
                ctx,
                principal=PrivacyPrincipal("alice", PrivacyScope.DIALOG, "legacy-thr"),
                trust_zone=TrustZone.USER_INPUT,
            )
            assert "Иван Петров" not in json.dumps(dep_ctx, ensure_ascii=False)
            assert "+7 999 123-45-67" not in json.dumps(dep_ctx, ensure_ascii=False)
        finally:
            engine.close()

        dig_store.save_dialog_context("legacy-thr", "alice", {"amount": "100.00"})
        with closing(sqlite3.connect(legacy_db)) as conn:
            row = conn.execute(
                "SELECT payload FROM digital_dialog_context WHERE thread_id = 'legacy-thr'"
            ).fetchone()
            assert row is not None and str(row[0]).startswith("PENC1:")
    finally:
        dig_store.close()
        cp.close()
