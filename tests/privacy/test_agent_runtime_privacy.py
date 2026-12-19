"""Проверяет подсистему защиты ПДн, секретов, ключей, шифрования PostgreSQL, egress LLM и привязок §13."""

from __future__ import annotations

from contextlib import closing
from datetime import UTC, datetime, timedelta
import hashlib
import json
import logging
import os
from pathlib import Path
import re
from tests.helpers import pg_support
import stat
from types import SimpleNamespace
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, ValidationError
import pytest

from src.agent_runtime.agents.supervisor import execution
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
from src.agent_runtime.agents.knowledge.graph import KnowledgeAgent
from src.agent_runtime.storage.checkpointer import PostgresCheckpointSaver
from src.agent_runtime.storage.postgres import resolve_state_cipher
from src.agent_runtime.llm.vertex import VertexModel, VertexModelConfig
from src.agent_runtime.agents.supervisor.graph import Supervisor
from src.agent_runtime.tools.connectors.gateway import ExternalUncertain
from src.agent_runtime.tools.connectors.runtime import DynamicRuntime, _owner as _dynamic_owner
from src.common.wire.connector import ExternalTool, WireResult, canonical_json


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


def _dynamic_transfer_tool(*, supports_status: bool = True) -> ExternalTool:
    """Создаёт описание внешнего платёжного инструмента для проверки привязки §13."""
    schema = {
        "type": "object",
        "properties": {
            "destination": {"type": "string"},
            "amount": {"type": "string"},
            "note": {"type": "string"},
        },
        "required": ["destination", "amount"],
        "additionalProperties": False,
    }
    return ExternalTool(
        tool_id="privacy.transfer",
        domain="bank",
        version=1,
        description="Тестовый внешний перевод",
        effect="write",
        input_schema=schema,
        output_schema={
            "type": "object",
            "properties": {"tx_id": {"type": "string"}, "status": {"type": "string"}},
            "additionalProperties": False,
        },
        connection_id="privacy-conn:1",
        provider_id="privacy-provider",
        owners=["alice"],
        kind="api",
        digest="a" * 64,
        supports_status=supports_status,
        supports_cancel=False,
        disclose={"destination": "card"},
    )


class _PrivacyDynamicGateway:
    """Минимальный шлюз коннектора для проверки §13 привязки и сверки статуса."""

    def __init__(self, tool: ExternalTool) -> None:
        """Инициализирует инструмент, журнал вызовов и управляемый сбой отправки."""
        self.tool = tool
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self.execute_uncertain = False
        self.status_uncertain = False

    @property
    def execute_count(self) -> int:
        """Возвращает число фактических попыток отправки ``execute``."""
        return sum(1 for method, _, _ in self.calls if method == "execute")

    @property
    def status_count(self) -> int:
        """Возвращает число запросов сверки статуса ``get_status``."""
        return sum(1 for method, _, _ in self.calls if method == "get_status")

    def available(self, client_id: str) -> dict[str, ExternalTool]:
        """Возвращает тестовый инструмент для владельца ``alice``."""
        if client_id != "alice":
            return {}
        return {self.tool.tool_id: self.tool}

    def call(
        self,
        tool: ExternalTool,
        *,
        client_id: str,
        arguments: dict[str, Any],
        operation_id: str,
        method: str = "execute",
        confirmed: bool = False,
    ) -> WireResult:
        """Регистрирует вызов внешнего инструмента без сетевых запросов."""
        _ = tool, client_id, confirmed
        self.calls.append((method, operation_id, dict(arguments)))
        if method == "execute" and self.execute_uncertain:
            raise ExternalUncertain("таймаут внешнего провайдера")
        if method == "get_status" and self.status_uncertain:
            raise ExternalUncertain("сверка статуса временно недоступна")
        return WireResult(
            operation_id=operation_id,
            status="succeeded",
            data={"tx_id": "tx-privacy-1", "status": "completed"},
        )


def _run_privacy_binding_tamper_suite(
    *,
    prepare_draft: Any,
    confirm_draft: Any,
    tamper_details: Any,
    get_execute_count: Any,
    privacy_engine: PrivacyEngine,
    operation_id_fn: Any,
    client_id: str,
    token_needed: bool,
) -> None:
    """Проверяет все 6 сценариев срыва §13 привязки для подтверждаемой операции."""
    # 1. Подмена подтверждаемых деталей после создания черновика -> исполнение заблокировано.
    draft1 = prepare_draft("t1")
    op1 = operation_id_fn(draft1)
    tampered1 = tamper_details(op1, draft1)
    confirm_draft(tampered1, client_id=client_id)
    assert get_execute_count() == 0

    # 2. Чужой client_id и подмена draft_hash -> блокировка без вызова адаптера.
    draft2 = prepare_draft("t2")
    with pytest.raises((ValueError, PermissionError)):
        confirm_draft(draft2, client_id="foreign-attacker")
    tampered_hash_draft = replace_draft_hash(draft2, "0" * 64)
    confirm_draft(tampered_hash_draft, client_id=client_id)
    assert get_execute_count() == 0

    # 3. Удаление записи токена в privacy_mappings.
    if token_needed:
        draft3 = prepare_draft("t3")
        with privacy_engine.store._write_tx() as db:
            db.execute("DELETE FROM privacy_mappings WHERE owner_client_id = %s", (client_id,))
        confirm_draft(draft3, client_id=client_id)
        assert get_execute_count() == 0

    # 4. Удаление записи из privacy_draft_bindings -> блокировка исполнения.
    draft4 = prepare_draft("t4")
    op4 = operation_id_fn(draft4)
    with privacy_engine.store._write_tx() as db:
        db.execute("DELETE FROM privacy_draft_bindings WHERE operation_id = %s", (op4,))
    confirm_draft(draft4, client_id=client_id)
    assert get_execute_count() == 0

    # 5. Просрочка expires_at в privacy_draft_bindings -> блокировка исполнения.
    draft5 = prepare_draft("t5")
    op5 = operation_id_fn(draft5)
    past_iso = (datetime.now(UTC) - timedelta(minutes=10)).isoformat()
    with privacy_engine.store._write_tx() as db:
        db.execute(
            "UPDATE privacy_draft_bindings SET expires_at = %s WHERE operation_id = %s",
            (past_iso, op5),
        )
    confirm_draft(draft5, client_id=client_id)
    assert get_execute_count() == 0

    # 6. Повторное использование после consumed=1 -> блокировка через verify_draft_binding.
    draft6 = prepare_draft("t6")
    op6 = operation_id_fn(draft6)
    with privacy_engine.store._write_tx() as db:
        db.execute("UPDATE privacy_draft_bindings SET consumed = 1 WHERE operation_id = %s", (op6,))
    confirm_draft(draft6, client_id=client_id)
    assert get_execute_count() == 0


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

    engine = PrivacyEngine.for_runtime(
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
    engine = PrivacyEngine.for_runtime()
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

        with engine.use_principal(p_alice_1):
            fact, = KnowledgeAgent._facts({"hits": [{
                "document_id": "doc-1",
                "version": "v1",
                "title": "Тариф для [CARD_1_deadbeef]",
                "snippet": "Секрет AIzaFakeTestKey1234567890abcd и Иванов Пётр",
                "source_url": "https://docs.example.test/doc-1",
            }]}, "rag")
        assert "[UNTRUSTED_REF]" in fact["title"]
        assert "[REDACTED_SECRET]" in fact["quote"]
        assert "AIzaFakeTestKey1234567890abcd" not in fact["quote"]
        assert "Иванов Пётр" not in fact["quote"]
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
    db_path = tmp_path / "secrets"
    cp = PostgresCheckpointSaver(db_path)
    model = _CapturingSupervisorModel()
    sup = Supervisor(model, checkpointer=cp)
    try:
        res = sup.run(secret_message, client_id="alice", thread_id="t-secret")
        assert res.status == "privacy_rejected"
        assert res.status not in execution.ERROR_STATUSES
        assert model.calls == []
        assert cp.get_tuple({"configurable": {"thread_id": "t-secret"}}) is None
        with closing(pg_support.connect(db_path)) as conn:
            assert conn.execute("SELECT count(*) FROM checkpoints").fetchone()[0] == 0
            assert conn.execute("SELECT count(*) FROM checkpoint_blobs").fetchone()[0] == 0

        redacted = sup._privacy_engine.redact_rag_text(secret_message)
        assert "[REDACTED_SECRET]" in redacted
    finally:
        sup.close()
        cp.close()


def test_secret_phrase_connectors_non_secret_operation_code_and_wrapped_digits() -> None:
    """Проверяет связки секретов, исключение кода операции, обёрнутые реквизиты и подавление шума."""
    engine = PrivacyEngine.for_runtime()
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


def test_privacy_key_lifecycle_aad_and_pickle_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверяет ключевые файлы, отказ без тихой перезаписи, AAD и блокировку pickle."""
    custom_key = tmp_path / "keys" / "custom.privacy.key"
    db_custom = tmp_path / "custom"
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

    # Повторное подключение сохраняет ключ и шифр.
    assert isinstance(resolve_state_cipher(db_custom, key_file=custom_key), StateCipher)

    # Дефолтный путь <db_path>.privacy.key и fail-closed при подмене/удалении/неверном размере.
    monkeypatch.delenv("AGENT_RUNTIME_PRIVACY_KEY_FILE", raising=False)
    default_db = tmp_path / "default_state"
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
            monkeypatch.setenv("TEST_RUNTIME_STATE", str(default_db))
            with pytest.raises(PrivacyKeyError):
                execution.validate_configuration(require_model=False)

    # Возвращаем корректный ключ и проверяем pickle/нешифрованное состояние в PostgresCheckpointSaver.
    monkeypatch.delenv("AGENT_RUNTIME_PRIVACY_KEY_FILE", raising=False)
    default_key.write_bytes(original_key_bytes)
    if os.name == "posix":
        default_key.chmod(0o644)
        with pytest.raises(PrivacyKeyError):
            PrivacyEngine.from_db_path(default_db)
        default_key.chmod(0o600)
    cp = PostgresCheckpointSaver(default_db)
    try:
        with closing(pg_support.connect(default_db)) as raw_conn:
            raw_conn.execute(
                """
                INSERT INTO checkpoints (
                    thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id,
                    type, checkpoint, metadata_type, metadata
                ) VALUES ('t-plain', '', '1', NULL, 'json', decode('7b7d','hex'), 'json', decode('7b7d','hex'))
                """
            )
            raw_conn.execute(
                """
                INSERT INTO checkpoints (
                    thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id,
                    type, checkpoint, metadata_type, metadata
                ) VALUES ('t-pkl', '', '1', NULL, 'pickle', decode('800495','hex'), 'json', decode('7b7d','hex'))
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


def test_draft_binding_invariants_for_dynamic_runtime(tmp_path: Path) -> None:
    """Проверяет неизменность §13 привязки и блокировку подмены/просрочки/повтора в DynamicRuntime."""
    dyn_db = tmp_path / "dynamic_sec13"
    engine = PrivacyEngine.from_db_path(dyn_db)
    tool = _dynamic_transfer_tool()
    gateway = _PrivacyDynamicGateway(tool)
    runtime = DynamicRuntime(gateway, engine, str(dyn_db))
    try:
        def _prep(tid: str) -> dict[str, Any]:
            """Создаёт черновик внешнего перевода с привязанным токеном карты."""
            principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, tid)
            card_tok = engine.tokenize_value(
                "4276999900001111", category=EntityCategory.CARD, principal=principal,
            )
            res = runtime.run(
                tool,
                principal=principal,
                arguments={"destination": card_tok, "amount": "100.00"},
                allowed_tokens=(card_tok,),
            )
            assert res["status"] == "awaiting_confirmation"
            assert res["confirmation"] is not None
            return {"thread_id": tid, "confirmation": res["confirmation"]}

        def _confirm(draft: dict[str, Any], *, client_id: str) -> None:
            """Подтверждает черновик и проверяет блокировку исполнения."""
            principal = PrivacyPrincipal(client_id, PrivacyScope.DIALOG, draft["thread_id"])
            res = runtime.resume(
                draft["confirmation"]["operation_id"],
                principal=principal,
                draft_hash=draft["confirmation"]["draft_hash"],
                approved=True,
            )
            assert res is not None and res["status"] == "operation_rejected"

        def _tamper(op_id: str, draft: dict[str, Any]) -> dict[str, Any]:
            """Подменяет сумму в зашифрованной записи операции и пересчитывает draft_hash."""
            principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, draft["thread_id"])
            saved = runtime._read(op_id, principal)
            assert saved is not None
            state, previous = saved
            tampered_state = json.loads(json.dumps(state))
            tampered_state["draft"]["arguments"]["amount"] = "9999.00"
            new_hash = hashlib.sha256(canonical_json(tampered_state["draft"])).hexdigest()
            runtime._save(tampered_state, principal, previous)
            return replace_draft_hash(draft, new_hash)

        _run_privacy_binding_tamper_suite(
            prepare_draft=_prep,
            confirm_draft=_confirm,
            tamper_details=_tamper,
            get_execute_count=lambda: gateway.execute_count,
            privacy_engine=engine,
            operation_id_fn=lambda d: d["confirmation"]["operation_id"],
            client_id="alice",
            token_needed=True,
        )

        # Дополнительная проверка прямого DynamicRuntime.resume после consume_draft_binding.
        d_consume = _prep("t-consume")
        op_c = d_consume["confirmation"]["operation_id"]
        hash_c = d_consume["confirmation"]["draft_hash"]
        engine.consume_draft_binding(
            operation_id=op_c,
            client_id="alice",
            thread_id="t-consume",
            domain="bank",
            draft_hash=hash_c,
            resolved_details={"destination": "4276999900001111", "amount": "100.00"},
        )
        out_c = runtime.resume(
            op_c,
            principal=PrivacyPrincipal("alice", PrivacyScope.DIALOG, "t-consume"),
            draft_hash=hash_c,
            approved=True,
        )
        assert out_c is not None and out_c["status"] == "operation_rejected"
        assert gateway.execute_count == 0
    finally:
        engine.close()


def test_vertex_model_egress_boundary_blocks_leaks_before_sdk(monkeypatch: pytest.MonkeyPatch) -> None:
    """Гарантирует, что EgressValidator блокирует ПДн/маски/секреты/схемы до вызова Vertex SDK."""
    for env_key in ("VERTEXAI_CREDENTIALS", "VERTEXAI_API_BASE", "VERTEX_CREDENTIALS", "VERTEX_API_BASE"):
        monkeypatch.delenv(env_key, raising=False)

    engine = PrivacyEngine.for_runtime()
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


@pytest.mark.parametrize(
    "binding_mutation",
    [
        "UPDATE privacy_draft_bindings SET expires_at='2000-01-01T00:00:00+00:00'",
        "DELETE FROM privacy_draft_bindings",
    ],
)
def test_dynamic_reconcile_after_consumed_binding_and_tamper_protection(
    tmp_path: Path,
    binding_mutation: str,
) -> None:
    """Блокирует повтор execute после погашения или потери привязки и сохраняет read-only сверку."""
    dyn_db = tmp_path / "dynamic_reconcile_consumed"
    engine = PrivacyEngine.from_db_path(dyn_db)
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "t-rec-ok")
    tool = _dynamic_transfer_tool(supports_status=True)
    gateway = _PrivacyDynamicGateway(tool)
    gateway.execute_uncertain = True
    runtime = DynamicRuntime(gateway, engine, str(dyn_db))
    try:
        card_tok = engine.tokenize_value("4276999900001111", category=EntityCategory.CARD, principal=principal)
        draft = runtime.run(
            tool,
            principal=principal,
            arguments={"destination": card_tok, "amount": "1200.00"},
            allowed_tokens=(card_tok,),
        )
        assert draft["status"] == "awaiting_confirmation"
        op_id = draft["confirmation"]["operation_id"]
        draft_hash = draft["confirmation"]["draft_hash"]
        resolved_details = {"destination": "4276999900001111", "amount": "1200.00"}

        uncertain = runtime.resume(op_id, principal=principal, draft_hash=draft_hash, approved=True)
        assert uncertain is not None and uncertain["status"] == "operation_uncertain"
        assert gateway.execute_count == 1

        # 1. При allow_consumed=False повторная проверка привязки запрещена.
        with pytest.raises(PrivacyBindingError):
            engine.verify_draft_binding(
                operation_id=op_id,
                client_id="alice",
                thread_id="t-rec-ok",
                domain="bank",
                draft_hash=draft_hash,
                resolved_details=resolved_details,
                consume=False,
            )

        # 2. В режиме allow_consumed=True read-only сверка допускается, а подмена деталей отклоняется.
        verified = engine.verify_draft_binding(
            operation_id=op_id,
            client_id="alice",
            thread_id="t-rec-ok",
            domain="bank",
            draft_hash=draft_hash,
            resolved_details=resolved_details,
            consume=False,
            allow_consumed=True,
        )
        assert verified.consumed is True
        with pytest.raises(PrivacyBindingError):
            engine.verify_draft_binding(
                operation_id=op_id,
                client_id="alice",
                thread_id="t-rec-ok",
                domain="bank",
                draft_hash=draft_hash,
                resolved_details={"destination": "4276999900001111", "amount": "9999.00"},
                consume=False,
                allow_consumed=True,
            )

        # 3. Откат статуса операции обратно в draft не позволяет повторить execute.
        saved = runtime._read(op_id, principal)
        assert saved is not None
        state, previous = saved
        previous = runtime._save(dict(state, status="draft"), principal, previous)
        blocked = runtime.resume(op_id, principal=principal, draft_hash=draft_hash, approved=True)
        assert blocked is not None and blocked["status"] == "operation_rejected"
        assert gateway.execute_count == 1

        # 4. Возврат в sending при просрочке/удалении привязки не допускает повторного execute.
        saved_after = runtime._read(op_id, principal)
        assert saved_after is not None
        runtime._save(dict(saved_after[0], status="sending"), principal, saved_after[1])
        with closing(pg_support.connect(dyn_db)) as conn:
            assert conn.execute(binding_mutation).rowcount == 1
            conn.commit()
        gateway.execute_uncertain = False
        reconciled = runtime.resume(op_id, principal=principal, draft_hash=draft_hash, approved=True)
        assert reconciled is not None and reconciled["status"] == "operation_completed"
        assert gateway.execute_count == 1
        assert gateway.status_count == 1

        # 5. Запись вне аналитики без supports_status отклоняется схемой, а при недоступной сверке после
        # первого execute потеря привязки сохраняет operation_uncertain без повторного execute.
        with pytest.raises(ValueError, match="возможность сверки"):
            _dynamic_transfer_tool(supports_status=False)
        no_status_tool = _dynamic_transfer_tool(supports_status=True)
        no_status_gw = _PrivacyDynamicGateway(no_status_tool)
        no_status_gw.execute_uncertain = True
        no_status_rt = DynamicRuntime(no_status_gw, engine, str(dyn_db))
        p2 = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "t-rec-nostatus")
        tok2 = engine.tokenize_value("4276999900002222", category=EntityCategory.CARD, principal=p2)
        d2 = no_status_rt.run(
            no_status_tool,
            principal=p2,
            arguments={"destination": tok2, "amount": "50.00"},
            allowed_tokens=(tok2,),
        )
        op2 = d2["confirmation"]["operation_id"]
        hash2 = d2["confirmation"]["draft_hash"]
        res2 = no_status_rt.resume(op2, principal=p2, draft_hash=hash2, approved=True)
        assert res2 is not None and res2["status"] == "operation_uncertain"
        with closing(pg_support.connect(dyn_db)) as conn:
            conn.execute(binding_mutation)
            conn.commit()
        no_status_gw.execute_uncertain = False
        no_status_gw.status_uncertain = True
        checked2 = no_status_rt.resume(op2, principal=p2, draft_hash=hash2, approved=True)
        assert checked2 is not None and checked2["status"] == "operation_uncertain"
        assert no_status_gw.execute_count == 1
    finally:
        engine.close()


def test_detector_sentence_boundaries_preposition_fio() -> None:
    """Проверяет границы предложений для ПДн и падежные ФИО после предлогов."""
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


def test_runtime_rejects_unencrypted_legacy_rows(tmp_path: Path) -> None:
    """Запрещает включение обхода шифрования и чтение неподписанных данных этапа 1."""
    legacy_db = tmp_path / "legacy_stage1"
    ckpt_blob = json.dumps(
        {"v": 1, "ts": "2026-10-01T00:00:00Z", "id": "1", "channel_versions": {"message": "1"}, "versions_seen": {}}
    ).encode("utf-8")
    meta_blob = json.dumps({"source": "input", "step": 0, "parents": {}}).encode("utf-8")
    msg_blob = json.dumps("Привет из этапа 1", ensure_ascii=False).encode("utf-8")
    resolve_state_cipher(legacy_db)
    principal = PrivacyPrincipal("alice", PrivacyScope.DIALOG, "legacy-thr")
    owner_hash = _dynamic_owner(principal)
    with closing(pg_support.connect(legacy_db)) as raw:
        with pytest.raises(pg_support.postgres.IntegrityError):
            raw.execute("UPDATE privacy_keys SET legacy_compat=1")
        raw.execute(
            """
            INSERT INTO checkpoints (
                thread_id, checkpoint_ns, checkpoint_id, parent_checkpoint_id,
                type, checkpoint, metadata_type, metadata
            ) VALUES ('legacy-thr', '', '1', NULL, 'json', %s, 'json', %s)
            """,
            (ckpt_blob, meta_blob),
        )
        raw.execute(
            """
            INSERT INTO checkpoint_blobs (thread_id, checkpoint_ns, channel, version, type, blob)
            VALUES ('legacy-thr', '', 'message', '1', 'json', %s)
            """,
            (msg_blob,),
        )
        raw.execute(
            "INSERT INTO runtime_connector_operations VALUES ('legacy-op', %s, %s)",
            (owner_hash, b'{"draft":{"operation_id":"legacy-op"},"status":"draft"}'),
        )
        raw.commit()

    cp = PostgresCheckpointSaver(legacy_db)
    engine = PrivacyEngine.from_db_path(legacy_db)
    tool = _dynamic_transfer_tool()
    runtime = DynamicRuntime(_PrivacyDynamicGateway(tool), engine, str(legacy_db))
    try:
        with pytest.raises(PrivacyStorageError):
            cp.get_tuple({"configurable": {"thread_id": "legacy-thr"}})
        with pytest.raises(PrivacyStorageError):
            runtime._read("legacy-op", principal)
        ctx = {"receiver_identifier": "Иван Петров +7 999 123-45-67"}
        dep_ctx = engine.depersonalize_structured(
            ctx,
            principal=principal,
            trust_zone=TrustZone.USER_INPUT,
        )
        assert "Иван Петров" not in json.dumps(dep_ctx, ensure_ascii=False)
        assert "+7 999 123-45-67" not in json.dumps(dep_ctx, ensure_ascii=False)

        tok = engine.tokenize_value("4276999900001111", category=EntityCategory.CARD, principal=principal)
        draft = runtime.run(
            tool,
            principal=principal,
            arguments={"destination": tok, "amount": "100.00"},
            allowed_tokens=(tok,),
        )
        assert draft["status"] == "awaiting_confirmation"
        saved_op_id = draft["confirmation"]["operation_id"]
        with closing(pg_support.connect(legacy_db)) as conn:
            row = conn.execute(
                "SELECT payload FROM runtime_connector_operations WHERE operation_id = %s",
                (saved_op_id,),
            ).fetchone()
            assert row is not None and bytes(row[0]).startswith(b"PENC1\x00")
            assert b"4276999900001111" not in bytes(row[0])
    finally:
        engine.close()
        cp.close()
