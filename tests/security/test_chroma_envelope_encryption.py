"""
Тесты конвертного шифрования (Envelope Encryption) для ChromaDB.
Проверяют:
- Шифрование и расшифровку чанков через AES-256-GCM;
- Защиту от подделки (tamper detection) и контроль целостности;
- Обратную совместимость с унаследованными открытыми чанками (legacy plaintext);
- Шифрование чувствительных метаданных с сохранением индексных полей (short_name, system_name);
- Прозрачную расшифровку результатов запросов ChromaDB (collection.query и collection.get);
- Интеграцию с vector_worker (гарантия того, что в ChromaDB никогда не попадает открытый текст);
- Конфигурацию docker-compose.yml и .env.example.
"""

import os
import yaml
import pytest
from pathlib import Path
from unittest.mock import MagicMock, patch

from src.admin.servers.rag.workers.vectors.chroma_envelope import (
    is_envelope_encryption_enabled,
    encrypt_chroma_chunk,
    decrypt_chroma_chunk,
    encrypt_chroma_metadata,
    decrypt_chroma_metadata,
    encrypt_batch,
    decrypt_chroma_results,
    is_encrypted_chunk,
)


def test_encrypt_decrypt_chroma_chunk_roundtrip():
    """Проверяет раундтрип шифрования и расшифровки чанков документа."""
    key = b"1" * 32
    chunks = [
        "Статья 7. Обязанности финансовых организаций по идентификации клиентов.",
        "# Внутренний регламент\nПараграф 2.1: Проведение проверок по ПОД/ФТ.",
        "Markdown with tables:\n| Код | Значение |\n| 01 | Успешно |",
        "Специальные символы: !@#$%^&*()_+-=[]{}|;':\",./<>?`~",
        "Emoji и мультиязычность: 🏦 Банк России • Basel III standards",
    ]
    for chunk in chunks:
        encrypted_chunk = encrypt_chroma_chunk(chunk, key=key)
        assert isinstance(encrypted_chunk, str)
        # Зашифрованный чанк всегда начинается с Base64url-префикса "RU5D" (b"ENC1")
        assert encrypted_chunk.startswith("RU5D")
        decrypted_chunk = decrypt_chroma_chunk(encrypted_chunk, key=key)
        assert decrypted_chunk == chunk


def test_chroma_chunk_tamper_detection():
    """Проверяет отклонение поврежденных или модифицированных чанков."""
    key = b"2" * 32
    original = "Конфиденциальный финансовый отчет казначейства"
    encrypted = encrypt_chroma_chunk(original, key=key)

    import base64
    raw = bytearray(base64.urlsafe_b64decode(encrypted.encode("ascii")))

    # 1. Повреждение байта шифротекста
    raw[20] ^= 0x01
    tampered_str = base64.urlsafe_b64encode(raw).decode("ascii")

    with pytest.raises(ValueError, match="Ошибка расшифровки чанка ChromaDB"):
        decrypt_chroma_chunk(tampered_str, key=key)

    # 2. Попытка расшифровать чужим ключом
    wrong_key = b"9" * 32
    with pytest.raises(ValueError, match="Ошибка расшифровки чанка ChromaDB"):
        decrypt_chroma_chunk(encrypted, key=wrong_key)


def test_legacy_plaintext_chunk_compatibility():
    """Проверяет прозрачную работу со старыми незашифрованными чанками."""
    legacy_chunks = [
        "Обычный текстовый чанк без шифрования",
        "# Header 1\nSome text here",
        "Short note",
        "RU5D",
        "RU5D (Российский университет 5Д)",
        "RU5D-2026: Регламент о противодействии мошенничеству",
        "RU5DM_NOT_AN_ENVELOPE",
        "RU5D" + "A" * 50,
        "",
        None,
    ]
    for chunk in legacy_chunks:
        assert decrypt_chroma_chunk(chunk) == chunk  # type: ignore


def test_ru5d_plaintext_collision_prevention():
    """
    Проверяет, что обычный незашифрованный текст, начинающийся с символов 'RU5D' или 'RU5DM',
    не определяется ошибочно как зашифрованный пакет ENC1 и не ломает расшифровку.
    """
    key = b"7" * 32

    # 1. Строки, начинающиеся с RU5D, которые НЕ являются зашифрованными пакетами
    non_envelope_strings = [
        "RU5D",
        "RU5DM",
        "RU5D-001",
        "RU5D Текстовый заголовок документа",
        "RU5DM_CONFIG_PARAM = 42",
        "RU5D" + "A" * 50,  # длина >= 43, но не начинается с RU5DM
        "RU5DM " + "A" * 40,  # есть пробел, не base64url
        "RU5DM" + "!@#$%^&*",  # недопустимые символы для base64url
    ]
    for text in non_envelope_strings:
        assert is_encrypted_chunk(text) is False
        assert decrypt_chroma_chunk(text, key=key) == text

    # 2. Настоящий зашифрованный чанк распознается и расшифровывается корректно
    original_text = "RU5D: Реальный документ комплаенс-контроля"
    enc = encrypt_chroma_chunk(original_text, key=key)
    assert is_encrypted_chunk(enc) is True
    assert enc.startswith("RU5DM")
    assert decrypt_chroma_chunk(enc, key=key) == original_text

    # 3. При наличии метаданных с is_encrypted=False текст возвращается без изменений
    results = {
        "documents": [["RU5DM_FAKE_BASE64_PAYLOAD_NOT_ENCRYPTED"]],
        "metadatas": [[{"short_name": "doc", "is_encrypted": False}]],
    }
    decrypted = decrypt_chroma_results(results, key=key)
    assert decrypted["documents"][0][0] == "RU5DM_FAKE_BASE64_PAYLOAD_NOT_ENCRYPTED"


def test_encrypt_decrypt_chroma_metadata():
    """Проверяет шифрование чувствительных метаданных с сохранением ключевых индексных полей."""
    key = b"3" * 32
    raw_metadata = {
        "short_name": "fz_115",
        "system_name": "fz_115_01012026",
        "chunk_index": 4,
        "title": "Федеральный закон о противодействии легализации",
        "description": "Секретная инструкция для комплаенс-контроля",
        "is_active": True,
        "score": 0.99,
    }

    encrypted_metadata = encrypt_chroma_metadata(raw_metadata, key=key)

    # 1. Индексные поля сохранены в открытом виде для where-фильтров ChromaDB
    assert encrypted_metadata["short_name"] == "fz_115"
    assert encrypted_metadata["system_name"] == "fz_115_01012026"
    assert encrypted_metadata["chunk_index"] == 4
    assert encrypted_metadata["is_active"] is True
    assert encrypted_metadata["score"] == 0.99
    assert encrypted_metadata["is_encrypted"] is True

    # 2. Чувствительные текстовые поля зашифрованы
    assert encrypted_metadata["title"].startswith("RU5D")
    assert encrypted_metadata["description"].startswith("RU5D")
    assert encrypted_metadata["title"] != raw_metadata["title"]

    # 3. Полная расшифровка метаданных
    decrypted_metadata = decrypt_chroma_metadata(encrypted_metadata, key=key)
    assert decrypted_metadata["title"] == raw_metadata["title"]
    assert decrypted_metadata["description"] == raw_metadata["description"]
    assert decrypted_metadata["short_name"] == "fz_115"


def test_encrypt_batch():
    """Проверяет синхронное шифрование батча чанков и списка метаданных."""
    key = b"4" * 32
    chunks = ["Чанк 1: вводная часть", "Чанк 2: основная часть", "Чанк 3: заключение"]
    metas = [
        {"short_name": "doc_1", "title": "Документ 1"},
        {"short_name": "doc_1", "title": "Документ 1"},
        {"short_name": "doc_1", "title": "Документ 1"},
    ]

    enc_chunks, enc_metas = encrypt_batch(chunks, metas, key=key)
    assert len(enc_chunks) == len(chunks)
    assert len(enc_metas) == len(metas)

    for c in enc_chunks:
        assert c.startswith("RU5D")
    for m in enc_metas:
        assert m["short_name"] == "doc_1"
        assert m["title"].startswith("RU5D")
        assert m["is_encrypted"] is True


def test_decrypt_chroma_results_query_nested():
    """Проверяет расшифровку вложенной структуры ответа collection.query()."""
    key = b"5" * 32
    enc_chunk1 = encrypt_chroma_chunk("Секретный фрагмент А", key=key)
    enc_chunk2 = encrypt_chroma_chunk("Секретный фрагмент Б", key=key)
    enc_title = encrypt_chroma_chunk("Заголовок документа", key=key)

    query_results = {
        "ids": [["doc_1_chunk_0", "doc_1_chunk_1"]],
        "documents": [[enc_chunk1, enc_chunk2]],
        "metadatas": [[{"short_name": "doc_1", "title": enc_title}, {"short_name": "doc_1", "title": enc_title}]],
        "distances": [[0.05, 0.12]],
    }

    decrypted = decrypt_chroma_results(query_results, key=key)
    assert decrypted["documents"] == [["Секретный фрагмент А", "Секретный фрагмент Б"]]
    assert decrypted["metadatas"][0][0]["title"] == "Заголовок документа"
    assert decrypted["metadatas"][0][1]["title"] == "Заголовок документа"
    assert decrypted["metadatas"][0][0]["short_name"] == "doc_1"


def test_decrypt_chroma_results_get_flat():
    """Проверяет расшифровку плоской структуры ответа collection.get()."""
    key = b"6" * 32
    enc_chunk = encrypt_chroma_chunk("Текст документа из get()", key=key)
    enc_title = encrypt_chroma_chunk("Название документа", key=key)

    get_results = {
        "ids": ["doc_chunk_1"],
        "documents": [enc_chunk],
        "metadatas": [{"short_name": "doc", "title": enc_title}],
    }

    decrypted = decrypt_chroma_results(get_results, key=key)
    assert decrypted["documents"] == ["Текст документа из get()"]
    assert decrypted["metadatas"][0]["title"] == "Название документа"
    assert decrypted["metadatas"][0]["short_name"] == "doc"


def test_associated_data_aead_binding():
    """Проверяет связывание чанка с идентификатором документа (AAD)."""
    key = b"7" * 32
    text = "Конфиденциальные лимиты межбанковского кредитования"
    aad = "bank_doc_fz_88"

    encrypted = encrypt_chroma_chunk(text, key=key, aad=aad)
    decrypted = decrypt_chroma_chunk(encrypted, key=key, aad=aad)
    assert decrypted == text

    # Несовпадение AAD вызывает отказ расшифровки
    with pytest.raises(ValueError, match="Ошибка расшифровки"):
        decrypt_chroma_chunk(encrypted, key=key, aad="wrong_doc_id")


def test_vector_worker_stores_only_encrypted_chunks(monkeypatch: pytest.MonkeyPatch) -> None:
    """
    Интеграционный тест: гарантирует, что vector_worker при добавлении в ChromaDB
    передает в collection.add строго зашифрованные чанки (Envelope Encryption).
    """
    # При первом импорте воркер инициализирует клиентов Redis и ChromaDB.
    monkeypatch.delenv("REDIS_PASSWORD", raising=False)
    monkeypatch.setattr("chromadb.HttpClient", MagicMock(return_value=None))
    from src.admin.servers.rag.workers.vectors import worker as vector_worker

    chroma = MagicMock()
    mock_collection = chroma.get_or_create_collection.return_value
    monkeypatch.setattr(vector_worker, "chroma_client", chroma)
    embed = MagicMock(side_effect=lambda texts: [[0.1] * 768 for _ in texts])
    monkeypatch.setattr(vector_worker, "get_embeddings_google", embed)
    monkeypatch.setattr(vector_worker, "update_document_status", MagicMock())
    mock_resp = MagicMock()
    mock_resp.read.return_value = """---
short_name: credit_policy
system_name: credit_policy_01012026
title: "Внутренняя кредитная политика банка"
---
# Раздел 1. Максимальные лимиты риска.
Запрещается выдача необеспеченных кредитов свыше 100 млн рублей.
""".encode("utf-8")
    minio = MagicMock()
    minio.get_object.return_value = mock_resp
    monkeypatch.setattr(vector_worker, "minio_client", minio)

    task = {
        "agent": "bank",
        "action": "upsert",
        "file_path": "upsert/credit_policy.md",
        "bucket": "knowledge-bank",
        "file_hash": "hash_sec_999",
    }

    test_key = "a" * 64
    monkeypatch.setenv("CHROMA_ENVELOPE_ENCRYPTION_ENABLED", "true")
    monkeypatch.setenv("DATA_ENCRYPTION_KEY", test_key)
    vector_worker.process_task(task)

    # Проверяем вызов collection.add
    chroma.get_or_create_collection.assert_called_once_with(name="knowledge-bank")
    mock_collection.add.assert_called_once()
    _, add_kwargs = mock_collection.add.call_args

    stored_docs = add_kwargs["documents"]
    stored_metas = add_kwargs["metadatas"]

    # 1. Ни один открытый чанк не попал в ChromaDB! Все чанки начинаются с префикса ENC1
    assert len(stored_docs) > 0
    for doc in stored_docs:
        assert isinstance(doc, str)
        assert doc.startswith("RU5D"), "Чанк в ChromaDB должен быть зашифрован (RU5D/ENC1)!"
        assert "необеспеченных кредитов" not in doc, "В ChromaDB обнаружен открытый текст!"

    # 2. Чувствительные метаданные (title) зашифрованы
    for meta in stored_metas:
        assert meta["short_name"] == "credit_policy"
        assert meta["is_encrypted"] is True
        assert meta["title"].startswith("RU5D")
        assert "Внутренняя кредитная политика" not in meta["title"]

    # 3. Проверяем, что результаты расшифровываются обратно
    decrypted_docs = [decrypt_chroma_chunk(d, key=test_key) for d in stored_docs]
    assert any("необеспеченных кредитов" in d and "Максимальные лимиты" in d for d in decrypted_docs)

    mock_collection.reset_mock()
    embed.reset_mock()
    mock_resp.read.return_value += "Текущий баланс: 120 руб.".encode()
    vector_worker.process_task(task)
    embed.assert_not_called()
    mock_collection.delete.assert_not_called()
    mock_collection.add.assert_not_called()
    assert vector_worker.update_document_status.call_args.args[2] == "error"


def test_envelope_encryption_disabled_toggle():
    """Проверяет возможность отключения конвертного шифрования через флаг окружения."""
    with patch.dict(os.environ, {"CHROMA_ENVELOPE_ENCRYPTION_ENABLED": "false"}):
        assert is_envelope_encryption_enabled() is False

    with patch.dict(os.environ, {"CHROMA_ENVELOPE_ENCRYPTION_ENABLED": "true"}):
        assert is_envelope_encryption_enabled() is True


def test_docker_compose_and_env_config():
    """Проверяет наличие флага CHROMA_ENVELOPE_ENCRYPTION_ENABLED в конфигурационных файлах."""
    compose_path = Path(__file__).resolve().parents[2] / "docker-compose.yml"
    assert compose_path.exists()
    with open(compose_path, "r", encoding="utf-8") as f:
        compose_data = yaml.safe_load(f)

    worker_env = compose_data["services"]["vector-worker"]["environment"]
    assert any("CHROMA_ENVELOPE_ENCRYPTION_ENABLED" in e for e in worker_env)

    admin_env = compose_data["services"]["admin-server"]["environment"]
    assert any("CHROMA_ENVELOPE_ENCRYPTION_ENABLED" in e for e in admin_env)

    env_path = Path(__file__).resolve().parents[2] / ".env.example"
    assert env_path.exists()
    with open(env_path, "r", encoding="utf-8") as f:
        env_text = f.read()
    assert "CHROMA_ENVELOPE_ENCRYPTION_ENABLED" in env_text
