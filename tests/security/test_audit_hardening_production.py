"""Проверяет ограничения песочницы, цепочки сертификатов и ролей администратора."""

import os
import sys
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock

import pytest
from fastapi import HTTPException

# Добавляем пути к модулям admin_server и fastapi
if os.path.abspath("src/admin/server") not in sys.path:
    sys.path.insert(0, os.path.abspath("src/admin/server"))
if os.path.abspath("src/admin/server/fastapi") not in sys.path:
    sys.path.insert(0, os.path.abspath("src/admin/server/fastapi"))

MOCK_MODULES = [
    "redis",
    "minio",
    "litellm",
    "asyncpg",
    "psycopg2",
    "psycopg2.pool",
    "chromadb",
    "chromadb.config",
    "langchain_text_splitters",
]
for mod in MOCK_MODULES:
    if mod not in sys.modules:
        sys.modules[mod] = MagicMock()

from cryptography import x509
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from src.admin.server.fastapi.rbac import Role
from src.admin.server.fastapi.security import (
    set_trusted_root_ca,
    validate_x509_certificate_chain,
)
from src.admin.server.fastapi.server import VALID_ADMIN_USERS
from src.agent_runtime.agents.digital_ruble.smart_contracts.sandbox import (
    SandboxExecutionError,
    SmartContractSandbox,
)


# -----------------------------------------------------------------------------
# 1. Защита песочницы смарт-контрактов: блокировка comprehensions
# -----------------------------------------------------------------------------


def test_smart_contract_sandbox_blocks_comprehensions():
    """Проверяет, что AST-анализатор песочницы блокирует все виды генераторных выражений."""
    # 1. List comprehension
    code_list = "def execute(ctx):\n    a = [x for x in [1, 2, 3]]\n"
    with pytest.raises(SandboxExecutionError) as exc:
        SmartContractSandbox.validate_code(code_list)
    assert "списковых включений" in str(exc.value)

    # 2. Set comprehension
    code_set = "def execute(ctx):\n    a = {x for x in [1, 2, 3]}\n"
    with pytest.raises(SandboxExecutionError) as exc:
        SmartContractSandbox.validate_code(code_set)
    assert "set comprehensions" in str(exc.value)

    # 3. Dict comprehension
    code_dict = "def execute(ctx):\n    a = {x: x for x in [1, 2, 3]}\n"
    with pytest.raises(SandboxExecutionError) as exc:
        SmartContractSandbox.validate_code(code_dict)
    assert "dict comprehensions" in str(exc.value)

    # 4. Generator expression
    code_gen = "def execute(ctx):\n    a = (x for x in [1, 2, 3])\n"
    with pytest.raises(SandboxExecutionError) as exc:
        SmartContractSandbox.validate_code(code_gen)
    assert "генераторных выражений" in str(exc.value)


# -----------------------------------------------------------------------------
# 4. Проверка расширений X.509 сертификатов (BasicConstraints & KeyUsage)
# -----------------------------------------------------------------------------


def test_x509_chain_validator_extension_constraints():
    """Проверяет отклонение промежуточных CA без CA=True и конечных сертификатов с CA=True."""
    # 1. Генерация тестового Root CA
    ca_key = rsa.generate_private_key(65537, 2048, default_backend())
    now = datetime.now(timezone.utc)
    ca_subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "Test Root CA"),
    ])
    root_ca = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(ca_key, hashes.SHA256(), default_backend())
    )
    set_trusted_root_ca(root_ca)

    # 2. Невалидный Enclave CA (ca=False)
    enc_key = rsa.generate_private_key(65537, 2048, default_backend())
    enc_subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "Invalid Enclave CA"),
    ])
    invalid_enclave_ca = (
        x509.CertificateBuilder()
        .subject_name(enc_subject)
        .issuer_name(ca_subject)
        .public_key(enc_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256(), default_backend())
    )

    # Leaf сертификат
    leaf_key = rsa.generate_private_key(65537, 2048, default_backend())
    leaf_subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "Leaf Agent"),
    ])
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_subject)
        .issuer_name(enc_subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(enc_key, hashes.SHA256(), default_backend())
    )

    leaf_pem = leaf_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    enc_pem = invalid_enclave_ca.public_bytes(serialization.Encoding.PEM).decode("utf-8")

    with pytest.raises(HTTPException) as exc:
        validate_x509_certificate_chain(leaf_pem, enclave_cert_input=enc_pem)
    assert exc.value.status_code == 401
    assert "CA=True" in str(exc.value.detail)

    # 3. Невалидный leaf сертификат с ca=True
    invalid_leaf = (
        x509.CertificateBuilder()
        .subject_name(leaf_subject)
        .issuer_name(ca_subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256(), default_backend())
    )
    inv_leaf_pem = invalid_leaf.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    with pytest.raises(HTTPException) as exc_leaf:
        validate_x509_certificate_chain(inv_leaf_pem)
    assert exc_leaf.value.status_code == 401
    assert "CA=True запрещен" in str(exc_leaf.value.detail)

    # 4. Проверка path_length < 1 у Root CA при наличии промежуточного CA (RFC 5280)
    root_ca_path0 = (
        x509.CertificateBuilder()
        .subject_name(ca_subject)
        .issuer_name(ca_subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256(), default_backend())
    )
    set_trusted_root_ca(root_ca_path0)
    valid_ca_bc_enc = (
        x509.CertificateBuilder()
        .subject_name(enc_subject)
        .issuer_name(ca_subject)
        .public_key(enc_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256(), default_backend())
    )
    valid_ca_bc_enc_pem = valid_ca_bc_enc.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    with pytest.raises(HTTPException) as exc_path:
        validate_x509_certificate_chain(leaf_pem, enclave_cert_input=valid_ca_bc_enc_pem)
    assert exc_path.value.status_code == 401
    assert "исчерпал лимит вложенности" in str(exc_path.value.detail)

    # 5. Проверка обязательности KeyUsage у промежуточного CA
    set_trusted_root_ca(root_ca)
    enc_no_ku = (
        x509.CertificateBuilder()
        .subject_name(enc_subject)
        .issuer_name(ca_subject)
        .public_key(enc_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(ca_key, hashes.SHA256(), default_backend())
    )
    enc_no_ku_pem = enc_no_ku.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    with pytest.raises(HTTPException) as exc_noku:
        validate_x509_certificate_chain(leaf_pem, enclave_cert_input=enc_no_ku_pem)
    assert exc_noku.value.status_code == 401
    assert "обязан содержать расширение KeyUsage" in str(exc_noku.value.detail)



# -----------------------------------------------------------------------------
# 5. Маппинг ролей пользователей админки
# -----------------------------------------------------------------------------


def test_admin_server_users_role_mapping():
    """Проверяет корректность маппинга ролей для пользователей admin, operator, auditor."""
    assert "admin" in VALID_ADMIN_USERS
    assert "operator" in VALID_ADMIN_USERS
    assert "auditor" in VALID_ADMIN_USERS

    # Проверка типов ролей в системе
    assert Role.SUPERADMIN.value == "superadmin"
    assert Role.OPERATOR.value == "operator"
    assert Role.AUDITOR.value == "auditor"
