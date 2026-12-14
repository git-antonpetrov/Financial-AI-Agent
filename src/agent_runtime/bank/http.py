"""Подключает банковский подграф к шлюзу симуляции по mTLS с подписями запросов и квитанций."""

from __future__ import annotations

import base64
from collections import OrderedDict
from collections.abc import Iterable, Sequence
import copy
from dataclasses import replace
import datetime as dt
from datetime import UTC, datetime
from decimal import Decimal
import hashlib
import json
import os
import secrets
import ssl
import threading
import time
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
import httpx

from ..shared.http_pki import (
    certificate_is_current,
    extract_media_type,
    load_mtls_materials,
    read_limited_identity_body,
    signed_simulation_headers,
    validate_https_origin,
    validate_mtls_context,
    validate_rsa_client_certificate,
    verify_certificate_issued_by_ca,
    verify_simulation_receipt,
)
from ..shared.models import AnalyticsAccessDenied
from .models import (
    BankAccount,
    BankAdapterCapabilities,
    BankAutoPayment,
    BankCard,
    BankCardActionResult,
    BankCloseAccountResult,
    BankEnvironment,
    BankServiceAmbiguousError,
    BankServiceReadError,
    BankServiceRejectionError,
    BankTariff,
    BankTransaction,
    BankTransferResult,
    BankTransferType,
    format_money,
    sanitize_card_text,
    sanitize_signed_receipt,
    validate_identifier,
    validate_money,
)

_PROVIDER_ENV = "AGENT_RUNTIME_BANK_PROVIDER"
_URL_ENV = "AGENT_RUNTIME_BANK_URL"
_CA_ENV = "AGENT_RUNTIME_BANK_CA"
_CERT_ENV = "AGENT_RUNTIME_BANK_CLIENT_CERT"
_KEY_ENV = "AGENT_RUNTIME_BANK_CLIENT_KEY"
_SERVER_CERT_ENV = "AGENT_RUNTIME_BANK_SERVER_CERT"
_SUPPORTED_PROVIDERS = frozenset({"simulation", "http", "http_mtls"})
_DISABLED_PROVIDERS = frozenset({"none", "disabled"})

_MAX_RESPONSE_BYTES = 512 * 1024
_MAX_TRACKED_IDEMPOTENCY_KEYS = 4096
_MAX_NONCES_PER_KEY = 128
_CLIENT_OUS = frozenset({"bank_operator", "AI Autonomous Financial Agent"})
_SERVER_OUS = frozenset({"bank_service", "Bank Core Operations"})
_TIMEOUT = httpx.Timeout(10.0, connect=3.0)
_READ_ERROR = "Банковский сервис не вернул пригодные данные."
_AMBIGUOUS_ERROR = "Не удалось однозначно подтвердить результат банковской операции."


_SAFE_REJECTION_MAP: tuple[tuple[str, str], ...] = (
    ("недостаточно средств", "Недостаточно средств на счёте списания."),
    ("на тот же самый счет", "Перевод на тот же самый счёт невозможен."),
    ("уже закрыт", "Счёт уже закрыт."),
    ("ненулевым балансом", "Невозможно закрыть счёт с ненулевым балансом."),
    ("ключ идемпотентности уже использован", "Ключ идемпотентности уже использован другой операцией."),
    ("получатель не найден", "Получатель перевода не найден."),
    ("счет отправителя не найден", "Счёт отправителя не найден."),
    ("счет получателя не найден", "Счёт получателя не найден."),
    ("счет не найден", "Счёт не найден."),
    ("карта не найдена", "Карта не найдена."),
    ("недоступен для перевода", "Один из счетов недоступен для перевода."),
    ("межвалютные переводы", "Межвалютные переводы без конвертации не поддерживаются."),
    ("отсутствуют активные рублевые счета", "У получателя нет активного рублёвого счёта для зачисления."),
)


class HttpBankClient:
    """Выполняет подписанные HTTPS-запросы к банковскому API с проверкой X.509 и чеков."""

    def __init__(
        self,
        origin: str,
        tls: ssl.SSLContext,
        *,
        client_certificate: x509.Certificate,
        client_key: rsa.RSAPrivateKey,
        server_certificate: x509.Certificate,
        trusted_cas: Sequence[x509.Certificate],
        connection_id: str | None = None,
        capabilities: BankAdapterCapabilities | None = None,
        environment: BankEnvironment = "simulation",
        nonce_store: Any = None,
    ) -> None:
        """Проверяет настройки TLS 1.3, соответствие ключей, сроки и цепочку сертификатов.

        Аргументы:
            origin: Базовый HTTPS-адрес банковского шлюза без пути.
            tls: Настроенный контекст клиента TLS 1.3 с проверкой хоста и сервера.
            client_certificate: Клиентский сертификат X.509 для заголовка ``X-Agent-Cert``.
            client_key: Закрытый RSA-ключ, соответствующий ``client_certificate``.
            server_certificate: Доверенный сертификат подписи банка для проверки квитанций.
            trusted_cas: Непустой набор доверенных сертификатов CA платформы.
            connection_id: Необязательный устойчивый идентификатор подключения.
            capabilities: Необязательная карта поддерживаемых возможностей адаптера.
            environment: Признак учебной (``simulation``) или реальной (``real``) среды.

        Вызывает:
            ValueError: Параметры TLS, сертификаты, ключи или ``trusted_cas`` не проходят проверку.
        """
        self._origin = validate_https_origin(origin, env_name=_URL_ENV)
        validate_mtls_context(
            tls,
            error_message="Для банковского клиента необходим TLS 1.3 с проверкой имени и сертификата сервера.",
        )
        if not isinstance(client_certificate, x509.Certificate):
            raise ValueError("Клиентский сертификат должен быть объектом X.509.")
        if not isinstance(client_key, rsa.RSAPrivateKey):
            raise ValueError("Закрытый ключ клиента должен быть RSA.")
        if not isinstance(server_certificate, x509.Certificate):
            raise ValueError("Сертификат подписи банка должен быть объектом X.509.")

        ca_list = tuple(trusted_cas)
        if not ca_list or not all(isinstance(ca, x509.Certificate) for ca in ca_list):
            raise ValueError("Необходимо передать хотя бы один доверенный сертификат CA.")

        now = datetime.now(UTC)
        validate_rsa_client_certificate(
            client_certificate,
            client_key,
            ca_list,
            now=now,
            expired_error="Клиентский сертификат банка сейчас недействителен по сроку.",
            key_mismatch_error="Клиентский сертификат не соответствует закрытому ключу.",
            untrusted_error="Клиентский сертификат банка должен быть выдан доверенным центром.",
        )
        client_ous = client_certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
        if not any(attr.value in _CLIENT_OUS for attr in client_ous):
            raise ValueError("Клиентский сертификат не поддерживает банковскую роль (OU).")

        if not certificate_is_current(server_certificate, now):
            raise ValueError("Сертификат подписи банка сейчас недействителен по сроку.")
        server_public = server_certificate.public_key()
        if not isinstance(server_public, rsa.RSAPublicKey):
            raise ValueError("Ключ подписи банка должен быть RSA.")

        verify_certificate_issued_by_ca(
            server_certificate,
            ca_list,
            now=now,
            error_message="Сертификат подписи банка должен быть выдан доверенным центром.",
        )
        server_ous = server_certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
        if not any(attr.value in _SERVER_OUS for attr in server_ous):
            raise ValueError("Сертификат подписи банка не соответствует допустимому профилю OU.")

        self._tls = tls
        self._client_certificate = client_certificate
        self._client_cert_der = client_certificate.public_bytes(serialization.Encoding.DER)
        self._client_cert_b64 = base64.b64encode(self._client_cert_der).decode("ascii")
        self._client_key = client_key
        self._server_certificate = server_certificate
        self._server_cert_der = server_certificate.public_bytes(serialization.Encoding.DER)
        self._trusted_cas = ca_list
        self._capabilities = capabilities or BankAdapterCapabilities()
        self._environment: BankEnvironment = environment
        self._nonce_lock = threading.Lock()
        self._nonce_store: Any = None
        if nonce_store is not None:
            self.bind_nonce_store(nonce_store)
        self._sent_nonces: OrderedDict[str, tuple[bool, list[str]]] = OrderedDict()

        identity = (
            hashlib.sha256(self._origin.encode("utf-8")).hexdigest(),
            hashlib.sha256(self._client_cert_der).hexdigest(),
            hashlib.sha256(self._server_cert_der).hexdigest(),
            _ca_fingerprints(ca.public_bytes(serialization.Encoding.DER) for ca in ca_list),
            _ca_fingerprints(tls.get_ca_certs(binary_form=True)),
        )
        digest = hashlib.sha256(":".join(identity).encode("ascii")).hexdigest()
        self._analytics_connection_id = f"bank-analytics:{digest}"

        if connection_id is not None:
            self._connection_id = validate_identifier(connection_id, field_name="connection_id")
        else:
            origin_hash = hashlib.sha256(self._origin.encode("utf-8")).hexdigest()[:12]
            cert_hash = hashlib.sha256(self._server_cert_der).hexdigest()[:24]
            self._connection_id = f"bank-http:{origin_hash}:{cert_hash}"

    def bind_nonce_store(self, store: Any) -> None:
        """Подключает постоянное или оперативное хранилище ``request_nonce`` от журнала операций."""
        if not (
            callable(getattr(store, "record_sent_nonce", None))
            and callable(getattr(store, "has_primary_nonce", None))
        ):
            return
        with self._nonce_lock:
            # Не понижаем уже подключённое файловое хранилище до оперативного без явной замены на файловое.
            if self._nonce_store is None or getattr(store, "_db_path", None) is not None or getattr(
                self._nonce_store, "_db_path", None
            ) is None:
                self._nonce_store = store

    @property
    def connection_id(self) -> str:
        """Возвращает устойчивый идентификатор банковского подключения."""
        return self._connection_id

    @property
    def analytics_connection_id(self) -> str:
        """Возвращает идентификатор аналитического подключения с учётом всех материалов доверия."""
        return self._analytics_connection_id

    @property
    def environment(self) -> BankEnvironment:
        """Возвращает признак учебной или реальной среды банковского подключения."""
        return self._environment

    @property
    def capabilities(self) -> BankAdapterCapabilities:
        """Возвращает карту поддерживаемых операций адаптера."""
        return self._capabilities

    @classmethod
    def from_env(cls) -> "HttpBankClient | None":
        """Создаёт банковский клиент из окружения при полном комплекте пяти переменных.

        Возвращает:
            Экземпляр ``HttpBankClient`` или ``None``, если переменные окружения не заданы.

        Вызывает:
            ValueError: Задан неполный комплект переменных или сертификаты/ключи недействительны.
        """
        provider = os.environ.get(_PROVIDER_ENV, "").strip().lower()
        if provider in _DISABLED_PROVIDERS:
            return None
        settings = tuple(
            os.environ.get(name, "").strip() for name in (_URL_ENV, _CA_ENV, _CERT_ENV, _KEY_ENV, _SERVER_CERT_ENV)
        )
        if provider and provider not in _SUPPORTED_PROVIDERS:
            raise ValueError("Неизвестный провайдер банковского клиента.")
        if not any(settings):
            if provider:
                raise ValueError(
                    "Для банковского подключения задай адрес, CA, клиентский сертификат, ключ и сертификат банка."
                )
            return None
        if not all(settings):
            raise ValueError(
                "Для банковского подключения задай адрес, CA, клиентский сертификат и ключ, сертификат подписи банка."
            )
        origin, ca_path, cert_path, key_path, server_cert_path = settings
        materials = load_mtls_materials(
            ca_path=ca_path,
            cert_path=cert_path,
            key_path=key_path,
            server_cert_path=server_cert_path,
            load_error_message="Не удалось загрузить сертификаты или закрытый ключ банковского клиента.",
            key_type_error_message="Закрытый ключ банковского клиента должен быть RSA.",
        )
        return cls(
            origin,
            materials.tls,
            client_certificate=materials.client_certificate,
            client_key=materials.client_key,
            server_certificate=materials.server_certificate,
            trusted_cas=materials.trusted_cas,
        )

    def get_accounts(self, client_id: str) -> tuple[BankAccount, ...]:
        """Запрашивает и проверяет счета указанного клиента.

        Аргументы:
            client_id: Идентификатор владельца счетов.

        Возвращает:
            Кортеж проверенных счетов клиента ``BankAccount``.

        Вызывает:
            BankServiceReadError: Сбой транспорта или несоответствие формата/владельца ответа.
        """
        return self._get_accounts(client_id, analytics=False)

    def get_analytics_accounts(self, client_id: str) -> tuple[BankAccount, ...]:
        """Читает счета с явно указанными остатками и валютами."""
        return self._get_accounts(client_id, analytics=True)

    def _get_accounts(self, client_id: str, *, analytics: bool) -> tuple[BankAccount, ...]:
        """Проверяет владение счётом и обязательные поля режима чтения."""
        try:
            clean_client_id = validate_identifier(client_id, field_name="client_id")
            data = self._read_json(f"/bank/accounts/by-client/{clean_client_id}", analytics=analytics)
            if not isinstance(data, list):
                raise ValueError
            accounts: list[BankAccount] = []
            for item in data:
                if not isinstance(item, dict):
                    raise ValueError
                if analytics and (item.get("balance") is None or not item.get("currency")):
                    raise ValueError
                account = _parse_account(item)
                if account.client_id != clean_client_id:
                    raise ValueError
                accounts.append(account)
            return tuple(accounts)
        except (BankServiceReadError, TypeError, ValueError):
            raise BankServiceReadError(_READ_ERROR) from None

    def get_tariff(self, account_id: str) -> BankTariff:
        """Запрашивает тариф указанного счёта.

        Аргументы:
            account_id: Идентификатор счёта клиента.

        Возвращает:
            Нормализованный объект тарифа ``BankTariff``.

        Вызывает:
            BankServiceReadError: Сбой транспорта или некорректный формат ответа.
        """
        try:
            clean_account_id = validate_identifier(account_id, field_name="account_id")
            data = self._read_json(f"/bank/accounts/{clean_account_id}/tariff")
            if not isinstance(data, dict):
                raise ValueError
            return _parse_tariff(data)
        except (BankServiceReadError, TypeError, ValueError):
            raise BankServiceReadError(_READ_ERROR) from None

    def get_cards(self, account_id: str) -> tuple[BankCard, ...]:
        """Запрашивает карты указанного счёта с немедленным маскированием номеров.

        Аргументы:
            account_id: Идентификатор счёта клиента.

        Возвращает:
            Кортеж карт ``BankCard`` с маскированными номерами.

        Вызывает:
            BankServiceReadError: Сбой транспорта или несоответствие счёта в ответе.
        """
        try:
            clean_account_id = validate_identifier(account_id, field_name="account_id")
            data = self._read_json(f"/bank/accounts/{clean_account_id}/cards")
            if not isinstance(data, list):
                raise ValueError
            cards: list[BankCard] = []
            for item in data:
                if not isinstance(item, dict):
                    raise ValueError
                card = _parse_card(item)
                if card.account_id != clean_account_id:
                    raise ValueError
                cards.append(card)
            return tuple(cards)
        except (BankServiceReadError, TypeError, ValueError):
            raise BankServiceReadError(_READ_ERROR) from None

    def get_transactions(self, account_id: str) -> tuple[BankTransaction, ...]:
        """Запрашивает историю транзакций указанного счёта с маскированием карт в описании.

        Аргументы:
            account_id: Идентификатор счёта клиента.

        Возвращает:
            Кортеж транзакций ``BankTransaction``.

        Вызывает:
            BankServiceReadError: Сбой транспорта или несоответствие счёта в ответе.
        """
        try:
            clean_account_id = validate_identifier(account_id, field_name="account_id")
            data = self._read_json(f"/bank/accounts/{clean_account_id}/transactions")
            return _parse_transactions_list(data, expected_account_id=clean_account_id)
        except (BankServiceReadError, TypeError, ValueError):
            raise BankServiceReadError(_READ_ERROR) from None

    def get_client_transactions(self, client_id: str, account_id: str) -> tuple[BankTransaction, ...]:
        """Запрашивает транзакции счёта через маршрут с проверкой владельца.

        Аргументы:
            client_id: Доверенный идентификатор клиента-владельца.
            account_id: Идентификатор счёта клиента.

        Возвращает:
            Кортеж транзакций ``BankTransaction`` с подтверждённым ``client_id``.

        Вызывает:
            BankServiceReadError: Сбой транспорта, отказ прав или несоответствие владельца/счёта.
        """
        try:
            clean_client_id = validate_identifier(client_id, field_name="client_id")
            clean_account_id = validate_identifier(account_id, field_name="account_id")
            return _parse_transactions_list(
                self._read_json(
                    f"/bank/clients/{clean_client_id}/accounts/{clean_account_id}/transactions", analytics=True,
                ),
                expected_account_id=clean_account_id,
                expected_client_id=clean_client_id,
            )
        except (BankServiceReadError, TypeError, ValueError):
            raise BankServiceReadError(_READ_ERROR) from None

    def get_autopayments(self, account_id: str) -> tuple[BankAutoPayment, ...]:
        """Запрашивает автоплатежи указанного счёта с маскированием карт в получателе.

        Аргументы:
            account_id: Идентификатор счёта клиента.

        Возвращает:
            Кортеж автоплатежей ``BankAutoPayment``.

        Вызывает:
            BankServiceReadError: Сбой транспорта или несоответствие счёта в ответе.
        """
        try:
            clean_account_id = validate_identifier(account_id, field_name="account_id")
            data = self._read_json(f"/bank/accounts/{clean_account_id}/autopayments")
            if not isinstance(data, list):
                raise ValueError
            autopayments: list[BankAutoPayment] = []
            for item in data:
                if not isinstance(item, dict):
                    raise ValueError
                autopayment = _parse_autopayment(item)
                if autopayment.account_id != clean_account_id:
                    raise ValueError
                masked_recipient = sanitize_card_text(autopayment.recipient) or autopayment.recipient
                autopayments.append(replace(autopayment, recipient=masked_recipient))
            return tuple(autopayments)
        except (BankServiceReadError, TypeError, ValueError):
            raise BankServiceReadError(_READ_ERROR) from None

    def transfer(
        self,
        *,
        from_account_id: str,
        amount: Decimal,
        transfer_type: BankTransferType,
        destination: str,
        idempotency_key: str,
        to_account_id: str | None = None,
        description: str | None = None,
        is_retry: bool = False,
        receipt_not_before: datetime | None = None,
    ) -> BankTransferResult:
        """Выполняет идемпотентный перевод и проверяет подписанную банком квитанцию.

        Аргументы:
            from_account_id: Идентификатор счёта списания.
            amount: Положительная сумма перевода в ``Decimal``.
            transfer_type: Тип перевода (``account``, ``phone`` или ``card``).
            destination: Реквизит получателя перевода.
            idempotency_key: Ключ идемпотентности операции.
            to_account_id: Необязательный идентификатор собственного счёта зачисления.
            description: Необязательное назначение платежа.
            is_retry: Признак повторной отправки для сверки ранее начатого перевода.
            receipt_not_before: Допустимая нижняя граница времени квитанции в UTC.

        Возвращает:
            Подтверждённый результат перевода ``BankTransferResult`` с маскированной квитанцией.

        Вызывает:
            BankServiceRejectionError: Валидация параметров или банк (4xx кроме 408/429) отклонили запрос.
            BankServiceAmbiguousError: Ошибка сети, код 408/429/5xx или недостоверная квитанция.
        """
        try:
            clean_from = validate_identifier(from_account_id, field_name="from_account_id")
            clean_key = validate_identifier(idempotency_key, field_name="idempotency_key")
            clean_amount = validate_money(amount, require_positive=True, allow_more_decimals=False)
            if transfer_type not in ("account", "phone", "card"):
                raise ValueError("Недопустимый тип перевода.")
            if not isinstance(destination, str) or not destination.strip():
                raise ValueError("Получатель перевода не указан.")
            clean_destination = destination.strip()
            clean_to: str | None = None
            if to_account_id is not None:
                clean_to = validate_identifier(to_account_id, field_name="to_account_id")
                if clean_to == clean_from:
                    raise ValueError("Самоперевод запрещён.")
                if transfer_type != "account":
                    raise ValueError("При указании to_account_id тип перевода должен быть account.")
            if receipt_not_before is not None and receipt_not_before.tzinfo is None:
                raise ValueError("Граница времени квитанции должна содержать часовой пояс.")
            body_dict: dict[str, Any] = {
                "from_account_id": clean_from,
                "amount": format_money(clean_amount),
                "transfer_type": transfer_type,
                "destination": clean_destination,
                "idempotency_key": clean_key,
            }
            if clean_to is not None:
                body_dict["to_account_id"] = clean_to
            if description is not None:
                body_dict["description"] = description
            content = json.dumps(body_dict, ensure_ascii=False).encode("utf-8")
        except ValueError as error:
            raise BankServiceRejectionError(str(error)) from None

        payload, headers, request_nonce, allowed_retry_nonces = self._mutate_json(
            "/bank/transfers",
            content=content,
            idempotency_key=clean_key,
            is_retry=is_retry,
        )
        try:
            if not isinstance(payload, dict) or payload.get("status") != "success":
                raise ValueError
            transaction_id = validate_identifier(payload.get("transaction_id"), field_name="transaction_id")
            signed_receipt = payload.get("signed_receipt")
            receipt = self._verify_signed_receipt(
                signed_receipt,
                headers=headers,
                request_nonce=request_nonce,
                expected_action="bank_transfer",
                is_retry=is_retry,
                allowed_retry_nonces=allowed_retry_nonces,
                receipt_not_before=receipt_not_before,
            )
            data_section = receipt["data"]
            if data_section.get("transaction_id") != transaction_id:
                raise ValueError
            if data_section.get("from_account_id") != clean_from:
                raise ValueError
            if data_section.get("transfer_type") != transfer_type:
                raise ValueError
            if data_section.get("destination") != clean_destination:
                raise ValueError
            receipt_amount = validate_money(
                data_section.get("amount"),
                require_positive=True,
                allow_more_decimals=False,
            )
            if receipt_amount != clean_amount:
                raise ValueError
            receipt_to = data_section.get("to_account_id")
            if clean_to is not None:
                if receipt_to != clean_to:
                    raise ValueError
            elif not isinstance(receipt_to, str) or not receipt_to.strip():
                raise ValueError
            if "idempotency_key" in data_section and data_section.get("idempotency_key") != clean_key:
                raise ValueError
            receipt_id = receipt.get("receipt_id") if isinstance(receipt.get("receipt_id"), str) else None
            sanitized_receipt = sanitize_signed_receipt(signed_receipt, transfer_type=transfer_type)
            return BankTransferResult(
                status="success",
                transaction_id=transaction_id,
                signed_receipt=sanitized_receipt,
                receipt_verified=True,
                receipt_id=receipt_id,
            )
        except (InvalidSignature, UnsupportedAlgorithm, TypeError, ValueError):
            raise BankServiceAmbiguousError(_AMBIGUOUS_ERROR) from None

    def create_autopayment(
        self,
        *,
        account_id: str,
        amount: Decimal,
        recipient: str,
        schedule: str,
        next_payment_date: dt.date,
        idempotency_key: str,
        is_retry: bool = False,
        receipt_not_before: datetime | None = None,
    ) -> BankAutoPayment:
        """Создаёт регулярный автоплатёж с ключом идемпотентности.

        Аргументы:
            account_id: Идентификатор счёта списания.
            amount: Положительная сумма автоплатежа.
            recipient: Получатель или назначение платежа.
            schedule: Периодичность списания.
            next_payment_date: Дата следующего платежа.
            idempotency_key: Устойчивый ключ идемпотентности.
            is_retry: Признак повторной отправки при сверке ранее начатого создания автоплатежа.
            receipt_not_before: Допустимая нижняя граница времени квитанции в UTC.

        Возвращает:
            Созданный автоплатёж ``BankAutoPayment`` с маскированными номерами карт.

        Вызывает:
            BankServiceRejectionError: Параметры неверны или банк явно отклонил запрос.
            BankServiceAmbiguousError: Неоднозначный ответ транспорта или ошибка сверки ответа.
        """
        try:
            clean_account_id = validate_identifier(account_id, field_name="account_id")
            clean_key = validate_identifier(idempotency_key, field_name="idempotency_key")
            clean_amount = validate_money(amount, require_positive=True, allow_more_decimals=False)
            if not isinstance(recipient, str) or not recipient.strip():
                raise ValueError("Получатель автоплатежа не указан.")
            if not isinstance(schedule, str) or not schedule.strip():
                raise ValueError("Расписание автоплатежа не указано.")
            if not isinstance(next_payment_date, dt.date):
                raise ValueError("Дата следующего платежа должна быть корректной датой.")
            if receipt_not_before is not None and receipt_not_before.tzinfo is None:
                raise ValueError("Граница времени квитанции должна содержать часовой пояс.")
            clean_recipient = recipient.strip()
            clean_schedule = schedule.strip()
            content = json.dumps(
                {
                    "amount": format_money(clean_amount),
                    "recipient": clean_recipient,
                    "schedule": clean_schedule,
                    "next_payment_date": next_payment_date.isoformat(),
                    "idempotency_key": clean_key,
                },
                ensure_ascii=False,
            ).encode("utf-8")
        except ValueError as error:
            raise BankServiceRejectionError(str(error)) from None

        payload, headers, request_nonce, allowed_retry_nonces = self._mutate_json(
            f"/bank/accounts/{clean_account_id}/autopayments",
            content=content,
            idempotency_key=clean_key,
            is_retry=is_retry,
        )
        try:
            if not isinstance(payload, dict):
                raise ValueError
            expected_receipt_fields = {
                "account_id": clean_account_id,
                "recipient": clean_recipient,
                "schedule": clean_schedule,
                "first_payment_date": next_payment_date.isoformat(),
                "idempotency_key": clean_key,
            }
            if not is_retry:
                expected_receipt_fields["next_payment_date"] = next_payment_date.isoformat()
            self._verify_optional_mutation_receipt(
                payload,
                headers=headers,
                request_nonce=request_nonce,
                expected_action="bank_autopayment_create",
                is_retry=is_retry,
                allowed_retry_nonces=allowed_retry_nonces,
                expected_fields=expected_receipt_fields,
                expected_amount=clean_amount,
                receipt_not_before=receipt_not_before,
            )
            autopayment = _parse_autopayment(payload)
            first_payment_date = autopayment.first_payment_date
            if (
                autopayment.account_id != clean_account_id
                or validate_money(autopayment.amount, require_positive=True, allow_more_decimals=False) != clean_amount
                or autopayment.recipient != clean_recipient
                or autopayment.schedule != clean_schedule
                or (first_payment_date is not None and first_payment_date != next_payment_date)
                or ((not is_retry or first_payment_date is None) and autopayment.next_payment_date != next_payment_date)
            ):
                raise ValueError
            masked_recipient = sanitize_card_text(autopayment.recipient) or autopayment.recipient
            return replace(autopayment, recipient=masked_recipient)
        except (InvalidSignature, UnsupportedAlgorithm, TypeError, ValueError):
            raise BankServiceAmbiguousError(_AMBIGUOUS_ERROR) from None

    def issue_card(self, account_id: str) -> BankCard:
        """Выпускает новую карту для указанного счёта с маскированием номера.

        Аргументы:
            account_id: Идентификатор счёта клиента.

        Возвращает:
            Выпущенную карту ``BankCard`` с маскированным номером.

        Вызывает:
            BankServiceRejectionError: Некорректный идентификатор или явный отказ банка.
            BankServiceAmbiguousError: Неопределённый сетевой итог или некорректный ответ.
        """
        try:
            clean_account_id = validate_identifier(account_id, field_name="account_id")
        except ValueError as error:
            raise BankServiceRejectionError(str(error)) from None

        payload, headers, request_nonce, _ = self._mutate_json(
            f"/bank/accounts/{clean_account_id}/cards/issue", content=b""
        )
        try:
            if not isinstance(payload, dict):
                raise ValueError
            card = _parse_card(payload)
            if card.account_id != clean_account_id:
                raise ValueError
            self._verify_optional_mutation_receipt(
                payload,
                headers=headers,
                request_nonce=request_nonce,
                expected_action="bank_card_issue",
                is_retry=False,
                allowed_retry_nonces=None,
                expected_fields={"card_id": card.id, "account_id": clean_account_id, "status": card.status},
            )
            return card
        except (InvalidSignature, UnsupportedAlgorithm, TypeError, ValueError):
            raise BankServiceAmbiguousError(_AMBIGUOUS_ERROR) from None

    def freeze_card(self, card_id: str) -> BankCardActionResult:
        """Временно замораживает указанную карту.

        Аргументы:
            card_id: Идентификатор карты клиента.

        Возвращает:
            Результат операции заморозки ``BankCardActionResult``.

        Вызывает:
            BankServiceRejectionError: Некорректный идентификатор или явный отказ банка.
            BankServiceAmbiguousError: Неопределённый итог после отправки запроса.
        """
        try:
            clean_card_id = validate_identifier(card_id, field_name="card_id")
        except ValueError as error:
            raise BankServiceRejectionError(str(error)) from None

        payload, headers, request_nonce, _ = self._mutate_json(f"/bank/cards/{clean_card_id}/freeze", content=b"")
        try:
            self._verify_optional_mutation_receipt(
                payload if isinstance(payload, dict) else {},
                headers=headers,
                request_nonce=request_nonce,
                expected_action="bank_card_freeze",
                is_retry=False,
                allowed_retry_nonces=None,
                expected_fields={"card_id": clean_card_id, "status": "frozen"},
            )
        except (InvalidSignature, UnsupportedAlgorithm, TypeError, ValueError):
            raise BankServiceAmbiguousError(_AMBIGUOUS_ERROR) from None
        return _parse_card_action_result(payload, card_id=clean_card_id)

    def block_card(self, card_id: str) -> BankCardActionResult:
        """Блокирует указанную карту без возможности разблокировки.

        Аргументы:
            card_id: Идентификатор карты клиента.

        Возвращает:
            Результат операции блокировки ``BankCardActionResult``.

        Вызывает:
            BankServiceRejectionError: Некорректный идентификатор или явный отказ банка.
            BankServiceAmbiguousError: Неопределённый итог после отправки запроса.
        """
        try:
            clean_card_id = validate_identifier(card_id, field_name="card_id")
        except ValueError as error:
            raise BankServiceRejectionError(str(error)) from None

        payload, headers, request_nonce, _ = self._mutate_json(f"/bank/cards/{clean_card_id}/block", content=b"")
        try:
            self._verify_optional_mutation_receipt(
                payload if isinstance(payload, dict) else {},
                headers=headers,
                request_nonce=request_nonce,
                expected_action="bank_card_block",
                is_retry=False,
                allowed_retry_nonces=None,
                expected_fields={"card_id": clean_card_id, "status": "blocked"},
            )
        except (InvalidSignature, UnsupportedAlgorithm, TypeError, ValueError):
            raise BankServiceAmbiguousError(_AMBIGUOUS_ERROR) from None
        return _parse_card_action_result(payload, card_id=clean_card_id)

    def reissue_card(self, card_id: str, *, account_id: str | None = None) -> BankCard:
        """Перевыпускает указанную карту с маскированием номера новой карты.

        Аргументы:
            card_id: Идентификатор перевыпускаемой карты.
            account_id: Необязательный ожидаемый идентификатор счёта владельца карты.

        Возвращает:
            Новую карту ``BankCard`` с маскированным номером.

        Вызывает:
            BankServiceRejectionError: Некорректный идентификатор или явный отказ банка.
            BankServiceAmbiguousError: Неопределённый итог или несоответствие ``account_id``.
        """
        try:
            clean_card_id = validate_identifier(card_id, field_name="card_id")
            clean_account_id = (
                validate_identifier(account_id, field_name="account_id") if account_id is not None else None
            )
        except ValueError as error:
            raise BankServiceRejectionError(str(error)) from None

        payload, headers, request_nonce, _ = self._mutate_json(f"/bank/cards/{clean_card_id}/reissue", content=b"")
        try:
            if not isinstance(payload, dict):
                raise ValueError
            card = _parse_card(payload)
            if clean_account_id is not None and card.account_id != clean_account_id:
                raise ValueError
            self._verify_optional_mutation_receipt(
                payload,
                headers=headers,
                request_nonce=request_nonce,
                expected_action="bank_card_reissue",
                is_retry=False,
                allowed_retry_nonces=None,
                expected_fields={
                    "old_card_id": clean_card_id,
                    "card_id": card.id,
                    "account_id": card.account_id,
                    "status": card.status,
                },
            )
            return card
        except (InvalidSignature, UnsupportedAlgorithm, TypeError, ValueError):
            raise BankServiceAmbiguousError(_AMBIGUOUS_ERROR) from None

    def close_account(
        self,
        account_id: str,
        *,
        is_retry: bool = False,
        receipt_not_before: datetime | None = None,
        idempotency_key: str | None = None,
    ) -> BankCloseAccountResult:
        """Закрывает счёт с нулевым балансом и проверяет подписанную квитанцию банка.

        Аргументы:
            account_id: Идентификатор закрываемого счёта.
            is_retry: Признак повторной проверки ранее отправленной операции.
            receipt_not_before: Допустимая нижняя граница времени квитанции в UTC.
            idempotency_key: Необязательный устойчивый ключ идемпотентности операции.

        Возвращает:
            Подтверждённый результат закрытия счёта ``BankCloseAccountResult``.

        Вызывает:
            BankServiceRejectionError: Некорректный идентификатор или явный отказ банка.
            BankServiceAmbiguousError: Ошибка сети или недостоверная квитанция закрытия.
        """
        try:
            clean_account_id = validate_identifier(account_id, field_name="account_id")
            clean_key = (
                validate_identifier(idempotency_key, field_name="idempotency_key")
                if idempotency_key is not None
                else None
            )
            if receipt_not_before is not None and receipt_not_before.tzinfo is None:
                raise ValueError("Граница времени квитанции должна содержать часовой пояс.")
        except ValueError as error:
            raise BankServiceRejectionError(str(error)) from None

        close_path = f"/bank/accounts/{clean_account_id}/close"
        nonce_scope = f"POST:{close_path}:{clean_key}" if clean_key is not None else f"POST:{close_path}"
        if is_retry and receipt_not_before is None:
            if not self._has_primary_nonce(nonce_scope):
                raise BankServiceRejectionError("Для повторного закрытия счёта нужна привязка к исходному запросу.")
        payload, headers, request_nonce, allowed_retry_nonces = self._mutate_json(
            close_path,
            content=b"",
            idempotency_key=clean_key,
            is_retry=is_retry,
            nonce_scope=nonce_scope,
        )
        try:
            if not isinstance(payload, dict) or payload.get("status") != "success":
                raise ValueError
            signed_receipt = payload.get("signed_receipt")
            receipt = self._verify_signed_receipt(
                signed_receipt,
                headers=headers,
                request_nonce=request_nonce,
                expected_action="bank_account_close",
                is_retry=is_retry and (allowed_retry_nonces is not None or receipt_not_before is not None),
                allowed_retry_nonces=allowed_retry_nonces,
                receipt_not_before=receipt_not_before,
            )
            data_section = receipt["data"]
            if data_section.get("account_id") != clean_account_id or data_section.get("status") != "closed":
                raise ValueError
            if clean_key is not None and "idempotency_key" in data_section:
                if data_section.get("idempotency_key") != clean_key:
                    raise ValueError
            receipt_id = receipt.get("receipt_id") if isinstance(receipt.get("receipt_id"), str) else None
            return BankCloseAccountResult(
                status="closed",
                account_id=clean_account_id,
                signed_receipt=copy.deepcopy(signed_receipt),
                receipt_verified=True,
                receipt_id=receipt_id,
            )
        except (InvalidSignature, UnsupportedAlgorithm, TypeError, ValueError):
            raise BankServiceAmbiguousError(_AMBIGUOUS_ERROR) from None

    def _has_primary_nonce(self, tracking_key: str) -> bool:
        """Проверяет, был ли зафиксирован первичный вызов в локальной памяти или хранилище операций."""
        with self._nonce_lock:
            store = self._nonce_store
            in_mem = self._sent_nonces.get(tracking_key, (False, []))[0]
        if in_mem:
            return True
        if store is not None and store.has_primary_nonce(tracking_key):
            return True
        return False

    def _snapshot_and_record_nonce(
        self,
        tracking_key: str | None,
        nonce: str,
        *,
        is_retry: bool,
    ) -> frozenset[str] | None:
        """Фиксирует отправленный nonce в памяти и привязанном постоянном хранилище операций."""
        if tracking_key is None:
            return None
        with self._nonce_lock:
            store = self._nonce_store
            prev_primary_seen, prev_bucket = self._sent_nonces.get(tracking_key, (False, []))
            primary_seen = prev_primary_seen or (not is_retry)
            bucket = list(prev_bucket)
            if nonce not in bucket:
                bucket.append(nonce)
                if len(bucket) > _MAX_NONCES_PER_KEY:
                    bucket = bucket[-_MAX_NONCES_PER_KEY:]
            self._sent_nonces[tracking_key] = (primary_seen, bucket)
            self._sent_nonces.move_to_end(tracking_key)
            while len(self._sent_nonces) > _MAX_TRACKED_IDEMPOTENCY_KEYS:
                self._sent_nonces.popitem(last=False)
            mem_allowed = frozenset(bucket) if prev_primary_seen else None
        if store is not None:
            store_allowed = store.record_sent_nonce(
                tracking_key,
                nonce,
                is_retry=is_retry,
                max_nonces=_MAX_NONCES_PER_KEY,
            )
            if store_allowed is not None:
                return store_allowed if mem_allowed is None else (store_allowed | mem_allowed)
        return mem_allowed

    def _read_json(self, path: str, *, analytics: bool = False) -> Any:
        """Выполняет подписанный GET-запрос с ограничением размера и без утечки транспорта."""
        if not certificate_is_current(self._client_certificate, datetime.now(UTC)):
            raise BankServiceReadError(_READ_ERROR)
        try:
            status_code, _, body, _ = self._send_signed_request("GET", path, b"")
            if analytics and status_code in (401, 403):
                raise AnalyticsAccessDenied
            if status_code != 200:
                raise BankServiceReadError(_READ_ERROR)
            return json.loads(body.decode("utf-8"))
        except (httpx.HTTPError, OSError, UnicodeDecodeError, ValueError):
            raise BankServiceReadError(_READ_ERROR) from None

    def _mutate_json(
        self,
        path: str,
        *,
        content: bytes,
        idempotency_key: str | None = None,
        is_retry: bool = False,
        nonce_scope: str | None = None,
    ) -> tuple[Any, httpx.Headers, str, frozenset[str] | None]:
        """Выполняет подписанный POST-запрос и разделяет отказ 4xx и неопределённый исход."""
        if not certificate_is_current(self._client_certificate, datetime.now(UTC)):
            raise BankServiceRejectionError(
                "Клиентский сертификат для подключения к банку недействителен.",
                status_code=401,
            )
        nonce = secrets.token_urlsafe(32)
        tracking_key = (
            nonce_scope if nonce_scope is not None else (f"POST:{path}:{idempotency_key}" if idempotency_key else None)
        )
        allowed_retry_nonces = self._snapshot_and_record_nonce(tracking_key, nonce, is_retry=is_retry)
        try:
            status_code, headers, body, used_nonce = self._send_signed_request(
                "POST",
                path,
                content,
                idempotency_key=idempotency_key,
                nonce=nonce,
            )
        except (httpx.HTTPError, OSError, ValueError):
            raise BankServiceAmbiguousError(_AMBIGUOUS_ERROR) from None

        if status_code in (408, 429):
            raise BankServiceAmbiguousError(_AMBIGUOUS_ERROR)
        if 400 <= status_code < 500:
            raise BankServiceRejectionError(
                _sanitize_rejection_message(status_code, body),
                status_code=status_code,
            )
        if status_code != 200:
            raise BankServiceAmbiguousError(_AMBIGUOUS_ERROR)
        try:
            if extract_media_type(headers) != "application/json":
                raise ValueError
            return json.loads(body.decode("utf-8")), headers, used_nonce, allowed_retry_nonces
        except (UnicodeDecodeError, ValueError):
            raise BankServiceAmbiguousError(_AMBIGUOUS_ERROR) from None

    def _send_signed_request(
        self,
        method: str,
        path: str,
        content: bytes,
        *,
        idempotency_key: str | None = None,
        nonce: str | None = None,
    ) -> tuple[int, httpx.Headers, bytes, str]:
        """Подписывает канонические данные запроса и читает ограниченный нераспакованный ответ."""
        timestamp = str(int(time.time()))
        effective_nonce = nonce or secrets.token_urlsafe(32)
        headers = signed_simulation_headers(
            method,
            path,
            content,
            client_key=self._client_key,
            client_certificate_b64=self._client_cert_b64,
            timestamp=timestamp,
            nonce=effective_nonce,
            idempotency_key=idempotency_key,
        )

        with httpx.Client(verify=self._tls, timeout=_TIMEOUT, trust_env=False, follow_redirects=False) as client:
            with client.stream(method, f"{self._origin}{path}", content=content, headers=headers) as response:
                if method == "GET" and response.status_code in (401, 403):
                    return response.status_code, response.headers, b"", effective_nonce
                body = read_limited_identity_body(
                    response,
                    _MAX_RESPONSE_BYTES,
                    compressed_error="Запрещено сжатие содержимого банковского ответа.",
                    size_error="Размер банковского ответа превышает допустимый предел.",
                )
                if response.status_code == 200 and extract_media_type(response.headers) != "application/json":
                    raise ValueError("Ожидался ответ application/json.")
                return response.status_code, response.headers, body, effective_nonce

    def _verify_signed_receipt(
        self,
        signed_receipt: object,
        *,
        headers: httpx.Headers,
        request_nonce: str,
        expected_action: str,
        is_retry: bool,
        allowed_retry_nonces: frozenset[str] | None,
        receipt_not_before: datetime | None,
    ) -> dict[str, Any]:
        """Проверяет сертификат банка, заголовок подписи, RSA-PSS подпись, время и поля квитанции."""
        return verify_simulation_receipt(
            signed_receipt,
            headers=headers,
            server_certificate=self._server_certificate,
            trusted_cas=self._trusted_cas,
            now=datetime.now(UTC),
            expected_action=expected_action,
            receipt_not_before=receipt_not_before,
            allowed_nonces=allowed_retry_nonces if is_retry else (request_nonce,),
        )

    def _verify_optional_mutation_receipt(
        self,
        payload: dict[str, Any],
        *,
        headers: httpx.Headers,
        request_nonce: str,
        expected_action: str,
        is_retry: bool,
        allowed_retry_nonces: frozenset[str] | None,
        expected_fields: dict[str, str],
        expected_amount: Decimal | None = None,
        receipt_not_before: datetime | None = None,
    ) -> None:
        """Проверяет подписанную квитанцию мутации и обязательные поля в ``receipt['data']``."""
        if is_retry and not allowed_retry_nonces and receipt_not_before is None:
            raise ValueError("Для повторной проверки квитанции отсутствует исходный nonce или граница времени.")
        signed_receipt = payload.get("signed_receipt")
        has_sig_header = bool(headers.get("x-bank-signature"))
        if signed_receipt is None and not has_sig_header:
            if self._environment == "simulation" or is_retry:
                raise ValueError("Ожидалась подписанная квитанция банковской операции.")
            return
        receipt = self._verify_signed_receipt(
            signed_receipt,
            headers=headers,
            request_nonce=request_nonce,
            expected_action=expected_action,
            is_retry=is_retry,
            allowed_retry_nonces=allowed_retry_nonces,
            receipt_not_before=receipt_not_before,
        )
        data_section = receipt["data"]
        for field_key, expected_value in expected_fields.items():
            if (
                field_key not in data_section
                or data_section.get(field_key) is None
                or str(data_section.get(field_key)) != expected_value
            ):
                raise ValueError
        if expected_amount is not None:
            if "amount" not in data_section:
                raise ValueError
            receipt_amount = validate_money(
                data_section.get("amount"),
                require_positive=True,
                allow_more_decimals=False,
            )
            if receipt_amount != expected_amount:
                raise ValueError



def _sanitize_rejection_message(status_code: int, body: bytes) -> str:
    """Возвращает безопасное описание отказа 4xx без утечки сырого тела ответа."""
    detail_lower = ""
    try:
        parsed = json.loads(body.decode("utf-8"))
        if isinstance(parsed, dict) and isinstance(parsed.get("detail"), str):
            detail_lower = parsed["detail"].strip().lower()
    except (UnicodeDecodeError, ValueError):
        detail_lower = ""

    for fragment, safe_message in _SAFE_REJECTION_MAP:
        if fragment in detail_lower:
            return safe_message

    if status_code in (401, 403):
        return f"Банк отклонил аутентификацию или полномочия запроса (HTTP {status_code})."
    if status_code == 404:
        return "Запрошенный ресурс банковского сервиса не найден (HTTP 404)."
    if status_code == 409:
        return "Банковский сервис отклонил запрос из-за конфликта состояния (HTTP 409)."
    return f"Банковский сервис отклонил операцию (HTTP {status_code})."


def _ca_fingerprints(certificates: Iterable[bytes]) -> str:
    """Формирует стабильный отпечаток набора центров доверия без учёта порядка."""
    return "".join(sorted({hashlib.sha256(certificate).hexdigest() for certificate in certificates}))


def _require_str_field(item: dict[str, Any], key: str, *, field_name: str) -> str:
    """Извлекает обязательное непустое строковое поле из JSON-ответа банка."""
    value = item.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Отсутствует или некорректно обязательное поле {field_name}.")
    return value


def _parse_account(item: dict[str, Any]) -> BankAccount:
    """Преобразует JSON-объект счёта в нормализованную модель ``BankAccount``."""
    raw_created = item.get("created_at")
    return BankAccount(
        id=_require_str_field(item, "id", field_name="account.id"),
        client_id=_require_str_field(item, "client_id", field_name="account.client_id"),
        account_number=str(item.get("account_number") or ""),
        balance=item.get("balance", "0.00"),
        currency=str(item.get("currency") or "RUB"),
        tariff_id=str(item.get("tariff_id") or ""),
        status=str(item.get("status") or "active"),
        created_at=str(raw_created) if raw_created is not None else None,
    )


def _parse_tariff(item: dict[str, Any]) -> BankTariff:
    """Преобразует JSON-объект тарифа в нормализованную модель ``BankTariff``."""
    return BankTariff(
        id=validate_identifier(item.get("id"), field_name="tariff.id"),
        name=str(item.get("name") or ""),
        service_cost=item.get("service_cost", "0.00"),
        non_sbp_limit=item.get("non_sbp_limit", "0.00"),
        sbp_limit=item.get("sbp_limit", "0.00"),
        cash_withdrawal_limit=item.get("cash_withdrawal_limit", "0.00"),
        cash_withdrawal_fee=item.get("cash_withdrawal_fee", "0.00"),
        transfer_over_limit_fee_percent=item.get("transfer_over_limit_fee_percent", "0.00"),
        deposit_fee=item.get("deposit_fee", "0.00"),
    )


def _parse_card(item: dict[str, Any]) -> BankCard:
    """Преобразует JSON-объект карты в ``BankCard`` с маскированным номером."""
    raw_created = item.get("created_at")
    return BankCard(
        id=_require_str_field(item, "id", field_name="card.id"),
        account_id=_require_str_field(item, "account_id", field_name="card.account_id"),
        card_number=str(item.get("card_number") or ""),
        status=str(item.get("status") or "active"),
        created_at=str(raw_created) if raw_created is not None else None,
    )


def _parse_transactions_list(
    data: Any,
    *,
    expected_account_id: str,
    expected_client_id: str | None = None,
) -> tuple[BankTransaction, ...]:
    """Разбирает список транзакций и проверяет принадлежность счёту и клиенту."""
    if not isinstance(data, list):
        raise ValueError
    transactions: list[BankTransaction] = []
    seen_clients: set[str] = set()
    for item in data:
        if not isinstance(item, dict):
            raise ValueError
        tx = _parse_transaction(item, analytics=expected_client_id is not None)
        if tx.account_id != expected_account_id:
            raise ValueError
        if expected_client_id is not None:
            if tx.client_id != expected_client_id:
                raise ValueError
        elif tx.client_id is not None:
            seen_clients.add(tx.client_id)
        transactions.append(tx)
    if expected_client_id is None and len(seen_clients) > 1:
        raise ValueError
    return tuple(transactions)


def _parse_transaction(item: dict[str, Any], *, analytics: bool = False) -> BankTransaction:
    """Преобразует JSON-объект транзакции в ``BankTransaction`` с маскированием карт."""
    raw_date = item.get("date")
    parsed_date: dt.date | None = None
    if isinstance(raw_date, str) and raw_date.strip():
        parsed_date = dt.date.fromisoformat(raw_date.strip())
    elif raw_date is not None:
        raise ValueError
    raw_time = item.get("time")
    parsed_time = str(raw_time) if raw_time is not None else None
    raw_commission = item.get("commission")
    raw_desc_value = item.get("description")
    raw_description = str(raw_desc_value) if raw_desc_value is not None else None
    amount = item.get("amount") if analytics else item.get("amount", "0.00")
    commission = raw_commission if analytics or raw_commission is not None else "0.00"
    return BankTransaction(
        id=_require_str_field(item, "id", field_name="transaction.id"),
        account_id=_require_str_field(item, "account_id", field_name="transaction.account_id"),
        category=str(item.get("category") or ""),
        operation_type=str(item.get("operation_type") or ""),
        amount=amount,
        commission=commission,
        description=None if analytics else sanitize_card_text(raw_description),
        status=str(item.get("status") or ("unknown" if analytics else "completed")),
        date=parsed_date,
        time=parsed_time,
        client_id=item.get("client_id") if analytics else None,
        idempotency_key=item.get("idempotency_key") if analytics else None,
        counterparty_account_id=item.get("counterparty_account_id") if analytics else None,
        counterparty_scope=item.get("counterparty_scope", "unknown") if analytics else "unknown",
    )


def _parse_autopayment(item: dict[str, Any]) -> BankAutoPayment:
    """Преобразует JSON-объект автоплатежа в ``BankAutoPayment``."""
    raw_date = item.get("next_payment_date")
    if not isinstance(raw_date, str) or not raw_date.strip():
        raise ValueError
    next_payment_date = dt.date.fromisoformat(raw_date.strip())
    raw_first_date = item.get("first_payment_date")
    if raw_first_date is not None and not isinstance(raw_first_date, str):
        raise ValueError
    return BankAutoPayment(
        id=_require_str_field(item, "id", field_name="autopayment.id"),
        account_id=_require_str_field(item, "account_id", field_name="autopayment.account_id"),
        amount=item.get("amount"),
        recipient=str(item.get("recipient") or ""),
        schedule=str(item.get("schedule") or ""),
        next_payment_date=next_payment_date,
        is_active=bool(item.get("is_active", True)),
        first_payment_date=dt.date.fromisoformat(raw_first_date.strip()) if raw_first_date is not None else None,
    )


def _parse_card_action_result(payload: object, *, card_id: str) -> BankCardActionResult:
    """Проверяет ответ сервера на операцию заморозки или блокировки карты."""
    if not isinstance(payload, dict) or payload.get("status") != "success":
        raise BankServiceAmbiguousError(_AMBIGUOUS_ERROR)
    raw_message = payload.get("message")
    message = str(raw_message).strip() if isinstance(raw_message, str) and raw_message.strip() else "Выполнено."
    return BankCardActionResult(status="success", message=message, card_id=card_id)
