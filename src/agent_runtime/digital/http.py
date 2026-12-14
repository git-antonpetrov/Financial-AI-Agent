"""Подключает ветку цифрового рубля к шлюзу симуляции по mTLS с проверкой квитанций."""

from __future__ import annotations

import base64
from collections.abc import Sequence
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import hashlib
import json
import os
import secrets
import ssl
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
from ..shared.models import (
    AnalyticsAccessDenied,
    format_money,
    mask_account_number,
    validate_identifier,
    validate_money,
)
from .models import (
    DigitalAdapterCapabilities,
    DigitalClarification,
    DigitalEnvironment,
    DigitalOperation,
    DigitalProvenRejectionError,
    DigitalReadError,
    DigitalRejectedError,
    DigitalUncertainError,
    canonical_json,
    mask_wallet_number,
)

_PROVIDER_ENV = "AGENT_RUNTIME_DIGITAL_PROVIDER"
_ENV_VARS = tuple(
    f"AGENT_RUNTIME_DIGITAL_{suffix}" for suffix in ("URL", "CA", "CLIENT_CERT", "CLIENT_KEY", "SERVER_CERT")
)
_SUPPORTED_PROVIDERS = frozenset({"simulation", "http", "http_mtls"})
_DISABLED_PROVIDERS = frozenset({"none", "disabled"})
_CLIENT_OUS = frozenset({"bank_operator", "digital_operator", "AI Autonomous Financial Agent"})
_READ_ERROR = "Сервис цифрового рубля не вернул проверяемые данные."
_UNKNOWN_ERROR = "Сервис цифрового рубля пока не подтвердил результат операции."
_TIMEOUT = httpx.Timeout(10.0, connect=3.0)
_MAX_RESPONSE_BYTES = 512 * 1024
_TERMINAL_CROSS_REJECTIONS = frozenset({"bank_movement_absent", "bank_idempotency_conflict"})
_TRANSPORT_ERRORS = (httpx.HTTPError, OSError, ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm)

_ACTION_MAP = {
    "fund": ("ruble_wallet_fund", "/ruble/wallets/{wallet_id}/fund"),
    "withdraw": ("ruble_wallet_withdraw", "/ruble/wallets/{wallet_id}/withdraw"),
    "transfer": ("ruble_transfer", "/ruble/wallets/{wallet_id}/transfers"),
    "create_smart_contract": ("ruble_smart_contract_create", "/ruble/wallets/{wallet_id}/smart-contracts"),
    "cancel_smart_contract": ("ruble_smart_contract_cancel", "/ruble/smart-contracts/{contract_id}/cancel"),
}


class HttpDigitalClient:
    """Выполняет подписанные mTLS-запросы к API цифрового рубля и проверяет квитанции."""

    def __init__(
        self,
        origin: str,
        tls: ssl.SSLContext,
        *,
        client_certificate: x509.Certificate,
        client_key: rsa.RSAPrivateKey,
        server_certificate: x509.Certificate,
        trusted_cas: Sequence[x509.Certificate],
        capabilities: DigitalAdapterCapabilities | None = None,
        environment: DigitalEnvironment | None = None,
    ) -> None:
        """Проверяет HTTPS, TLS 1.3 mTLS, роль OU клиента и цепочку сертификата подписи."""
        self._origin = validate_https_origin(origin, env_name=_ENV_VARS[0])
        validate_mtls_context(
            tls,
            error_message="Для клиента цифрового рубля необходим TLS 1.3 с проверкой имени и сертификата сервера.",
        )
        now = datetime.now(UTC)
        validate_rsa_client_certificate(
            client_certificate,
            client_key,
            trusted_cas,
            now=now,
            expired_error="Клиентский сертификат сервиса цифрового рубля просрочен.",
            key_mismatch_error="Клиентский сертификат не соответствует закрытому RSA-ключу.",
            untrusted_error="Клиентский сертификат цифрового рубля не подтверждён доверенным CA.",
        )
        ous = client_certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
        if not any(attribute.value in _CLIENT_OUS for attribute in ous):
            raise ValueError("Сертификат клиента не содержит допустимую роль для цифрового рубля.")
        if not certificate_is_current(server_certificate, now) or not isinstance(
            server_certificate.public_key(),
            rsa.RSAPublicKey,
        ):
            raise ValueError("Сертификат подписи сервиса цифрового рубля или его ключ недействителен.")
        verify_certificate_issued_by_ca(
            server_certificate,
            trusted_cas,
            now=now,
            error_message="Сертификат подписи сервиса цифрового рубля не подтверждён доверенным CA.",
        )
        self._tls = tls
        self._client_certificate = client_certificate
        self._client_key = client_key
        self._server_certificate = server_certificate
        self._trusted_cas = tuple(trusted_cas)
        base_caps = capabilities or DigitalAdapterCapabilities()
        self.capabilities = replace(base_caps, environment=environment) if environment is not None else base_caps

        client_der = client_certificate.public_bytes(serialization.Encoding.DER)
        self._client_certificate_b64 = base64.b64encode(client_der).decode("ascii")
        fingerprint = hashlib.sha256()
        fingerprint.update(self._origin.encode("utf-8"))
        fingerprint.update(client_der)
        fingerprint.update(server_certificate.public_bytes(serialization.Encoding.DER))
        for ca in self._trusted_cas:
            fingerprint.update(ca.public_bytes(serialization.Encoding.DER))
        self.connection_id = f"digital-http:{fingerprint.hexdigest()}"

    @property
    def environment(self) -> DigitalEnvironment:
        """Возвращает объявленную среду подключения провайдера цифрового рубля."""
        return self.capabilities.environment

    @classmethod
    def from_env(cls) -> HttpDigitalClient | None:
        """Создаёт клиент из переменных окружения или возвращает ``None`` при явном отключении."""
        provider = os.environ.get(_PROVIDER_ENV, "").strip().lower()
        if provider in _DISABLED_PROVIDERS:
            return None
        if provider and provider not in _SUPPORTED_PROVIDERS:
            raise ValueError("Неизвестный провайдер клиента цифрового рубля.")
        values = tuple(os.environ.get(name, "").strip() for name in _ENV_VARS)
        if not any(values):
            if provider:
                raise ValueError(
                    "Для ветки цифрового рубля задай URL, CA, клиентский сертификат, ключ и сертификат сервера."
                )
            return None
        if not all(values):
            raise ValueError(
                "Для ветки цифрового рубля задай URL, CA, клиентский сертификат, ключ и сертификат сервера."
            )
        origin, ca_path, cert_path, key_path, server_cert_path = values
        materials = load_mtls_materials(
            ca_path=ca_path,
            cert_path=cert_path,
            key_path=key_path,
            server_cert_path=server_cert_path,
            load_error_message="Не удалось загрузить материалы mTLS для цифрового рубля.",
            key_type_error_message="Закрытый ключ клиента цифрового рубля должен быть RSA.",
        )
        return cls(
            origin,
            materials.tls,
            client_certificate=materials.client_certificate,
            client_key=materials.client_key,
            server_certificate=materials.server_certificate,
            trusted_cas=materials.trusted_cas,
            environment="simulation",
        )

    def get_wallet(self, client_id: str) -> dict[str, Any]:
        """Возвращает нормализованный кошелёк указанного клиента с проверкой владельца."""
        return self._get_wallet(client_id, analytics=False)

    def get_analytics_wallet(self, client_id: str) -> dict[str, Any]:
        """Читает баланс и резерв, которые источник подтвердил явно."""
        return self._get_wallet(client_id, analytics=True)

    def _get_wallet(self, client_id: str, *, analytics: bool) -> dict[str, Any]:
        """Читает владельца кошелька и проверяет обязательные для сценария поля."""
        clean_client = validate_identifier(client_id, field_name="client_id")
        try:
            status_code, _, data = self._request("GET", f"/ruble/wallets/{clean_client}")
            if analytics and status_code in (401, 403):
                raise AnalyticsAccessDenied
            if status_code == 404:
                raise DigitalRejectedError("Кошелёк цифрового рубля для клиента не найден.")
            if status_code != 200 or not isinstance(data, dict):
                raise DigitalReadError(_READ_ERROR)
            if data.get("client_id") != clean_client:
                raise DigitalReadError(_READ_ERROR)
            wallet_id = validate_identifier(data.get("id"), field_name="wallet.id")
            reserve = data.get("frozen_balance")
            return {
                "id": wallet_id,
                "client_id": clean_client,
                "wallet_number": mask_wallet_number(data.get("wallet_number")),
                "balance": _money(data.get("balance")),
                "frozen_balance": _money(reserve if analytics else reserve or "0.00"),
                "status": str(data.get("status") or "active"),
                "opened_at": str(data["opened_at"]) if data.get("opened_at") is not None else None,
            }
        except (DigitalRejectedError, DigitalReadError):
            raise
        except _TRANSPORT_ERRORS:
            raise DigitalReadError(_READ_ERROR) from None

    def get_transactions(self, wallet_id: str) -> list[dict[str, Any]]:
        """Возвращает нормализованную историю транзакций указанного кошелька."""
        return self._get_transactions(wallet_id)

    def get_client_transactions(self, client_id: str, wallet_id: str) -> list[dict[str, Any]]:
        """Читает движения цифрового кошелька через проверяемый сервером маршрут владельца."""
        return self._get_transactions(wallet_id, client_id=client_id)

    def _get_transactions(self, wallet_id: str, *, client_id: str | None = None) -> list[dict[str, Any]]:
        """Разбирает результат чтения и проверяет принадлежность каждой строки."""
        clean_wallet = validate_identifier(wallet_id, field_name="wallet_id")
        try:
            clean_client = validate_identifier(client_id, field_name="client_id") if client_id is not None else None
            path = f"/ruble/wallets/{clean_wallet}/transactions"
            if clean_client is not None:
                path = f"/ruble/clients/{clean_client}/wallets/{clean_wallet}/transactions"
            data = self._read(path, analytics=clean_client is not None)
            if not isinstance(data, list):
                raise ValueError
            rows: list[dict[str, Any]] = []
            for item in data:
                if not isinstance(item, dict):
                    raise ValueError
                tx_id = validate_identifier(item.get("id"), field_name="transaction.id")
                sender = item.get("sender_wallet_id")
                receiver = validate_identifier(item.get("receiver_wallet_id"), field_name="receiver_wallet_id")
                if sender != clean_wallet and receiver != clean_wallet:
                    raise ValueError
                row: dict[str, Any] = {
                    "id": tx_id,
                    "sender_wallet_id": validate_identifier(sender) if sender is not None else None,
                    "receiver_wallet_id": receiver,
                    "amount": _money(item.get("amount")),
                    "status": str(item.get("status") or ("unknown" if clean_client is not None else "completed")),
                    "smart_contract_id": item.get("smart_contract_id"),
                    "timestamp": str(item["timestamp"]) if item.get("timestamp") is not None else None,
                }
                if clean_client is not None:
                    if item.get("client_id") != clean_client:
                        raise ValueError
                    row["client_id"] = clean_client
                    for field in ("idempotency_key", "operation_type", "bank_account_id"):
                        if item.get(field) is not None:
                            row[field] = validate_identifier(item[field], field_name=f"transaction.{field}")
                rows.append(row)
            return rows
        except (DigitalReadError, TypeError, ValueError):
            raise DigitalReadError(_READ_ERROR) from None

    def get_smart_contracts(self, wallet_id: str) -> list[dict[str, Any]]:
        """Возвращает список смарт-контрактов кошелька без сырого кода."""
        return self._get_smart_contracts(wallet_id, analytics=False)

    def get_analytics_smart_contracts(self, wallet_id: str) -> list[dict[str, Any]]:
        """Читает контракты и сохраняет явный отказ сервиса в доступе к снимку."""
        return self._get_smart_contracts(wallet_id, analytics=True)

    def _get_smart_contracts(self, wallet_id: str, *, analytics: bool) -> list[dict[str, Any]]:
        """Проверяет, что каждый контракт относится к запрошенному кошельку."""
        clean_wallet = validate_identifier(wallet_id, field_name="wallet_id")
        try:
            data = self._read(f"/ruble/wallets/{clean_wallet}/smart-contracts", analytics=analytics)
            if not isinstance(data, list):
                raise ValueError
            contracts = [_normalize_contract(item) for item in data]
            for contract in contracts:
                if contract["creator_wallet_id"] != clean_wallet and contract["receiver_wallet_id"] != clean_wallet:
                    raise ValueError
            return contracts
        except (DigitalReadError, TypeError, ValueError):
            raise DigitalReadError(_READ_ERROR) from None

    def get_smart_contract(self, contract_id: str) -> dict[str, Any]:
        """Возвращает детальную карточку смарт-контракта с подтверждёнными событиями."""
        clean_id = validate_identifier(contract_id, field_name="contract_id")
        try:
            status_code, _, data = self._request("GET", f"/ruble/smart-contracts/{clean_id}")
            if status_code == 404:
                raise DigitalRejectedError("Смарт-контракт не найден.")
            if status_code != 200:
                raise DigitalReadError(_READ_ERROR)
            contract = _normalize_contract(data)
            if contract["id"] != clean_id:
                raise DigitalReadError(_READ_ERROR)
            return contract
        except (DigitalRejectedError, DigitalReadError):
            raise
        except _TRANSPORT_ERRORS:
            raise DigitalReadError(_READ_ERROR) from None

    def get_contract_settlement(
        self,
        contract: dict[str, Any],
        *,
        require_local_hash: bool = True,
    ) -> dict[str, Any] | None:
        """Возвращает расчёт по подписанной квитанции, привязанной к контракту и клиенту."""
        return self._read_contract_settlement(
            contract, require_local_hash=require_local_hash, analytics=False,
        )

    def get_analytics_contract_settlement(self, contract: dict[str, Any]) -> dict[str, Any] | None:
        """Читает подписанный расчёт, включая частичную выплату и возврат остатка."""
        return self._read_contract_settlement(contract, require_local_hash=False, analytics=True)

    def _read_contract_settlement(
        self, contract: dict[str, Any], *, require_local_hash: bool, analytics: bool,
    ) -> dict[str, Any] | None:
        """Проверяет подпись, привязку и равенство залога сумме выплаты и возврата."""
        client_id = validate_identifier(contract.get("client_id"), field_name="client_id")
        contract_id = validate_identifier(contract.get("contract_id"), field_name="contract_id")
        path = f"/ruble/clients/{client_id}/smart-contracts/{contract_id}/settlement"
        nonce = secrets.token_urlsafe(32)
        started_at = datetime.now(UTC)
        try:
            status_code, headers, data = self._request("GET", path, nonce=nonce, parse_float_as_decimal=False)
            if analytics and status_code in (401, 403):
                raise AnalyticsAccessDenied
            if status_code != 200 or not isinstance(data, dict):
                return None
            receipt = verify_simulation_receipt(
                data.get("signed_receipt"),
                headers=headers,
                server_certificate=self._server_certificate,
                trusted_cas=self._trusted_cas,
                now=datetime.now(UTC),
                expected_action="ruble_smart_contract_settlement",
                receipt_not_before=started_at - timedelta(seconds=2),
                allowed_nonces={nonce},
            )
            receipt_id = validate_identifier(receipt.get("receipt_id"), field_name="receipt_id")
            if headers.get_list("x-receipt-id") != [receipt_id] or len(headers.get_list("x-bank-signature")) != 1:
                return None
            signed = receipt["data"]
            bound_fields = ("client_id", "contract_id", "creator_wallet_id", "receiver_wallet_id")
            if any(signed.get(key) != contract.get(key) for key in bound_fields):
                return None
            local_hash = contract.get("contract_hash")
            signed_hash = signed.get("contract_hash")
            if require_local_hash:
                if not isinstance(local_hash, str) or not local_hash or signed_hash != local_hash:
                    return None
            else:
                if not isinstance(signed_hash, str) or not signed_hash:
                    return None
                if isinstance(local_hash, str) and local_hash and signed_hash != local_hash:
                    return None
            amount = validate_money(signed["amount"])
            paid = validate_money(signed["paid_amount"], require_positive=False)
            refunded = validate_money(signed["refunded_amount"], require_positive=False)
            if _money(amount) != _money(contract.get("amount"), positive=True):
                return None
            status = signed.get("contract_status")
            if status not in ("executed", "expired", "cancelled", "failed"):
                return None
            expected_status = contract.get("expected_status")
            if expected_status is not None and status != expected_status:
                return None
            if paid + refunded != amount:
                return None
            if status != "executed" and paid != 0:
                return None
            if status == "executed" and not analytics and paid != amount:
                return None
            return {
                "contract_status": status,
                "contract_hash": signed_hash,
                "paid_amount": _money(paid),
                "refunded_amount": _money(refunded),
                "settlement_receipt_id": receipt_id,
            }
        except (*_TRANSPORT_ERRORS, KeyError):
            return None

    def get_funding_accounts(self, client_id: str) -> list[dict[str, Any]]:
        """Возвращает нормализованные банковские счета указанного клиента."""
        clean_client = validate_identifier(client_id, field_name="client_id")
        try:
            data = self._read(f"/ruble/clients/{clean_client}/bank-accounts")
            if not isinstance(data, list):
                raise ValueError
            accounts: list[dict[str, Any]] = []
            seen: set[str] = set()
            for item in data:
                if not isinstance(item, dict) or item.get("client_id") != clean_client:
                    raise ValueError
                acc_id = validate_identifier(item.get("id"), field_name="account.id")
                if acc_id in seen or not isinstance(item.get("status"), str):
                    raise ValueError
                seen.add(acc_id)
                accounts.append(
                    {
                        "id": acc_id,
                        "client_id": clean_client,
                        "account_number": mask_account_number(item.get("account_number")),
                        "balance": _money(item.get("balance")),
                        "currency": str(item.get("currency") or "RUB"),
                        "status": item["status"],
                    }
                )
            return accounts
        except (DigitalReadError, TypeError, ValueError):
            raise DigitalReadError(_READ_ERROR) from None

    def lookup_wallet(self, identifier: str) -> dict[str, Any]:
        """Ищет кошелёк получателя строго по path ``/ruble/wallets/lookup/{identifier}`` без query string."""
        clean_identifier = validate_identifier(identifier, field_name="receiver_identifier")
        try:
            status_code, _, data = self._request("GET", f"/ruble/wallets/lookup/{clean_identifier}")
            if status_code == 404:
                raise DigitalRejectedError("Кошелёк получателя не найден.")
            if status_code == 409:
                raise DigitalClarification(
                    "Идентификатор кошелька получателя неоднозначен. Укажи точный ID кошелька."
                )
            if status_code != 200 or not isinstance(data, dict):
                raise DigitalReadError(_READ_ERROR)
            return {
                "id": validate_identifier(data.get("id"), field_name="wallet.id"),
                "client_id": validate_identifier(data.get("client_id"), field_name="wallet.client_id"),
                "wallet_number": mask_wallet_number(data.get("wallet_number")),
                "status": str(data.get("status") or "active"),
            }
        except (DigitalRejectedError, DigitalClarification, DigitalReadError):
            raise
        except _TRANSPORT_ERRORS:
            raise DigitalReadError(_READ_ERROR) from None

    def execute(self, operation: DigitalOperation) -> dict[str, Any]:
        """Отправляет одну мутацию с заранее зафиксированными ``idempotency_key`` и ``nonce``."""
        if operation.connection_id != self.connection_id or not operation.nonce:
            raise DigitalRejectedError("Исходное подключение цифрового рубля недоступно.")
        try:
            body, path = _build_write_request(operation)
            encoded_body = canonical_json(body).encode("utf-8")
        except (ValueError, KeyError, TypeError):
            raise DigitalRejectedError("Реквизиты операции цифрового рубля некорректны.") from None
        try:
            status_code, headers, data = self._request(
                "POST",
                path,
                encoded_body,
                nonce=operation.nonce,
                idempotency_key=operation.operation_id,
            )
            if status_code in (408, 429):
                raise DigitalUncertainError(_UNKNOWN_ERROR)
            if 400 <= status_code < 500:
                raise DigitalRejectedError(_safe_rejection_message(status_code, data, operation.action))
            if status_code != 200:
                raise DigitalUncertainError(_UNKNOWN_ERROR)
            return self._verify_receipt(
                operation, headers, data, allowed_nonces={operation.nonce},
                allow_rejected=operation.action in ("fund", "withdraw"),
            )
        except (DigitalProvenRejectionError, DigitalRejectedError):
            raise
        except _TRANSPORT_ERRORS:
            raise DigitalUncertainError(_UNKNOWN_ERROR) from None

    def read_receipt(self, operation: DigitalOperation) -> dict[str, Any] | None:
        """Читает подписанный итог операции без разрешения на повторное исполнение."""
        return self._reconcile(operation, allow_recovery=False)

    def reconcile(self, operation: DigitalOperation) -> dict[str, Any] | None:
        """Сверяет исход и разрешает восстановление межсчётной операции при действующем согласии."""
        return self._reconcile(operation, allow_recovery=True)

    def _reconcile(self, operation: DigitalOperation, *, allow_recovery: bool) -> dict[str, Any] | None:
        """Проверяет подпись квитанции и допускает POST только в режиме восстановления."""
        if operation.connection_id != self.connection_id or not operation.nonce:
            return None
        client_id = validate_identifier(operation.client_id, field_name="client_id")
        key = validate_identifier(operation.operation_id, field_name="idempotency_key")
        ruble_action, _ = _ACTION_MAP[operation.action]
        path = f"/ruble/clients/{client_id}/operations/{ruble_action}/{key}"
        try:
            status_code, headers, data = self._request("GET", path, parse_float_as_decimal=False)
            if status_code == 200:
                return self._verify_receipt(
                    operation, headers, data, allowed_nonces={operation.nonce},
                    allow_rejected=operation.action in ("fund", "withdraw"),
                )
            if (
                allow_recovery and status_code == 404 and operation.action in ("fund", "withdraw")
                and datetime.now(UTC) < operation.expires_at and _recovery_is_due(operation)
            ):
                recovery_nonce = secrets.token_urlsafe(32)
                rec_status, rec_headers, rec_data = self._request("POST", path + "/recover", nonce=recovery_nonce)
                if rec_status == 200:
                    return self._verify_receipt(
                        operation,
                        rec_headers,
                        rec_data,
                        allowed_nonces={operation.nonce, recovery_nonce},
                        allow_rejected=True,
                    )
            return None
        except DigitalProvenRejectionError:
            raise
        except _TRANSPORT_ERRORS:
            return None

    def _read(self, path: str, *, analytics: bool = False) -> Any:
        """Выполняет подписанный GET-запрос и проверяет HTTP 200."""
        try:
            status_code, _, data = self._request("GET", path)
            if analytics and status_code in (401, 403):
                raise AnalyticsAccessDenied
            if status_code != 200:
                raise DigitalReadError(_READ_ERROR)
            return data
        except _TRANSPORT_ERRORS:
            raise DigitalReadError(_READ_ERROR) from None

    def _request(
        self,
        method: str,
        path: str,
        body: bytes = b"",
        *,
        nonce: str | None = None,
        idempotency_key: str | None = None,
        parse_float_as_decimal: bool | None = None,
    ) -> tuple[int, httpx.Headers, Any]:
        """Отправляет подписанный запрос по TLS 1.3 mTLS без редиректов и сжатия."""
        now = datetime.now(UTC)
        if not certificate_is_current(self._client_certificate, now):
            raise ValueError
        if "?" in path or "#" in path:
            raise ValueError("Query string и фрагмент в пути API цифрового рубля запрещены.")
        headers = signed_simulation_headers(
            method,
            path,
            body,
            client_key=self._client_key,
            client_certificate_b64=self._client_certificate_b64,
            timestamp=str(int(now.timestamp())),
            nonce=nonce or secrets.token_urlsafe(32),
            idempotency_key=idempotency_key,
        )
        with httpx.Client(verify=self._tls, timeout=_TIMEOUT, trust_env=False, follow_redirects=False) as client:
            with client.stream(method, self._origin + path, headers=headers, content=body) as response:
                if method == "GET" and response.status_code in (401, 403):
                    return response.status_code, response.headers, None
                raw = read_limited_identity_body(
                    response,
                    _MAX_RESPONSE_BYTES,
                    compressed_error="Ответ сервиса цифрового рубля сжат.",
                    size_error="Ответ сервиса цифрового рубля превышает допустимый размер.",
                )
                if response.status_code != 200:
                    parsed_err = None
                    if raw and extract_media_type(response.headers) == "application/json":
                        try:
                            parsed_err = json.loads(raw)
                        except ValueError:
                            parsed_err = None
                    return response.status_code, response.headers, parsed_err
                if extract_media_type(response.headers) != "application/json":
                    raise ValueError
                should_parse_decimal = (
                    parse_float_as_decimal
                    if parse_float_as_decimal is not None
                    else (method == "GET" and "/operations/" not in path and not path.endswith("/settlement"))
                )
                if should_parse_decimal:
                    return response.status_code, response.headers, json.loads(raw, parse_float=Decimal)
                return response.status_code, response.headers, json.loads(raw)

    def _verify_receipt(
        self,
        operation: DigitalOperation,
        headers: httpx.Headers,
        data: Any,
        *,
        allowed_nonces: set[str],
        allow_rejected: bool = False,
    ) -> dict[str, Any]:
        """Проверяет заголовки, криптографическую подпись и все предметные поля квитанции."""
        if not isinstance(data, dict) or operation.nonce is None or operation.sent_at is None:
            raise ValueError
        ruble_action, _ = _ACTION_MAP[operation.action]
        allowed_statuses = ("completed", "rejected") if allow_rejected else ("completed",)
        receipt = verify_simulation_receipt(
            data.get("signed_receipt"),
            headers=headers,
            server_certificate=self._server_certificate,
            trusted_cas=self._trusted_cas,
            now=datetime.now(UTC),
            expected_action=ruble_action,
            allowed_statuses=allowed_statuses,
            receipt_not_before=operation.sent_at - timedelta(seconds=2),
            allowed_nonces=allowed_nonces,
        )
        receipt_id = validate_identifier(receipt.get("receipt_id"), field_name="receipt_id")
        if headers.get_list("x-receipt-id") != [receipt_id] or len(headers.get_list("x-bank-signature")) != 1:
            raise ValueError
        signed = receipt["data"]
        if signed.get("client_id") != operation.client_id or signed.get("idempotency_key") != operation.operation_id:
            raise ValueError

        verified = _verify_action_receipt_fields(operation, signed, rejected=receipt["status"] == "rejected")
        if receipt["status"] == "rejected":
            reason = signed.get("reason")
            if not isinstance(reason, str) or reason not in _TERMINAL_CROSS_REJECTIONS:
                raise ValueError
            raise DigitalProvenRejectionError(dict(verified, receipt_id=receipt_id, reason_code=reason))
        return dict(verified, receipt_id=receipt_id)


def _money(value: object, *, positive: bool = False) -> str:
    """Преобразует сумму в нормализованную строку с двумя знаками после запятой."""
    if isinstance(value, float):
        value = Decimal(str(value))
    return format_money(validate_money(value, require_positive=positive))


def _recovery_is_due(operation: DigitalOperation) -> bool:
    """Разрешает запуск /recover при статусе uncertain или после паузы ожидания первичного запроса."""
    return operation.status == "uncertain" or (
        operation.sent_at is not None and datetime.now(UTC) - operation.sent_at >= timedelta(seconds=30)
    )


def _iso_dt_equal(left: object, right: object) -> bool:
    """Сравнивает две отметки времени ISO-8601 в UTC."""
    if left is None and right is None:
        return True
    if not isinstance(left, str) or not isinstance(right, str):
        return False
    parsed_left = datetime.fromisoformat(left.strip().replace("Z", "+00:00"))
    parsed_right = datetime.fromisoformat(right.strip().replace("Z", "+00:00"))
    if parsed_left.tzinfo is None:
        parsed_left = parsed_left.replace(tzinfo=UTC)
    if parsed_right.tzinfo is None:
        parsed_right = parsed_right.replace(tzinfo=UTC)
    return parsed_left.astimezone(UTC) == parsed_right.astimezone(UTC)


def _normalize_contract(raw: Any) -> dict[str, Any]:
    """Проверяет и нормализует карточку смарт-контракта и события оракула."""
    if not isinstance(raw, dict):
        raise ValueError
    contract_id = validate_identifier(raw.get("id"), field_name="contract.id")
    creator_wallet_id = validate_identifier(raw.get("creator_wallet_id"), field_name="creator_wallet_id")
    receiver_wallet_id = validate_identifier(raw.get("receiver_wallet_id"), field_name="receiver_wallet_id")
    events_raw = raw.get("events") or []
    if not isinstance(events_raw, list):
        raise ValueError
    events: list[dict[str, Any]] = []
    for ev in events_raw:
        if not isinstance(ev, dict):
            raise ValueError
        events.append(
            {
                "id": validate_identifier(ev.get("id"), field_name="event.id") if ev.get("id") else None,
                "event_type": str(ev.get("event_type") or ""),
                "status": str(ev.get("status") or ""),
                "oracle_name": str(ev.get("oracle_name") or ""),
                "reason": str(ev["reason"]) if ev.get("reason") is not None else None,
                "occurred_at": str(ev["occurred_at"]) if ev.get("occurred_at") is not None else None,
            }
        )
    return {
        "id": contract_id,
        "creator_wallet_id": creator_wallet_id,
        "receiver_wallet_id": receiver_wallet_id,
        "amount": _money(raw.get("amount")),
        "condition_type": str(raw.get("condition_type") or ""),
        "contract_hash": raw.get("contract_hash"),
        "contract_spec": raw.get("contract_spec"),
        "template_id": raw.get("template_id"),
        "template_version": raw.get("template_version"),
        "timezone": raw.get("timezone"),
        "scheduled_at": str(raw["scheduled_at"]) if raw.get("scheduled_at") is not None else None,
        "expires_at": str(raw["expires_at"]) if raw.get("expires_at") is not None else None,
        "cancelled_at": str(raw["cancelled_at"]) if raw.get("cancelled_at") is not None else None,
        "allow_cancel": bool(raw.get("allow_cancel", True)),
        "condition_status": str(raw.get("condition_status") or "pending"),
        "status": str(raw.get("status") or "active"),
        "error_message": str(raw["error_message"]) if raw.get("error_message") is not None else None,
        "created_at": str(raw["created_at"]) if raw.get("created_at") is not None else None,
        "executed_at": str(raw["executed_at"]) if raw.get("executed_at") is not None else None,
        "events": events,
    }


def _build_write_request(operation: DigitalOperation) -> tuple[dict[str, Any], str]:
    """Собирает HTTP-путь и тело мутации из проверенного черновика."""
    _, template_path = _ACTION_MAP[operation.action]
    details = operation.details
    path_vars: dict[str, str] = {}
    if "{wallet_id}" in template_path:
        path_vars["wallet_id"] = validate_identifier(details.get("wallet_id"), field_name="wallet_id")
    if "{contract_id}" in template_path:
        path_vars["contract_id"] = validate_identifier(details.get("contract_id"), field_name="contract_id")
    body: dict[str, Any] = {
        "client_id": validate_identifier(operation.client_id, field_name="client_id"),
        "idempotency_key": validate_identifier(operation.operation_id, field_name="idempotency_key"),
    }
    body.update(details["request"])
    return body, template_path.format(**path_vars)


def _verify_action_receipt_fields(
    operation: DigitalOperation,
    signed: dict[str, Any],
    *,
    rejected: bool,
) -> dict[str, Any]:
    """Сверяет все предметные поля и ``contract_hash`` в подписанной квитанции."""
    details = operation.details
    request = details["request"]
    action = operation.action

    if action in ("fund", "withdraw"):
        if signed.get("wallet_id") != details["wallet_id"]:
            raise ValueError
        if signed.get("bank_account_id") != request["bank_account_id"]:
            raise ValueError
        amount = _money(signed.get("amount"), positive=True)
        if amount != _money(request["amount"], positive=True):
            raise ValueError
        return {
            "wallet_id": details["wallet_id"],
            "bank_account_id": request["bank_account_id"],
            "amount": amount,
        }

    if action == "transfer":
        tx_id = validate_identifier(signed.get("transaction_id"), field_name="transaction_id")
        if signed.get("sender_wallet_id") != details["wallet_id"]:
            raise ValueError
        if signed.get("receiver_wallet_id") != request["to_wallet_id"]:
            raise ValueError
        amount = _money(signed.get("amount"), positive=True)
        if amount != _money(request["amount"], positive=True):
            raise ValueError
        return {
            "transaction_id": tx_id,
            "sender_wallet_id": details["wallet_id"],
            "receiver_wallet_id": request["to_wallet_id"],
            "amount": amount,
        }

    if action == "create_smart_contract":
        contract_id = validate_identifier(signed.get("contract_id"), field_name="contract_id")
        if signed.get("creator_wallet_id") != details["wallet_id"]:
            raise ValueError
        if signed.get("receiver_wallet_id") != request["receiver_wallet_id"]:
            raise ValueError
        amount = _money(signed.get("amount"), positive=True)
        if amount != _money(request["amount"], positive=True):
            raise ValueError
        if signed.get("condition_type") != request["condition_type"]:
            raise ValueError
        if signed.get("contract_hash") != request["contract_hash"]:
            raise ValueError
        if operation.contract_hash is not None and signed.get("contract_hash") != operation.contract_hash:
            raise ValueError
        if signed.get("template_id") != request["template_id"]:
            raise ValueError
        if signed.get("template_version") != request["template_version"]:
            raise ValueError
        if signed.get("timezone") != request["timezone"]:
            raise ValueError
        if not _iso_dt_equal(signed.get("scheduled_at"), request.get("scheduled_at")):
            raise ValueError
        if not _iso_dt_equal(signed.get("expires_at"), request.get("expires_at")):
            raise ValueError
        if bool(signed.get("allow_cancel")) != bool(request["allow_cancel"]):
            raise ValueError
        return {
            "contract_id": contract_id,
            "creator_wallet_id": details["wallet_id"],
            "receiver_wallet_id": request["receiver_wallet_id"],
            "amount": amount,
            "condition_type": request["condition_type"],
            "contract_hash": request["contract_hash"],
            "template_id": request["template_id"],
            "template_version": request["template_version"],
            "timezone": request["timezone"],
            "scheduled_at": request.get("scheduled_at"),
            "expires_at": request.get("expires_at"),
            "allow_cancel": bool(request["allow_cancel"]),
        }

    if action == "cancel_smart_contract":
        contract_id = validate_identifier(signed.get("contract_id"), field_name="contract_id")
        if contract_id != details["contract_id"] or signed.get("status") != "cancelled":
            raise ValueError
        if signed.get("creator_wallet_id") != details["wallet_id"]:
            raise ValueError
        if signed.get("receiver_wallet_id") != details["receiver_wallet_id"]:
            raise ValueError
        if details.get("contract_hash") is not None and signed.get("contract_hash") != details.get("contract_hash"):
            raise ValueError
        refunded = _money(signed.get("refunded_amount"))
        if refunded != _money(details["amount"]):
            raise ValueError
        if signed.get("reason") != request.get("reason"):
            raise ValueError
        return {
            "contract_id": contract_id,
            "status": "cancelled",
            "creator_wallet_id": details["wallet_id"],
            "receiver_wallet_id": details["receiver_wallet_id"],
            "contract_hash": signed.get("contract_hash"),
            "refunded_amount": refunded,
            "reason": request.get("reason"),
        }

    if rejected:
        raise ValueError
    raise ValueError


def _safe_rejection_message(status_code: int, data: Any, action: str) -> str:
    """Формирует безопасное сообщение отказа 4xx без утечки сырых деталей сервера."""
    detail = ""
    if isinstance(data, dict) and isinstance(data.get("detail"), str):
        detail = data["detail"].strip().lower()
    if "отмена данного смарт-контракта запрещена" in detail:
        return "Отмена данного смарт-контракта запрещена условиями контракта."
    if "недостаточно средств" in detail or "недостаточно цифровых рублей" in detail:
        return "Недостаточно средств для выполнения операции."
    if "ключ идемпотентности" in detail:
        return "Ключ идемпотентности уже использован другой операцией."
    if "принадлежит" in detail or "разным клиентам" in detail:
        return "Счёт или кошелёк не принадлежит текущему клиенту."
    if "рублев" in detail:
        return "Операция доступна только с рублёвым банковским счётом."
    if "недоступен" in detail:
        return "Один из кошельков или счетов неактивен."
    if status_code == 404:
        return "Запрошенный кошелёк, счёт или контракт не найден."
    if status_code == 409 and action == "cancel_smart_contract":
        return "Смарт-контракт уже завершён или отмена запрещена его условиями."
    return f"Сервис цифрового рубля отклонил операцию (HTTP {status_code})."
