"""Подписывает запросы к учебному инвестиционному API и проверяет квитанции."""

from __future__ import annotations

import base64
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from decimal import Decimal, InvalidOperation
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
    InvestOperation,
    InvestProvenRejectionError,
    InvestReadError,
    InvestRejectedError,
    InvestTermsChangedError,
    InvestUncertainError,
    canonical_json,
)

_PROVIDER_ENV = "AGENT_RUNTIME_INVEST_PROVIDER"
_ENV_VARS = tuple(
    f"AGENT_RUNTIME_INVEST_{suffix}" for suffix in ("URL", "CA", "CLIENT_CERT", "CLIENT_KEY", "SERVER_CERT")
)
_SUPPORTED_PROVIDERS = frozenset({"simulation", "http", "http_mtls"})
_DISABLED_PROVIDERS = frozenset({"none", "disabled"})
_CLIENT_OUS = frozenset({"bank_operator", "invest_operator", "AI Autonomous Financial Agent"})
_READ_ERROR = "Инвестиционный сервис не вернул пригодные данные."
_UNKNOWN_ERROR = "Инвестиционный сервис пока не подтвердил результат."
_TIMEOUT = httpx.Timeout(10.0, connect=3.0)
_TERMINAL_CLOSE_REJECTIONS = frozenset({"bank_movement_absent", "bank_idempotency_conflict"})
_CLOSE_ACTIONS = frozenset({"close_deposit", "close_savings"})
_TRANSPORT_ERRORS = (httpx.HTTPError, OSError, ValueError, TypeError, InvalidSignature, UnsupportedAlgorithm)
_ENDPOINTS = {
    "open_deposit": ("deposits/open", "invest_deposit_open", "deposit_id"),
    "open_savings": ("savings/open", "invest_savings_open", "savings_id"),
    "open_broker_account": ("broker-accounts/open", "invest_broker_open", "broker_id"),
    "close_deposit": ("deposits/{product_id}/close", "invest_deposit_close", "deposit_id"),
    "close_savings": ("savings/{product_id}/close", "invest_savings_close", "savings_id"),
    "subscribe_catalog_strategy": (
        "broker-accounts/{broker_account_id}/strategy/subscribe", "invest_strategy_subscribe", "broker_id",
    ),
    "unsubscribe_catalog_strategy": (
        "broker-accounts/{broker_account_id}/strategy/unsubscribe", "invest_strategy_unsubscribe", "broker_id",
    ),
}


class HttpInvestClient:
    """Работает с Caddy по mTLS и принимает только связанные с отправкой подтверждения."""

    environment = "simulation"

    def __init__(
        self,
        origin: str,
        tls: ssl.SSLContext,
        *,
        client_certificate: x509.Certificate,
        client_key: rsa.RSAPrivateKey,
        server_certificate: x509.Certificate,
        trusted_cas: Sequence[x509.Certificate],
    ) -> None:
        """Проверяет HTTPS, TLS 1.3, учебный профиль клиента и цепочку сертификата подписи."""
        self._origin = validate_https_origin(origin, env_name=_ENV_VARS[0])
        validate_mtls_context(
            tls,
            error_message="Для инвестиционного клиента необходим TLS 1.3 с проверкой имени и сертификата сервера.",
        )
        now = datetime.now(UTC)
        validate_rsa_client_certificate(
            client_certificate, client_key, trusted_cas, now=now,
            expired_error="Клиентский сертификат инвестиционного сервиса просрочен.",
            key_mismatch_error="Клиентский сертификат не соответствует RSA-ключу.",
            untrusted_error="Клиентский сертификат не подтверждён доверенным CA.",
        )
        ous = client_certificate.subject.get_attributes_for_oid(NameOID.ORGANIZATIONAL_UNIT_NAME)
        if not any(attribute.value in _CLIENT_OUS for attribute in ous):
            raise ValueError("Сертификат клиента не поддерживает инвестиционную роль.")
        if not certificate_is_current(server_certificate, now) or not isinstance(
            server_certificate.public_key(), rsa.RSAPublicKey,
        ):
            raise ValueError("Сертификат подписи инвестиционной симуляции или его ключ недействителен.")
        verify_certificate_issued_by_ca(
            server_certificate, trusted_cas, now=now,
            error_message="Сертификат подписи инвестиционной симуляции не подтверждён доверенным CA.",
        )
        self._tls = tls
        self._client_certificate = client_certificate
        self._client_key = client_key
        self._server_certificate = server_certificate
        self._trusted_cas = tuple(trusted_cas)
        client_der = client_certificate.public_bytes(serialization.Encoding.DER)
        self._client_certificate_b64 = base64.b64encode(client_der).decode("ascii")
        fingerprint = hashlib.sha256()
        fingerprint.update(self._origin.encode("utf-8"))
        fingerprint.update(client_der)
        fingerprint.update(server_certificate.public_bytes(serialization.Encoding.DER))
        for ca in self._trusted_cas:
            fingerprint.update(ca.public_bytes(serialization.Encoding.DER))
        self.connection_id = f"invest-http:{fingerprint.hexdigest()}"

    @classmethod
    def from_env(cls) -> HttpInvestClient | None:
        """Подключает провайдера из полного комплекта настроек или возвращает None."""
        provider = os.environ.get(_PROVIDER_ENV, "").strip().lower()
        if provider in _DISABLED_PROVIDERS:
            return None
        if provider and provider not in _SUPPORTED_PROVIDERS:
            raise ValueError("Неизвестный провайдер инвестиционного клиента.")
        values = tuple(os.environ.get(name, "").strip() for name in _ENV_VARS)
        if not any(values):
            if provider:
                raise ValueError("Для инвестиционной ветки нужны HTTPS-адрес, CA, сертификаты и клиентский ключ.")
            return None
        if not all(values):
            raise ValueError("Для инвестиционной ветки нужны HTTPS-адрес, CA, сертификаты и клиентский ключ.")
        origin, ca_path, cert_path, key_path, server_cert_path = values
        materials = load_mtls_materials(
            ca_path=ca_path, cert_path=cert_path, key_path=key_path, server_cert_path=server_cert_path,
            load_error_message="Не удалось загрузить материалы инвестиционного mTLS.",
            key_type_error_message="Закрытый ключ инвестиционного клиента должен быть RSA.",
        )
        return cls(
            origin, materials.tls, client_certificate=materials.client_certificate, client_key=materials.client_key,
            server_certificate=materials.server_certificate, trusted_cas=materials.trusted_cas,
        )

    def get_portfolio(self, client_id: str) -> dict[str, list[dict[str, Any]]]:
        """Сверяет владельца каждого продукта и исключает полные номера счетов."""
        return self._get_portfolio(client_id, analytics=False)

    def get_analytics_portfolio(self, client_id: str) -> dict[str, list[dict[str, Any]]]:
        """Читает портфель владельца со связями его межкнижных операций."""
        return self._get_portfolio(client_id, analytics=True)

    def _get_portfolio(self, client_id: str, *, analytics: bool) -> dict[str, list[dict[str, Any]]]:
        """Нормализует чтение инвестиционных продуктов без доступа к изменению состояния."""
        try:
            client_id = validate_identifier(client_id, field_name="client_id")
            path = (
                f"/invest/clients/{client_id}/analytics-portfolio"
                if analytics else f"/invest/portfolio/{client_id}"
            )
            data = self._read(path, analytics=analytics)
            if not isinstance(data, dict):
                raise ValueError
            return {
                key: _owned_rows(data.get(key), client_id, analytics=analytics)
                for key in ("deposits", "savings_accounts", "broker_accounts")
            }
        except (TypeError, ValueError):
            raise InvestReadError(_READ_ERROR) from None

    def get_funding_accounts(self, client_id: str) -> list[dict[str, Any]]:
        """Возвращает счета финансирования с проверенным владельцем."""
        try:
            client_id = validate_identifier(client_id, field_name="client_id")
            return _owned_rows(self._read(f"/invest/clients/{client_id}/bank-accounts"), client_id, funding=True)
        except (TypeError, ValueError):
            raise InvestReadError(_READ_ERROR) from None

    def get_product_terms(self) -> dict[str, Any]:
        """Возвращает только нормализованные ставки и объявленные сроки симуляции."""
        try:
            data = self._read("/invest/products/terms")
            if not isinstance(data, dict) or not isinstance(data.get("deposit_rates"), dict):
                raise ValueError
            deposit_rates = {}
            for key, value in data["deposit_rates"].items():
                if not isinstance(key, str) or not key.endswith("_months"):
                    raise ValueError
                term = int(key.removesuffix("_months"))
                if not 1 <= term <= 600:
                    raise ValueError
                deposit_rates[str(term)] = _money(value)
            return {"deposit_rates": deposit_rates, "savings_account_rate": _money(data.get("savings_account_rate"))}
        except (TypeError, ValueError):
            raise InvestReadError(_READ_ERROR) from None

    def get_strategies(self) -> list[dict[str, Any]]:
        """Нормализует идентификаторы и отображаемые условия каталожных стратегий."""
        try:
            rows = self._read("/invest/strategies")
            if not isinstance(rows, list):
                raise ValueError
            return [_catalog_row(row) for row in rows]
        except (TypeError, ValueError):
            raise InvestReadError(_READ_ERROR) from None

    def execute(self, operation: InvestOperation) -> dict[str, Any]:
        """Отправляет ранее записанный nonce и принимает только подходящую подписанную квитанцию."""
        try:
            body, path = _write_request(operation)
            if operation.connection_id != self.connection_id or not operation.nonce:
                raise InvestRejectedError("Исходное инвестиционное подключение недоступно.")
            status, headers, data = self._request(
                "POST", path, canonical_json(body).encode("utf-8"), nonce=operation.nonce,
                idempotency_key=operation.operation_id,
            )
            if status == 412:
                raise InvestTermsChangedError("Условия операции изменились до исполнения.")
            if status in (400, 401, 403, 404, 409, 422):
                raise InvestRejectedError("Инвестиционный сервис отклонил операцию.")
            if status != 200:
                raise InvestUncertainError(_UNKNOWN_ERROR)
            return self._receipt(operation, headers, data)
        except _TRANSPORT_ERRORS:
            raise InvestUncertainError(_UNKNOWN_ERROR) from None

    def reconcile(self, operation: InvestOperation) -> dict[str, Any] | None:
        """Читает квитанцию и при отсутствии завершает подтверждённый сервером частичный отказ."""
        return self._lookup_receipt(operation, recover=True)

    def read_receipt(self, operation: InvestOperation) -> dict[str, Any] | None:
        """Только читает квитанцию, даже если сервер не нашёл результат."""
        return self._lookup_receipt(operation, recover=False)

    def _lookup_receipt(self, operation: InvestOperation, *, recover: bool) -> dict[str, Any] | None:
        """Обращается к исходному подключению и проверяет подпись квитанции."""
        if operation.connection_id != self.connection_id or not operation.nonce:
            return None
        client_id = validate_identifier(operation.client_id, field_name="client_id")
        key = validate_identifier(operation.operation_id, field_name="idempotency_key")
        _, action, _ = _ENDPOINTS[operation.action]
        path = f"/invest/clients/{client_id}/operations/{action}/{key}"
        try:
            status, headers, data = self._request("GET", path)
            if recover and status == 404 and not action.startswith("invest_strategy_") and _recovery_is_due(operation):
                status, headers, data = self._request("POST", path + "/recover")
            return self._receipt(operation, headers, data) if status == 200 else None
        except _TRANSPORT_ERRORS:
            return None

    def _read(self, path: str, *, analytics: bool = False) -> Any:
        """Читает JSON с учебного сервиса через подписанный GET."""
        try:
            status, _, data = self._request("GET", path)
            if analytics and status in (401, 403):
                raise AnalyticsAccessDenied
            if status != 200:
                raise InvestReadError(_READ_ERROR)
            return data
        except _TRANSPORT_ERRORS:
            raise InvestReadError(_READ_ERROR) from None

    def _request(
        self, method: str, path: str, body: bytes = b"", *, nonce: str | None = None,
        idempotency_key: str | None = None,
    ) -> tuple[int, httpx.Headers, Any]:
        """Отправляет подписанные байты с обязательной проверкой TLS и ограничением размера."""
        now = datetime.now(UTC)
        if not certificate_is_current(self._client_certificate, now):
            raise ValueError
        headers = signed_simulation_headers(
            method, path, body, client_key=self._client_key, client_certificate_b64=self._client_certificate_b64,
            timestamp=str(int(now.timestamp())), nonce=nonce or secrets.token_urlsafe(32),
            idempotency_key=idempotency_key,
        )
        with httpx.Client(verify=self._tls, timeout=_TIMEOUT, trust_env=False, follow_redirects=False) as client:
            with client.stream(method, self._origin + path, headers=headers, content=body) as response:
                if response.status_code != 200:
                    return response.status_code, response.headers, None
                raw = read_limited_identity_body(
                    response, 512 * 1024, compressed_error="Инвестиционный ответ сжат.",
                    size_error="Инвестиционный ответ слишком велик.",
                )
                if extract_media_type(response.headers) != "application/json":
                    raise ValueError
                if method == "GET" and "/operations/" not in path:
                    return response.status_code, response.headers, json.loads(raw, parse_float=Decimal)
                return response.status_code, response.headers, json.loads(raw)

    def _receipt(self, operation: InvestOperation, headers: httpx.Headers, data: Any) -> dict[str, Any]:
        """Проверяет подписанный результат по исходным реквизитам черновика и отправки."""
        if not isinstance(data, dict) or operation.nonce is None or operation.sent_at is None:
            raise ValueError
        _, action, id_field = _ENDPOINTS[operation.action]
        allowed_statuses = ("completed", "rejected") if operation.action in _CLOSE_ACTIONS else ("completed",)
        receipt = verify_simulation_receipt(
            data.get("signed_receipt"), headers=headers, server_certificate=self._server_certificate,
            trusted_cas=self._trusted_cas, now=datetime.now(UTC), expected_action=action,
            allowed_statuses=allowed_statuses,
            receipt_not_before=operation.sent_at - timedelta(seconds=2), allowed_nonces={operation.nonce},
        )
        receipt_id = validate_identifier(receipt.get("receipt_id"), field_name="receipt_id")
        if headers.get_list("x-receipt-id") != [receipt_id] or len(headers.get_list("x-bank-signature")) != 1:
            raise ValueError
        signed = receipt["data"]
        if signed.get("client_id") != operation.client_id or signed.get("idempotency_key") != operation.operation_id:
            raise ValueError
        rejected = receipt["status"] == "rejected"
        result = _verify_details(operation, id_field, signed, rejected=rejected)
        if rejected:
            reason = signed.get("reason")
            if not isinstance(reason, str) or reason not in _TERMINAL_CLOSE_REJECTIONS:
                raise ValueError
            amount = result.pop("requested_amount")
            raise InvestProvenRejectionError(dict(
                result, expected_returned_amount=amount, receipt_id=receipt_id, reason_code=reason,
            ))
        return dict(result, receipt_id=receipt_id)


def _money(value: object, *, positive: bool = False) -> str:
    """Нормализует денежное поле в текст с сохранением точности."""
    if isinstance(value, float):
        value = Decimal(str(value))
    return format_money(validate_money(value, require_positive=positive))


def _signed_money(value: object) -> str:
    """Нормализует знаковую денежную величину в текст с точностью до копейки."""
    if isinstance(value, bool) or not isinstance(value, (Decimal, float, int, str)):
        raise ValueError
    try:
        parsed = Decimal(str(value))
    except InvalidOperation:
        raise ValueError from None
    if not parsed.is_finite():
        raise ValueError
    amount = validate_money(parsed.copy_abs(), require_positive=False)
    return format_money(amount.copy_sign(parsed))


def _recovery_is_due(operation: InvestOperation) -> bool:
    """Исключает попытку восстановления пока обычная отправка может ещё выполняться."""
    return operation.status == "uncertain" or (
        operation.sent_at is not None and datetime.now(UTC) - operation.sent_at >= timedelta(seconds=30)
    )


def _owned_rows(
    data: Any, client_id: str, *, funding: bool = False, analytics: bool = False
) -> list[dict[str, Any]]:
    """Оставляет поля продуктов или банковских счетов, нужные для проверки и показа."""
    if not isinstance(data, list):
        raise ValueError
    result = []
    ids = set()
    for row in data:
        if not isinstance(row, dict) or row.get("client_id") != client_id:
            raise ValueError
        row_id = validate_identifier(row.get("id"))
        if row_id in ids or not isinstance(row.get("status"), str):
            raise ValueError
        ids.add(row_id)
        item = {
            "id": row_id, "client_id": client_id, "status": row["status"],
            "account_number": mask_account_number(row.get("account_number")), "balance": _money(row.get("balance")),
        }
        if funding:
            item["currency"] = row.get("currency")
        else:
            if row.get("term_months") is not None:
                item["term_months"] = row["term_months"]
            if row.get("interest_rate") is not None:
                item["interest_rate"] = _money(row["interest_rate"])
            if row.get("strategy_id") is not None:
                item["strategy_id"] = validate_identifier(row["strategy_id"], field_name="strategy_id")
        if analytics:
            for date_field in ("opened_at", "closed_at"):
                if row.get(date_field) is not None:
                    raw_dt = row[date_field]
                    if not isinstance(raw_dt, str) or not raw_dt.strip() or len(raw_dt.strip()) > 64:
                        raise ValueError
                    item[date_field] = raw_dt.strip()
            for id_field in (
                "idempotency_key",
                "source_bank_account_id",
                "close_idempotency_key",
                "payout_key",
                "payout_account_id",
            ):
                if row.get(id_field) is not None:
                    item[id_field] = validate_identifier(row[id_field], field_name=id_field)
            for money_field in ("initial_amount", "returned_amount"):
                if row.get(money_field) is not None:
                    item[money_field] = _money(row[money_field])
            if row.get("monthly_income") is not None:
                item["monthly_income"] = _signed_money(row["monthly_income"])
        result.append(item)
    return result


def _catalog_row(row: object) -> dict[str, Any]:
    """Отбирает идентификатор и существенные условия каталожной подписки."""
    if not isinstance(row, dict):
        raise ValueError
    item = {"id": validate_identifier(row.get("id"), field_name="strategy_id")}
    for field in ("name", "risk_level", "instruments"):
        value = row.get(field)
        if value is not None:
            if not isinstance(value, str) or len(value) > 512:
                raise ValueError
            item[field] = value
    for field in ("expected_yield", "commission_fee"):
        if row.get(field) is not None:
            item[field] = _money(row[field])
    return item


def _write_request(operation: InvestOperation) -> tuple[dict[str, Any], str]:
    """Строит запрос из подтверждённых полей и подписываемого ключа идемпотентности."""
    endpoint, _, _ = _ENDPOINTS[operation.action]
    details = operation.details
    path_fields = {
        field: validate_identifier(details[field], field_name=field)
        for field in ("product_id", "broker_account_id") if "{" + field + "}" in endpoint
    }
    body = {
        "client_id": validate_identifier(operation.client_id, field_name="client_id"),
        "idempotency_key": validate_identifier(operation.operation_id, field_name="idempotency_key"),
    }
    return dict(body, **details["request"]), "/invest/" + endpoint.format(**path_fields)


def _verify_details(
    operation: InvestOperation, id_field: str, signed: dict[str, Any], *, rejected: bool = False,
) -> dict[str, Any]:
    """Сверяет сумму, условия, владельца счёта и предмет операции по подписанным данным."""
    details = operation.details
    request = details["request"]
    product_id = validate_identifier(signed.get(id_field), field_name=id_field)
    expected = details.get("product_id") or details.get("broker_account_id")
    if expected is not None and product_id != expected:
        raise ValueError
    result = {id_field: product_id}
    for field in ("from_bank_account_id", "to_bank_account_id", "term_months", "strategy_id", "previous_strategy_id"):
        if field in request:
            if field not in signed or signed[field] != request[field]:
                raise ValueError
            result[field] = signed[field]
    for expected_field, receipt_field in (
        ("initial_amount", "amount"),
        ("expected_rate", "rate"),
        ("expected_returned_amount", "requested_amount" if rejected else "returned_amount"),
    ):
        if expected_field in request:
            value = _money(signed.get(receipt_field))
            if value != request[expected_field]:
                raise ValueError
            result[receipt_field] = value
    if "expected_strategy_terms" in request:
        terms = _catalog_row(signed.get("strategy_terms"))
        expected_terms = request["expected_strategy_terms"]
        if any(terms.get(field) != value for field, value in expected_terms.items()):
            raise ValueError
        result["strategy_terms"] = terms
    if operation.action == "unsubscribe_catalog_strategy":
        if "strategy_id" not in signed or signed["strategy_id"] is not None:
            raise ValueError
        result["strategy_id"] = None
    account_number = signed.get("account_number")
    if account_number is not None:
        result["account_number"] = mask_account_number(account_number)
    return result
