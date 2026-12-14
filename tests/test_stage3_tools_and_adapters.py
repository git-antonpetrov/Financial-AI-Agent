"""Проверяет контракты инструментов, независимые адаптеры 4 доменов и реестр подключений Этапа 3."""

from __future__ import annotations

import base64
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import ssl
from typing import Any
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID
import httpx
from pydantic import BaseModel, ValidationError
import pytest

from src.agent_runtime.adapters import (
    AnalyticsBankSourceAdapter,
    AnalyticsDigitalSourceAdapter,
    AnalyticsInvestSourceAdapter,
    AnalyticsSnapshotStoreAdapter,
    SimulationBankAdapter,
    SimulationDigitalAdapter,
    SimulationInvestAdapter,
)
from src.agent_runtime.analytics.models import ALL_ANALYTICS_DOMAINS
from src.agent_runtime.analytics.store import AnalyticsStore
from src.agent_runtime.bank.http import HttpBankClient
from src.agent_runtime.bank.models import (
    BankAdapterCapabilities,
    mask_account_number,
)
from src.agent_runtime.digital.catalog import TemplateCatalog
from src.agent_runtime.digital.http import HttpDigitalClient
from src.agent_runtime.digital.models import (
    DigitalAdapterCapabilities,
    mask_wallet_number,
)
from src.agent_runtime.digital.store import DigitalStore
from src.agent_runtime.invest.http import HttpInvestClient
from src.agent_runtime.invest.models import InvestAdapterCapabilities
from src.agent_runtime.invest.store import InvestStore
from src.agent_runtime.tools import (
    AdapterCallContext,
    AdapterRegistry,
    AdapterResponse,
    AmbiguousConnectionError,
    AnalyticsSourceCapabilities,
    AuthorizationRequiredError,
    BankTransferInput,
    CloseBrokerAccountInput,
    CloseBrokerAccountOutput,
    ConfirmationEvidence,
    ConnectionDisabledError,
    ConnectionEnvironment,
    ConnectionRegistry,
    CreateAutopaymentInput,
    CreateOrderInput,
    DigitalTransferInput,
    DomainConstraintError,
    InsufficientPermissionsError,
    OperationKind,
    OperationLifecycleState,
    OperationRejectedError,
    OperationUnsupportedError,
    ProviderNotConnectedError,
    ProviderUnavailableError,
    StrictToolModel,
    ToolDomain,
    ToolErrorCode,
    ToolExecutionError,
    ToolExecutor,
    ToolNotFoundError,
    ToolPolicyContext,
    ToolRegistry,
    ToolSpec,
    TransportKind,
    TrustedConnection,
    build_default_tool_registry,
    resolve_connection,
)


# ---------------------------------------------------------------------------
# Общие PKI- и HTTP-помощники для адаптеров симуляции (httpx.MockTransport)
# ---------------------------------------------------------------------------


def _issue_cert(
    key: rsa.RSAPrivateKey,
    common_name: str,
    *,
    authority: tuple[x509.Certificate, rsa.RSAPrivateKey] | None = None,
    is_ca: bool = False,
    ou: str | None = None,
) -> x509.Certificate:
    """Выпускает тестовый X.509 сертификат заданного субъекта."""
    attrs = [x509.NameAttribute(NameOID.COMMON_NAME, common_name)]
    if ou is not None:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou))
    subject = x509.Name(attrs)
    issuer, issuer_key = (authority[0].subject, authority[1]) if authority else (subject, key)
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=2))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=1 if is_ca else None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=not is_ca,
                key_encipherment=not is_ca,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=is_ca,
                crl_sign=is_ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(issuer_key, hashes.SHA256())
    )


@dataclass(frozen=True, slots=True)
class _PkiMaterial:
    """Хранит эфемерные ключи, сертификаты и TLS 1.3 контекст для тестов адаптеров."""

    ca_cert: x509.Certificate
    client_cert: x509.Certificate
    client_key: rsa.RSAPrivateKey
    server_cert: x509.Certificate
    server_key: rsa.RSAPrivateKey
    tls: ssl.SSLContext


def _build_pki_material(tmp_path: Path) -> _PkiMaterial:
    """Создаёт изолированный набор сертификатов PKI и строгий TLS 1.3 mTLS-контекст."""
    ca_key = rsa.generate_private_key(65537, 2048)
    ca_cert = _issue_cert(ca_key, "Stage3 Test Root CA", is_ca=True)
    client_key = rsa.generate_private_key(65537, 2048)
    client_cert = _issue_cert(
        client_key,
        "agent-runtime-test",
        authority=(ca_cert, ca_key),
        ou="AI Autonomous Financial Agent",
    )
    server_key = rsa.generate_private_key(65537, 2048)
    server_cert = _issue_cert(
        server_key,
        "simulation-api.internal",
        authority=(ca_cert, ca_key),
        ou="bank_service",
    )
    ca_path = tmp_path / "ca.pem"
    cert_path = tmp_path / "client.pem"
    key_path = tmp_path / "client.key"
    ca_path.write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(client_cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        client_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.minimum_version = ssl.TLSVersion.TLSv1_3
    tls.check_hostname = True
    tls.verify_mode = ssl.CERT_REQUIRED
    tls.load_verify_locations(cafile=str(ca_path))
    tls.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    return _PkiMaterial(
        ca_cert=ca_cert,
        client_cert=client_cert,
        client_key=client_key,
        server_cert=server_cert,
        server_key=server_key,
        tls=tls,
    )


def _sign_receipt_envelope(
    pki: _PkiMaterial,
    *,
    action: str,
    data: dict[str, Any],
    request_nonce: str | None,
    status: str = "completed",
) -> tuple[dict[str, Any], dict[str, str]]:
    """Подписывает квитанцию шлюза симуляции алгоритмом SHA256withRSA-PSS."""
    receipt_id = f"rcpt-{uuid.uuid4().hex[:12]}"
    receipt = {
        "receipt_id": receipt_id,
        "action": action,
        "status": status,
        "timestamp": datetime.now(UTC).isoformat(),
        "request_nonce": request_nonce,
        "data": data,
    }
    canonical = json.dumps(receipt, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    signature = base64.b64encode(
        pki.server_key.sign(
            canonical,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )
    ).decode("ascii")
    envelope = {
        "receipt": receipt,
        "signature": signature,
        "algorithm": "SHA256withRSA-PSS",
        "signer_cn": "simulation-api.internal",
        "cert_fingerprint": "stage3-fp",
        "bank_cert_serial": str(pki.server_cert.serial_number),
        "bank_cert_pem": pki.server_cert.public_bytes(serialization.Encoding.PEM).decode("utf-8"),
    }
    headers = {
        "content-type": "application/json",
        "x-bank-signature": signature,
        "x-receipt-id": receipt_id,
    }
    return envelope, headers


def _json_response(status_code: int, payload: object, headers: dict[str, str] | None = None) -> httpx.Response:
    """Формирует потоковый HTTP-ответ JSON без сжатия для ``httpx.MockTransport``."""
    raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    merged_headers = {"content-type": "application/json"}
    if headers:
        merged_headers.update(headers)
    return httpx.Response(status_code, stream=httpx.ByteStream(raw), headers=merged_headers)


def _install_strict_mock_transport(
    monkeypatch: pytest.MonkeyPatch,
    prefix: str,
    handler: Callable[[httpx.Request], httpx.Response],
) -> None:
    """Регистрирует обработчик по префиксу пути в общем ``MockTransport`` с проверкой TLS 1.3."""
    current = httpx.Client
    routes: dict[str, Callable[[httpx.Request], httpx.Response]] | None = getattr(
        current,
        "_stage3_routes",
        None,
    )
    if routes is not None:
        routes[prefix] = handler
        return

    orig_client = current
    route_table: dict[str, Callable[[httpx.Request], httpx.Response]] = {prefix: handler}

    def _dispatch(request: httpx.Request) -> httpx.Response:
        """Маршрутизирует запрос в обработчик соответствующего доменного префикса."""
        for route_prefix, route_handler in route_table.items():
            if request.url.path.startswith(route_prefix):
                return route_handler(request)
        return _json_response(404, {"detail": "Not found"})

    def _build(**kwargs: Any) -> httpx.Client:
        """Проверяет mTLS 1.3 перед подключением ``MockTransport``."""
        tls = kwargs["verify"]
        assert isinstance(tls, ssl.SSLContext)
        assert tls.check_hostname is True
        assert tls.verify_mode == ssl.CERT_REQUIRED
        assert tls.minimum_version == ssl.TLSVersion.TLSv1_3
        assert kwargs["trust_env"] is False
        assert kwargs["follow_redirects"] is False
        return orig_client(transport=httpx.MockTransport(_dispatch), **kwargs)

    _build._stage3_routes = route_table  # type: ignore[attr-defined]
    monkeypatch.setattr("httpx.Client", _build)


# ---------------------------------------------------------------------------
# Независимые тестовые адаптеры (иная внешняя схема, ID, минорные единицы, статусы)
# ---------------------------------------------------------------------------


def _minor_to_decimal(minor_units: int) -> Decimal:
    """Переводит целочисленные минорные единицы внешней книги в точный ``Decimal``."""
    return (Decimal(minor_units) / Decimal("100")).quantize(Decimal("0.01"))


def _decimal_to_minor(amount: Decimal) -> int:
    """Переводит ``Decimal`` в целочисленные минорные единицы для внешнего шлюза."""
    return int((amount * Decimal("100")).quantize(Decimal("1")))


@dataclass(slots=True)
class _ForeignLedgerState:
    """Хранит состояние независимых внешних провайдеров в минорных единицах и иных ключах."""

    owner_uid: str = "client-1"
    bank_accounts: list[dict[str, Any]] = field(
        default_factory=lambda: [
            {
                "acctRef": "EXT-ACC-77",
                "ownerUid": "client-1",
                "ibanMask": "40817810000000000077",
                "minorCents": 1_250_050,
                "ccy": "RUB",
                "tariffRef": "EXT-TRF-1",
                "extState": "OPEN_LIVE",
                "openedIso": "2026-01-10T09:00:00+00:00",
            },
            {
                "acctRef": "EXT-ACC-88",
                "ownerUid": "client-1",
                "ibanMask": "40817810000000000088",
                "minorCents": 500_000,
                "ccy": "RUB",
                "tariffRef": "EXT-TRF-1",
                "extState": "OPEN_LIVE",
                "openedIso": "2026-01-11T09:00:00+00:00",
            },
        ]
    )
    bank_transfers_by_key: dict[str, dict[str, Any]] = field(default_factory=dict)
    invest_deposits: list[dict[str, Any]] = field(
        default_factory=lambda: [
            {
                "extProductRef": "EXT-DEP-01",
                "holderUid": "client-1",
                "maskedNo": "42301810000000000011",
                "principalMinor": 400_000,
                "yieldBps": 1450,
                "tenureMonths": 6,
                "bondState": "BOND_LOCKED",
                "sourceRef": "EXT-ACC-77",
            }
        ]
    )
    invest_brokers: list[dict[str, Any]] = field(
        default_factory=lambda: [
            {
                "extProductRef": "EXT-BRK-01",
                "holderUid": "client-1",
                "maskedNo": "30601810000000000099",
                "principalMinor": 250_000,
                "bondState": "BOND_LOCKED",
            }
        ]
    )
    invest_ops: dict[str, dict[str, Any]] = field(default_factory=dict)
    digital_wallet: dict[str, Any] = field(
        default_factory=lambda: {
            "walletRef": "CBDC-WALLET-ALPHA",
            "holderUid": "client-1",
            "walletNo": "70010000000000000001",
            "walletUnitsMinor": 750_000,
            "frozenUnitsMinor": 0,
            "cbdcState": "WALLET_OPEN",
        }
    )
    digital_recipient: dict[str, Any] = field(
        default_factory=lambda: {
            "walletRef": "CBDC-WALLET-BETA",
            "holderUid": "client-2",
            "walletNo": "70010000000000000002",
            "cbdcState": "WALLET_OPEN",
        }
    )
    digital_transfers: dict[str, dict[str, Any]] = field(default_factory=dict)


class _CustomMinorUnitBankAdapter:
    """Реализует независимый банковский адаптер поверх внешней схемы в копейках."""

    provider_id = "custom-minor-bank"
    domain = ToolDomain.BANK
    environment = ConnectionEnvironment.CUSTOM
    transport = TransportKind.OFFICIAL_API

    def __init__(
        self,
        state: _ForeignLedgerState,
        *,
        connection_id: str = "bank-custom:minor-v1",
        capabilities: BankAdapterCapabilities | None = None,
    ) -> None:
        """Сохраняет состояние внешней книги и декларацию возможностей."""
        self.connection_id = connection_id
        self._state = state
        self._capabilities = capabilities or BankAdapterCapabilities(
            supports_transfers=True,
            supports_autopayments=True,
            supported_autopayment_schedules=("monthly", "weekly"),
            supports_cards=True,
            supports_account_close=True,
        )
        self._nonce_store: Any = None

    @property
    def capabilities(self) -> BankAdapterCapabilities:
        """Возвращает карту возможностей независимого банковского адаптера."""
        return self._capabilities

    def bind_nonce_store(self, store: Any) -> None:
        """Принимает постоянный журнал операций для совместимости с ``Supervisor``."""
        self._nonce_store = store

    def build_trusted_connection(
        self,
        *,
        owner_client_id: str,
        read_only: bool = False,
        status: Any = None,
        safe_label: str = "",
    ) -> TrustedConnection:
        """Формирует ``TrustedConnection`` с правами и возможностями независимого провайдера."""
        from src.agent_runtime.tools import ConnectionStatus

        return TrustedConnection(
            owner_client_id=owner_client_id,
            connection_id=self.connection_id,
            provider_id=self.provider_id,
            domain=ToolDomain.BANK,
            environment=self.environment,
            transport=self.transport,
            domain_capabilities=self._capabilities,
            permissions=frozenset(
                {"bank:read"} if read_only else {"bank:read", "bank:write", "bank:cards", "bank:close_account"}
            ),
            read_only=read_only,
            status=status or ConnectionStatus.ACTIVE,
            safe_label=safe_label or "Независимый банк (копейки)",
        )

    def execute(self, context: AdapterCallContext, payload: BaseModel) -> AdapterResponse:
        """Преобразует внешнюю схему в копейках в канонические банковские модели."""
        name = context.tool_name
        if name == "get_capabilities":
            return AdapterResponse(
                data={
                    "capabilities": {
                        "supports_transfers": self._capabilities.supports_transfers,
                        "supports_autopayments": self._capabilities.supports_autopayments,
                        "supports_cards": self._capabilities.supports_cards,
                        "supports_account_close": self._capabilities.supports_account_close,
                    },
                    "supported_autopayment_schedules": tuple(self._capabilities.supported_autopayment_schedules),
                    "read_only": False,
                    "actions": ("get_accounts", "transfer", "create_autopayment"),
                    "environment": "custom",
                    "connection_id": self.connection_id,
                    "provider_id": self.provider_id,
                },
                untrusted_external_data=False,
            )
        if name == "get_accounts":
            accounts = tuple(
                {
                    "id": item["acctRef"],
                    "client_id": item["ownerUid"],
                    "account_number": mask_account_number(item["ibanMask"]),
                    "account_number_hash": hashlib.sha256(
                        f"{item['acctRef']}:{item['ibanMask']}".encode("utf-8")
                    ).hexdigest(),
                    "balance": _minor_to_decimal(item["minorCents"]),
                    "currency": item["ccy"],
                    "tariff_id": item["tariffRef"],
                    "status": "active" if item["extState"] == "OPEN_LIVE" else "closed",
                    "created_at": item["openedIso"],
                }
                for item in self._state.bank_accounts
                if item["ownerUid"] == context.caller_client_id
            )
            return AdapterResponse(data={"accounts": accounts})
        if name == "get_cards":
            return AdapterResponse(data={"cards": ()})
        if name == "get_tariff":
            return AdapterResponse(
                data={
                    "tariff": {
                        "id": "EXT-TRF-1",
                        "name": "External Minor Tariff",
                        "service_cost": Decimal("0.00"),
                        "non_sbp_limit": Decimal("50000.00"),
                        "sbp_limit": Decimal("100000.00"),
                        "cash_withdrawal_limit": Decimal("50000.00"),
                        "cash_withdrawal_fee": Decimal("0.00"),
                        "transfer_over_limit_fee_percent": Decimal("1.00"),
                        "deposit_fee": Decimal("0.00"),
                    }
                }
            )
        if name == "transfer":
            assert isinstance(payload, BankTransferInput)
            if payload.idempotency_key in self._state.bank_transfers_by_key:
                return AdapterResponse(
                    data=self._state.bank_transfers_by_key[payload.idempotency_key],
                    lifecycle_state=OperationLifecycleState.COMPLETED,
                )
            minor_req = _decimal_to_minor(payload.amount)
            acct = next(
                (a for a in self._state.bank_accounts if a["acctRef"] == payload.from_account_id),
                None,
            )
            if acct is None or acct["minorCents"] < minor_req:
                raise OperationRejectedError("Операция отклонена внешним банком.")
            acct["minorCents"] -= minor_req
            tx_ref = f"EXT-TX-{len(self._state.bank_transfers_by_key) + 101}"
            out = {
                "status": "completed",
                "transaction_id": tx_ref,
                "receipt_verified": True,
                "receipt_id": f"EXT-RCPT-{tx_ref}",
                "amount": _minor_to_decimal(minor_req),
                "currency": "RUB",
                "signed_receipt": {"extState": "LEDGER_POSTED", "minorCents": minor_req},
            }
            self._state.bank_transfers_by_key[payload.idempotency_key] = out
            return AdapterResponse(
                data=out,
                lifecycle_state=OperationLifecycleState.COMPLETED,
                financial_effect_occurred=True,
                operation_id=payload.idempotency_key,
                external_id=tx_ref,
            )
        if name == "create_autopayment":
            assert isinstance(payload, CreateAutopaymentInput)
            if payload.schedule not in self._capabilities.supported_autopayment_schedules:
                raise OperationRejectedError("Расписание не поддерживается внешним банком.")
            return AdapterResponse(
                data={
                    "autopayment": {
                        "id": f"EXT-AP-{uuid.uuid4().hex[:6]}",
                        "account_id": payload.account_id,
                        "amount": payload.amount,
                        "recipient": payload.recipient,
                        "schedule": payload.schedule,
                        "next_payment_date": payload.next_payment_date,
                        "is_active": True,
                        "first_payment_date": payload.next_payment_date,
                    }
                },
                lifecycle_state=OperationLifecycleState.COMPLETED,
                financial_effect_occurred=True,
            )
        raise OperationUnsupportedError(f"Операция {name} не реализована в тестовом банковском адаптере.")


class _CustomMinorUnitInvestAdapter:
    """Реализует независимый инвестиционный адаптер поверх внешней схемы в копейках."""

    provider_id = "custom-minor-invest"
    domain = ToolDomain.INVEST
    environment = ConnectionEnvironment.CUSTOM
    transport = TransportKind.OFFICIAL_API

    def __init__(
        self,
        state: _ForeignLedgerState,
        *,
        connection_id: str = "invest-custom:minor-v1",
        capabilities: InvestAdapterCapabilities | None = None,
    ) -> None:
        """Сохраняет состояние внешнего брокера и политику его возможностей."""
        self.connection_id = connection_id
        self._state = state
        self._capabilities = capabilities or InvestAdapterCapabilities(
            supports_close_broker_account=True,
        )

    @property
    def capabilities(self) -> InvestAdapterCapabilities:
        """Возвращает поддерживаемые возможности инвестиционного адаптера."""
        return self._capabilities

    def build_trusted_connection(
        self,
        *,
        owner_client_id: str,
        read_only: bool = False,
        status: Any = None,
        safe_label: str = "",
    ) -> TrustedConnection:
        """Формирует доверенное подключение к независимому инвестиционному брокеру."""
        from src.agent_runtime.tools import ConnectionStatus

        return TrustedConnection(
            owner_client_id=owner_client_id,
            connection_id=self.connection_id,
            provider_id=self.provider_id,
            domain=ToolDomain.INVEST,
            environment=self.environment,
            transport=self.transport,
            domain_capabilities=self._capabilities,
            permissions=frozenset({"invest:read"} if read_only else {"invest:read", "invest:write", "invest:trade"}),
            read_only=read_only,
            status=status or ConnectionStatus.ACTIVE,
            safe_label=safe_label or "Независимый брокер (копейки)",
        )

    def execute(self, context: AdapterCallContext, payload: BaseModel) -> AdapterResponse:
        """Преобразует внешнюю схему брокерских счетов и вкладов в канонический вид."""
        name = context.tool_name
        if name == "capabilities":
            return AdapterResponse(
                data={
                    "capabilities": {
                        "supports_portfolio": self._capabilities.supports_portfolio,
                        "supports_product_terms": self._capabilities.supports_product_terms,
                        "supports_funding_accounts": self._capabilities.supports_funding_accounts,
                        "supports_strategies": self._capabilities.supports_strategies,
                        "supports_open_deposit": self._capabilities.supports_open_deposit,
                        "supports_close_broker_account": self._capabilities.supports_close_broker_account,
                        "supports_catalog_subscription": self._capabilities.supports_catalog_subscription,
                        "supports_quote": self._capabilities.supports_quote,
                        "supports_create_order": self._capabilities.supports_create_order,
                    },
                    "supported_instruments": ("SBER", "GAZP"),
                    "read_only": self._capabilities.read_only,
                    "actions": ("portfolio", "terms", "open_deposit", "close_broker_account"),
                    "environment": "custom",
                    "connection_id": self.connection_id,
                    "provider_id": self.provider_id,
                },
                untrusted_external_data=False,
            )
        if name == "portfolio":
            deposits = tuple(
                {
                    "id": item["extProductRef"],
                    "client_id": item["holderUid"],
                    "status": "active" if item["bondState"] == "BOND_LOCKED" else "closed",
                    "account_number": mask_account_number(item["maskedNo"]),
                    "balance": _minor_to_decimal(item["principalMinor"]),
                    "currency": "RUB",
                    "term_months": item["tenureMonths"],
                    "interest_rate": (Decimal(item["yieldBps"]) / Decimal("100")).quantize(Decimal("0.01")),
                }
                for item in self._state.invest_deposits
                if item["holderUid"] == context.caller_client_id
            )
            brokers = tuple(
                {
                    "id": item["extProductRef"],
                    "client_id": item["holderUid"],
                    "status": "active" if item["bondState"] == "BOND_LOCKED" else "closed",
                    "account_number": mask_account_number(item["maskedNo"]),
                    "balance": _minor_to_decimal(item["principalMinor"]),
                    "currency": "RUB",
                }
                for item in self._state.invest_brokers
                if item["holderUid"] == context.caller_client_id
            )
            return AdapterResponse(
                data={
                    "deposits": deposits,
                    "savings_accounts": (),
                    "broker_accounts": brokers,
                    "positions": (),
                }
            )
        if name == "product_terms":
            return AdapterResponse(
                data={
                    "deposit_rates": {"3": Decimal("13.00"), "6": Decimal("14.50"), "12": Decimal("15.00")},
                    "savings_account_rate": Decimal("10.00"),
                }
            )
        if name == "funding_accounts":
            accs = tuple(
                {
                    "id": item["acctRef"],
                    "client_id": item["ownerUid"],
                    "account_number": mask_account_number(item["ibanMask"]),
                    "balance": _minor_to_decimal(item["minorCents"]),
                    "currency": item["ccy"],
                    "status": "active" if item["extState"] == "OPEN_LIVE" else "closed",
                }
                for item in self._state.bank_accounts
                if item["ownerUid"] == context.caller_client_id
            )
            return AdapterResponse(data={"accounts": accs})
        if name == "strategies":
            return AdapterResponse(data={"strategies": ()})
        if name == "open_deposit":
            data = payload.model_dump(mode="python")
            op_id = data["operation_id"]
            if op_id in self._state.invest_ops:
                return AdapterResponse(data=self._state.invest_ops[op_id], lifecycle_state=OperationLifecycleState.COMPLETED)
            minor_amt = _decimal_to_minor(data["initial_amount"])
            bank_acc = next(a for a in self._state.bank_accounts if a["acctRef"] == data["from_bank_account_id"])
            if bank_acc["minorCents"] < minor_amt:
                raise OperationRejectedError("Недостаточно средств.")
            bank_acc["minorCents"] -= minor_amt
            dep_ref = f"EXT-DEP-{len(self._state.invest_deposits) + 10}"
            self._state.invest_deposits.append(
                {
                    "extProductRef": dep_ref,
                    "holderUid": context.caller_client_id,
                    "maskedNo": "42301810000000000077",
                    "principalMinor": minor_amt,
                    "yieldBps": 1450,
                    "tenureMonths": data["term_months"],
                    "bondState": "BOND_LOCKED",
                    "sourceRef": data["from_bank_account_id"],
                }
            )
            res = {
                "deposit_id": dep_ref,
                "from_bank_account_id": data["from_bank_account_id"],
                "term_months": data["term_months"],
                "amount": data["initial_amount"],
                "rate": data["expected_rate"],
                "account_number": mask_account_number("42301810000000000077"),
                "receipt_id": f"EXT-INV-RCPT-{op_id}",
                "status": OperationLifecycleState.COMPLETED,
            }
            self._state.invest_ops[op_id] = res
            return AdapterResponse(
                data=res,
                lifecycle_state=OperationLifecycleState.COMPLETED,
                financial_effect_occurred=True,
                operation_id=op_id,
                external_id=dep_ref,
            )
        if name == "close_broker_account":
            assert isinstance(payload, CloseBrokerAccountInput)
            if not self._capabilities.supports_close_broker_account:
                raise OperationUnsupportedError("Внешний брокер не поддерживает закрытие брокерского счёта.")
            broker = next(
                (b for b in self._state.invest_brokers if b["extProductRef"] == payload.broker_account_id),
                None,
            )
            if broker is None:
                raise OperationRejectedError("Брокерский счёт не найден.")
            returned = _minor_to_decimal(broker["principalMinor"])
            assert returned == payload.expected_returned_amount
            broker["principalMinor"] = 0
            broker["bondState"] = "BROKER_SHUT_OK"
            return AdapterResponse(
                data={
                    "broker_id": broker["extProductRef"],
                    "to_bank_account_id": payload.to_bank_account_id,
                    "returned_amount": returned,
                    "receipt_id": f"EXT-CLOSE-{payload.operation_id}",
                    "status": OperationLifecycleState.COMPLETED,
                },
                lifecycle_state=OperationLifecycleState.COMPLETED,
                financial_effect_occurred=True,
            )
        raise OperationUnsupportedError(f"Операция {name} не поддержана тестовым инвестиционным адаптером.")


class _CustomMinorUnitDigitalAdapter:
    """Реализует независимый адаптер цифрового рубля со схемой в копейках и иными статусами."""

    provider_id = "custom-minor-digital"
    domain = ToolDomain.DIGITAL
    environment = ConnectionEnvironment.CUSTOM
    transport = TransportKind.OFFICIAL_API

    def __init__(
        self,
        state: _ForeignLedgerState,
        *,
        connection_id: str = "digital-custom:minor-v1",
        capabilities: DigitalAdapterCapabilities | None = None,
    ) -> None:
        """Сохраняет состояние внешнего кошелька и настройки смарт-контрактов."""
        self.connection_id = connection_id
        self._state = state
        self._capabilities = capabilities or DigitalAdapterCapabilities(
            environment="custom",
            supports_wallet=True,
            supports_smart_contracts=True,
            supports_contract_authoring=True,
            supports_dsl_sandbox=True,
        )

    @property
    def capabilities(self) -> DigitalAdapterCapabilities:
        """Возвращает карту возможностей адаптера цифрового рубля."""
        return self._capabilities

    def build_trusted_connection(
        self,
        *,
        owner_client_id: str,
        read_only: bool = False,
        status: Any = None,
        safe_label: str = "",
    ) -> TrustedConnection:
        """Формирует ``TrustedConnection`` для независимого провайдера цифрового рубля."""
        from src.agent_runtime.tools import ConnectionStatus

        return TrustedConnection(
            owner_client_id=owner_client_id,
            connection_id=self.connection_id,
            provider_id=self.provider_id,
            domain=ToolDomain.DIGITAL,
            environment=self.environment,
            transport=self.transport,
            domain_capabilities=self._capabilities,
            permissions=frozenset(
                {"digital:read"} if read_only else {"digital:read", "digital:write", "digital:contracts"}
            ),
            read_only=read_only,
            status=status or ConnectionStatus.ACTIVE,
            safe_label=safe_label or "Независимый кошелёк ЦБ (копейки)",
        )

    def execute(self, context: AdapterCallContext, payload: BaseModel) -> AdapterResponse:
        """Преобразует внешнюю схему CBDC в копейках в канонические модели цифрового рубля."""
        name = context.tool_name
        w = self._state.digital_wallet
        if name == "capabilities":
            return AdapterResponse(
                data={
                    "capabilities": {
                        "supports_wallet": self._capabilities.supports_wallet,
                        "supports_fund": self._capabilities.supports_fund,
                        "supports_withdraw": self._capabilities.supports_withdraw,
                        "supports_transfer": self._capabilities.supports_transfer,
                        "supports_smart_contracts": self._capabilities.supports_smart_contracts,
                        "supports_template_catalog": self._capabilities.supports_template_catalog,
                        "supports_contract_authoring": self._capabilities.supports_contract_authoring,
                        "supports_dsl_sandbox": self._capabilities.supports_dsl_sandbox,
                    },
                    "max_contract_events": self._capabilities.max_contract_events,
                    "allowed_on_execute": ("release_to_receiver",),
                    "allowed_on_expire": ("refund_to_creator",),
                    "allowed_trusted_oracles": ("timer_oracle",),
                    "read_only": self._capabilities.read_only,
                    "actions": ("get_wallet", "transfer", "create_smart_contract"),
                    "environment": "custom",
                    "connection_id": self.connection_id,
                    "provider_id": self.provider_id,
                },
                untrusted_external_data=False,
            )
        if name == "get_wallet":
            if w["holderUid"] != context.caller_client_id:
                raise OperationRejectedError("Чужой кошелёк.")
            return AdapterResponse(
                data={
                    "wallet": {
                        "id": w["walletRef"],
                        "client_id": w["holderUid"],
                        "wallet_number": mask_wallet_number(w["walletNo"]),
                        "balance": _minor_to_decimal(w["walletUnitsMinor"]),
                        "frozen_balance": _minor_to_decimal(w["frozenUnitsMinor"]),
                        "currency": "RUB",
                        "status": "active" if w["cbdcState"] == "WALLET_OPEN" else "blocked",
                        "opened_at": "2026-01-15T08:00:00+00:00",
                    }
                }
            )
        if name == "lookup_wallet":
            r = self._state.digital_recipient
            return AdapterResponse(
                data={
                    "id": r["walletRef"],
                    "client_id": r["holderUid"],
                    "wallet_number": mask_wallet_number(r["walletNo"]),
                    "status": "active",
                }
            )
        if name == "get_transactions":
            return AdapterResponse(data={"wallet_id": w["walletRef"], "transactions": ()})
        if name == "get_smart_contracts":
            return AdapterResponse(data={"contracts": ()})
        if name == "get_funding_accounts":
            accs = tuple(
                {
                    "id": item["acctRef"],
                    "client_id": item["ownerUid"],
                    "account_number": mask_account_number(item["ibanMask"]),
                    "balance": _minor_to_decimal(item["minorCents"]),
                    "currency": item["ccy"],
                    "status": "active",
                }
                for item in self._state.bank_accounts
                if item["ownerUid"] == context.caller_client_id
            )
            return AdapterResponse(data={"accounts": accs})
        if name == "transfer":
            assert isinstance(payload, DigitalTransferInput)
            if payload.operation_id in self._state.digital_transfers:
                return AdapterResponse(
                    data=self._state.digital_transfers[payload.operation_id],
                    lifecycle_state=OperationLifecycleState.COMPLETED,
                )
            minor_amt = _decimal_to_minor(payload.amount)
            if w["walletUnitsMinor"] < minor_amt:
                raise OperationRejectedError("Недостаточно средств.")
            w["walletUnitsMinor"] -= minor_amt
            tx_id = f"EXT-CBDC-TX-{len(self._state.digital_transfers) + 1}"
            out = {
                "transaction_id": tx_id,
                "sender_wallet_id": w["walletRef"],
                "receiver_wallet_id": payload.to_wallet_id,
                "amount": _minor_to_decimal(minor_amt),
                "currency": "RUB",
                "receipt_id": f"EXT-CBDC-RCPT-{tx_id}",
                "status": OperationLifecycleState.COMPLETED,
            }
            self._state.digital_transfers[payload.operation_id] = out
            return AdapterResponse(
                data=out,
                lifecycle_state=OperationLifecycleState.COMPLETED,
                financial_effect_occurred=True,
                operation_id=payload.operation_id,
                external_id=tx_id,
            )
        raise OperationUnsupportedError(f"Операция {name} не поддержана тестовым адаптером цифрового рубля.")


class _CustomMinorUnitAnalyticsAdapter:
    """Реализует read-only аналитический адаптер поверх внешней книги в минорных единицах."""

    provider_id = "custom-minor-analytics"
    domain = ToolDomain.ANALYTICS
    environment = ConnectionEnvironment.CUSTOM
    transport = TransportKind.OFFICIAL_API

    def __init__(self, state: _ForeignLedgerState, *, connection_id: str = "analytics-custom:minor-v1") -> None:
        """Сохраняет общее состояние внешней книги для формирования снимков."""
        self.connection_id = connection_id
        self._state = state
        self._capabilities = AnalyticsSourceCapabilities(
            supports_bank_snapshot=True,
            supports_invest_snapshot=True,
            supports_digital_snapshot=True,
            supports_stored_snapshots=False,
        )

    @property
    def capabilities(self) -> AnalyticsSourceCapabilities:
        """Возвращает декларацию поддерживаемых аналитических снимков."""
        return self._capabilities

    def build_trusted_connection(
        self,
        *,
        owner_client_id: str,
        read_only: bool = True,
        status: Any = None,
        safe_label: str = "",
    ) -> TrustedConnection:
        """Формирует read-only подключение независимого аналитического провайдера."""
        from src.agent_runtime.tools import ConnectionStatus

        return TrustedConnection(
            owner_client_id=owner_client_id,
            connection_id=self.connection_id,
            provider_id=self.provider_id,
            domain=ToolDomain.ANALYTICS,
            environment=self.environment,
            transport=self.transport,
            domain_capabilities=self._capabilities,
            permissions=frozenset({"analytics:read", "bank:read", "invest:read", "digital:read"}),
            read_only=True,
            status=status or ConnectionStatus.ACTIVE,
            safe_label=safe_label or "Независимая аналитика",
        )

    def execute(self, context: AdapterCallContext, payload: BaseModel) -> AdapterResponse:
        """Преобразует сырые записи в копейках в типизированные аналитические снимки."""
        name = context.tool_name
        if name == "bank_snapshot":
            accs = tuple(
                {
                    "id": item["acctRef"],
                    "client_id": item["ownerUid"],
                    "account_number": mask_account_number(item["ibanMask"]),
                    "balance": _minor_to_decimal(item["minorCents"]),
                    "currency": item["ccy"],
                    "status": "active",
                }
                for item in self._state.bank_accounts
                if item["ownerUid"] == context.caller_client_id
            )
            return AdapterResponse(
                data={
                    "domain": "bank",
                    "connection_id": self.connection_id,
                    "provider_id": self.provider_id,
                    "environment": "custom",
                    "accounts": accs,
                    "transactions": (),
                }
            )
        if name == "invest_snapshot":
            deps = tuple(
                {
                    "id": d["extProductRef"],
                    "client_id": d["holderUid"],
                    "status": "active",
                    "account_number": mask_account_number(d["maskedNo"]),
                    "balance": _minor_to_decimal(d["principalMinor"]),
                    "currency": "RUB",
                    "term_months": d["tenureMonths"],
                    "interest_rate": (Decimal(d["yieldBps"]) / Decimal("100")).quantize(Decimal("0.01")),
                }
                for d in self._state.invest_deposits
                if d["holderUid"] == context.caller_client_id
            )
            brks = tuple(
                {
                    "id": b["extProductRef"],
                    "client_id": b["holderUid"],
                    "status": "active",
                    "account_number": mask_account_number(b["maskedNo"]),
                    "balance": _minor_to_decimal(b["principalMinor"]),
                    "currency": "RUB",
                }
                for b in self._state.invest_brokers
                if b["holderUid"] == context.caller_client_id
            )
            return AdapterResponse(
                data={
                    "domain": "invest",
                    "connection_id": self.connection_id,
                    "provider_id": self.provider_id,
                    "environment": "custom",
                    "deposits": deps,
                    "savings_accounts": (),
                    "broker_accounts": brks,
                    "local_state_available": True,
                }
            )
        if name == "digital_snapshot":
            w = self._state.digital_wallet
            return AdapterResponse(
                data={
                    "domain": "digital",
                    "connection_id": self.connection_id,
                    "provider_id": self.provider_id,
                    "environment": "custom",
                    "wallet": {
                        "id": w["walletRef"],
                        "client_id": w["holderUid"],
                        "wallet_number": mask_wallet_number(w["walletNo"]),
                        "balance": _minor_to_decimal(w["walletUnitsMinor"]),
                        "frozen_balance": _minor_to_decimal(w["frozenUnitsMinor"]),
                        "currency": "RUB",
                        "status": "active",
                    },
                    "smart_contracts": (),
                    "transactions": (),
                }
            )
        raise OperationUnsupportedError(f"Аналитический инструмент {name} не поддерживается.")


# ---------------------------------------------------------------------------
# Фабрики симуляционных HTTP-клиентов с httpx.MockTransport и PKI
# ---------------------------------------------------------------------------


def _build_simulation_bank_http(
    monkeypatch: pytest.MonkeyPatch,
    pki: _PkiMaterial,
    *,
    reject_transfer_with_400: bool = False,
) -> HttpBankClient:
    """Создаёт ``HttpBankClient`` с подписанными ответами в памяти."""
    accounts = [
        {
            "id": "acc-1",
            "client_id": "client-1",
            "account_number": "40817810000000000001",
            "balance": "12500.50",
            "currency": "RUB",
            "tariff_id": "tariff-1",
            "status": "active",
            "created_at": "2026-01-10T09:00:00+00:00",
        },
        {
            "id": "acc-2",
            "client_id": "client-1",
            "account_number": "40817810000000000002",
            "balance": "5000.00",
            "currency": "RUB",
            "tariff_id": "tariff-1",
            "status": "active",
            "created_at": "2026-01-11T09:00:00+00:00",
        },
    ]

    def _handler(request: httpx.Request) -> httpx.Response:
        """Обрабатывает маршруты банковского шлюза с RSA-PSS квитанциями."""
        path = request.url.path
        nonce = request.headers.get("x-nonce")
        if path == "/bank/accounts/by-client/client-1":
            return _json_response(200, accounts)
        if path == "/bank/clients/client-1/accounts":
            return _json_response(200, accounts)
        if path.startswith("/bank/accounts/") and path.endswith("/cards"):
            return _json_response(200, [])
        if path.startswith("/bank/accounts/") and path.endswith("/tariff"):
            return _json_response(
                200,
                {
                    "id": "tariff-1",
                    "name": "Учебный",
                    "service_cost": "0.00",
                    "non_sbp_limit": "50000.00",
                    "sbp_limit": "100000.00",
                    "cash_withdrawal_limit": "50000.00",
                    "cash_withdrawal_fee": "0.00",
                    "transfer_over_limit_fee_percent": "1.00",
                    "deposit_fee": "0.00",
                },
            )
        if path.startswith("/bank/accounts/") and path.endswith("/autopayments"):
            return _json_response(200, [])
        if path.startswith("/bank/accounts/") and path.endswith("/transactions"):
            return _json_response(200, [])
        if path.startswith("/bank/clients/") and path.endswith("/transactions"):
            return _json_response(200, [])
        if path == "/bank/transfers":
            body = json.loads(request.content.decode("utf-8"))
            if reject_transfer_with_400:
                return _json_response(400, {"detail": "Insufficient funds for transfer"})
            tx_id = "tx-sim-1"
            idem_key = body.get("idempotency_key") or request.headers.get("x-idempotency-key")
            envelope, hdrs = _sign_receipt_envelope(
                pki,
                action="bank_transfer",
                request_nonce=nonce,
                data={
                    "client_id": body.get("client_id", "client-1"),
                    "from_account_id": body["from_account_id"],
                    "to_account_id": body.get("to_account_id") or "ext-recipient-acc",
                    "idempotency_key": idem_key,
                    "transfer_type": body["transfer_type"],
                    "destination": body["destination"],
                    "amount": body["amount"],
                    "transaction_id": tx_id,
                },
            )
            return _json_response(200, {"status": "success", "transaction_id": tx_id, "signed_receipt": envelope}, hdrs)
        return _json_response(404, {"detail": "Not found"})

    _install_strict_mock_transport(monkeypatch, "/bank/", _handler)
    return HttpBankClient(
        "https://simulation-api.internal",
        pki.tls,
        client_certificate=pki.client_cert,
        client_key=pki.client_key,
        server_certificate=pki.server_cert,
        trusted_cas=(pki.ca_cert,),
    )


def _build_simulation_invest_http(
    monkeypatch: pytest.MonkeyPatch,
    pki: _PkiMaterial,
) -> HttpInvestClient:
    """Создаёт ``HttpInvestClient`` с подписанными ответами в памяти."""
    deposits = [
        {
            "id": "dep-sim-1",
            "client_id": "client-1",
            "account_number": "42301810000000000011",
            "balance": "4000.00",
            "term_months": 6,
            "interest_rate": "14.50",
            "status": "active",
            "opened_at": "2026-01-12T08:00:00+00:00",
        }
    ]
    brokers = [
        {
            "id": "brk-sim-1",
            "client_id": "client-1",
            "account_number": "30601810000000000099",
            "balance": "2500.00",
            "status": "active",
            "opened_at": "2026-01-12T08:00:00+00:00",
        }
    ]

    def _handler(request: httpx.Request) -> httpx.Response:
        """Обрабатывает маршруты инвестиционного шлюза с RSA-PSS квитанциями."""
        path = request.url.path
        nonce = request.headers.get("x-nonce")
        if path in ("/invest/portfolio/client-1", "/invest/clients/client-1/analytics-portfolio"):
            return _json_response(200, {"deposits": deposits, "savings_accounts": [], "broker_accounts": brokers})
        if path == "/invest/products/terms":
            return _json_response(
                200,
                {"deposit_rates": {"3_months": "13.00", "6_months": "14.50", "12_months": "15.00"},
                 "savings_account_rate": "10.00"},
            )
        if path == "/invest/clients/client-1/bank-accounts":
            return _json_response(
                200,
                [{"id": "acc-1", "client_id": "client-1", "account_number": "40817810000000000001",
                  "balance": "12500.50", "currency": "RUB", "status": "active"}],
            )
        if path == "/invest/strategies":
            return _json_response(200, [])
        if path == "/invest/deposits/open":
            body = json.loads(request.content.decode("utf-8"))
            dep_id = "dep-sim-new"
            envelope, hdrs = _sign_receipt_envelope(
                pki,
                action="invest_deposit_open",
                request_nonce=nonce,
                data={
                    "client_id": body["client_id"],
                    "idempotency_key": body["idempotency_key"],
                    "deposit_id": dep_id,
                    "from_bank_account_id": body["from_bank_account_id"],
                    "term_months": body["term_months"],
                    "amount": body["initial_amount"],
                    "rate": body["expected_rate"],
                    "account_number": "42301810000000000099",
                },
            )
            return _json_response(200, {"signed_receipt": envelope}, hdrs)
        return _json_response(404, {"detail": "Not found"})

    _install_strict_mock_transport(monkeypatch, "/invest/", _handler)
    return HttpInvestClient(
        "https://simulation-api.internal",
        pki.tls,
        client_certificate=pki.client_cert,
        client_key=pki.client_key,
        server_certificate=pki.server_cert,
        trusted_cas=(pki.ca_cert,),
    )


def _build_simulation_digital_http(
    monkeypatch: pytest.MonkeyPatch,
    pki: _PkiMaterial,
) -> HttpDigitalClient:
    """Создаёт ``HttpDigitalClient`` с подписанными ответами в памяти."""

    def _handler(request: httpx.Request) -> httpx.Response:
        """Обрабатывает маршруты шлюза цифрового рубля с RSA-PSS квитанциями."""
        path = request.url.path
        nonce = request.headers.get("x-nonce")
        if path == "/ruble/wallets/client-1":
            return _json_response(
                200,
                {
                    "id": "wallet-sim-1",
                    "client_id": "client-1",
                    "wallet_number": "70010000000000000001",
                    "balance": "7500.00",
                    "frozen_balance": "0.00",
                    "status": "active",
                    "opened_at": "2026-01-15T08:00:00+00:00",
                },
            )
        if path == "/ruble/wallets/wallet-sim-1/smart-contracts":
            return _json_response(200, [])
        if path == "/ruble/clients/client-1/wallets/wallet-sim-1/transactions":
            return _json_response(200, [])
        if path == "/ruble/wallets/lookup/wallet-sim-2":
            return _json_response(
                200,
                {"id": "wallet-sim-2", "client_id": "client-2", "wallet_number": "70010000000000000002",
                 "status": "active"},
            )
        if path == "/ruble/wallets/wallet-sim-1/transfers":
            body = json.loads(request.content.decode("utf-8"))
            tx_id = "ruble-tx-1"
            envelope, hdrs = _sign_receipt_envelope(
                pki,
                action="ruble_transfer",
                request_nonce=nonce,
                data={
                    "client_id": body["client_id"],
                    "idempotency_key": body["idempotency_key"],
                    "transaction_id": tx_id,
                    "sender_wallet_id": "wallet-sim-1",
                    "receiver_wallet_id": body["to_wallet_id"],
                    "amount": body["amount"],
                },
            )
            return _json_response(200, {"signed_receipt": envelope}, hdrs)
        return _json_response(404, {"detail": "Not found"})

    _install_strict_mock_transport(monkeypatch, "/ruble/", _handler)
    return HttpDigitalClient(
        "https://simulation-api.internal",
        pki.tls,
        client_certificate=pki.client_cert,
        client_key=pki.client_key,
        server_certificate=pki.server_cert,
        trusted_cas=(pki.ca_cert,),
    )


# ---------------------------------------------------------------------------
# 23.1. Контрактные тесты реестра и моделей инструментов
# ---------------------------------------------------------------------------


def _confirmed_call(adapter: Any, tool_id: str, arguments: dict[str, Any]) -> ToolPolicyContext:
    """Фиксирует подтверждение нормализованных тестовых параметров до передачи исполнителю."""
    spec = build_default_tool_registry().get(tool_id)
    validated = spec.input_model.model_validate(arguments)
    return ToolPolicyContext(
        caller_client_id=validated.client_id,
        confirmation=ConfirmationEvidence(
            confirmed=True,
            confirmed_connection_id=adapter.connection_id,
            confirmed_provider_id=adapter.provider_id,
            operation_id=getattr(validated, "operation_id", None),
            bound_parameters=validated.model_dump(mode="python"),
        ),
    )


def test_tool_registry_registration_conflicts_freeze_and_resolve() -> None:
    """Проверяет регистрацию, конфликты дублей, freeze() и ошибки неизвестного инструмента."""

    class _DummyIn(StrictToolModel):
        client_id: str

    class _DummyOut(StrictToolModel):
        ok: bool

    registry = ToolRegistry()
    spec = ToolSpec(
        tool_id="bank.sample_read.v1",
        domain=ToolDomain.BANK,
        name="sample_read",
        version="1",
        description="Тестовый инструмент чтения.",
        input_model=_DummyIn,
        output_model=_DummyOut,
        operation_kind=OperationKind.READ,
        has_financial_effect=False,
        required_permissions=("bank:read",),
        required_capabilities=(),
        requires_confirmation=False,
    )
    registered = registry.register(spec)
    assert registered == spec
    assert registry.get("bank.sample_read.v1") == spec
    assert registry.resolve(ToolDomain.BANK, "sample_read") == spec
    assert registry.resolve("bank", "sample_read") == spec

    with pytest.raises(ValueError, match="уже зарегистрирован"):
        registry.register(spec)

    same_domain_name = replace(spec, tool_id="bank.sample_read.v2")
    with pytest.raises(ValueError, match="Дублирующийся инструмент"):
        registry.register(same_domain_name)

    with pytest.raises(TypeError):
        registry.register({"dynamic": "import('os')"})  # type: ignore[arg-type]

    assert not registry.is_frozen
    registry.freeze()
    assert registry.is_frozen
    other = replace(spec, tool_id="bank.another_read.v1", name="another_read")
    with pytest.raises(RuntimeError, match="заморожен"):
        registry.register(other)

    with pytest.raises(ToolNotFoundError) as exc_info:
        registry.get("bank.missing.v1")
    assert exc_info.value.code == ToolErrorCode.TOOL_NOT_FOUND

    with pytest.raises(ToolNotFoundError):
        registry.resolve(ToolDomain.DIGITAL, "sample_read")

    default_reg = build_default_tool_registry()
    assert default_reg.is_frozen
    domains = {item.domain for item in default_reg.list_tools()}
    assert domains == {ToolDomain.BANK, ToolDomain.INVEST, ToolDomain.DIGITAL, ToolDomain.ANALYTICS}


def test_tool_contract_input_output_validation_and_spec_invariants() -> None:
    """Проверяет строгие поля входов, отказ float/bool/NaN/Infinity/отрицательных сумм и выхода."""

    class _DummyIn(StrictToolModel):
        client_id: str

    class _DummyOut(StrictToolModel):
        value: str

    with pytest.raises(ValueError, match="не может иметь финансовый эффект"):
        ToolSpec(
            tool_id="bank.bad_spec.v1",
            domain=ToolDomain.BANK,
            name="bad_spec",
            version="1",
            description="Некорректная спецификация.",
            input_model=_DummyIn,
            output_model=_DummyOut,
            operation_kind=OperationKind.READ,
            has_financial_effect=True,
            required_permissions=(),
            required_capabilities=(),
            requires_confirmation=False,
        )

    with pytest.raises(ValidationError):
        BankTransferInput(
            client_id="client-1",
            from_account_id="acc-1",
            amount=Decimal("10.00"),
        )  # type: ignore[call-arg]

    valid_transfer = BankTransferInput(
        client_id="client-1",
        from_account_id="acc-1",
        amount="100.50",
        currency="RUB",
        transfer_type="phone",
        destination="+79990001122",
        idempotency_key="idem-1",
    )
    assert valid_transfer.amount == Decimal("100.50")

    for bad_amount in (100.5, True, False, Decimal("nan"), Decimal("Infinity"), "-5.00", "0.00"):
        with pytest.raises(ValidationError):
            BankTransferInput(
                client_id="client-1",
                from_account_id="acc-1",
                amount=bad_amount,  # type: ignore[arg-type]
                currency="RUB",
                transfer_type="phone",
                destination="+79990001122",
                idempotency_key="idem-2",
            )

    for bad_currency in ("rub", "RU", "RUB1", 643, True):
        with pytest.raises(ValidationError):
            BankTransferInput(
                client_id="client-1",
                from_account_id="acc-1",
                amount="10.00",
                currency=bad_currency,  # type: ignore[arg-type]
                transfer_type="phone",
                destination="+79990001122",
                idempotency_key="idem-3",
            )

    with pytest.raises(ValidationError):
        BankTransferInput(
            client_id="client-1",
            from_account_id="acc-1",
            amount="10.00",
            transfer_type="phone",
            destination="+79990001122",
            idempotency_key="idem-4",
            unexpected_extra="forbidden",  # type: ignore[call-arg]
        )

    now = datetime.now(UTC)
    valid_order = CreateOrderInput(
        client_id="client-1",
        operation_id="ord-1",
        strategy_id="strat-1",
        version=1,
        broker_account_id="brk-1",
        instrument="SBER",
        quantity=2,
        lot_size=1,
        limit_price="250.00",
        cost="500.00",
        currency="USD",
        quoted_at=now,
        quote_expires_at=now + timedelta(seconds=60),
    )
    assert valid_order.quantity == 2 and valid_order.currency == "USD"

    for bad_qty in (0, -1, True, 2.0, "2"):
        with pytest.raises(ValidationError):
            CreateOrderInput(
                client_id="client-1",
                operation_id="ord-bad",
                strategy_id="strat-1",
                version=1,
                broker_account_id="brk-1",
                instrument="SBER",
                quantity=bad_qty,  # type: ignore[arg-type]
                lot_size=1,
                limit_price="250.00",
                cost="250.00",
                quoted_at=now,
                quote_expires_at=now + timedelta(seconds=60),
            )

    # Ошибочный выход адаптера с float вместо Decimal должен отклоняться ToolExecutor как InvalidProviderResponseError.
    class _BrokenOutputAdapter:
        provider_id = "broken-out"
        connection_id = "bank-custom:broken-out"
        domain = ToolDomain.BANK
        environment = ConnectionEnvironment.CUSTOM
        transport = TransportKind.OFFICIAL_API
        capabilities = BankAdapterCapabilities()

        def build_trusted_connection(self, *, owner_client_id: str) -> TrustedConnection:
            return TrustedConnection(
                owner_client_id=owner_client_id,
                connection_id=self.connection_id,
                provider_id=self.provider_id,
                domain=ToolDomain.BANK,
                environment=self.environment,
                transport=self.transport,
                domain_capabilities=self.capabilities,
                permissions=frozenset({"bank:read", "bank:write"}),
            )

        def execute(self, context: AdapterCallContext, payload: BaseModel) -> AdapterResponse:
            return AdapterResponse(data={"accounts": [{"id": "acc-1", "balance": 100.5}]})

    broken = _BrokenOutputAdapter()
    conn_reg = ConnectionRegistry()
    conn_reg.register(broken.build_trusted_connection(owner_client_id="client-1"))
    adapter_reg = AdapterRegistry()
    adapter_reg.register(broken)
    executor = ToolExecutor(build_default_tool_registry(), conn_reg, adapter_reg)

    res = executor.execute(
        tool_id="bank.get_accounts.v1",
        arguments={"client_id": "client-1", "connection_id": broken.connection_id},
        policy_context=ToolPolicyContext(caller_client_id="client-1"),
    )
    assert not res.ok
    assert res.error is not None and res.error.code == ToolErrorCode.INVALID_PROVIDER_RESPONSE
    with pytest.raises(ToolExecutionError) as exec_exc:
        executor.execute_or_raise(
            tool_id="bank.get_accounts.v1",
            arguments={"client_id": "client-1", "connection_id": broken.connection_id},
            policy_context=ToolPolicyContext(caller_client_id="client-1"),
        )
    assert exec_exc.value.code == ToolErrorCode.INVALID_PROVIDER_RESPONSE


def test_tool_registry_capability_permission_filtering_and_safe_catalog() -> None:
    """Проверяет фильтрацию по capabilities/полномочиям и отсутствие утечки методов провайдера в каталоге."""
    registry = build_default_tool_registry()
    conn_limited = TrustedConnection(
        owner_client_id="client-1",
        connection_id="bank-test:limited",
        provider_id="custom-bank",
        domain=ToolDomain.BANK,
        environment=ConnectionEnvironment.CUSTOM,
        transport=TransportKind.OFFICIAL_API,
        domain_capabilities=BankAdapterCapabilities(
            supports_transfers=False,
            supports_autopayments=False,
            supports_cards=True,
            supports_account_close=False,
        ),
        permissions=frozenset({"bank:read"}),
        read_only=False,
    )
    available_read_only_perm = registry.list_available(conn_limited, permissions={"bank:read"})
    ids_perm = {item.tool_id for item in available_read_only_perm}
    assert "bank.get_accounts.v1" in ids_perm
    assert "bank.transfer.v1" not in ids_perm
    assert "bank.issue_card.v1" not in ids_perm

    conn_full_no_transfer = replace(conn_limited, permissions=frozenset({"bank:read", "bank:write", "bank:cards"}))
    ids_caps = {item.tool_id for item in registry.list_available(conn_full_no_transfer)}
    assert "bank.issue_card.v1" in ids_caps
    assert "bank.transfer.v1" not in ids_caps
    assert "bank.create_autopayment.v1" not in ids_caps
    assert "bank.close_account.v1" not in ids_caps

    read_only_filter = {
        item.tool_id for item in registry.list_available(conn_full_no_transfer, include_mutating=False)
    }
    assert "bank.get_accounts.v1" in read_only_filter
    assert "bank.issue_card.v1" not in read_only_filter

    catalog = registry.to_safe_catalog(conn_full_no_transfer)
    assert catalog
    serialized = json.dumps(catalog, ensure_ascii=False)
    expected_keys = {
        "tool_id",
        "domain",
        "name",
        "version",
        "description",
        "operation_kind",
        "has_financial_effect",
        "requires_confirmation",
    }
    for entry in catalog:
        assert set(entry.keys()) == expected_keys
        assert "execute" not in entry
        assert "adapter" not in entry
    for forbidden_marker in ("simulation-api", "HttpBankClient", "register(", "import ", "__class__"):
        assert forbidden_marker not in serialized


# ---------------------------------------------------------------------------
# 23.2. Параметризованные контрактные тесты адаптеров для всех 4 доменов
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("adapter_variant", ["simulation_http", "independent_custom"])
def test_bank_adapter_contract_equivalence_across_backends(
    adapter_variant: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Доказывает одинаковую работу ``Supervisor`` и ``BankGraph`` с симуляцией и независимым банком."""
    from src.agent_runtime import BankModel, InMemoryBankOperationStore, Supervisor

    class _ScriptedBankSupervisorModel:
        """Скриптованная модель маршрутизатора и банковской ветки для проверки смены адаптера."""

        def __init__(self) -> None:
            """Инициализирует счётчик промптов модели и сценарий ответов."""
            self.prompts: list[str] = []
            self.bank_calls: list[str] = []
            self.structured_payload = '{"action":"get_accounts"}'

        def generate(self, instruction: str, message: str) -> str:
            """Всегда маршрутизирует запрос в банковскую ветку."""
            self.prompts.append(message)
            return '{"route":"bank"}'

        def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
            """Фиксирует обезличенный контекст и возвращает детерминированное намерение."""
            self.bank_calls.append(message)
            return self.structured_payload

    assert isinstance(_ScriptedBankSupervisorModel(), BankModel)
    state = _ForeignLedgerState()
    if adapter_variant == "simulation_http":
        pki = _build_pki_material(tmp_path)
        client = _build_simulation_bank_http(monkeypatch, pki)
        adapter: Any = SimulationBankAdapter(client)
        expected_acc_id = "acc-1"
    else:
        adapter = _CustomMinorUnitBankAdapter(state)
        expected_acc_id = "EXT-ACC-77"

    conn_reg = ConnectionRegistry()
    conn_reg.register(adapter.build_trusted_connection(owner_client_id="client-1"))
    adapter_reg = AdapterRegistry()
    adapter_reg.register(adapter)
    executor = ToolExecutor(build_default_tool_registry(), conn_reg, adapter_reg)

    model = _ScriptedBankSupervisorModel()
    op_store = InMemoryBankOperationStore()
    supervisor = Supervisor(
        model,
        bank_service=None,
        operation_store=op_store,
        connection_registry=conn_reg,
        adapter_registry=adapter_reg,
        tool_executor=executor,
        bank_connection_id=adapter.connection_id,
        bank_provider_id=adapter.provider_id,
    )
    try:
        read_res = supervisor.run("Покажи мои счета", client_id="client-1", thread_id="t-bank-eq")
        assert read_res.status == "bank_result"
        assert read_res.bank_data is not None
        assert len(read_res.bank_data["accounts"]) == 2
        assert read_res.bank_data["accounts"][0]["id"] == expected_acc_id
        assert read_res.bank_data["accounts"][0]["balance"] == "12500.50"
        assert "client-1" not in model.bank_calls[-1]
        assert "408178100000000000" not in model.bank_calls[-1]
        assert "[ACCOUNT_" in model.bank_calls[-1]

        model.structured_payload = json.dumps(
            {
                "action": "transfer",
                "account_id": expected_acc_id,
                "transfer_type": "phone",
                "destination": "+79991112233",
                "amount": "150.25",
            }
        )
        draft = supervisor.run("Переведи 150.25 по телефону +79991112233", client_id="client-1", thread_id="t-bank-tx")
        assert draft.status == "awaiting_confirmation"
        assert draft.confirmation is not None
        assert draft.confirmation["connection_id"] == adapter.connection_id

        confirmed = supervisor.resume(
            thread_id="t-bank-tx",
            approved=True,
            client_id="client-1",
            operation_id=draft.confirmation["operation_id"],
            draft_hash=draft.confirmation["draft_hash"],
        )
        assert confirmed.status == "operation_completed"
        assert confirmed.bank_data is not None
        assert confirmed.bank_data["result"]["status"] == "completed"
        assert confirmed.bank_data["result"]["receipt_verified"] is True

        # Проверяем нормализованное отображение отказа провайдера без утечки сырого внешнего кода.
        if adapter_variant == "simulation_http":
            reject_client = _build_simulation_bank_http(monkeypatch, pki, reject_transfer_with_400=True)
            reject_adapter: Any = SimulationBankAdapter(reject_client)
        else:
            reject_adapter = _CustomMinorUnitBankAdapter(state)
        r_conn_reg = ConnectionRegistry()
        r_conn_reg.register(reject_adapter.build_trusted_connection(owner_client_id="client-1"))
        r_adp_reg = AdapterRegistry()
        r_adp_reg.register(reject_adapter)
        r_exec = ToolExecutor(build_default_tool_registry(), r_conn_reg, r_adp_reg)
        huge_res_args = {
            "client_id": "client-1",
            "from_account_id": expected_acc_id,
            "amount": "999999.00",
            "transfer_type": "phone",
            "destination": "+79991112233",
            "idempotency_key": "idem-nsf-1",
            "connection_id": reject_adapter.connection_id,
        }
        huge_res = r_exec.execute(
            tool_id="bank.transfer.v1",
            arguments=huge_res_args,
            policy_context=_confirmed_call(reject_adapter, "bank.transfer.v1", huge_res_args),
        )
        assert not huge_res.ok
        assert huge_res.error is not None
        assert huge_res.error.code == ToolErrorCode.OPERATION_REJECTED
        assert "E_EXTERNAL_NSF" not in huge_res.error.message
    finally:
        supervisor.close()


@pytest.mark.parametrize("adapter_variant", ["simulation_http", "independent_custom"])
def test_invest_adapter_contract_equivalence_across_backends(
    adapter_variant: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Доказывает одинаковую работу ``Supervisor`` и ``InvestRuntime`` с симуляцией и независимым брокером."""
    from src.agent_runtime import InvestRuntime, Supervisor

    class _ScriptedInvestModel:
        """Возвращает инвест-маршрут и фиксированные структурированные намерения."""

        def __init__(self) -> None:
            """Задаёт начальный ответ чтения портфеля."""
            self.intent_json = '{"action":"portfolio"}'

        def generate(self, instruction: str, message: str) -> str:
            """Всегда выбирает инвестиционную ветку."""
            return '{"route":"invest"}'

        def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
            """Возвращает текущее инвестиционное намерение."""
            return self.intent_json

    state = _ForeignLedgerState()
    if adapter_variant == "simulation_http":
        pki = _build_pki_material(tmp_path)
        client = _build_simulation_invest_http(monkeypatch, pki)
        adapter: Any = SimulationInvestAdapter(client)
        expected_acc_id = "acc-1"
    else:
        adapter = _CustomMinorUnitInvestAdapter(state)
        expected_acc_id = "EXT-ACC-77"

    conn_reg = ConnectionRegistry()
    conn_reg.register(adapter.build_trusted_connection(owner_client_id="client-1"))
    adapter_reg = AdapterRegistry()
    adapter_reg.register(adapter)
    executor = ToolExecutor(build_default_tool_registry(), conn_reg, adapter_reg)

    store = InvestStore(tmp_path / f"invest_{adapter_variant}.sqlite")
    model = _ScriptedInvestModel()
    runtime = InvestRuntime(
        None,
        store,
        model,  # type: ignore[arg-type]
        tool_executor=executor,
        connection_registry=conn_reg,
        adapter_registry=adapter_reg,
        capabilities=adapter.capabilities,
        connection_id=adapter.connection_id,
        provider_id=adapter.provider_id,
    )
    supervisor = Supervisor(model, invest_runtime=runtime)
    try:
        portfolio = supervisor.run("Покажи инвестиции", client_id="client-1", thread_id="t-inv-read")
        assert portfolio.status == "invest_read"
        assert portfolio.invest_data is not None
        assert len(portfolio.invest_data["deposits"]) == 1
        assert portfolio.invest_data["deposits"][0]["balance"] == "4000.00"

        model.intent_json = json.dumps(
            {
                "action": "open_deposit",
                "amount": "1500.00",
                "bank_account_id": expected_acc_id,
                "term_months": 6,
            }
        )
        draft = supervisor.run("Открой вклад на 1500 рублей на 6 месяцев", client_id="client-1", thread_id="t-inv-open")
        assert draft.status == "awaiting_confirmation"
        assert draft.confirmation is not None
        assert store.get(draft.confirmation["operation_id"]).connection_id == adapter.connection_id

        done = supervisor.resume(
            thread_id="t-inv-open",
            approved=True,
            client_id="client-1",
            operation_id=draft.confirmation["operation_id"],
            draft_hash=draft.confirmation["draft_hash"],
        )
        assert done.status == "operation_completed"
        assert done.invest_data is not None
        assert done.invest_data["result"]["amount"] == "1500.00"
    finally:
        supervisor.close()
        store.close()


@pytest.mark.parametrize("adapter_variant", ["simulation_http", "independent_custom"])
def test_digital_adapter_contract_equivalence_across_backends(
    adapter_variant: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Доказывает одинаковую работу ``Supervisor`` и ``DigitalRuntime`` с симуляцией и независимым CBDC."""
    from src.agent_runtime import DigitalRuntime, Supervisor

    class _ScriptedDigitalModel:
        """Возвращает маршрут цифрового рубля и структурированные намерения."""

        def __init__(self) -> None:
            """Задаёт начальный ответ чтения кошелька."""
            self.intent_json = '{"action":"get_wallet"}'

        def generate(self, instruction: str, message: str) -> str:
            """Всегда выбирает ветку цифрового рубля."""
            return '{"route":"digital"}'

        def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
            """Возвращает текущее намерение цифрового рубля."""
            return self.intent_json

    state = _ForeignLedgerState()
    if adapter_variant == "simulation_http":
        pki = _build_pki_material(tmp_path)
        client = _build_simulation_digital_http(monkeypatch, pki)
        adapter: Any = SimulationDigitalAdapter(client)
        recipient_ref = "wallet-sim-2"
    else:
        adapter = _CustomMinorUnitDigitalAdapter(state)
        recipient_ref = "CBDC-WALLET-BETA"

    conn_reg = ConnectionRegistry()
    conn_reg.register(adapter.build_trusted_connection(owner_client_id="client-1"))
    adapter_reg = AdapterRegistry()
    adapter_reg.register(adapter)
    executor = ToolExecutor(build_default_tool_registry(), conn_reg, adapter_reg)

    store = DigitalStore(tmp_path / f"digital_{adapter_variant}.sqlite")
    model = _ScriptedDigitalModel()
    runtime = DigitalRuntime(
        None,
        store,
        model,  # type: ignore[arg-type]
        tool_executor=executor,
        connection_registry=conn_reg,
        adapter_registry=adapter_reg,
        capabilities=adapter.capabilities,
        connection_id=adapter.connection_id,
        provider_id=adapter.provider_id,
    )
    supervisor = Supervisor(model, digital_runtime=runtime)
    try:
        wallet = supervisor.run("Покажи мой цифровой кошелёк", client_id="client-1", thread_id="t-dig-read")
        assert wallet.status == "digital_read"
        assert wallet.digital_data is not None
        assert wallet.digital_data["wallet"]["balance"] == "7500.00"
        assert "70010000000000000001" not in wallet.digital_data["wallet"]["wallet_number"]

        model.intent_json = json.dumps(
            {
                "action": "transfer",
                "amount": "250.00",
                "receiver_identifier": recipient_ref,
            }
        )
        draft = supervisor.run("Переведи 250 цифровых рублей", client_id="client-1", thread_id="t-dig-tx")
        assert draft.status == "awaiting_confirmation"
        assert draft.confirmation is not None
        assert store.get(draft.confirmation["operation_id"]).connection_id == adapter.connection_id

        done = supervisor.resume(
            thread_id="t-dig-tx",
            approved=True,
            client_id="client-1",
            operation_id=draft.confirmation["operation_id"],
            draft_hash=draft.confirmation["draft_hash"],
        )
        assert done.status == "operation_completed"
        assert done.digital_data is not None
        assert done.digital_data["result"]["amount"] == "250.00"
    finally:
        supervisor.close()
        store.close()


@pytest.mark.parametrize("adapter_variant", ["simulation_http", "independent_custom"])
def test_analytics_adapter_contract_equivalence_across_backends(
    adapter_variant: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Доказывает одинаковый расчёт сводки ``AnalyticsRuntime`` поверх симуляции и независимого адаптера."""
    from src.agent_runtime import AnalyticsRuntime, Supervisor

    class _ScriptedAnalyticsModel:
        """Возвращает маршрут аналитики и сценарий сводки по всем доменам."""

        def generate(self, instruction: str, message: str) -> str:
            """Выбирает аналитическую ветку."""
            return '{"route":"analytics"}'

        def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
            """Возвращает сценарий сводки с live-чтением."""
            return '{"scenario":"summary","data_mode":"live"}'

    state = _ForeignLedgerState()
    store = AnalyticsStore(tmp_path / f"analytics_{adapter_variant}.sqlite")
    conn_reg = ConnectionRegistry()
    adapter_reg = AdapterRegistry()

    store_adapter = AnalyticsSnapshotStoreAdapter(store)
    conn_reg.register(store_adapter.build_trusted_connection(owner_client_id="client-1", read_only=True))
    adapter_reg.register(store_adapter)

    if adapter_variant == "simulation_http":
        pki = _build_pki_material(tmp_path)
        for source_adapter in (
            AnalyticsBankSourceAdapter(_build_simulation_bank_http(monkeypatch, pki)),
            AnalyticsInvestSourceAdapter(_build_simulation_invest_http(monkeypatch, pki)),
            AnalyticsDigitalSourceAdapter(_build_simulation_digital_http(monkeypatch, pki)),
        ):
            conn_reg.register(source_adapter.build_trusted_connection(owner_client_id="client-1", read_only=True))
            adapter_reg.register(source_adapter)
    else:
        custom_analytics = _CustomMinorUnitAnalyticsAdapter(state)
        conn_reg.register(custom_analytics.build_trusted_connection(owner_client_id="client-1", read_only=True))
        adapter_reg.register(custom_analytics)

    executor = ToolExecutor(build_default_tool_registry(), conn_reg, adapter_reg)
    model = _ScriptedAnalyticsModel()
    runtime = AnalyticsRuntime(
        store,
        model,  # type: ignore[arg-type]
        tool_executor=executor,
        connection_registry=conn_reg,
        adapter_registry=adapter_reg,
        clock=lambda: datetime(2026, 10, 15, 12, 0, tzinfo=UTC),
    )
    supervisor = Supervisor(model, analytics_runtime=runtime)
    try:
        res = supervisor.run(
            "Покажи финансовую сводку по банку, инвестициям и цифровому рублю",
            client_id="client-1",
            thread_id="t-ana-eq",
        )
        assert res.status == "analytics_read"
        assert res.analytics_data is not None
        assert res.analytics_data["is_partial"] is False
        rub_totals = res.analytics_data["totals_by_currency"]["RUB"]
        assert rub_totals["available_total"] == "25000.50"
        assert rub_totals["investment_total"] == "6500.00"
        assert rub_totals["total"] == "31500.50"
        for dom in ALL_ANALYTICS_DOMAINS:
            assert res.analytics_data["sources"][dom]["status"] == "fresh"
    finally:
        supervisor.close()
        store.close()


def test_adapter_capability_differences_via_tool_executor_and_domain_graphs(tmp_path: Path) -> None:
    """Проверяет отключение отдельных capabilities через ``ToolExecutor`` и доменные подграфы."""
    from src.agent_runtime import (
        DigitalRuntime,
        InMemoryBankOperationStore,
        InvestRuntime,
        Supervisor,
    )

    state = _ForeignLedgerState()

    # 1. Банк: supports_transfers=False и пустые/несовместимые расписания автоплатежей.
    no_transfer_bank = _CustomMinorUnitBankAdapter(
        state,
        connection_id="bank-custom:no-tx",
        capabilities=BankAdapterCapabilities(
            supports_transfers=False,
            supports_autopayments=True,
            supported_autopayment_schedules=("quarterly",),
        ),
    )
    b_conn = ConnectionRegistry()
    b_conn.register(no_transfer_bank.build_trusted_connection(owner_client_id="client-1"))
    b_adp = AdapterRegistry()
    b_adp.register(no_transfer_bank)
    b_exec = ToolExecutor(build_default_tool_registry(), b_conn, b_adp)

    tx_blocked = b_exec.execute(
        tool_id="bank.transfer.v1",
        arguments={
            "client_id": "client-1",
            "from_account_id": "EXT-ACC-77",
            "amount": "50.00",
            "transfer_type": "phone",
            "destination": "+79990001122",
            "idempotency_key": "idem-cap-1",
            "connection_id": no_transfer_bank.connection_id,
        },
        policy_context=ToolPolicyContext(
            caller_client_id="client-1",
            confirmation=ConfirmationEvidence(confirmed=True, confirmed_connection_id=no_transfer_bank.connection_id),
        ),
    )
    assert not tx_blocked.ok
    assert tx_blocked.error is not None and tx_blocked.error.code == ToolErrorCode.OPERATION_UNSUPPORTED

    class _CapBankModel:
        """Сценарий проверки отключённых банковских capabilities."""

        def __init__(self, intent_json: str) -> None:
            self.intent_json = intent_json

        def generate(self, instruction: str, message: str) -> str:
            return '{"route":"bank"}'

        def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
            return self.intent_json

    bank_sup = Supervisor(
        _CapBankModel(
            '{"action":"transfer","account_id":"EXT-ACC-77","transfer_type":"phone",'
            '"destination":"+79990001122","amount":"50.00"}'
        ),
        operation_store=InMemoryBankOperationStore(),
        connection_registry=b_conn,
        adapter_registry=b_adp,
        tool_executor=b_exec,
        bank_connection_id=no_transfer_bank.connection_id,
    )
    try:
        res_no_tx = bank_sup.run("Переведи 50 рублей", client_id="client-1", thread_id="t-cap-b1")
        assert res_no_tx.status == "bank_rejected"
    finally:
        bank_sup.close()

    ap_sup = Supervisor(
        _CapBankModel(
            '{"action":"create_autopayment","account_id":"EXT-ACC-77","amount":"50.00",'
            '"recipient":"+79990001122","schedule":"monthly","next_payment_date":"2026-12-01"}'
        ),
        operation_store=InMemoryBankOperationStore(),
        connection_registry=b_conn,
        adapter_registry=b_adp,
        tool_executor=b_exec,
        bank_connection_id=no_transfer_bank.connection_id,
    )
    try:
        res_bad_sched = ap_sup.run("Создай ежемесячный автоплатёж", client_id="client-1", thread_id="t-cap-b2")
        assert res_bad_sched.status == "bank_rejected"
    finally:
        ap_sup.close()

    # 2. Инвестиции: supports_close_broker_account=False против True.
    for allow_close in (False, True):
        inv_adp = _CustomMinorUnitInvestAdapter(
            _ForeignLedgerState(),
            connection_id=f"invest-custom:close-{allow_close}",
            capabilities=InvestAdapterCapabilities(supports_close_broker_account=allow_close),
        )
        i_conn = ConnectionRegistry()
        i_conn.register(inv_adp.build_trusted_connection(owner_client_id="client-1"))
        i_adp = AdapterRegistry()
        i_adp.register(inv_adp)
        i_exec = ToolExecutor(build_default_tool_registry(), i_conn, i_adp)

        close_res_args = {
            "client_id": "client-1",
            "operation_id": f"op-close-{allow_close}",
            "broker_account_id": "EXT-BRK-01",
            "to_bank_account_id": "EXT-ACC-77",
            "expected_returned_amount": "2500.00",
            "connection_id": inv_adp.connection_id,
        }
        close_res = i_exec.execute(
            tool_id="invest.close_broker_account.v1",
            arguments=close_res_args,
            policy_context=_confirmed_call(inv_adp, "invest.close_broker_account.v1", close_res_args),
        )
        if not allow_close:
            assert not close_res.ok and close_res.error is not None
            assert close_res.error.code == ToolErrorCode.OPERATION_UNSUPPORTED
        else:
            assert close_res.ok and isinstance(close_res.data, CloseBrokerAccountOutput)
            assert close_res.data.returned_amount == Decimal("2500.00")

        # Новый счёт для проверки всего пути через граф до явного согласия.
        inv_adp._state = _ForeignLedgerState()
        inv_store = InvestStore(tmp_path / f"cap_inv_{allow_close}.sqlite")

        class _CloseBrokerModel:
            def generate(self, instruction: str, message: str) -> str:
                return '{"route":"invest"}'

            def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
                return (
                    '{"action":"close_broker_account","broker_account_id":"EXT-BRK-01",'
                    '"bank_account_id":"EXT-ACC-77"}'
                )

        inv_rt = InvestRuntime(
            None,
            inv_store,
            _CloseBrokerModel(),  # type: ignore[arg-type]
            tool_executor=i_exec,
            connection_registry=i_conn,
            adapter_registry=i_adp,
            capabilities=inv_adp.capabilities,
            connection_id=inv_adp.connection_id,
        )
        try:
            rt_out = inv_rt.run("Закрой брокерский счёт EXT-BRK-01", client_id="client-1", thread_id="t-inv-close")
            expected_status = "awaiting_confirmation" if allow_close else "invest_rejected"
            assert rt_out["status"] == expected_status, rt_out
            assert inv_adp._state.invest_brokers[0]["bondState"] == "BOND_LOCKED"
            if allow_close:
                confirmed = inv_rt.resume(
                    client_id="client-1", thread_id="t-inv-close", approved=True,
                    operation_id=rt_out["confirmation"]["operation_id"],
                    draft_hash=rt_out["confirmation"]["draft_hash"],
                )
                assert confirmed["status"] == "operation_completed", confirmed
                assert inv_adp._state.invest_brokers[0]["bondState"] == "BROKER_SHUT_OK"
        finally:
            inv_store.close()

    # 3. Цифровой рубль: supports_smart_contracts=False, supports_contract_authoring=False, supports_dsl_sandbox=False.
    from src.agent_runtime.digital.models import DeclarativeContractSpec

    contract_intent = json.dumps(
        {
            "action": "create_smart_contract",
            "amount": "100.00",
            "receiver_identifier": "CBDC-WALLET-BETA",
            "condition_type": "time_unlock",
            "timezone": "Europe/Moscow",
            "scheduled_at": "2027-01-15T12:00:00+03:00",
            "on_execute": "transfer_to_receiver",
            "on_expire": "refund_to_creator",
        }
    )

    class _ContractDigitalModel:
        def generate(self, instruction: str, message: str) -> str:
            return '{"route":"digital"}'

        def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
            return contract_intent

    class _StubContractAuthor:
        def author_contract(self, conditions: Any, *, catalog_result: Any, capabilities: Any) -> DeclarativeContractSpec:
            return DeclarativeContractSpec(
                template_id="custom_author_test",
                template_version="1",
                condition_type="time_unlock",
                amount="100.00",
                timezone="Europe/Moscow",
                scheduled_at="2027-01-15T12:00:00+03:00",
                on_execute="transfer_to_receiver",
                on_expire="refund_to_creator",
                allow_cancel=True,
                source="contract_author",
            )

    for cap_flags, expected_fragment in (
        (DigitalAdapterCapabilities(supports_smart_contracts=False), "смарт-контрактов"),
        (
            DigitalAdapterCapabilities(
                supports_smart_contracts=True,
                supports_template_catalog=False,
                supports_contract_authoring=False,
            ),
            "авторскую генерацию",
        ),
        (
            DigitalAdapterCapabilities(
                supports_smart_contracts=True,
                supports_template_catalog=False,
                supports_contract_authoring=True,
                supports_dsl_sandbox=False,
            ),
            "песочницу симуляции",
        ),
    ):
        dig_adp = _CustomMinorUnitDigitalAdapter(
            _ForeignLedgerState(),
            connection_id=f"digital-custom:cap-{uuid.uuid4().hex[:6]}",
            capabilities=cap_flags,
        )
        d_conn = ConnectionRegistry()
        d_conn.register(dig_adp.build_trusted_connection(owner_client_id="client-1"))
        d_adp = AdapterRegistry()
        d_adp.register(dig_adp)
        d_exec = ToolExecutor(build_default_tool_registry(), d_conn, d_adp)

        if not cap_flags.supports_smart_contracts:
            tool_res = d_exec.execute(
                tool_id="digital.create_smart_contract.v1",
                arguments={
                    "client_id": "client-1",
                    "operation_id": "op-sc-blocked",
                    "wallet_id": "CBDC-WALLET-ALPHA",
                    "receiver_wallet_id": "CBDC-WALLET-BETA",
                    "amount": "100.00",
                    "condition_type": "time_unlock",
                    "contract_hash": "a" * 64,
                    "template_id": "tpl-timer",
                    "template_version": "1",
                    "timezone": "Europe/Moscow",
                    "scheduled_at": datetime.now(UTC) + timedelta(hours=1),
                    "connection_id": dig_adp.connection_id,
                },
                policy_context=ToolPolicyContext(
                    caller_client_id="client-1",
                    confirmation=ConfirmationEvidence(confirmed=True, confirmed_connection_id=dig_adp.connection_id),
                ),
            )
            assert not tool_res.ok and tool_res.error is not None
            assert tool_res.error.code == ToolErrorCode.OPERATION_UNSUPPORTED

        d_store = DigitalStore(tmp_path / f"cap_dig_{uuid.uuid4().hex[:6]}.sqlite")
        d_rt = DigitalRuntime(
            None,
            d_store,
            _ContractDigitalModel(),  # type: ignore[arg-type]
            catalog=TemplateCatalog(),
            author=_StubContractAuthor(),  # type: ignore[arg-type]
            tool_executor=d_exec,
            connection_registry=d_conn,
            adapter_registry=d_adp,
            capabilities=cap_flags,
            connection_id=dig_adp.connection_id,
        )
        try:
            d_out = d_rt.run("Создай новый условный смарт-контракт", client_id="client-1", thread_id="t-dig-cap")
            assert d_out["status"] == "digital_rejected", d_out
            assert expected_fragment in d_out["message"].lower()
        finally:
            d_store.close()


# ---------------------------------------------------------------------------
# 23.3 (§10). Тесты TrustedConnection & ConnectionRegistry
# ---------------------------------------------------------------------------


def _sample_conn(
    *,
    owner: str = "client-1",
    connection_id: str = "bank-custom:one",
    provider_id: str = "custom-bank",
    domain: ToolDomain = ToolDomain.BANK,
    status: Any = None,
    read_only: bool = False,
    permissions: frozenset[str] | None = None,
    currencies: frozenset[str] | None = None,
    limits: dict[str, Decimal] | None = None,
    capabilities: Any = None,
) -> TrustedConnection:
    """Создаёт ``TrustedConnection`` с настраиваемыми статусами, валютами и лимитами."""
    from src.agent_runtime.tools import ConnectionStatus

    return TrustedConnection(
        owner_client_id=owner,
        connection_id=connection_id,
        provider_id=provider_id,
        domain=domain,
        environment=ConnectionEnvironment.CUSTOM,
        transport=TransportKind.OFFICIAL_API,
        domain_capabilities=capabilities or BankAdapterCapabilities(),
        permissions=permissions if permissions is not None else frozenset({"bank:read", "bank:write"}),
        read_only=read_only,
        status=status or ConnectionStatus.ACTIVE,
        supported_currencies=currencies or frozenset({"RUB"}),
        limits=limits or {},
    )


def test_connection_resolution_zero_single_multi_and_explicit() -> None:
    """Проверяет отсутствие подключений, 1 подключение, неоднозначность >=2 и явный выбор ID."""
    reg = ConnectionRegistry()
    with pytest.raises(ProviderNotConnectedError):
        resolve_connection(reg, owner_client_id="client-1", domain=ToolDomain.BANK)

    c1 = _sample_conn(connection_id="bank-custom:c1", provider_id="bank-a")
    reg.register(c1)
    assert resolve_connection(reg, owner_client_id="client-1", domain=ToolDomain.BANK).connection_id == "bank-custom:c1"

    c2 = _sample_conn(connection_id="bank-custom:c2", provider_id="bank-b")
    reg.register(c2)
    with pytest.raises(AmbiguousConnectionError):
        resolve_connection(reg, owner_client_id="client-1", domain=ToolDomain.BANK)

    explicit = resolve_connection(
        reg,
        owner_client_id="client-1",
        domain=ToolDomain.BANK,
        requested_connection_id="bank-custom:c2",
    )
    assert explicit.connection_id == "bank-custom:c2"

    with pytest.raises(ProviderNotConnectedError):
        resolve_connection(
            reg,
            owner_client_id="client-1",
            domain=ToolDomain.BANK,
            requested_connection_id="bank-custom:missing",
        )


def test_connection_statuses_ownership_permissions_currency_limits_and_pinning() -> None:
    """Проверяет статусы, чужого владельца, read_only, валюту, лимиты и запрет смены подключения."""
    from src.agent_runtime.tools import ConnectionStatus

    reg = ConnectionRegistry()
    disabled = _sample_conn(connection_id="bank-custom:disabled", status=ConnectionStatus.DISABLED)
    unavail = _sample_conn(connection_id="bank-custom:unavail", status=ConnectionStatus.UNAVAILABLE)
    auth_req = _sample_conn(connection_id="bank-custom:auth", status=ConnectionStatus.AUTH_REQUIRED)
    foreign = _sample_conn(owner="client-2", connection_id="bank-custom:foreign")
    ro = _sample_conn(connection_id="bank-custom:ro", read_only=True)
    limited = _sample_conn(
        connection_id="bank-custom:limited",
        permissions=frozenset({"bank:read"}),
        currencies=frozenset({"RUB"}),
        limits={"max_amount": Decimal("500.00"), "min_amount": Decimal("10.00")},
    )
    for item in (disabled, unavail, auth_req, foreign, ro, limited):
        reg.register(item)

    with pytest.raises(ConnectionDisabledError):
        resolve_connection(
            reg, owner_client_id="client-1", domain=ToolDomain.BANK, requested_connection_id=disabled.connection_id,
        )
    with pytest.raises(ProviderUnavailableError):
        resolve_connection(
            reg, owner_client_id="client-1", domain=ToolDomain.BANK, requested_connection_id=unavail.connection_id,
        )
    with pytest.raises(AuthorizationRequiredError):
        resolve_connection(
            reg, owner_client_id="client-1", domain=ToolDomain.BANK, requested_connection_id=auth_req.connection_id,
        )
    with pytest.raises(InsufficientPermissionsError):
        resolve_connection(
            reg, owner_client_id="client-1", domain=ToolDomain.BANK, requested_connection_id=foreign.connection_id,
        )
    with pytest.raises(OperationUnsupportedError):
        resolve_connection(
            reg,
            owner_client_id="client-1",
            domain=ToolDomain.BANK,
            requested_connection_id=ro.connection_id,
            disallow_read_only=True,
        )
    with pytest.raises(InsufficientPermissionsError):
        resolve_connection(
            reg,
            owner_client_id="client-1",
            domain=ToolDomain.BANK,
            requested_connection_id=limited.connection_id,
            required_permissions=("bank:write",),
        )
    with pytest.raises(DomainConstraintError):
        resolve_connection(
            reg,
            owner_client_id="client-1",
            domain=ToolDomain.BANK,
            requested_connection_id=limited.connection_id,
            currency="USD",
        )
    with pytest.raises(DomainConstraintError):
        resolve_connection(
            reg,
            owner_client_id="client-1",
            domain=ToolDomain.BANK,
            requested_connection_id=limited.connection_id,
            amount=Decimal("500.01"),
        )
    with pytest.raises(DomainConstraintError):
        resolve_connection(
            reg,
            owner_client_id="client-1",
            domain=ToolDomain.BANK,
            requested_connection_id=limited.connection_id,
            amount=Decimal("5.00"),
        )

    # Смена connection_id / provider_id после подтверждения и при повторе (pin_original_connection) запрещена.
    active = _sample_conn(connection_id="bank-custom:active", provider_id="bank-a")
    reg.register(active)
    with pytest.raises(OperationRejectedError):
        resolve_connection(
            reg,
            owner_client_id="client-1",
            domain=ToolDomain.BANK,
            requested_connection_id=active.connection_id,
            confirmed_connection_id="bank-custom:other",
        )
    with pytest.raises(OperationRejectedError):
        resolve_connection(
            reg,
            owner_client_id="client-1",
            domain=ToolDomain.BANK,
            requested_connection_id=active.connection_id,
            confirmed_provider_id="bank-b",
        )
    with pytest.raises(OperationRejectedError):
        resolve_connection(
            reg,
            owner_client_id="client-1",
            domain=ToolDomain.BANK,
            requested_connection_id=active.connection_id,
            is_retry=True,
            bind_retry_to_origin=True,
            origin_connection_id="bank-custom:other",
        )
    with pytest.raises(OperationRejectedError):
        resolve_connection(
            reg,
            owner_client_id="client-1",
            domain=ToolDomain.BANK,
            requested_connection_id=active.connection_id,
            is_retry=True,
            bind_retry_to_origin=True,
            origin_provider_id="bank-b",
        )


def test_trusted_connection_forbids_secrets_tokens_pan_in_label_and_metadata() -> None:
    """Проверяет запрет токенов, паролей и PAN в ``safe_label`` и ``metadata`` подключения."""
    for bad_label in (
        "Bearer sk_test_secret_token_value",
        "Карта 4276123456789012",
        "Токен [CARD_1_a1b2c3d4]",
        "Маркер [REDACTED_SECRET]",
    ):
        with pytest.raises(ValueError):
            TrustedConnection(
                owner_client_id="client-1",
                connection_id="bank-custom:bad-label",
                provider_id="custom-bank",
                domain=ToolDomain.BANK,
                environment=ConnectionEnvironment.CUSTOM,
                transport=TransportKind.OFFICIAL_API,
                safe_label=bad_label,
            )

    for bad_meta in (
        {"api_secret": "value"},
        {"access_token": "value"},
        {"note": "4276123456789012"},
        {"note": "user@example.com"},
    ):
        with pytest.raises(ValueError):
            TrustedConnection(
                owner_client_id="client-1",
                connection_id="bank-custom:bad-meta",
                provider_id="custom-bank",
                domain=ToolDomain.BANK,
                environment=ConnectionEnvironment.CUSTOM,
                transport=TransportKind.OFFICIAL_API,
                metadata=bad_meta,
            )


@pytest.mark.parametrize("adapter_variant", ["simulation_http", "independent_custom"])
def test_tool_executor_adapter_equivalence_without_graphs(
    adapter_variant: str,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    """Проверяет единый контракт ``ToolExecutor`` по всем 4 доменам без запуска графов LangGraph."""
    state = _ForeignLedgerState()
    conn_reg = ConnectionRegistry()
    adapter_reg = AdapterRegistry()

    if adapter_variant == "simulation_http":
        pki = _build_pki_material(tmp_path)
        bank_client = _build_simulation_bank_http(monkeypatch, pki)
        invest_client = _build_simulation_invest_http(monkeypatch, pki)
        digital_client = _build_simulation_digital_http(monkeypatch, pki)
        adapters: tuple[Any, ...] = (
            SimulationBankAdapter(bank_client),
            SimulationInvestAdapter(invest_client),
            SimulationDigitalAdapter(digital_client),
            AnalyticsBankSourceAdapter(bank_client),
            AnalyticsInvestSourceAdapter(invest_client),
            AnalyticsDigitalSourceAdapter(digital_client),
        )
        bank_acc_id = "acc-1"
        wallet_to = "wallet-sim-2"
        wallet_from = "wallet-sim-1"
    else:
        adapters = (
            _CustomMinorUnitBankAdapter(state),
            _CustomMinorUnitInvestAdapter(state),
            _CustomMinorUnitDigitalAdapter(state),
            _CustomMinorUnitAnalyticsAdapter(state),
        )
        bank_acc_id = "EXT-ACC-77"
        wallet_to = "CBDC-WALLET-BETA"
        wallet_from = "CBDC-WALLET-ALPHA"

    by_domain_conn: dict[ToolDomain, Any] = {}
    for adp in adapters:
        conn = adp.build_trusted_connection(owner_client_id="client-1")
        conn_reg.register(conn)
        adapter_reg.register(adp)
        by_domain_conn[adp.domain] = adp

    executor = ToolExecutor(build_default_tool_registry(), conn_reg, adapter_reg)

    bank_accounts = executor.execute_or_raise(
        tool_id="bank.get_accounts.v1",
        arguments={"client_id": "client-1", "connection_id": by_domain_conn[ToolDomain.BANK].connection_id},
        policy_context=ToolPolicyContext(caller_client_id="client-1"),
    )
    assert bank_accounts.ok and len(bank_accounts.data.accounts) == 2
    assert bank_accounts.data.accounts[0].balance == Decimal("12500.50")

    bank_tx_args = {
        "client_id": "client-1",
        "from_account_id": bank_acc_id,
        "amount": "150.25",
        "transfer_type": "phone",
        "destination": "+79991112233",
        "idempotency_key": "idem-exec-bank-1",
        "connection_id": by_domain_conn[ToolDomain.BANK].connection_id,
    }
    bank_tx = executor.execute_or_raise(
        tool_id="bank.transfer.v1",
        arguments=bank_tx_args,
        policy_context=_confirmed_call(by_domain_conn[ToolDomain.BANK], "bank.transfer.v1", bank_tx_args),
    )
    assert bank_tx.ok and bank_tx.data.receipt_verified is True

    invest_port = executor.execute_or_raise(
        tool_id="invest.portfolio.v1",
        arguments={"client_id": "client-1", "connection_id": by_domain_conn[ToolDomain.INVEST].connection_id},
        policy_context=ToolPolicyContext(caller_client_id="client-1"),
    )
    assert invest_port.ok and invest_port.data.deposits[0].balance == Decimal("4000.00")

    invest_open_args = {
        "client_id": "client-1",
        "operation_id": "op-exec-dep-1",
        "from_bank_account_id": bank_acc_id,
        "term_months": 6,
        "initial_amount": "1500.00",
        "expected_rate": "14.50",
        "connection_id": by_domain_conn[ToolDomain.INVEST].connection_id,
    }
    invest_open = executor.execute_or_raise(
        tool_id="invest.open_deposit.v1",
        arguments=invest_open_args,
        policy_context=_confirmed_call(by_domain_conn[ToolDomain.INVEST], "invest.open_deposit.v1", invest_open_args),
    )
    assert invest_open.ok and invest_open.data.amount == Decimal("1500.00")

    dig_wallet = executor.execute_or_raise(
        tool_id="digital.get_wallet.v1",
        arguments={"client_id": "client-1", "connection_id": by_domain_conn[ToolDomain.DIGITAL].connection_id},
        policy_context=ToolPolicyContext(caller_client_id="client-1"),
    )
    assert dig_wallet.ok and dig_wallet.data.wallet.balance == Decimal("7500.00")

    dig_tx_args = {
        "client_id": "client-1",
        "operation_id": "op-exec-dig-1",
        "wallet_id": wallet_from,
        "to_wallet_id": wallet_to,
        "amount": "250.00",
        "connection_id": by_domain_conn[ToolDomain.DIGITAL].connection_id,
    }
    dig_tx = executor.execute_or_raise(
        tool_id="digital.transfer.v1",
        arguments=dig_tx_args,
        policy_context=_confirmed_call(by_domain_conn[ToolDomain.DIGITAL], "digital.transfer.v1", dig_tx_args),
    )
    assert dig_tx.ok and dig_tx.data.amount == Decimal("250.00")

    ana_conns = conn_reg.list_for_owner("client-1", domain=ToolDomain.ANALYTICS)
    by_cap = {}
    for conn in ana_conns:
        caps = conn.domain_capabilities
        for dom_name in ("bank", "invest", "digital"):
            if getattr(caps, f"supports_{dom_name}_snapshot", False):
                by_cap[dom_name] = conn.connection_id

    for dom_name in ("bank", "invest", "digital"):
        snap = executor.execute_or_raise(
            tool_id=f"analytics.{dom_name}_snapshot.v1",
            arguments={"client_id": "client-1", "connection_id": by_cap[dom_name]},
            policy_context=ToolPolicyContext(caller_client_id="client-1", read_only_reconcile=True),
        )
        assert snap.ok and snap.data.domain == dom_name


@pytest.mark.parametrize(
    ("adapter_type", "tool_id"),
    [
        (_CustomMinorUnitBankAdapter, "bank.get_accounts.v1"),
        (_CustomMinorUnitInvestAdapter, "invest.portfolio.v1"),
        (_CustomMinorUnitDigitalAdapter, "digital.get_wallet.v1"),
        (_CustomMinorUnitAnalyticsAdapter, "analytics.bank_snapshot.v1"),
    ],
)
def test_replaced_adapter_with_same_connection_cannot_receive_request(
    adapter_type: Any, tool_id: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Не допускает передачи данных другому провайдеру с прежним идентификатором подключения."""
    adapter = adapter_type(_ForeignLedgerState())
    connections = ConnectionRegistry()
    connections.register(adapter.build_trusted_connection(owner_client_id="client-1"))
    adapters = AdapterRegistry()
    adapters.register(adapter)
    monkeypatch.setattr(adapter, "provider_id", "another-provider")
    monkeypatch.setattr(adapter, "execute", lambda *_: pytest.fail("Вызван чужой адаптер"))
    executor = ToolExecutor(build_default_tool_registry(), connections, adapters)
    result = executor.execute(
        tool_id=tool_id, arguments={"client_id": "client-1", "connection_id": adapter.connection_id},
        policy_context=ToolPolicyContext(caller_client_id="client-1"),
    )
    assert not result.ok and result.error.code == ToolErrorCode.PROVIDER_UNAVAILABLE
    assert not result.audit.external_called


def test_transfer_rejects_changed_terms_untrusted_retry_and_missing_proof(monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет число внешних вызовов при изменении реквизитов и при сбое после отправки."""
    adapter = _CustomMinorUnitBankAdapter(_ForeignLedgerState())
    connections = ConnectionRegistry()
    connections.register(adapter.build_trusted_connection(owner_client_id="client-1"))
    adapters = AdapterRegistry()
    adapters.register(adapter)
    executor = ToolExecutor(build_default_tool_registry(), connections, adapters)
    tool = "bank.transfer.v1"
    args = {
        "client_id": "client-1", "connection_id": adapter.connection_id,
        "from_account_id": "EXT-ACC-77", "amount": "35.00", "transfer_type": "phone",
        "destination": "+79990001122", "idempotency_key": "one-key",
    }
    context = _confirmed_call(adapter, tool, args)
    calls = []

    def _send(call_context: AdapterCallContext, payload: BaseModel) -> AdapterResponse:
        calls.append(call_context.tool_name)
        if len(calls) == 1:
            raise TimeoutError
        if len(calls) == 2:
            return AdapterResponse(data={})
        return AdapterResponse(
            data={"status": "pending", "transaction_id": "transaction-a", "receipt_verified": False},
            lifecycle_state=OperationLifecycleState.PENDING,
        )

    monkeypatch.setattr(adapter, "execute", _send)
    for overrides, policy in [
        ({}, replace(context, confirmation=None)),
        ({}, replace(context, confirmation=replace(context.confirmation, bound_parameters={}))),
        ({}, replace(context, confirmation=replace(context.confirmation, confirmed_provider_id="other"))),
        ({}, replace(context, confirmation=replace(context.confirmation, expires_at=datetime.now(UTC)))),
        ({}, replace(context, privacy_consent_granted=False)),
        ({"amount": "55.00"}, context),
        ({"currency": "USD"}, context),
        ({"destination": "+79990001123"}, context),
        ({"idempotency_key": "another-key"}, context),
        ({"is_retry": True}, replace(context, confirmation=None)),
        ({"is_retry": True}, replace(context, is_retry=True, origin_connection_id=adapter.connection_id)),
    ]:
        result = executor.execute(tool_id=tool, arguments={**args, **overrides}, policy_context=policy)
        assert not result.ok and not result.audit.external_called
    assert not calls
    for index in range(3):
        independent = dict(args, idempotency_key=f"independent-{index}")
        result = executor.execute(
            tool_id=tool, arguments=independent, policy_context=_confirmed_call(adapter, tool, independent),
        )
        assert not result.ok and result.audit.external_called
        assert result.lifecycle_state == OperationLifecycleState.UNCERTAIN
        assert len(calls) == index + 1

@pytest.mark.parametrize("action", ["create_order", "cancel_order", "reconcile_order"])
@pytest.mark.parametrize("conflict", ["status", "order_status", "unknown"])
def test_order_rejects_inconsistent_provider_result(action: str, conflict: str) -> None:
    """Исключает проведение заявки по несовместимым статусам адаптера и брокера."""
    now = datetime.now(UTC)
    owner = "client-1"
    adapter = _CustomMinorUnitInvestAdapter(_ForeignLedgerState())
    connections = ConnectionRegistry()
    connections.register(adapter.build_trusted_connection(owner_client_id=owner))
    adapters = AdapterRegistry()
    adapters.register(adapter)
    executor = ToolExecutor(build_default_tool_registry(), connections, adapters)
    args: dict[str, Any] = {"client_id": owner, "connection_id": adapter.connection_id}
    if action == "create_order":
        args.update(
            operation_id="order-1", strategy_id="strategy-1", version=1, broker_account_id="broker-1",
            instrument="TEST", quantity=1, lot_size=1, limit_price="10.00", cost="10.00", currency="RUB",
            side="buy", order_type="limit", quoted_at=now, quote_expires_at=now + timedelta(seconds=30),
        )
    elif action == "cancel_order":
        args.update(operation_id="cancel-1", order_id="order-1", expected_status="open", filled_quantity=0)
    else:
        args.update(order_id="order-1")
    model = build_default_tool_registry().get(f"invest.{action}.v1").input_model
    policy = ToolPolicyContext(
        caller_client_id=owner,
        confirmation=ConfirmationEvidence(
            confirmed=True, confirmed_connection_id=adapter.connection_id,
            confirmed_provider_id=adapter.provider_id, bound_parameters=model.model_validate(args).model_dump(),
        ),
        now=now,
    )
    payload = {
        "order_id": "order-1", "filled_quantity": 1, "executed_amount": "10.00",
        "status": OperationLifecycleState.UNCERTAIN if conflict == "unknown" else OperationLifecycleState.COMPLETED,
        "order_status": {"unknown": None, "status": "filled", "order_status": "open"}[conflict],
    }
    if action == "reconcile_order":
        payload["found"] = True
    state = OperationLifecycleState.COMPLETED if conflict == "order_status" else OperationLifecycleState.UNCERTAIN
    adapter.execute = lambda *_: AdapterResponse(data=payload, lifecycle_state=state)
    result = executor.execute(tool_id=f"invest.{action}.v1", arguments=args, policy_context=policy)
    assert result.audit.external_called, result.error
    assert result.error.code == ToolErrorCode.INVALID_PROVIDER_RESPONSE
    assert result.data is None and not result.financial_effect_occurred
    if action != "reconcile_order":
        assert result.lifecycle_state == OperationLifecycleState.UNCERTAIN
