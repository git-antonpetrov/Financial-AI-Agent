"""Проверяет штатный CLI инвестиций с учебными сертификатами и хранилищем."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import ssl
import sys
from typing import Any, Literal

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
import httpx
import pytest

from src.agent_runtime import __main__ as cli
from src.agent_runtime import execution
from tests.test_agent_runtime_bank import _sign_bank_receipt, pki_material as pki_material

_CLIENT_ID = "client-1"
_FUNDING_ID = "bank-1"
_BROKER_ID = "broker-1"
_ACCOUNT_NUMBER = "40817810000000000001"


def _json_response(payload: Any, headers: dict[str, str] | None = None) -> httpx.Response:
    """Возвращает поток байтов от учебного HTTP-сервера."""
    body = json.dumps(payload).encode("utf-8")
    return httpx.Response(
        200, headers={"content-type": "application/json", **(headers or {})}, stream=httpx.ByteStream(body)
    )


class _InvestCliModel:
    """Возвращает тестовый маршрут и намерение без внешней модели."""

    def __init__(self) -> None:
        """Хранит актуальное намерение для следующего обращения."""
        self.intent: dict[str, Any] = {"action": "portfolio"}

    def generate(self, instruction: str, message: str) -> str:
        """Направляет свободный запрос в инвестиционную ветку."""
        return '{"route":"invest"}'

    def generate_structured(self, instruction: str, message: str, *, response_schema: dict[str, Any]) -> str:
        """Возвращает предложение действия в формате ветки."""
        return json.dumps(self.intent)


class _InvestHttpFixture:
    """Принимает подписанные HTTP-запросы и хранит учебные ответы для сверки."""

    def __init__(self, keys: dict[str, Any]) -> None:
        """Сохраняет материалы PKI и начальное состояние продукта."""
        self.keys = keys
        self.receipts: dict[str, dict[str, Any]] = {}
        self.post_count = 0
        self.response_fault: Literal["timeout", "wrong_nonce"] | None = None
        self.deposit_rate = "15.00"
        self.next_deposit_rate: str | None = None
        self.receipts_visible = True

    def __call__(self, request: httpx.Request) -> httpx.Response:
        """Проверяет запрос и обслуживает чтение, открытие вклада или сверку."""
        self._verify_client(request)
        path = request.url.path
        if path == f"/invest/portfolio/{_CLIENT_ID}":
            return _json_response({
                "savings_accounts": [],
                "deposits": [],
                "broker_accounts": [
                    {"id": _BROKER_ID, "client_id": _CLIENT_ID, "balance": "10000.00", "status": "active"},
                ],
            })
        if path == "/invest/products/terms":
            return _json_response({
                "deposit_rates": {"6_months": self.deposit_rate},
                "default_deposit_rate": self.deposit_rate,
                "supported_deposit_terms": [6],
                "savings_account_rate": "10.00",
            })
        if path == f"/invest/clients/{_CLIENT_ID}/bank-accounts":
            return _json_response([{
                "id": _FUNDING_ID,
                "client_id": _CLIENT_ID,
                "account_number": _ACCOUNT_NUMBER,
                "balance": "10000.00",
                "currency": "RUB",
                "status": "active",
            }])
        if path == "/invest/deposits/open":
            return self._open_deposit(request)
        prefix = f"/invest/clients/{_CLIENT_ID}/operations/invest_deposit_open/"
        if path.startswith(prefix):
            operation_key = path.removeprefix(prefix).removesuffix("/recover")
            receipt = self.receipts.get(operation_key) if self.receipts_visible else None
            return self._receipt_response(receipt) if receipt else httpx.Response(404)
        pytest.fail(f"Неожиданный запрос симуляции: {request.method} {path}")

    def _verify_client(self, request: httpx.Request) -> None:
        """Проверяет сертификат и подпись метода, пути, времени, nonce и тела."""
        certificate = self.keys["client_cert"].public_bytes(serialization.Encoding.DER)
        assert base64.b64decode(request.headers["x-agent-cert"], validate=True) == certificate
        assert "x-proxy-secret" not in request.headers
        digest = hashlib.sha256(request.content).hexdigest()
        timestamp, nonce = request.headers["x-timestamp"], request.headers["x-nonce"]
        canonical = f"{request.method}\n{request.url.path}\n{timestamp}\n{nonce}\n{digest}".encode()
        signature = base64.b64decode(request.headers["x-signature"], validate=True)
        self.keys["client_key"].public_key().verify(
            signature,
            canonical,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )

    def _open_deposit(self, request: httpx.Request) -> httpx.Response:
        """Фиксирует один вклад и при необходимости моделирует потерю ответа."""
        assert request.method == "POST"
        body = json.loads(request.content)
        operation_key = request.headers["x-idempotency-key"]
        assert body["idempotency_key"] == operation_key
        assert body["client_id"] == _CLIENT_ID
        assert body["from_bank_account_id"] == _FUNDING_ID
        assert body["term_months"] == 6
        assert body["initial_amount"] == "1200.00"
        assert body["expected_rate"] == self.deposit_rate
        if self.next_deposit_rate is not None:
            self.deposit_rate = self.next_deposit_rate
            self.next_deposit_rate = None
            return httpx.Response(412)

        self.post_count += 1
        assert operation_key not in self.receipts
        action = "invest_deposit_open"
        data = {
            "deposit_id": "deposit-1",
            "client_id": _CLIENT_ID,
            "from_bank_account_id": _FUNDING_ID,
            "amount": "1200.00",
            "rate": self.deposit_rate,
            "term_months": 6,
            "idempotency_key": operation_key,
        }
        receipt = _sign_bank_receipt(
            self.keys["bank_key"],
            self.keys["bank_cert"],
            action=action,
            data=data,
            request_nonce=request.headers["x-nonce"],
        )
        self.receipts[operation_key] = receipt
        if self.response_fault == "timeout":
            raise httpx.ReadTimeout("Учебная потеря ответа.", request=request)
        if self.response_fault == "wrong_nonce":
            receipt = _sign_bank_receipt(
                self.keys["bank_key"], self.keys["bank_cert"], action=action, data=data, request_nonce="unrelated-nonce"
            )
        return self._receipt_response(receipt, product_id="deposit-1")

    def _receipt_response(self, receipt: dict[str, Any], *, product_id: str | None = None) -> httpx.Response:
        """Выдаёт сохранённую квитанцию и её проверяемые заголовки."""
        body = {"signed_receipt": receipt}
        if product_id is not None:
            body.update({"id": product_id, "client_id": _CLIENT_ID})
        return _json_response(body, {
            "x-bank-signature": receipt["signature"],
            "x-receipt-id": receipt["receipt"]["receipt_id"],
        })


@pytest.fixture
def invest_cli(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, pki_material: dict[str, Any],
) -> tuple[_InvestCliModel, _InvestHttpFixture]:
    """Настраивает CLI и подменяет сетевую доставку, сохраняя клиентские проверки."""
    model = _InvestCliModel()
    simulation = _InvestHttpFixture(pki_material)
    transport_client = httpx.Client

    def connect(**options: Any) -> httpx.Client:
        """Проверяет настройки TLS и передаёт запрос фиктивному серверу."""
        tls = options["verify"]
        assert isinstance(tls, ssl.SSLContext)
        assert tls.check_hostname and tls.verify_mode == ssl.CERT_REQUIRED
        assert tls.minimum_version == ssl.TLSVersion.TLSv1_3
        assert options["trust_env"] is False
        assert options["follow_redirects"] is False
        return transport_client(transport=httpx.MockTransport(simulation), **options)

    monkeypatch.setenv("VERTEX_PROJECT", "test-project")
    monkeypatch.setenv("MAIN_MODEL_NAME", "vertex_ai/gemini-4-neon")
    monkeypatch.setenv("AGENT_RUNTIME_CLIENT_ID", _CLIENT_ID)
    monkeypatch.setenv("AGENT_RUNTIME_STATE_DB", str(tmp_path / "runtime.sqlite"))
    monkeypatch.setenv("AGENT_RUNTIME_INVEST_URL", "https://simulation.test")
    paths = {"CA": "ca_path", "CLIENT_CERT": "cert_path", "CLIENT_KEY": "key_path", "SERVER_CERT": "server_path"}
    for name, path in paths.items():
        monkeypatch.setenv(f"AGENT_RUNTIME_INVEST_{name}", str(pki_material[path]))
    monkeypatch.setattr(execution.HttpBankClient, "from_env", lambda: None)
    monkeypatch.setattr(execution.HttpRagSearch, "from_env", lambda: None)
    monkeypatch.setattr(execution, "VertexModel", lambda config: model)
    monkeypatch.setattr("src.agent_runtime.invest.http.httpx.Client", connect)
    return model, simulation


def _run_cli(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    thread_id: str,
    *args: str,
    message: str | None = None,
) -> dict[str, Any]:
    """Запускает штатный CLI с новым набором подключений и читает его JSON."""
    def read_message() -> str:
        """Передаёт исходный текст либо сигнализирует о лишнем чтении при подтверждении."""
        if message is None:
            pytest.fail("Подтверждение не должно читать stdin.")
        return message

    monkeypatch.setattr(sys, "argv", ["agent_runtime", "--thread-id", thread_id, *args])
    monkeypatch.setattr(cli, "_read_message", read_message)
    assert cli.main() == 0
    output = capsys.readouterr()
    assert not output.err
    return json.loads(output.out)


def _confirm_args(draft: dict[str, Any]) -> tuple[str, ...]:
    """Возвращает флаги CLI с идентификатором показанного черновика."""
    assert draft["requires_confirmation"]
    assert draft["status"] == "awaiting_confirmation"
    confirmation = draft["confirmation"]
    return ("--confirm", "--operation-id", confirmation["operation_id"], "--draft-hash", confirmation["draft_hash"])


def test_cli_reads_portfolio_terms_and_opens_deposit_once(
    invest_cli: tuple[_InvestCliModel, _InvestHttpFixture],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Проводит чтения и подтверждённое открытие через реальные граф и HTTP-адаптер."""
    model, simulation = invest_cli
    portfolio = _run_cli(monkeypatch, capsys, "portfolio", message="Покажи портфель.")
    assert portfolio["status"] == "invest_read"
    assert _BROKER_ID in json.dumps(portfolio["invest_data"])

    model.intent = {"action": "terms"}
    terms = _run_cli(monkeypatch, capsys, "terms", message="Покажи условия.")
    assert terms["status"] == "invest_read"
    assert "15.00" in json.dumps(terms["invest_data"])

    model.intent = {"action": "open_deposit", "bank_account_id": _FUNDING_ID, "amount": "1200.00", "term_months": 6}
    draft = _run_cli(monkeypatch, capsys, "deposit", message="Открой вклад.")
    assert _ACCOUNT_NUMBER not in json.dumps(draft)
    assert simulation.post_count == 0
    args = _confirm_args(draft)
    monkeypatch.setattr(sys, "argv", ["agent_runtime", "--thread-id", "deposit", "--client-id", "another-client", *args])
    assert cli.main() == 2
    assert "чужому потоку" in capsys.readouterr().err
    assert simulation.post_count == 0
    initial = _run_cli(monkeypatch, capsys, "deposit", *args)
    repeated = _run_cli(monkeypatch, capsys, "deposit", *args)
    assert initial["status"] == repeated["status"] == "operation_completed"
    assert initial["invest_data"] == repeated["invest_data"]
    by_hash = _run_cli(monkeypatch, capsys, "deposit", "--confirm", "--draft-hash", draft["confirmation"]["draft_hash"])
    assert by_hash["invest_data"] == initial["invest_data"]
    assert simulation.post_count == 1


def test_cli_requires_new_consent_when_rate_changes_at_server_guard(
    invest_cli: tuple[_InvestCliModel, _InvestHttpFixture],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Получает новую версию черновика, если сервер отклонил уже перепроверенную ставку до списания."""
    model, simulation = invest_cli
    model.intent = {"action": "open_deposit", "bank_account_id": _FUNDING_ID, "amount": "1200.00", "term_months": 6}
    draft = _run_cli(monkeypatch, capsys, "deposit", message="Открой вклад.")
    simulation.next_deposit_rate = "16.00"
    replacement = _run_cli(monkeypatch, capsys, "deposit", *_confirm_args(draft))
    next_args = _confirm_args(replacement)
    assert replacement["confirmation"]["operation_id"] != draft["confirmation"]["operation_id"]
    assert replacement["confirmation"]["details"]["request"]["expected_rate"] == "16.00"
    assert simulation.post_count == 0
    assert _run_cli(monkeypatch, capsys, "deposit", *next_args)["status"] == "operation_completed"
    assert simulation.post_count == 1


def test_cli_rejects_mismatched_invest_confirmation_credentials(
    invest_cli: tuple[_InvestCliModel, _InvestHttpFixture],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Различает неверные реквизиты согласия и отказ в исполнении операции."""
    model, simulation = invest_cli
    model.intent = {"action": "open_deposit", "bank_account_id": _FUNDING_ID, "amount": "1200.00", "term_months": 6}
    draft = _run_cli(monkeypatch, capsys, "deposit", message="Открой вклад.")
    original_args = _confirm_args(draft)
    bad_hash = "f" * 64 if draft["confirmation"]["draft_hash"] != "f" * 64 else "0" * 64
    monkeypatch.setattr(sys, "argv", ["agent_runtime", "--thread-id", "deposit", *original_args[:-1], bad_hash])

    assert cli.main() == 2
    output = capsys.readouterr()
    assert output.err and not output.out
    assert simulation.post_count == 0

    model.intent = {"action": "terms"}
    assert _run_cli(monkeypatch, capsys, "another-thread", message="Покажи условия.")["status"] == "invest_read"
    monkeypatch.setattr(sys, "argv", ["agent_runtime", "--thread-id", "another-thread", *original_args])
    assert cli.main() == 2
    output = capsys.readouterr()
    assert output.err and not output.out
    assert simulation.post_count == 0

    assert _run_cli(monkeypatch, capsys, "deposit", *original_args)["status"] == "operation_completed"
    assert simulation.post_count == 1


@pytest.mark.parametrize("response_fault", ("timeout", "wrong_nonce"))
def test_cli_reopens_state_and_reconciles_an_unconfirmed_deposit_response(
    invest_cli: tuple[_InvestCliModel, _InvestHttpFixture],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    response_fault: Literal["timeout", "wrong_nonce"],
) -> None:
    """Восстанавливает связанный результат после таймаута или квитанции с чужим nonce."""
    model, simulation = invest_cli
    simulation.response_fault = response_fault
    model.intent = {"action": "open_deposit", "bank_account_id": _FUNDING_ID, "amount": "1200.00", "term_months": 6}
    draft = _run_cli(monkeypatch, capsys, "deposit", message="Открой вклад.")
    args = _confirm_args(draft)
    first = _run_cli(monkeypatch, capsys, "deposit", *args)
    assert first["status"] == "operation_uncertain"
    simulation.receipts_visible = False
    assert _run_cli(monkeypatch, capsys, "deposit", *args)["status"] == "operation_uncertain"
    simulation.receipts_visible = True
    assert _run_cli(monkeypatch, capsys, "deposit", *args)["status"] == "operation_completed"
    assert simulation.post_count == 1


def test_cli_reopens_state_and_reads_a_confirmed_teaching_order(
    invest_cli: tuple[_InvestCliModel, _InvestHttpFixture],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Активирует учебную стратегию, размещает поручение и сверяет его по сохранённому идентификатору."""
    model, simulation = invest_cli
    model.intent = {
        "action": "design_strategy",
        "broker_account_id": _BROKER_ID,
        "strategy": {
            "goal": "Учебная покупка", "horizon_months": 12, "liquidity": "low", "instruments": ["SBER"],
            "budget": "3000.00", "risk": "low",
        },
    }
    strategy = _run_cli(monkeypatch, capsys, "strategy", message="Предложи учебную стратегию.")
    active = _run_cli(monkeypatch, capsys, "strategy", *_confirm_args(strategy))
    assert active["status"] == "operation_completed"
    strategy_id = active["invest_data"]["result"]["strategy_id"]

    model.intent = {"action": "create_order", "strategy_id": strategy_id, "instrument": "SBER", "quantity": 1}
    order = _run_cli(monkeypatch, capsys, "order", message="Подготовь покупку.")
    placed = _run_cli(monkeypatch, capsys, "order", *_confirm_args(order))
    assert placed["status"] == "operation_completed"
    order_id = placed["invest_data"]["result"]["order_id"]

    model.intent = {"action": "reconcile_order", "order_id": order_id}
    restored = _run_cli(monkeypatch, capsys, "status", message="Узнай статус учебного поручения.")
    assert restored["status"] == "operation_completed"
    assert restored["invest_data"]["result"] == placed["invest_data"]["result"]
    assert restored["invest_data"]["result"]["status"] == "filled"
    assert restored["invest_data"]["result"]["filled_quantity"] == 1
    assert simulation.post_count == 0
