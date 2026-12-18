"""Проверяет HTTP-границу рантайма с временным издателем и реальным исполнением Supervisor."""

import asyncio
import base64
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
from tests.helpers import pg_support
import time
from unittest.mock import patch
from uuid import uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import fastapi
from fastapi.testclient import TestClient
import jwt
import pytest
import uvicorn

from src.agent_runtime import execution, service

_DIALOGS = "/v1/dialogs"


def _offline(**kwargs: object) -> dict:
    """Запускает общий исполнитель, заменяя в дочернем процессе только платную модель."""
    with patch.object(execution, "VertexModel") as model:
        model.return_value.generate.return_value = '{"route":"answer","text":"Учебный ответ."}'
        pg_support.use_worker_state()
        return execution.execute(**kwargs)


@pytest.fixture
def issuer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Ed25519PrivateKey:
    """Отделяет очередь, ключ и параметры внешних подключений от рабочего окружения."""
    key = Ed25519PrivateKey.generate()
    # Тесты admin_server добавляют в sys.path одноимённый каталог, наследуемый через spawn.
    monkeypatch.syspath_prepend(str(Path(fastapi.__file__).resolve().parent.parent))
    for name in tuple(os.environ):
        if name.startswith("AGENT_RUNTIME_"):
            monkeypatch.delenv(name)
    monkeypatch.setenv("AGENT_RUNTIME_ISSUER_KEY", base64.b64encode(key.public_key().public_bytes_raw()).decode())
    monkeypatch.setenv("TEST_RUNTIME_STATE", str(tmp_path / "runtime.db"))
    monkeypatch.setenv("AGENT_RUNTIME_JOBS_KEY_FILE", str(tmp_path / "keys" / "queue"))
    monkeypatch.setenv("AGENT_RUNTIME_CLIENT_ID", "cli-only")
    monkeypatch.setenv("VERTEX_PROJECT", "example")
    monkeypatch.setattr(service, "execute", _offline)
    return key


def _signed(
    key: Ed25519PrivateKey, path: str = _DIALOGS, scope: str = "dialogs:create",
    body: bytes = b"", **claims: object,
) -> dict[str, str]:
    """Подписывает конкретный метод, адрес и тело одним ключом тестового сервера."""
    now = int(time.time())
    values = {
        "iss": "user-server", "aud": "agent-runtime", "sub": "alice", "scope": scope,
        "method": "GET" if scope == "tasks:read" else "POST", "path": path,
        "body_sha256": hashlib.sha256(body).hexdigest(), "iat": now, "exp": now + 30,
        "jti": str(uuid4()), "request_id": str(uuid4()), **claims,
    }
    token = jwt.encode(values, key, algorithm="EdDSA")
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def test_service_without_issuer_denies_requests(issuer: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch) -> None:
    """Контейнер в ожидании подключения не подставляет клиента CLI."""
    monkeypatch.delenv("AGENT_RUNTIME_ISSUER_KEY")
    monkeypatch.delenv("VERTEX_PROJECT")
    with TestClient(service._create_app()) as client:
        assert client.get("/health").json() == {"status": "ok", "authorized_api": False}
        assert client.get("/ready").status_code == 503
        assert client.post(_DIALOGS, headers=_signed(issuer)).status_code == 503
    monkeypatch.setenv("AGENT_RUNTIME_ISSUER_KEY", "short")
    monkeypatch.setenv("VERTEX_PROJECT", "example")
    with pytest.raises(ValueError), TestClient(service._create_app()):
        pytest.fail("Неожиданный запуск с неверным ключом")


def test_signed_context_replay_and_retry_across_restart(issuer: Ed25519PrivateKey) -> None:
    """Повтор JWT запрещён и после перезапуска, свежая подпись того же запроса восстанавливает диалог."""
    request_id = str(uuid4())
    headers = _signed(issuer, request_id=request_id)
    with TestClient(service._create_app()) as client:
        assert client.get("/ready").json() == {"status": "ok", "authorized_api": True}
        assert client.post(_DIALOGS).status_code == 401
        assert client.post(_DIALOGS, headers=_signed(Ed25519PrivateKey.generate())).status_code == 401
        assert client.post(_DIALOGS, headers=_signed(issuer, scope="operations:decide")).status_code == 403
        for claim in (
            {"aud": "other"}, {"iss": "other"}, {"exp": 1}, {"iat": 1}, {"sub": " alice"},
            {"method": "GET"}, {"path": "/other"}, {"body_sha256": "invalid"}, {"request_id": "x"},
        ):
            signed = _signed(issuer, **claim) if "path" not in claim else _signed(issuer, "/other")
            assert client.post(_DIALOGS, headers=signed).status_code == 401
        original = client.post(_DIALOGS, headers=headers)
        assert original.status_code == 201
    with TestClient(service._create_app()) as client:
        assert client.post(_DIALOGS, headers=headers).status_code == 401
        assert client.post(_DIALOGS, headers=_signed(issuer, request_id=request_id)).json() == original.json()


def test_request_limits_and_approval_shape(issuer: Ed25519PrivateKey) -> None:
    """Никакие входные данные не попадают в ошибки валидации и не заменяют идентичность или согласие."""
    with TestClient(service._create_app()) as client:
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        path = f"{_DIALOGS}/{thread}/messages"
        for body, status in (
            (b'{"client_id":"eve","message":"hidden"}', 422),
            (b'{"message":"hidden","message":"text"}', 422),
            (b'{"message":" "}', 422),
            (b"x" * 65537, 413),
            (b'{"message":"' + b"x" * 8193 + b'"}', 422),
        ):
            response = client.post(path, content=body, headers=_signed(issuer, path, "messages:send", body))
            assert response.status_code == status
            assert "hidden" not in response.text
        path = f"{_DIALOGS}/{thread}/decisions"
        for body in (
            b'{"operation_id":"op","approved":true}',
            b'{"operation_id":"op","approved":"true","draft_hash":"' + b"a" * 64 + b'"}',
        ):
            assert client.post(path, content=body, headers=_signed(issuer, path, "operations:decide", body)).status_code == 422


def test_worker_failure_stops_http_server(issuer: Ed25519PrivateKey) -> None:
    """Сбой финальной записи прерывает сервер, а при старте задача требует сверки без повтора."""
    app = service._create_app()
    server = service.RuntimeServer(uvicorn.Config(app, log_config=None))
    with TestClient(app) as client:
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        path = f"{_DIALOGS}/{thread}/messages"
        body = b'{"message":"hello"}'
        assert not asyncio.run(server.on_tick(1))
        with closing(pg_support.connect(os.environ["TEST_RUNTIME_STATE"])) as db:
            db.execute("""
                CREATE FUNCTION refuse_update() RETURNS trigger LANGUAGE plpgsql AS $$
                    BEGIN RAISE EXCEPTION 'test storage failure'; END;
                $$;
                CREATE TRIGGER refuse_result BEFORE UPDATE ON job_tasks FOR EACH ROW
                WHEN (NEW.status = 'succeeded') EXECUTE FUNCTION refuse_update()
            """)
            receipt = client.post(path, headers=_signed(issuer, path, "messages:send", body), content=body)
            assert receipt.status_code == 202
            deadline = time.monotonic() + 40
            while not app.state.jobs.failed:
                assert time.monotonic() < deadline
                time.sleep(0.05)
            assert asyncio.run(server.on_tick(1))
            assert client.get("/health").status_code == 503
            db.execute("DROP TRIGGER refuse_result ON job_tasks")
    with TestClient(service._create_app()) as client:
        task = f"/v1/tasks/{receipt.json()['task_id']}"
        recovered = client.get(task, headers=_signed(issuer, task, "tasks:read")).json()
        assert recovered["status"] == "interrupted"
        assert recovered["error"] == "reconciliation_required"


def _bank_execution(**kwargs: object) -> dict:
    """Исполняет банковский граф с отдельным счётчиком обращений к учебному инструменту."""
    from functools import partial
    from src.agent_runtime.adapters.wiring import build_runtime_tool_context
    from tests.agent_runtime.test_agent_runtime_bank import FakeBankService, StubBankModel

    class RecordingBank(FakeBankService):
        """Регистрирует все попытки списания между независимыми запусками процесса."""

        def transfer(self, **params):
            """Считает вызовы до проверки идемпотентности адаптера."""
            state = Path(os.environ["TEST_RUNTIME_STATE"])
            with state.with_suffix(".calls").open("a") as log:
                print(params["amount"], file=log)
            if state.with_suffix(".lost").exists():
                from src.agent_runtime.bank.models import BankServiceAmbiguousError

                with state.with_suffix(".attempts").open("a") as log:
                    print(params["idempotency_key"], params.get("is_retry", False), file=log)
                if not params.get("is_retry"):
                    raise BankServiceAmbiguousError("Нет ответа от тестового провайдера")
            return super().transfer(**params)

    intent = json.dumps({
        "action": "transfer", "account_id": "acc-1", "transfer_type": "card",
        "destination": "{PROMPT_CARD_TOKEN}", "amount": "250.50",
    })
    with (
        patch.object(execution, "VertexModel", return_value=StubBankModel(intent)),
        patch.object(
            execution, "build_runtime_tool_context",
            partial(build_runtime_tool_context, bank_service=RecordingBank(client_id="alice")),
        ),
    ):
        pg_support.use_worker_state()
        return execution.execute(**kwargs)


def _result(client: TestClient, issuer: Ed25519PrivateKey, task_id: str) -> dict:
    """Ожидает завершения фоновой задачи по HTTP и проверяет успешность графа."""
    path = f"/v1/tasks/{task_id}"
    deadline = time.monotonic() + 40
    while True:
        task = client.get(path, headers=_signed(issuer, path, "tasks:read")).json()
        if task["status"] not in ("running", "queued"):
            assert task["status"] == "succeeded", task
            return task["result"]
        assert time.monotonic() < deadline
        time.sleep(0.1)


def test_service_bank_approval_and_retry_after_restart(issuer: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проводит подтверждённый перевод один раз через два независимых перезапуска HTTP-сервиса."""
    monkeypatch.setattr(service, "execute", _bank_execution)
    calls = Path(os.environ["TEST_RUNTIME_STATE"]).with_suffix(".calls")
    with TestClient(service._create_app()) as client:
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        path = f"{_DIALOGS}/{thread}/messages"
        body = json.dumps({"message": "Переведи 250.50 на карту 4276999900001111"}).encode()
        sent = client.post(path, headers=_signed(issuer, path, "messages:send", body), content=body)
        draft = _result(client, issuer, sent.json()["task_id"])
        assert draft["status"] == "awaiting_confirmation"
        assert draft["confirmation"]["recipient"] == "4276********1111"
        assert not calls.exists()

    path = f"{_DIALOGS}/{thread}/decisions"
    request_id = str(uuid4())
    refs = {name: draft["confirmation"][name] for name in ("operation_id", "draft_hash")}
    body = json.dumps({**refs, "approved": True}).encode()
    with TestClient(service._create_app()) as client:
        headers = _signed(issuer, path, "operations:decide", body, request_id=request_id)
        receipt = client.post(path, headers=headers, content=body)
        assert receipt.status_code == 202
        task_id = receipt.json()["task_id"]
        assert _result(client, issuer, task_id)["status"] == "operation_completed"
    with TestClient(service._create_app()) as client:
        headers = _signed(issuer, path, "operations:decide", body, request_id=request_id)
        retry = client.post(path, headers=headers, content=body)
        assert retry.json()["task_id"] == task_id
        assert _result(client, issuer, task_id)["status"] == "operation_completed"
        assert calls.read_text().splitlines() == ["250.50"]


def test_service_supervisor_and_owner(issuer: Ed25519PrivateKey) -> None:
    """Обрабатывает сообщение через граф и постоянную очередь, изолирует результат и повторную отправку."""
    with TestClient(service._create_app()) as client:
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        path = f"{_DIALOGS}/{thread}/messages"
        body = b'{"message":"hello"}'
        request_id = str(uuid4())
        foreign = _signed(issuer, path, "messages:send", body, sub="bob")
        assert client.post(path, headers=foreign, content=body).status_code == 404
        sent = client.post(path, headers=_signed(issuer, path, "messages:send", body, request_id=request_id), content=body)
        assert sent.status_code == 202
        task = f"/v1/tasks/{sent.json()['task_id']}"
        assert client.get(task, headers=_signed(issuer, task, "tasks:read", sub="bob")).status_code == 404
        cancel = f"{task}/cancel"
        assert client.post(cancel, headers=_signed(issuer, cancel, "tasks:cancel", sub="bob")).status_code == 404
        result = _result(client, issuer, sent.json()["task_id"])
        assert result["model_text"] == "Учебный ответ."
        assert result["thread_id"] == thread
        retry = client.post(path, headers=_signed(issuer, path, "messages:send", body, request_id=request_id), content=body)
        assert retry.json()["task_id"] == sent.json()["task_id"]
        assert "result" not in retry.json()
        assert client.post(cancel, headers=_signed(issuer, cancel, "tasks:cancel")).status_code == 409


def _unconnected_execution(**kwargs: object) -> dict:
    """Выбирает банковскую ветку с отключёнными финансовыми сервисами внутри worker."""
    from tests.agent_runtime.test_agent_runtime_bank import StubBankModel

    with patch.object(execution, "VertexModel", return_value=StubBankModel('{"action":"get_accounts"}')):
        pg_support.use_worker_state()
        return execution.execute(**kwargs)


def test_service_without_financial_providers(issuer: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет доступность подписанного API без финансовых клиентов даже с оставшимися адресами."""
    for domain in ("BANK", "INVEST", "DIGITAL"):
        monkeypatch.setenv(f"AGENT_RUNTIME_{domain}_PROVIDER", "disabled")
        monkeypatch.setenv(f"AGENT_RUNTIME_{domain}_URL", "https://unused.invalid")
    monkeypatch.setattr(service, "execute", _unconnected_execution)
    with TestClient(service._create_app()) as client:
        assert client.get("/ready").status_code == 200
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        path = f"{_DIALOGS}/{thread}/messages"
        body = json.dumps({"message": "Какой баланс на счетах?"}).encode()
        sent = client.post(path, headers=_signed(issuer, path, "messages:send", body), content=body)
        result = _result(client, issuer, sent.json()["task_id"])
        assert result["status"] == "branch_unavailable"
        assert result["route"] == "bank"
        assert result["bank_data"] is None
        assert not result["requires_confirmation"]


def test_service_uncertain_transfer_recovery(issuer: Ed25519PrivateKey, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет ключ и отсутствие повторной отправки после успешной сверки через подписанные решения."""
    monkeypatch.setattr(service, "execute", _bank_execution)
    state = Path(os.environ["TEST_RUNTIME_STATE"])
    state.with_suffix(".lost").touch()
    with TestClient(service._create_app()) as client:
        thread = client.post(_DIALOGS, headers=_signed(issuer)).json()["thread_id"]
        path = f"{_DIALOGS}/{thread}/messages"
        body = json.dumps({"message": "Переведи 250.50 на карту 4276999900001111"}).encode()
        sent = client.post(path, headers=_signed(issuer, path, "messages:send", body), content=body)
        draft = _result(client, issuer, sent.json()["task_id"])
        assert draft["status"] == "awaiting_confirmation"
        refs = {name: draft["confirmation"][name] for name in ("operation_id", "draft_hash")}

    path = f"{_DIALOGS}/{thread}/decisions"
    body = json.dumps({**refs, "approved": True}).encode()
    for expected in ("operation_uncertain", "operation_completed", "operation_completed"):
        with TestClient(service._create_app()) as client:
            request = _signed(issuer, path, "operations:decide", body)
            receipt = client.post(path, headers=request, content=body)
            assert receipt.status_code == 202
            result = _result(client, issuer, receipt.json()["task_id"])
            assert result["status"] == expected
    attempts = state.with_suffix(".attempts").read_text().splitlines()
    assert len(attempts) == 2
    key, first = attempts[0].split()
    assert key and first == "False"
    assert attempts[1] == f"{key} True"


@pytest.mark.parametrize("probe", ["idle", "health", "request"])
def test_queue_session_loss_stops_server(issuer: Ed25519PrivateKey, probe: str) -> None:
    """Потеря сессии с блокировкой останавливает даже полностью простаивающую очередь."""
    app = service._create_app()
    server = service.RuntimeServer(uvicorn.Config(app, log_config=None))
    with TestClient(app) as client:
        jobs = app.state.jobs
        assert jobs.healthy()
        with jobs._condition, closing(pg_support.connect(os.environ["TEST_RUNTIME_STATE"])) as db:
            pid = jobs._db.execute("SELECT pg_backend_pid()").fetchone()[0]
            assert db.execute("SELECT pg_terminate_backend(%s, 5000)", (pid,)).fetchone()[0]
        if probe == "health":
            assert client.get("/health").status_code == 503
        elif probe == "request":
            assert client.post(_DIALOGS, headers=_signed(issuer)).status_code == 503
        if probe != "idle":
            assert jobs.failed
        assert asyncio.run(server.on_tick(50))
        assert jobs.failed and not jobs.healthy()
        for worker in jobs._threads:
            worker.join(2)
            assert not worker.is_alive()
