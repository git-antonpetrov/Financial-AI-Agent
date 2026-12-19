"""Подменяет только внешние HTTPS-узлы OAuth и Vertex в одноразовой сети smoke_core."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import secrets
import shutil
import ssl
from urllib.parse import parse_qs

import jwt

_OAUTH = "oauth2.googleapis.com"
_VERTEX = "aiplatform.googleapis.com"
_TOKEN_URI = f"https://{_OAUTH}/token"
_EMAIL = "runtime@core-smoke.iam.gserviceaccount.com"
_MODEL = "gemini-2.5-flash"
_PROJECT = "core-smoke"
_GENERATE = f"/projects/{_PROJECT}/locations/global/publishers/google/models/{_MODEL}:generateContent"
_TOKEN = secrets.token_urlsafe(32)


def _credentials(root: Path, fixture: Path) -> None:
    """Создаёт учебный ADC и отдаёт проверяющему OAuth-сервису только открытый ключ."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = serialization.Encoding.PEM
    adc = {
        "type": "service_account",
        "project_id": _PROJECT,
        "client_email": _EMAIL,
        "token_uri": _TOKEN_URI,
        "private_key_id": secrets.token_hex(20),
        "private_key": key.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        ).decode("ascii"),
    }
    folder = root / "vertex-adc"
    folder.mkdir()
    (folder / "gcp-service-account.json").write_text(json.dumps(adc), encoding="utf-8")
    (fixture / "public.pem").write_bytes(
        key.public_key().public_bytes(pem, serialization.PublicFormat.SubjectPublicKeyInfo)
    )


def prepare_vertex(root: Path, config: dict) -> dict[str, str]:
    """Готовит временный образ с доверенным сертификатом двойника и возвращает параметры модели.

    Вызывается только в изолированной копии проекта. Сохраняет штатный шлюз, проверку
    TLS и генерацию хешей Gramine. Ключи двойника и ADC не входят в контекст сборки.
    """
    from tests.smoke.smoke_vertex_egress import _certificate

    fixture = root / "vertex-fixture"
    fixture.mkdir()
    _certificate(fixture)
    _credentials(root, fixture)
    shutil.copyfile(__file__, fixture / "provider.py")
    # Корень TemporaryDirectory остаётся 0700. Внутри раздельных bind-монтажей
    # UID 10001 должен читать одноразовые файлы даже при umask 077 на хосте.
    for folder in (fixture, root / "vertex-adc"):
        folder.chmod(0o755)
        for file in folder.iterdir():
            file.chmod(0o644)
    services = config["services"]
    runtime = services["agent-runtime"]
    original = root / runtime["build"]["dockerfile"]
    dockerfile = original.read_text(encoding="utf-8")
    manifest = "RUN python -I -B /app/src/agent_runtime/enclave/build_manifest.py"
    if dockerfile.count(manifest) != 1:
        raise RuntimeError("Не найдена точка генерации манифеста в Dockerfile рантайма.")
    trust = (
        "COPY vertex-fixture/server.crt /tmp/fixture.crt\n"
        "RUN cat /tmp/fixture.crt >> /etc/ssl/certs/ca-certificates.crt && "
        'cat /tmp/fixture.crt >> "$(python -I -B -m certifi)"\n'
    )
    (root / "Dockerfile.smoke").write_text(dockerfile.replace(manifest, trust + manifest), encoding="utf-8")
    ignore = original.with_suffix(".dockerignore").read_text(encoding="utf-8")
    (root / "Dockerfile.smoke.dockerignore").write_text(ignore + "\n!vertex-fixture/server.crt\n", encoding="utf-8")
    runtime["build"]["dockerfile"] = "Dockerfile.smoke"
    mounts = runtime["volumes"]
    mounts[mounts.index("./data:/app/data:ro")] = "./vertex-adc:/app/data:ro"
    services["vertex-fixture"] = {
        "image": runtime["image"],
        "pull_policy": "never",
        "entrypoint": ["python", "-I", "-B", "-u", "/fixture/provider.py"],
        "read_only": True,
        "cap_drop": ["ALL"],
        "security_opt": ["no-new-privileges:true"],
        "volumes": ["./vertex-fixture:/fixture:ro"],
        "networks": {"vertex_net": {"aliases": [_OAUTH, _VERTEX]}},
    }
    services["vertex-egress"]["depends_on"] = {"vertex-fixture": {"condition": "service_started"}}
    return {"VERTEX_PROJECT": _PROJECT, "VERTEX_LOCATION": "global", "MAIN_MODEL_NAME": f"vertex_ai/{_MODEL}"}


def _authorize(body: bytes) -> dict:
    """Проверяет подпись и назначение JWT, сформированного Google Auth."""
    params = parse_qs(body.decode("ascii"), strict_parsing=True)
    if params["grant_type"] != ["urn:ietf:params:oauth:grant-type:jwt-bearer"]:
        raise ValueError
    jwt.decode(
        params["assertion"][0],
        Path("/fixture/public.pem").read_bytes(),
        algorithms=["RS256"],
        audience=_TOKEN_URI,
        issuer=_EMAIL,
        options={"require": ["exp", "iat"]},
    )
    return {"access_token": _TOKEN, "expires_in": 3600, "token_type": "Bearer"}


def _generate(body: bytes) -> dict:
    """Проверяет обезличивание фактического запроса и возвращает решение маршрутизатора."""
    request = json.loads(body)
    if "coreprobe@example.test" in json.dumps(request).casefold():
        raise ValueError
    message = request["contents"][0]["parts"][0]["text"]
    if "opalquartz" not in message:
        raise ValueError
    fields = request["generationConfig"]["responseJsonSchema"]["properties"]
    email_ref = re.search(r"\[EMAIL_\d+_[0-9a-f]{8}\]", message)
    if "route" in fields and "rag" in fields["route"]["enum"] and email_ref:
        decision = {"route": "rag", "text": "Search"}
    elif set(fields) == {"reading", "refinement"} and not email_ref:
        decision = {"reading": "rag_read", "refinement": ""}
    else:
        raise ValueError
    reply = {"role": "model", "parts": [{"text": json.dumps(decision)}]}
    return {
        "candidates": [{"content": reply, "finishReason": "STOP", "index": 0}],
        "usageMetadata": {"promptTokenCount": 10, "candidatesTokenCount": 5, "totalTokenCount": 15},
        "modelVersion": _MODEL,
    }


class _Provider(BaseHTTPRequestHandler):
    """Обслуживает только ожидаемые вызовы SDK без записи тел и заголовков в журналы."""

    def log_message(self, format: str, *args: object) -> None:
        """Подавляет стандартный журнал HTTP, содержащий строку запроса."""

    def do_POST(self) -> None:
        """Возвращает ответ OAuth или Vertex и фиксирует только результат проверки."""
        host = self.headers.get("Host")
        try:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            if host == _OAUTH and self.path == "/token":
                response = _authorize(body)
                marker = "oauth ok"
            elif (
                host == _VERTEX
                and self.path in ("/v1" + _GENERATE, "/v1beta1" + _GENERATE)
                and self.headers.get("Authorization") == f"Bearer {_TOKEN}"
            ):
                response = _generate(body)
                fields = json.loads(body)["generationConfig"]["responseJsonSchema"]["properties"]
                marker = "vertex rag ok" if "route" in fields else "vertex plan ok"
            else:
                raise ValueError
        except (IndexError, KeyError, TypeError, ValueError, jwt.InvalidTokenError):
            print("rejected")
            self.send_error(400)
            return
        print(marker)
        payload = json.dumps(response).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


if __name__ == "__main__":
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain("/fixture/server.crt", "/fixture/server.key")
    with ThreadingHTTPServer(("0.0.0.0", 443), _Provider) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        server.serve_forever()
