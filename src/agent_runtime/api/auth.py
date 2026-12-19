"""Проверяет одноразовый подписанный контекст пользовательского сервера на границе рантайма."""

import base64
from contextlib import closing
from dataclasses import dataclass
import hashlib
import time
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi import HTTPException
import jwt

from ..shared.models import validate_identifier
from ..storage import postgres


@dataclass(frozen=True)
class Principal:
    """Связывает проверенного владельца с ключом идемпотентности операции."""

    client_id: str
    request_id: str


def _uuid4(value: object) -> str:
    """Отклоняет альтернативные строковые формы одного ключа."""
    if not isinstance(value, str):
        raise ValueError
    parsed = UUID(value)
    if parsed.version != 4 or str(parsed) != value:
        raise ValueError
    return value


class RequestVerifier:
    """Доверяет одному заданному издателю. Хранит только одноразовые идентификаторы до истечения JWT."""

    def __init__(self, path: str, issuer_key: str) -> None:
        """Загружает закреплённый открытый ключ. Пустая настройка закрывает весь прикладной API."""
        self.path = path
        self._key = (
            Ed25519PublicKey.from_public_bytes(base64.b64decode(issuer_key, validate=True)) if issuer_key else None
        )

    @property
    def enabled(self) -> bool:
        """Показывает, настроено ли доверие к вызывающему серверу."""
        return self._key is not None

    def verify(self, authorization: str, method: str, path: str, body: bytes, scope: str) -> Principal:
        """Проверяет подпись, адресата, срок, метод, путь, тело и одноразовость до допуска к операции."""
        if self._key is None:
            raise HTTPException(503, "issuer_not_configured")
        if not authorization.startswith("Bearer ") or len(authorization) > 4096:
            raise HTTPException(401, "invalid_context")
        try:
            claims = jwt.decode(
                authorization[7:], self._key, algorithms=["EdDSA"], issuer="user-server", audience="agent-runtime",
                options={"strict_aud": True, "require": ["sub", "iat", "exp", "jti", "request_id", "scope"]},
            )
            issued, expires = claims["iat"], claims["exp"]
            if type(issued) is not int or type(expires) is not int or not 0 < expires - issued <= 60:
                raise ValueError
            if (
                claims.get("method") != method or claims.get("path") != path
                or claims.get("body_sha256") != hashlib.sha256(body).hexdigest()
            ):
                raise ValueError
            client_id = validate_identifier(claims["sub"], field_name="sub")
            if client_id != claims["sub"]:
                raise ValueError
            client_id.encode("utf-8")
            nonce = _uuid4(claims["jti"])
            principal = Principal(client_id, _uuid4(claims["request_id"]))
        except (jwt.PyJWTError, ValueError, TypeError, OverflowError, RecursionError):
            raise HTTPException(401, "invalid_context") from None
        if claims["scope"] != scope:
            raise HTTPException(403, "insufficient_scope")
        with closing(postgres.open_postgres(self.path)) as db:
            db.execute("DELETE FROM runtime_nonces WHERE expires <= %s", (int(time.time()),))
            try:
                db.execute("INSERT INTO runtime_nonces (nonce, expires) VALUES (%s, %s)", (nonce, expires))
            except postgres.IntegrityError:
                raise HTTPException(401, "invalid_context") from None
        if time.time() >= expires:
            raise HTTPException(401, "invalid_context")
        return principal
