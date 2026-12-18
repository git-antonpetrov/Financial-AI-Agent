"""Проверяет публикацию каталога с отдельным ключом и сохранение прежней версии при ошибках."""

import base64
import json
from pathlib import Path
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
import pytest

from scripts.security.sign_connector_catalog import publish_catalog
from src.common.connector_wire import verify_catalog


def test_publish_catalog(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Подписывает отзыв каталога и исключает замену при недопустимом вводе или неверном ключе."""
    signer = Ed25519PrivateKey.generate()
    key_file = tmp_path / "authority.pem"
    key_file.write_bytes(signer.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
    public = base64.b64encode(signer.public_key().public_bytes_raw()).decode()
    directory = tmp_path / "api"
    directory.mkdir()
    target = directory / "catalog.json"
    source = tmp_path / "approved.json"
    body = dict(protocol=1, kind="api", revision=5, expires_at=int(time.time()) + 300, tools=[])
    source.write_text(json.dumps(body))
    digest = publish_catalog(source, key_file, directory, "api", public)
    original = target.read_bytes()
    verified = verify_catalog(original, "api", public)
    assert digest == verified.digest and verified.catalog.revision == 5
    other = base64.b64encode(Ed25519PrivateKey.generate().public_key().public_bytes_raw()).decode()
    for kind, pin in (("mcp", public), ("api", other)):
        with pytest.raises(ValueError):
            publish_catalog(source, key_file, directory, kind, pin)
    for raw in ('{"kind":"api","kind":"mcp"}', json.dumps(dict(body, expires_at=1))):
        source.write_text(raw)
        with pytest.raises(ValueError):
            publish_catalog(source, key_file, directory, "api", public)
    assert list(directory.iterdir()) == [target]
    assert target.read_bytes() == original
    for revision in (4, 5):
        source.write_text(json.dumps(dict(body, revision=revision, expires_at=body["expires_at"] + 1)))
        with pytest.raises(ValueError, match="ревизия"):
            publish_catalog(source, key_file, directory, "api", public)
        assert target.read_bytes() == original
    monkeypatch.setattr(time, "time", lambda: body["expires_at"] + 10)
    source.write_text(json.dumps(dict(body, revision=4, expires_at=body["expires_at"] + 60)))
    with pytest.raises(ValueError, match="ревизия"):
        publish_catalog(source, key_file, directory, "api", public)
    source.write_text(json.dumps(dict(body, revision=6, expires_at=body["expires_at"] + 60)))
    lock = directory / ".publish.lock"
    lock.mkdir()
    with pytest.raises(FileExistsError):
        publish_catalog(source, key_file, directory, "api", public)
    assert target.read_bytes() == original and lock.is_dir()
    lock.rmdir()
    publish_catalog(source, key_file, directory, "api", public)
    assert verify_catalog(target.read_bytes(), "api", public).catalog.revision == 6
