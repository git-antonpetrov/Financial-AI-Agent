"""Подписывает утверждённый каталог вне процессов рантайма и коннектора."""

import argparse
import base64
from getpass import getpass
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

from src.common.connector_wire import (
    KINDS, MAX_WIRE_BYTES, canonical_json, decode_json, published_revision, verify_catalog,
)


def publish_catalog(source: Path, key_file: Path, directory: Path, kind: str, public_key: str) -> str:
    """Проверяет подписанный конверт и заменяет catalog.json в каталоге конкретного канала.

    Возвращает SHA-256 подписанных данных. При ошибке до замены сохраняет прежний файл.
    """
    target = directory / "catalog.json"
    if directory.resolve() in key_file.resolve().parents or source.resolve() == target.resolve():
        raise ValueError("Исходник и ключ должны храниться отдельно от опубликованного файла.")
    with source.open("rb") as stream:
        body = decode_json(stream.read(MAX_WIRE_BYTES + 1))
    pem = key_file.read_bytes()
    password = getpass("Пароль ключа подписи: ").encode() if b"BEGIN ENCRYPTED PRIVATE KEY" in pem else None
    signer = load_pem_private_key(pem, password)
    if not isinstance(signer, Ed25519PrivateKey):
        raise ValueError("Требуется отдельный ключ Ed25519.")
    signature = base64.b64encode(signer.sign(canonical_json(body))).decode("ascii")
    raw = canonical_json({"catalog": body, "signature": signature})
    lock = directory / ".publish.lock"
    lock.mkdir(mode=0o700)
    try:
        checked = verify_catalog(raw, kind, public_key)
        if target.exists():
            with target.open("rb") as stream:
                revision = published_revision(stream.read(MAX_WIRE_BYTES + 1), kind, public_key)
            if checked.catalog.revision <= revision:
                raise ValueError("Требуется новая ревизия каталога.")
        _replace(target, raw)
        return checked.digest
    finally:
        lock.rmdir()


def _replace(target: Path, raw: bytes) -> None:
    """Заменяет снимок одним переименованием в пределах файловой системы."""
    temporary = None
    try:
        with NamedTemporaryFile(dir=target.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main() -> None:
    """Принимает только пути и открытые параметры. Содержимое файлов в диагностику не попадает."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=KINDS)
    parser.add_argument("source", type=Path)
    parser.add_argument("--key-file", type=Path, required=True)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--public-key", default=os.environ.get("AGENT_RUNTIME_CONNECTOR_KEY"))
    args = parser.parse_args()
    if not args.public_key:
        parser.error("Задай открытый ключ через --public-key или AGENT_RUNTIME_CONNECTOR_KEY.")
    try:
        digest = publish_catalog(args.source, args.key_file, args.directory, args.kind, args.public_key)
    except (OSError, ValueError, TypeError, UnsupportedAlgorithm, EOFError):
        parser.error("Проверь схему, ревизию, срок, канал, ключи, доступ и блокировку публикации.")
    print(f"Опубликован каталог {args.kind}, SHA-256 {digest}")


if __name__ == "__main__":
    main()
