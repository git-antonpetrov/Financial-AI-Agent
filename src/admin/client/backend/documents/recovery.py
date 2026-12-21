"""Сопоставляет незавершённые загрузки без хранения имени файла и содержимого."""

import base64
import hashlib
import json
import os
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile

from src.admin.document_processing.contracts.upload import Manifest

from ..workstation.settings import _lock
from .provenance import origin_digest


@dataclass(frozen=True)
class _Pending:
    """Хранит только идентификаторы и данные для проверки квитанции после сбоя."""

    upload_id: str
    document_id: str | None
    original_size: int
    artifact_size: int | None
    checksum: str
    origin_checksum: str = ""

    def digest(self) -> str:
        """Возвращает контрольную сумму исходного манифеста."""
        return self.checksum

    def save(self, path: Path) -> None:
        """Атомарно создаёт запись, исключая перезапись параллельной передачи."""
        payload = asdict(self)
        if not self.origin_checksum:
            payload.pop("origin_checksum", None)
        file = NamedTemporaryFile(dir=path.parent, delete=False)
        try:
            with file:
                file.write(json.dumps(payload).encode())
                file.flush()
                os.fsync(file.fileno())
            os.link(file.name, path)
        finally:
            Path(file.name).unlink(missing_ok=True)


@contextmanager
def reserve_marker(
    directory: Path | None, origin: str, certificate: str, manifest: Manifest, retry_id: str | None, new_upload: bool
) -> Iterator[tuple[Path | None, _Pending | None]]:
    """Сохраняет совместимость с исходным маркером и разделяет намеренные повторы."""
    if retry_id is not None and (new_upload or directory is None):
        raise ValueError("Для повтора нужна запись незавершённой загрузки.")
    if directory is None:
        yield None, None
        return
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    leaf = certificate.split("-----BEGIN CERTIFICATE-----", 1)[1].split("-----END CERTIFICATE-----", 1)[0]
    fingerprint = hashlib.sha256(base64.b64decode("".join(leaf.split()), validate=True)).hexdigest()
    identity = [origin, fingerprint, manifest.filename, manifest.original_sha256]
    origin_hash = origin_digest(manifest.origin)
    if origin_hash:
        identity.append(origin_hash)
    key = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
    # Короткая общая блокировка исключает открытие файла между закрытием и удалением.
    guard = f".{directory.name}.lock"
    lock_name = f".{key}.lock"
    with ExitStack() as reservation:
        with _lock(directory.parent, guard, wait=True):
            reservation.enter_context(_lock(directory, lock_name))
        try:
            yield _resolve(directory, key, manifest, retry_id, new_upload)
        finally:
            with _lock(directory.parent, guard, wait=True):
                reservation.close()
                (directory / lock_name).unlink(missing_ok=True)


def _resolve(
    directory: Path, key: str, manifest: Manifest, retry_id: str | None, new_upload: bool
) -> tuple[Path, _Pending | None]:
    marker = directory / key
    if new_upload:
        return directory / f"{key}.{manifest.upload_id}", None
    matches = []
    for path in (marker, *directory.glob(f"{key}.*")):
        try:
            pending = _Pending(**json.loads(path.read_bytes()))
        except FileNotFoundError:
            continue
        if retry_id is None or pending.upload_id == retry_id:
            matches.append((path, pending))
    if len(matches) > 1:
        raise ValueError("Укажи идентификатор незавершённой загрузки.")
    if matches:
        return matches[0]
    if retry_id is not None:
        raise ValueError("Выбери исходный файл незавершённой загрузки.")
    return marker, None
