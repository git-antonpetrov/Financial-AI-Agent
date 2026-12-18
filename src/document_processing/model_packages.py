"""Устанавливает подписанные автономные пакеты конкретной ОС и архитектуры."""

from base64 import b64decode
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path, PureWindowsPath
import platform
import re
import shutil
import stat
from tempfile import NamedTemporaryFile
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import psutil
import requests

from .correction_models import QWEN_MODELS

_MAX_MANIFEST = 16 << 20
_CHUNK = 1 << 20


def target() -> str:
    """Возвращает идентификатор платформы пакета."""
    system = {"Windows": "windows", "Linux": "linux", "Darwin": "macos"}.get(platform.system(), "unknown")
    arch = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(
        platform.machine().lower(), "unknown"
    )
    return f"{system}-{arch}"


def processor_command(directory: Path) -> list[str]:
    """Запускает изолированный интерпретатор пакета без пользовательских библиотек."""
    runtime = directory / ("runtime/python.exe" if os.name == "nt" else "runtime/bin/python3")
    return [str(runtime.resolve()), "-I", "-B", str((directory / "processor.py").resolve())]


def _plain(path: Path) -> None:
    if path.is_symlink() or (
        path.exists() and getattr(path.lstat(), "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError("Ссылки в пакете запрещены")


def _validate(data: bytes, key: str, model: str) -> dict:
    if len(data) > _MAX_MANIFEST:
        raise ValueError("Манифест слишком велик")
    try:
        envelope = json.loads(data)
        manifest = envelope["manifest"]
        raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
        Ed25519PublicKey.from_public_bytes(b64decode(key, validate=True)).verify(
            b64decode(envelope["signature"], validate=True), raw
        )
        if (
            manifest["schema"] != 1
            or manifest["target"] != target()
            or "unknown" in target()
            or manifest["model"] != model
            or not re.fullmatch("[a-f0-9]{64}", manifest["sha256"])
        ):
            raise ValueError("Несовместимая платформа или модель")
        seen = set()
        total = 0
        for name, size, digest, executable in manifest["files"]:
            if (
                not name
                or name.casefold() in seen
                or "\\" in name
                or ":" in name
                or any(
                    p in {"", ".", ".."} or p.endswith((".", " ")) or PureWindowsPath(p).is_reserved()
                    for p in name.split("/")
                )
                or type(size) is not int
                or size < 0
                or not re.fullmatch("[a-f0-9]{64}", digest)
                or type(executable) is not bool
            ):
                raise ValueError("Некорректная запись пакета")
            seen.add(name.casefold())
            total += size
        interpreter = "runtime/python.exe" if os.name == "nt" else "runtime/bin/python3"
        if not {interpreter, "processor.py", "correction/qwen.gguf"} <= seen or not 0 < total <= 24 << 30:
            raise ValueError("Неполный пакет")
        return dict(manifest, size=total)
    except (InvalidSignature, KeyError, TypeError, AttributeError, ValueError) as error:
        raise ValueError("Подпись или структура пакета не подтверждена") from error


def _publish(path: Path, content: bytes) -> None:
    with NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(content)
    Path(f.name).replace(path)


@contextmanager
def _lock(folder: Path) -> Iterator[None]:
    folder.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    _plain(folder.parent)
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    _plain(folder)
    if os.name == "posix" and any(p.stat().st_mode & 0o022 for p in (folder.parent, folder)):
        raise ValueError("Каталог пакетов доступен для посторонней записи")
    _plain(folder / "lock")
    with (folder / "lock").open("a+b") as lock:
        lock.seek(0)
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def _idle(folder: Path) -> None:
    for lease in folder.glob("use-*"):
        pid, created = json.loads(lease.read_bytes())
        try:
            if psutil.Process(pid).create_time() == created:
                raise ValueError("Пакет используется")
        except psutil.NoSuchProcess:
            pass
        lease.unlink()


class PackageManager:
    """Управляет проверенными поколениями, сохраняя предыдущее до успешной замены."""

    def __init__(self, root: Path):
        self.root = root.absolute()
        self.source = os.environ.get("FAA_MODELS_SOURCE", "")
        self.key = os.environ.get("FAA_MODELS_PUBLIC_KEY", "")

    def _folder(self, model: str) -> Path:
        if model not in QWEN_MODELS:
            raise ValueError("Неизвестная модель")
        _plain(self.root)
        folder = self.root / model
        _plain(folder)
        return folder

    def catalog(self) -> list[dict]:
        """Не подключается к источнику до явного запроса установки."""
        result = []
        for model, info in QWEN_MODELS.items():
            size = info[1] + (2650 << 20)
            available = bool(self.key and "unknown" not in target())
            if Path(self.source).is_absolute():
                try:
                    folder = Path(self.source)
                    with (folder / f"{target()}-{model}.json").open("rb") as stream:
                        manifest = _validate(stream.read(_MAX_MANIFEST + 1), self.key, model)
                    size = manifest["size"]
                    available = (folder / (manifest["sha256"] + ".bin")).stat().st_size == size
                except (OSError, ValueError):
                    available = False
            else:
                available = available and self.source.startswith("https://")
            result.append(
                dict(
                    id=model,
                    name=info[0],
                    size=size,
                    installed=(self._folder(model) / "active").is_file(),
                    available=available,
                )
            )
        return result

    def _download(self, name: str, path: Path, limit: int, offset: int = 0) -> None:
        _plain(path)

        def copy(stream, start):
            with path.open("ab" if start else "wb") as out:
                for chunk in stream:
                    if out.tell() + len(chunk) > limit:
                        raise ValueError("Превышен размер пакета")
                    out.write(chunk)

        if self.source.startswith("https://"):
            with requests.get(
                self.source.rstrip("/") + "/" + name,
                stream=True,
                timeout=(10, 90),
                headers={"Range": f"bytes={offset}-", "Accept-Encoding": "identity"},
                allow_redirects=False,
            ) as response:
                if response.status_code == 206 and response.headers.get("Content-Range", "").startswith(
                    f"bytes {offset}-"
                ):
                    copy(response.iter_content(_CHUNK), offset)
                elif response.status_code == 200:
                    copy(response.iter_content(_CHUNK), 0)
                else:
                    raise ValueError("Не удалось загрузить пакет")
        elif Path(self.source).is_absolute():
            with (Path(self.source) / name).open("rb") as stream:
                stream.seek(offset)
                copy(iter(lambda: stream.read(_CHUNK), b""), offset)
        else:
            raise ValueError("Не настроен источник пакетов")

    def _versions(self, folder: Path) -> list[str]:
        path = folder / "active"
        if not path.exists():
            return []
        versions = path.read_text(encoding="ascii").splitlines()
        if not 1 <= len(versions) <= 2 or not all(re.fullmatch("[0-9a-f]{32}", v) for v in versions):
            raise ValueError("Неверное поколение пакета")
        return versions

    def _check(self, folder: Path, version: str) -> Path:
        base = folder / version
        _plain(base)
        directory = base / "files"
        _plain(directory)
        manifest = _validate((base / "manifest").read_bytes(), self.key, folder.name)
        wanted = {f[0] for f in manifest["files"]}
        for path in directory.rglob("*"):
            _plain(path)
            if not path.is_dir() and path.relative_to(directory).as_posix() not in wanted:
                raise ValueError("Посторонний файл в пакете")
        for name, size, digest, _ in manifest["files"]:
            path = directory / name
            if not path.is_file() or path.stat().st_size != size:
                raise ValueError("Пакет требует восстановления")
            with path.open("rb") as f:
                if file_digest(f, "sha256").hexdigest() != digest:
                    raise ValueError("Нарушена целостность пакета")
        return directory

    def verify(self, model: str) -> Path:
        """Проверяет подпись и каждый установленный файл."""
        folder = self._folder(model)
        versions = self._versions(folder)
        if not versions:
            raise ValueError("Пакет не установлен")
        return self._check(folder, versions[0])

    @contextmanager
    def lease(self, model: str) -> Iterator[Path]:
        """Исключает удаление активного поколения до окончания работы."""
        folder = self._folder(model)
        marker = folder / f"use-{uuid4().hex}"
        with _lock(folder):
            _publish(marker, json.dumps([os.getpid(), psutil.Process().create_time()]).encode())
        try:
            yield self.verify(model)
        finally:
            marker.unlink(missing_ok=True)

    def install(self, model: str, check: Callable[[Path], None] | None = None) -> Path:
        """Возобновляет загрузку, проверяет и атомарно активирует протестированное поколение."""
        folder = self._folder(model)
        with _lock(folder):
            _idle(folder)
            versions = self._versions(folder)
            header = folder / "incoming"
            self._download(f"{target()}-{model}.json", header, _MAX_MANIFEST)
            raw = header.read_bytes()
            manifest = _validate(raw, self.key, model)
            digest = manifest["sha256"]
            part = folder / f"{digest}.part"
            size = manifest["size"]
            _plain(part)
            offset = part.stat().st_size if part.exists() else 0
            if shutil.disk_usage(folder).free < size * 2 - offset:
                raise ValueError("Недостаточно места для установки модели")
            if offset < size:
                self._download(digest + ".bin", part, size, offset)
            if part.stat().st_size < size:
                raise ValueError("Загрузка прервана, повтори установку")
            with part.open("rb") as data:
                valid = file_digest(data, "sha256").hexdigest() == digest
            if not valid:
                part.unlink()
                raise ValueError("Не совпадает контрольная сумма пакета")
            version = uuid4().hex
            base = folder / version
            directory = base / "files"
            base.mkdir(mode=0o700)
            directory.mkdir(mode=0o700)
            try:
                (base / "manifest").write_bytes(raw)
                with part.open("rb") as data:
                    for name, length, expected, execute in manifest["files"]:
                        dest = directory / name
                        dest.parent.mkdir(parents=True, exist_ok=True)
                        h = sha256()
                        with dest.open("xb") as out:
                            while length:
                                chunk = data.read(min(length, _CHUNK))
                                if not chunk:
                                    raise ValueError("Неполный файл")
                                h.update(chunk)
                                out.write(chunk)
                                length -= len(chunk)
                        if h.hexdigest() != expected:
                            raise ValueError("Нарушена целостность файла")
                        if execute:
                            dest.chmod(0o755)
                self._check(folder, version)
                if check:
                    check(directory)
                    self._check(folder, version)
                _publish(folder / "active", "\n".join([version, *versions[:1]]).encode())
            except BaseException:
                shutil.rmtree(base, ignore_errors=True)
                raise
            part.unlink(missing_ok=True)
            for old in versions[1:]:
                shutil.rmtree(folder / old, ignore_errors=True)
            return directory

    def rollback(self, model: str, check: Callable[[Path], None] | None = None) -> Path:
        """Активирует ранее проверенный пакет после повторной проверки."""
        folder = self._folder(model)
        with _lock(folder):
            _idle(folder)
            versions = self._versions(folder)
            if len(versions) != 2:
                raise ValueError("Нет предыдущей версии")
            directory = self._check(folder, versions[1])
            if check:
                check(directory)
                self._check(folder, versions[1])
            _publish(folder / "active", "\n".join(reversed(versions)).encode())
            return directory

    def remove(self, model: str) -> None:
        """Удаляет локальные поколения и остатки загрузок указанной модели."""
        folder = self._folder(model)
        with _lock(folder):
            _idle(folder)
            for path in folder.iterdir():
                _plain(path)
                if re.fullmatch("[a-f0-9]{32}", path.name):
                    shutil.rmtree(path)
                elif path.name in {"active", "incoming"} or re.fullmatch(r"[a-f0-9]{64}\.part", path.name):
                    path.unlink()
