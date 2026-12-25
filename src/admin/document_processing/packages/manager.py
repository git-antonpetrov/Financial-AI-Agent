"""Устанавливает закреплённые веса или подписанные пакеты для рабочей станции."""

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

from . import hub_download, runtime
from ..correction.models import DEEPSEEK, QWEN_MODELS, model_spec
from ..ocr.models import catalog_size as paddle_catalog_size

_MAX_MANIFEST = 16 << 20
_CHUNK = 1 << 20
_COMMON_WEIGHTS_SIZE = DEEPSEEK.package_size + paddle_catalog_size()


def _cascade_weights_size(model: str) -> int:
    """Возвращает сумму выбранного Qwen с проектором, DeepSeek-OCR-2 и каталога PaddleOCR."""
    return QWEN_MODELS[model].package_size + _COMMON_WEIGHTS_SIZE


class TransferCancelledError(Exception):
    """Сообщает об отмене установки или загрузки пакета модели до активации."""


def target() -> str:
    """Возвращает идентификатор платформы пакета."""
    return runtime.target(platform.system(), platform.machine())


def _direct() -> bool:
    """При любой настройке подписанного каталога исключает прямую загрузку."""
    return "FAA_MODELS_SOURCE" not in os.environ and "FAA_MODELS_PUBLIC_KEY" not in os.environ


def _processor() -> tuple[Path, Path]:
    """Находит установленный обработчик и встроенный в sidecar индекс SHA-256."""
    return runtime.bundled(target())


def processor_command(directory: Path) -> list[str]:
    """Запускает изолированный интерпретатор пакета без пользовательских библиотек."""
    processor = _processor()[0] if _direct() else directory
    interpreter = processor / runtime.interpreter(target())
    command = [str(interpreter.resolve()), "-I", "-B", str((processor / "processor.py").resolve())]
    if _direct():
        command.extend(["--weights", str(directory.resolve())])
    return command


def _plain(path: Path) -> None:
    """Отклоняет символические ссылки и точки повторной обработки."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("Ссылки в пакете запрещены")


def _verify_tree(directory: Path, hashes: dict[str, str]) -> None:
    """Проверяет точный состав и SHA-256 по доверенному индексу, включая исполняемую среду."""
    _plain(directory)
    remaining = dict(hashes)
    for root, dirs, files in os.walk(directory, onerror=_raise_io):
        for name in dirs:
            _plain(Path(root) / name)
        for name in files:
            path = Path(root) / name
            _plain(path)
            digest = remaining.pop(path.relative_to(directory).as_posix(), None)
            if not digest or not path.is_file():
                raise ValueError("Посторонний файл в пакете")
            with path.open("rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise ValueError("Ссылки в пакете запрещены")
                if file_digest(stream, "sha256").hexdigest() != digest:
                    raise ValueError("Нарушена целостность пакета")
    if remaining:
        raise ValueError("Пакет требует восстановления")


def _raise_io(error: OSError) -> None:
    """Пробрасывает ошибку обхода каталога при проверке дерева файлов."""
    raise error


def _clean_staging(staging: Path, files: dict[str, tuple[str, str]]) -> int:
    """Удаляет посторонние файлы и пустые подкаталоги в staging и возвращает размер сохранённых."""
    allowed = set(files) | {f"{name}.part" for name in files}
    dirs_to_check: list[Path] = []
    existing = 0
    for root, dirs, names in os.walk(staging, topdown=True, onerror=_raise_io):
        root_path = Path(root)
        for name in dirs:
            child = root_path / name
            _plain(child)
            dirs_to_check.append(child)
        for name in names:
            path = root_path / name
            _plain(path)
            rel = path.relative_to(staging).as_posix()
            if rel not in allowed:
                path.unlink()
            elif path.is_file():
                existing += path.stat().st_size
    for directory in reversed(dirs_to_check):
        try:
            directory.rmdir()
        except OSError:
            pass
    return existing


def _verify_processor() -> None:
    """Проверяет установленную среду до запуска контрольного скана или обработки."""
    directory, index = _processor()
    hashes = json.loads(index.read_bytes())
    if not {runtime.interpreter(target()), "processor.py", "sample.png"} <= hashes.keys():
        raise ValueError("Неполный индекс обработчика")
    _verify_tree(directory, hashes)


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
        interpreter = runtime.interpreter(target())
        required = {interpreter, "processor.py", "correction/qwen.gguf", "correction/deepseek.gguf"}
        if not required <= seen or not 0 < total <= 24 << 30:
            raise ValueError("Неполный пакет")
        return dict(manifest, size=total)
    except (InvalidSignature, KeyError, TypeError, AttributeError, ValueError) as error:
        raise ValueError("Подпись или структура пакета не подтверждена") from error


def _publish(path: Path, content: bytes) -> None:
    """Атомарно записывает содержимое файла и удаляет временный файл при ошибке."""
    tmp_path: Path | None = None
    try:
        with NamedTemporaryFile(dir=path.parent, delete=False) as f:
            tmp_path = Path(f.name)
            f.write(content)
        tmp_path.replace(path)
    except BaseException:
        if tmp_path is not None:
            tmp_path.unlink(missing_ok=True)
        raise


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
        runtime.lock(lock)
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
        self.direct = _direct()
        self.progress: Callable[[str, int, int], None] | None = None
        self.cancel_check: Callable[[], bool] | None = None

    def _check_cancelled(self) -> None:
        """Прерывает загрузку или распаковку при запрошенной отмене."""
        if self.cancel_check is not None and self.cancel_check():
            raise TransferCancelledError("Установка модели отменена.")

    def _folder(self, model: str) -> Path:
        if model not in QWEN_MODELS:
            raise ValueError("Неизвестная модель")
        _plain(self.root)
        parent = self.root / "huggingface" if self.direct else self.root
        _plain(parent)
        folder = parent / model
        _plain(folder)
        return folder

    def catalog(self) -> list[dict]:
        """Не подключается к источнику до явного запроса установки."""
        result = []
        for model, spec in QWEN_MODELS.items():
            size = _cascade_weights_size(model)
            available = bool(self.key and "unknown" not in target())
            if self.direct:
                try:
                    processor, index = _processor()
                    available = index.is_file() and (processor / runtime.interpreter(target())).is_file()
                except ValueError:
                    available = False
            elif Path(self.source).is_absolute():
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
                    name=spec.title,
                    size=size,
                    installed=(self._folder(model) / "active").is_file(),
                    available=available,
                    provider="huggingface" if self.direct else "signed",
                )
            )
        return result

    def _download(self, name: str, path: Path, limit: int, offset: int = 0) -> None:
        _plain(path)

        def copy(stream, start):
            with path.open("ab" if start else "wb") as out:
                for chunk in stream:
                    self._check_cancelled()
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
        if self.direct:
            _verify_processor()
            expected = {name: digest for name, (_, digest) in hub_download.files(folder.name).items()}
            expected["correction/qwen.id"] = sha256(hub_download.identity_bytes(folder.name)).hexdigest()
            _verify_tree(directory, expected)
            return directory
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
        """Сверяет каждый установленный файл с закреплёнными суммами или подписанным каталогом."""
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
            if self.direct:
                return self._install_weights(folder, versions, check)
            if not self.source or not self.key:
                raise ValueError("Не заданы источник или открытый ключ пакетов")
            header = folder / "incoming"
            part: Path | None = None
            try:
                self._check_cancelled()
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
            except TransferCancelledError:
                header.unlink(missing_ok=True)
                if part is not None:
                    part.unlink(missing_ok=True)
                raise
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
                                self._check_cancelled()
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
                    self._check_cancelled()
                    self._check(folder, version)
                self._check_cancelled()
                _publish(folder / "active", "\n".join([version, *versions[:1]]).encode())
            except TransferCancelledError:
                shutil.rmtree(base, ignore_errors=True)
                header.unlink(missing_ok=True)
                part.unlink(missing_ok=True)
                raise
            except BaseException:
                shutil.rmtree(base, ignore_errors=True)
                raise
            header.unlink(missing_ok=True)
            part.unlink(missing_ok=True)
            for old in versions[1:]:
                shutil.rmtree(folder / old, ignore_errors=True)
            return directory

    def _install_weights(
        self, folder: Path, versions: list[str], check: Callable[[Path], None] | None,
    ) -> Path:
        """Сохраняет докачку отдельно от активного поколения и проверяет веса перед первым запуском."""
        _verify_processor()
        model = folder.name
        files = hub_download.files(model)
        staging = folder / "weights"
        _plain(staging)
        self._recover_weights(folder, versions, staging)
        staging.mkdir(mode=0o700, exist_ok=True)
        marker = {"correction/qwen.id": ("", sha256(hub_download.identity_bytes(model)).hexdigest())}
        existing = _clean_staging(staging, {**files, **marker})
        required = _cascade_weights_size(model)
        if shutil.disk_usage(staging).free + existing < required:
            raise ValueError("Недостаточно места для установки модели")
        try:
            for name, (url, digest) in files.items():
                self._check_cancelled()
                path = staging / name
                for parent in path.relative_to(staging).parents:
                    _plain(staging / parent)
                _plain(path)
                part = path.with_name(path.name + ".part")
                _plain(part)
                if not path.exists():
                    self._reuse(name, digest, path)

                def notify(done: int, total: int, label: str = name) -> None:
                    """Передаёт прогресс загрузки файла и проверяет запрос отмены."""
                    self._check_cancelled()
                    if self.progress:
                        self.progress(label, done, total)

                existing_part_size = part.stat().st_size if part.is_file() else 0
                notify(existing_part_size, 0)
                hub_download.download(url, digest, path, notify)
            self._check_cancelled()
            identity = staging / "correction" / "qwen.id"
            identity.parent.mkdir(parents=True, exist_ok=True)
            identity.write_bytes(hub_download.identity_bytes(model))
            expected = {name: digest for name, (_, digest) in files.items()}
            expected["correction/qwen.id"] = sha256(hub_download.identity_bytes(model)).hexdigest()
            _verify_tree(staging, expected)
            if check:
                check(staging)
                self._check_cancelled()
                _verify_processor()
                _verify_tree(staging, expected)
        except TransferCancelledError:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        version = uuid4().hex
        base = folder / version
        pending = folder / "pending"
        _publish(pending, "\n".join([version, *versions[1:]]).encode("ascii"))
        base.mkdir(mode=0o700)
        directory = base / "files"
        staging.rename(directory)
        active = [version, *versions[:1]]
        _publish(folder / "active", "\n".join(active).encode("ascii"))
        self._recover_weights(folder, active, staging)
        return directory

    @staticmethod
    def _recover_weights(folder: Path, versions: list[str], staging: Path) -> None:
        """Под блокировкой завершает уборку после публикации или возвращает веса для проверки."""
        pending = folder / "pending"
        _plain(pending)
        if not pending.exists():
            return
        entries = pending.read_text(encoding="ascii").splitlines()
        if not 1 <= len(entries) <= 2 or not all(re.fullmatch("[0-9a-f]{32}", item) for item in entries):
            raise ValueError("Неверное поколение незавершённой установки")
        version = entries[0]
        base = folder / version
        _plain(base)
        if version in versions and len(entries) == 2 and entries[1] not in versions:
            retired = folder / entries[1]
            _plain(retired)
            if retired.exists():
                files = retired / "files"
                _plain(files)
                if files.exists():
                    shutil.rmtree(files)
                retired.rmdir()
        elif version not in versions and base.exists():
            directory = base / "files"
            _plain(directory)
            if directory.exists():
                if staging.exists():
                    raise ValueError("Конфликт незавершённых установок")
                directory.rename(staging)
            base.rmdir()
        pending.unlink()

    def _reuse(self, name: str, digest: str, path: Path) -> None:
        """Повторно использует уже проверенные файлы при смене модели или восстановлении."""
        for model in QWEN_MODELS:
            spec = model_spec(model)
            if name == "correction/qwen.gguf" and spec.sha256 != digest:
                continue
            if name == "correction/qwen.mmproj.gguf" and (not spec.vision or spec.mmproj_sha256 != digest):
                continue
            if name == "correction/qwen.id":
                continue
            try:
                folder = self._folder(model)
                for version in self._versions(folder):
                    source = folder / version / "files" / name
                    for parent in source.relative_to(folder).parents:
                        _plain(folder / parent)
                    _plain(source)
                    with source.open("rb") as stream:
                        if file_digest(stream, "sha256").hexdigest() != digest:
                            continue
                        path.parent.mkdir(parents=True, exist_ok=True)
                        stream.seek(0)
                        with path.open("xb") as target_file:
                            shutil.copyfileobj(stream, target_file, _CHUNK)
                    return
            except (OSError, ValueError):
                continue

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
                if path.name == "weights" or re.fullmatch("[a-f0-9]{32}", path.name):
                    shutil.rmtree(path)
                elif path.name in {"active", "incoming", "pending"} or re.fullmatch(r"[a-f0-9]{64}\.part", path.name):
                    path.unlink()
