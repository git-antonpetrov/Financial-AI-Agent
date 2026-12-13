"""Реализует инициализацию ключа ПДн, шифрование состояния и SQLite-хранилище соответствий."""

from __future__ import annotations

import base64
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from errno import EACCES, EAGAIN, EDEADLK
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import threading
import time
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from ..shared import sqlite_utils
from .errors import PrivacyBindingError, PrivacyKeyError, PrivacyStorageError
from .models import (
    TOKEN_REGEX,
    EntityCategory,
    PrivacyDraftBinding,
    PrivacyPrincipal,
    PrivacyScope,
    TokenRecord,
)
from .policies import CATEGORY_TO_TAG, TAG_TO_CATEGORY

if os.name == "nt":
    import msvcrt
else:
    import fcntl

_ENV_PRIVACY_KEY_FILE = "AGENT_RUNTIME_PRIVACY_KEY_FILE"
_MASTER_KEY_SIZE = 32
_NONCE_SIZE = 12
_GCM_TAG_SIZE = 16
_LOCK_TIMEOUT_SECONDS = 30.0
_PRIMARY_KEY_ID = "primary"
_KDF_VERSION = 1
_MAPPING_LIFETIME = timedelta(days=1)

_TEXT_CIPHER_PREFIX = "PENC1:"
_BYTES_CIPHER_PREFIX = b"PENC1\x00"

_LABEL_ENC = b"agent-runtime-privacy-enc-v1"
_LABEL_MAC = b"agent-runtime-privacy-mac-v1"
_LABEL_TOKEN = b"agent-runtime-privacy-token-v1"
_LABEL_DRAFT_BIND = b"agent-runtime-privacy-draft-bind-v1"
_LABEL_STATE_ENC = b"agent-runtime-privacy-state-enc-v1"
_LABEL_VERIFY = b"agent-runtime-privacy-verify-v1"

_KEY_LOCKS_GUARD = threading.Lock()
_KEY_LOCKS: dict[str, threading.RLock] = {}
_KEY_LOCK_DEPTH: dict[str, int] = {}
_KEY_LOCK_FDS: dict[str, int] = {}


def _is_memory_db_spec(db_path: str | Path) -> bool:
    """Определяет, задаёт ли путь или URI SQLite базу данных исключительно в оперативной памяти."""
    raw = str(db_path).strip()
    lower = raw.lower()
    if raw == ":memory:":
        return True
    if lower.startswith("file:"):
        body = lower[5:]
        path_part, _, query_part = body.partition("?")
        if path_part == ":memory:":
            return True
        query_params = [param.strip() for param in query_part.split("&") if param.strip()]
        if "mode=memory" in query_params:
            return True
    return False


def _canonical_json_value(value: Any) -> Any:
    """Рекурсивно преобразует значение к детерминированному JSON-совместимому виду."""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise PrivacyBindingError("Подтверждаемые параметры содержат недопустимое число с плавающей точкой.")
        return value
    if isinstance(value, Decimal):
        if not value.is_finite():
            raise PrivacyBindingError("Подтверждаемые параметры содержат некорректное значение Decimal.")
        return str(value)
    if isinstance(value, dict):
        items = sorted(value.items(), key=lambda item: str(item[0]))
        return {str(key): _canonical_json_value(val) for key, val in items}
    if isinstance(value, (list, tuple)):
        return [_canonical_json_value(item) for item in value]
    raise PrivacyBindingError(f"Неподдерживаемый тип параметра подтверждения: {type(value).__name__}.")


def _canonical_json_bytes(value: Any) -> bytes:
    """Сериализует структуру данных в каноническую последовательность UTF-8 байтов."""
    normalized = _canonical_json_value(value)
    return json.dumps(normalized, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False).encode(
        "utf-8"
    )


def _derive_subkey(master_key: bytes, label: bytes) -> bytes:
    """Вычисляет 32-байтный доменно-разделённый подключ через HMAC-SHA256."""
    return hmac.digest(master_key, label, "sha256")


def _validate_directory_security(directory: Path, *, create_missing: bool) -> None:
    """Проверяет отсутствие символических ссылок и владельца каталога ключа."""
    if directory.is_symlink():
        raise PrivacyKeyError("Каталог файла ключа ПДн не должен быть символической ссылкой.")

    if not directory.exists():
        if not create_missing:
            raise PrivacyKeyError("Каталог файла ключа ПДн не существует.")
        cursor = directory
        missing_dirs: list[Path] = []
        while not cursor.exists():
            if cursor.is_symlink():
                raise PrivacyKeyError("Путь к каталогу ключа ПДн содержит символическую ссылку.")
            missing_dirs.append(cursor)
            if cursor.parent == cursor:
                break
            cursor = cursor.parent
        if cursor.is_symlink():
            raise PrivacyKeyError("Родительский каталог ключа ПДн не должен быть символической ссылкой.")
        for item in reversed(missing_dirs):
            try:
                item.mkdir(mode=0o700, exist_ok=True)
                if sqlite_utils._should_restrict_directory(item, existed_before=False):
                    os.chmod(item, 0o700)
            except OSError as exc:
                raise PrivacyKeyError("Не удалось создать защищённый каталог ключа ПДн.") from exc

    try:
        dir_lstat = directory.lstat()
    except OSError as exc:
        raise PrivacyKeyError("Не удалось проверить метаданные каталога ключа ПДн.") from exc

    if stat.S_ISLNK(dir_lstat.st_mode) or not stat.S_ISDIR(dir_lstat.st_mode):
        raise PrivacyKeyError("Каталог файла ключа ПДн должен быть обычным каталогом.")

    if os.name == "posix" and hasattr(os, "geteuid") and dir_lstat.st_uid != os.geteuid():
        raise PrivacyKeyError("Каталог файла ключа ПДн принадлежит другому пользователю.")


def _acquire_os_lock(fd: int) -> None:
    """Устанавливает эксклюзивную блокировку на открытый дескриптор файла через ``lockf`` или ``msvcrt``."""
    if os.name == "nt":
        deadline = time.monotonic() + _LOCK_TIMEOUT_SECONDS
        while True:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                return
            except OSError as exc:
                if exc.errno not in (EACCES, EAGAIN, EDEADLK):
                    raise PrivacyKeyError("Не удалось получить блокировку файла ключа ПДн.") from exc
                if time.monotonic() >= deadline:
                    raise PrivacyKeyError("Истекло время ожидания блокировки файла ключа ПДн.") from None
                time.sleep(0.05)
    else:
        try:
            fcntl.lockf(fd, fcntl.LOCK_EX)
        except OSError as exc:
            raise PrivacyKeyError("Не удалось получить межпроцессную блокировку файла ключа ПДн.") from exc


def _release_os_lock(fd: int) -> None:
    """Снимает эксклюзивную блокировку дескриптора файла на Windows и POSIX."""
    if os.name == "nt":
        os.lseek(fd, 0, os.SEEK_SET)
        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    else:
        fcntl.lockf(fd, fcntl.LOCK_UN)


def _best_effort_fsync_dir(directory: Path) -> None:
    """Выполняет синхронизацию каталога на диск без сбоя на платформах без поддержки ``fsync`` каталога."""
    try:
        dir_fd = os.open(directory, os.O_RDONLY)
    except (OSError, ValueError):
        return
    try:
        os.fsync(dir_fd)
    except (OSError, ValueError):
        return
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


def _read_exact_fd(fd: int, expected_size: int) -> bytes:
    """Читает до ``expected_size + 1`` байтов из дескриптора и проверяет точный размер."""
    chunks: list[bytes] = []
    total = 0
    while total <= expected_size:
        chunk = os.read(fd, expected_size + 1 - total)
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    data = b"".join(chunks)
    if len(data) != expected_size:
        raise PrivacyKeyError("Файл ключа ПДн повреждён или имеет неверный размер.")
    return data


def _write_all_fd(fd: int, data: bytes) -> None:
    """Гарантирует полную запись всех байтов в файловый дескриптор."""
    view = memoryview(data)
    written = 0
    while written < len(data):
        step = os.write(fd, view[written:])
        if step <= 0:
            raise PrivacyKeyError("Не удалось полностью записать файл ключа ПДн.")
        written += step


@dataclass(frozen=True, slots=True)
class PrivacyKeyring:
    """Хранит 5 изолированных подключей ПДн и хэш-верификатор мастер-ключа."""

    enc_key: bytes = field(repr=False)
    mac_key: bytes = field(repr=False)
    token_key: bytes = field(repr=False)
    draft_bind_key: bytes = field(repr=False)
    state_enc_key: bytes = field(repr=False)
    verifier_hex: str
    key_file: Path | None = None
    is_ephemeral: bool = False

    @classmethod
    def from_master_key(
        cls,
        master_key: bytes,
        *,
        key_file: Path | None = None,
        is_ephemeral: bool = False,
    ) -> "PrivacyKeyring":
        """Выводит 5 изолированных 32-байтных подключей и проверочный дайджест из мастер-ключа.

        Аргументы:
            master_key: Исходный 32-байтный мастер-ключ.
            key_file: Путь к файлу ключа для файловой БД либо ``None``.
            is_ephemeral: Признак эфемерного ключа исключительно в памяти.

        Возвращает:
            Готовый экземпляр ``PrivacyKeyring``.

        Вызывает:
            PrivacyKeyError: Мастер-ключ не является 32-байтной последовательностью.
        """
        if not isinstance(master_key, bytes) or len(master_key) != _MASTER_KEY_SIZE:
            raise PrivacyKeyError("Некорректный размер мастер-ключа защиты ПДн.")
        return cls(
            enc_key=_derive_subkey(master_key, _LABEL_ENC),
            mac_key=_derive_subkey(master_key, _LABEL_MAC),
            token_key=_derive_subkey(master_key, _LABEL_TOKEN),
            draft_bind_key=_derive_subkey(master_key, _LABEL_DRAFT_BIND),
            state_enc_key=_derive_subkey(master_key, _LABEL_STATE_ENC),
            verifier_hex=_derive_subkey(master_key, _LABEL_VERIFY).hex(),
            key_file=key_file,
            is_ephemeral=is_ephemeral,
        )

    @classmethod
    def ephemeral(cls) -> "PrivacyKeyring":
        """Создаёт эфемерный набор ключей в оперативной памяти без записи на диск.

        Возвращает:
            Новый экземпляр ``PrivacyKeyring`` со случайным ключом в RAM.
        """
        return cls.from_master_key(secrets.token_bytes(_MASTER_KEY_SIZE), key_file=None, is_ephemeral=True)

    @staticmethod
    def resolve_key_path(db_path: Path | None, *, key_file: str | Path | None = None) -> Path | None:
        """Определяет путь к файлу ключа для файловой БД или возвращает ``None`` для БД в памяти.

        Аргументы:
            db_path: Канонический путь к файлу SQLite либо ``None`` для ``:memory:``.
            key_file: Явный путь к файлу ключа из параметров вызова.

        Возвращает:
            Путь ``Path`` к файлу ключа либо ``None`` для эфемерной БД в памяти.

        Вызывает:
            PrivacyKeyError: Передан пустой путь либо переменная ``AGENT_RUNTIME_PRIVACY_KEY_FILE`` пуста.
        """
        if db_path is None:
            return None
        if key_file is not None:
            if isinstance(key_file, Path) and not key_file.parts:
                raise PrivacyKeyError("Передан пустой путь к файлу ключа ПДн.")
            raw_param = str(key_file).strip()
            if not raw_param:
                raise PrivacyKeyError("Передан пустой путь к файлу ключа ПДн.")
            return Path(raw_param)
        if _ENV_PRIVACY_KEY_FILE in os.environ:
            env_val = os.environ[_ENV_PRIVACY_KEY_FILE].strip()
            if not env_val:
                raise PrivacyKeyError("Переменная окружения AGENT_RUNTIME_PRIVACY_KEY_FILE задана пустой.")
            return Path(env_val)
        return Path(f"{db_path}.privacy.key")

    @staticmethod
    @contextmanager
    def acquire_lock(key_path: Path) -> Iterator[None]:
        """Удерживает внутрипроцессную и межпроцессную блокировку файла ключа через ``lockf``/``msvcrt``.

        Аргументы:
            key_path: Путь к файлу ключа ПДн.

        Побочные эффекты:
            Создаёт lock-файл ``<key_path>.lock`` с правами ``0o600`` и удерживает блокировку.

        Вызывает:
            PrivacyKeyError: Нарушена безопасность каталога или файла блокировки либо истёк таймаут.
        """
        _validate_directory_security(key_path.parent, create_missing=True)
        lock_path = key_path.with_name(f"{key_path.name}.lock")
        canonical = str(lock_path.parent.resolve() / lock_path.name)

        with _KEY_LOCKS_GUARD:
            rlock = _KEY_LOCKS.get(canonical)
            if rlock is None:
                rlock = threading.RLock()
                _KEY_LOCKS[canonical] = rlock

        rlock.acquire()
        opened_here = False
        fd: int | None = None
        try:
            depth = _KEY_LOCK_DEPTH.get(canonical, 0)
            if depth == 0:
                if lock_path.is_symlink():
                    raise PrivacyKeyError("Файл блокировки ключа ПДн не должен быть символической ссылкой.")
                flags = os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
                try:
                    fd = os.open(lock_path, flags, 0o600)
                except OSError as exc:
                    raise PrivacyKeyError("Не удалось открыть файл блокировки ключа ПДн.") from exc
                try:
                    info = os.fstat(fd)
                    if not stat.S_ISREG(info.st_mode):
                        raise PrivacyKeyError("Файл блокировки ключа ПДн должен быть обычным файлом.")
                    if os.name == "posix":
                        if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                            raise PrivacyKeyError("Файл блокировки ключа ПДн принадлежит другому пользователю.")
                        os.fchmod(fd, 0o600)
                    _acquire_os_lock(fd)
                except BaseException:
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                    raise
                _KEY_LOCK_FDS[canonical] = fd
                opened_here = True
            _KEY_LOCK_DEPTH[canonical] = depth + 1
            yield
        finally:
            current_depth = _KEY_LOCK_DEPTH.get(canonical, 0)
            if current_depth > 1:
                _KEY_LOCK_DEPTH[canonical] = current_depth - 1
            else:
                _KEY_LOCK_DEPTH.pop(canonical, None)
                held_fd = _KEY_LOCK_FDS.pop(canonical, fd if opened_here else None)
                if held_fd is not None:
                    try:
                        _release_os_lock(held_fd)
                    except OSError:
                        pass
                    finally:
                        try:
                            os.close(held_fd)
                        except OSError:
                            pass
            rlock.release()

    @staticmethod
    def load_existing_key(key_path: Path) -> bytes:
        """Строго проверяет и читает существующий 32-байтный файл ключа ПДн.

        Аргументы:
            key_path: Путь к существующему файлу ключа.

        Возвращает:
            Прочитанный 32-байтный мастер-ключ.

        Вызывает:
            PrivacyKeyError: Файл отсутствует, является симлинком, имеет широкие права, чужого владельца
                или неверный размер.
        """
        _validate_directory_security(key_path.parent, create_missing=False)
        try:
            lstat_info = key_path.lstat()
        except FileNotFoundError as exc:
            raise PrivacyKeyError("Отсутствует файл ключа ПДн для уже инициализированной базы.") from exc
        except OSError as exc:
            raise PrivacyKeyError("Не удалось проверить файл ключа ПДн.") from exc

        if stat.S_ISLNK(lstat_info.st_mode) or not stat.S_ISREG(lstat_info.st_mode):
            raise PrivacyKeyError("Файл ключа ПДн должен быть обычным файлом без символических ссылок.")

        flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(key_path, flags)
        except OSError as exc:
            raise PrivacyKeyError("Не удалось открыть файл ключа ПДн.") from exc

        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise PrivacyKeyError("Файл ключа ПДн должен быть обычным файлом.")
            if info.st_size != _MASTER_KEY_SIZE:
                raise PrivacyKeyError("Файл ключа ПДн повреждён или имеет неверный размер.")
            if os.name == "posix":
                if hasattr(os, "geteuid") and info.st_uid != os.geteuid():
                    raise PrivacyKeyError("Файл ключа ПДн принадлежит другому пользователю.")
                if (info.st_mode & 0o077) != 0:
                    raise PrivacyKeyError("Файл ключа ПДн имеет небезопасные права доступа (требуется 0600).")
            return _read_exact_fd(fd, _MASTER_KEY_SIZE)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    @staticmethod
    def create_new_key(key_path: Path) -> bytes:
        """Атомарно создаёт новый 32-байтный файл ключа через временный файл с правами ``0o600``.

        Аргументы:
            key_path: Целевой путь нового файла ключа.

        Возвращает:
            Сгенерированный 32-байтный мастер-ключ.

        Побочные эффекты:
            Создаёт файл ключа с правами ``0o600`` и выполняет ``fsync`` файла и каталога.

        Вызывает:
            PrivacyKeyError: Нарушены проверки каталога, обнаружен симлинк или сбой атомарной записи.
        """
        _validate_directory_security(key_path.parent, create_missing=True)
        try:
            key_path.lstat()
            raise PrivacyKeyError("Целевой файл ключа ПДн появился конкурентно до завершения инициализации.")
        except FileNotFoundError:
            pass

        master_key = secrets.token_bytes(_MASTER_KEY_SIZE)
        tmp_path = key_path.with_name(f".{key_path.name}.{secrets.token_hex(6)}.tmp")
        flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(tmp_path, flags, 0o600)
        except OSError as exc:
            raise PrivacyKeyError("Не удалось создать временный файл ключа ПДн.") from exc

        try:
            _write_all_fd(fd, master_key)
            os.fsync(fd)
        except BaseException as exc:
            try:
                os.close(fd)
            except OSError:
                pass
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            if isinstance(exc, PrivacyKeyError):
                raise
            raise PrivacyKeyError("Не удалось записать файл ключа ПДн.") from exc

        try:
            os.close(fd)
            os.replace(tmp_path, key_path)
            os.chmod(key_path, 0o600)
            _best_effort_fsync_dir(key_path.parent)
        except OSError as exc:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise PrivacyKeyError("Не удалось атомарно сохранить файл ключа ПДн.") from exc
        return master_key


class StateCipher:
    """Шифрует и расшифровывает прикладное состояние с привязкой к таблице, ключу и клиенту."""

    def __init__(self, state_enc_key: bytes, *, legacy_compat: bool = False) -> None:
        """Инициализирует AEAD-шифр ``AESGCM`` подключом ``state_enc``.

        Аргументы:
            state_enc_key: 32-байтный ключ шифрования прикладного состояния.
            legacy_compat: Разрешать ли безопасное чтение унаследованных незашифрованных JSON-строк
                этапа 1 для БД, существовавших до инициализации ``privacy_keys``.

        Вызывает:
            PrivacyStorageError: Ключ шифрования имеет неверный тип или длину.
        """
        if not isinstance(state_enc_key, bytes) or len(state_enc_key) != _MASTER_KEY_SIZE:
            raise PrivacyStorageError("Некорректный ключ шифрования состояния ПДн.")
        self._aead = AESGCM(state_enc_key)
        self._legacy_compat = bool(legacy_compat)

    @property
    def legacy_compat(self) -> bool:
        """Сообщает, открыта ли БД в режиме совместимости с унаследованными записями этапа 1."""
        return self._legacy_compat

    @staticmethod
    def _build_aad(*, table: str, row_key: str, client_id: str) -> bytes:
        """Формирует ассоциированные данные AAD формата ``v1|{table}|{row_key}|{client_id}``."""
        if not isinstance(table, str) or not table or not isinstance(row_key, str) or not row_key:
            raise PrivacyStorageError("Для AAD шифрования состояния обязательны непустые table и row_key.")
        if not isinstance(client_id, str):
            raise PrivacyStorageError("Идентификатор client_id для AAD должен быть строкой.")
        return f"v1|{table}|{row_key}|{client_id}".encode("utf-8")

    def encrypt_bytes(self, data: bytes, *, table: str, row_key: str, client_id: str = "") -> bytes:
        """Шифрует произвольный бинарный блок с префиксом ``PENC1\\x00`` и привязкой AAD.

        Аргументы:
            data: Исходные байты для защиты.
            table: Имя таблицы или пространства хранения.
            row_key: Первичный ключ записи.
            client_id: Идентификатор клиента-владельца или пустая строка.

        Возвращает:
            Байтовый контейнер ``b"PENC1\\x00" + nonce + ciphertext``.

        Вызывает:
            PrivacyStorageError: Переданы некорректные входные данные или параметры AAD.
        """
        if not isinstance(data, (bytes, bytearray)):
            raise PrivacyStorageError("Ожидалась байтовая строка для шифрования состояния.")
        aad = self._build_aad(table=table, row_key=row_key, client_id=client_id)
        nonce = secrets.token_bytes(_NONCE_SIZE)
        ciphertext = self._aead.encrypt(nonce, bytes(data), aad)
        return _BYTES_CIPHER_PREFIX + nonce + ciphertext

    def decrypt_bytes(self, blob: bytes, *, table: str, row_key: str, client_id: str = "") -> bytes:
        """Проверяет префикс ``PENC1\\x00`` и расшифровывает бинарный блок с проверкой AAD.

        Аргументы:
            blob: Зашифрованные байты формата ``PENC1\\x00``.
            table: Ожидаемое имя таблицы.
            row_key: Ожидаемый первичный ключ записи.
            client_id: Ожидаемый идентификатор клиента.

        Возвращает:
            Расшифрованную байтовую строку.

        Вызывает:
            PrivacyStorageError: Отсутствует префикс, повреждён контейнер или не совпали тег/AAD.
        """
        if not isinstance(blob, (bytes, bytearray)):
            raise PrivacyStorageError("Зашифрованное состояние должно быть байтовой строкой.")
        raw = bytes(blob)
        if not raw.startswith(_BYTES_CIPHER_PREFIX):
            raise PrivacyStorageError("Отсутствует обязательный префикс формата зашифрованного состояния.")
        payload = raw[len(_BYTES_CIPHER_PREFIX) :]
        if len(payload) < _NONCE_SIZE + _GCM_TAG_SIZE:
            raise PrivacyStorageError("Повреждённый размер зашифрованного состояния.")
        aad = self._build_aad(table=table, row_key=row_key, client_id=client_id)
        try:
            return self._aead.decrypt(payload[:_NONCE_SIZE], payload[_NONCE_SIZE:], aad)
        except InvalidTag:
            raise PrivacyStorageError("Нарушена целостность или привязка AAD зашифрованного состояния.") from None

    def encrypt_text(self, plaintext: str, *, table: str, row_key: str, client_id: str = "") -> str:
        """Шифрует строку UTF-8 в формат ``PENC1:<urlsafe_b64>`` с привязкой AAD.

        Аргументы:
            plaintext: Исходный текст.
            table: Имя таблицы.
            row_key: Ключ записи.
            client_id: Идентификатор клиента.

        Возвращает:
            Строку формата ``PENC1:...``.

        Вызывает:
            PrivacyStorageError: Значение не является строкой или некорректны параметры AAD.
        """
        if not isinstance(plaintext, str):
            raise PrivacyStorageError("Для строкового шифрования состояния требуется тип str.")
        aad = self._build_aad(table=table, row_key=row_key, client_id=client_id)
        nonce = secrets.token_bytes(_NONCE_SIZE)
        ciphertext = self._aead.encrypt(nonce, plaintext.encode("utf-8"), aad)
        encoded = base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")
        return f"{_TEXT_CIPHER_PREFIX}{encoded}"

    def decrypt_text(self, token: str, *, table: str, row_key: str, client_id: str = "") -> str:
        """Расшифровывает строку формата ``PENC1:<urlsafe_b64>`` и проверяет AAD.

        Аргументы:
            token: Строка формата ``PENC1:...``.
            table: Ожидаемое имя таблицы.
            row_key: Ожидаемый ключ записи.
            client_id: Ожидаемый идентификатор клиента.

        Возвращает:
            Расшифрованный исходный текст UTF-8.

        Вызывает:
            PrivacyStorageError: Отсутствует префикс ``PENC1:``, битый base64 или ошибка AEAD.
        """
        if not isinstance(token, str) or not token.startswith(_TEXT_CIPHER_PREFIX):
            raise PrivacyStorageError("Отсутствует префикс PENC1: зашифрованного строкового состояния.")
        encoded_part = token[len(_TEXT_CIPHER_PREFIX) :]
        if not encoded_part:
            raise PrivacyStorageError("Пустая полезная нагрузка зашифрованного строкового состояния.")
        try:
            raw = base64.b64decode(encoded_part.encode("ascii"), altchars=b"-_", validate=True)
        except (ValueError, UnicodeEncodeError):
            raise PrivacyStorageError("Некорректная кодировка base64 зашифрованного состояния.") from None
        if len(raw) < _NONCE_SIZE + _GCM_TAG_SIZE:
            raise PrivacyStorageError("Недостаточная длина зашифрованного строкового состояния.")
        aad = self._build_aad(table=table, row_key=row_key, client_id=client_id)
        try:
            decrypted = self._aead.decrypt(raw[:_NONCE_SIZE], raw[_NONCE_SIZE:], aad)
            return decrypted.decode("utf-8")
        except (InvalidTag, UnicodeDecodeError):
            raise PrivacyStorageError("Ошибка проверки подлинности или кодировки зашифрованного состояния.") from None

    def encrypt_json(self, payload: Any, *, table: str, row_key: str, client_id: str = "") -> str:
        """Сериализует JSON-совместимый объект и шифрует его в формат ``PENC1:``.

        Аргументы:
            payload: JSON-сериализуемое значение.
            table: Имя таблицы.
            row_key: Ключ записи.
            client_id: Идентификатор клиента.

        Возвращает:
            Зашифрованную строку формата ``PENC1:...``.

        Вызывает:
            PrivacyStorageError: Ошибка JSON-сериализации или параметров AAD.
        """
        try:
            serialized = json.dumps(payload, ensure_ascii=False, separators=(",", ":"), sort_keys=True, allow_nan=False)
        except (TypeError, ValueError) as exc:
            raise PrivacyStorageError("Не удалось сериализовать JSON-состояние перед шифрованием.") from exc
        return self.encrypt_text(serialized, table=table, row_key=row_key, client_id=client_id)

    def decrypt_json(self, token: str, *, table: str, row_key: str, client_id: str = "") -> Any:
        """Расшифровывает строку ``PENC1:`` и разбирает вложенный JSON.

        Аргументы:
            token: Строка формата ``PENC1:...``.
            table: Ожидаемое имя таблицы.
            row_key: Ожидаемый ключ записи.
            client_id: Ожидаемый идентификатор клиента.

        Возвращает:
            Восстановленное Python-значение из JSON.

        Вызывает:
            PrivacyStorageError: Ошибка расшифровки, проверки AAD или разбора JSON.
        """
        if self._legacy_compat and isinstance(token, str) and not token.startswith(_TEXT_CIPHER_PREFIX):
            stripped = token.lstrip()
            if stripped.startswith(("{", "[")):
                try:
                    return json.loads(token)
                except json.JSONDecodeError as exc:
                    raise PrivacyStorageError("Повреждённый унаследованный JSON в состоянии SQLite.") from exc
        text = self.decrypt_text(token, table=table, row_key=row_key, client_id=client_id)
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise PrivacyStorageError("Повреждённый JSON внутри зашифрованного состояния.") from exc


class PrivacyStore:
    """Хранит зашифрованные соответствия токенов ПДн и привязки подтверждений в SQLite."""

    def __init__(
        self,
        db_path: str | Path | sqlite3.Connection = ":memory:",
        *,
        key_file: str | Path | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        """Открывает или подключает SQLite, инициализирует ``PrivacyKeyring`` и создаёт таблицы.

        Аргументы:
            db_path: Путь к файлу SQLite, ``:memory:``, SQLite memory URI или готовое соединение.
            key_file: Явный путь к файлу ключа ПДн для файловой БД.
            conn: Необязательное существующее соединение ``sqlite3.Connection``.

        Побочные эффекты:
            Создаёт таблицы ``privacy_keys``, ``privacy_mappings`` и ``privacy_draft_bindings``,
            а для файловой БД также файл ключа и файл блокировки.

        Вызывает:
            PrivacyKeyError: Нарушена целостность, права доступа или конфигурация файла ключа.
            PrivacyStorageError: Не удалось открыть или инициализировать хранилище SQLite.
        """
        self._lock = threading.RLock()
        self._closed = False
        self._owns_conn = False

        external_conn: sqlite3.Connection | None = conn
        if isinstance(db_path, sqlite3.Connection):
            external_conn = db_path

        if external_conn is not None:
            self._conn = external_conn
            self._owns_conn = False
            self._db_path = self._inspect_connection_db_path(external_conn)
            self._is_memory = self._db_path is None
        else:
            self._is_memory = _is_memory_db_spec(db_path)
            if self._is_memory:
                self._db_path = None
            else:
                try:
                    self._db_path = sqlite_utils._resolve_file_db_path(db_path)
                except ValueError as exc:
                    raise PrivacyStorageError("Неподдерживаемый путь или URI базы данных ПДн.") from exc

            # Проверяем конфигурацию пути к ключу до создания файла БД на диске.
            resolved_key_file = PrivacyKeyring.resolve_key_path(self._db_path, key_file=key_file)
            self._conn = self._open_connection(db_path, is_memory=self._is_memory)
            self._owns_conn = True

        if external_conn is not None:
            resolved_key_file = PrivacyKeyring.resolve_key_path(self._db_path, key_file=key_file)

        self._key_path = resolved_key_file
        self._legacy_compat = False
        try:
            self._configure_connection()
            self._keyring, self._legacy_compat = self._initialize_schema_and_keyring()
            self._state_cipher = StateCipher(self._keyring.state_enc_key, legacy_compat=self._legacy_compat)
            self._mapping_aead = AESGCM(self._keyring.enc_key)
            self._binding_aead = AESGCM(self._keyring.enc_key)
            self.purge_expired()
        except BaseException:
            if self._owns_conn and not self._closed:
                self._conn.close()
                self._closed = True
            raise

    @staticmethod
    def _inspect_connection_db_path(conn: sqlite3.Connection) -> Path | None:
        """Определяет файловый путь подключённой БД SQLite или ``None`` для базы в памяти."""
        try:
            rows = conn.execute("PRAGMA database_list").fetchall()
        except sqlite3.Error as exc:
            raise PrivacyStorageError("Не удалось определить параметры переданного соединения SQLite.") from exc
        for row in rows:
            name = row[1] if len(row) > 1 else ""
            file_path = row[2] if len(row) > 2 else ""
            if name == "main":
                if not file_path:
                    return None
                return Path(file_path).resolve()
        return None

    @staticmethod
    def _open_connection(db_path: str | Path, *, is_memory: bool) -> sqlite3.Connection:
        """Открывает соединение SQLite через ``sqlite_utils`` либо memory URI."""
        raw = str(db_path).strip()
        try:
            if is_memory and raw != ":memory:":
                return sqlite3.connect(
                    raw,
                    uri=True,
                    check_same_thread=False,
                    timeout=30.0,
                    isolation_level=None,
                )
            return sqlite_utils._open_sqlite(db_path)
        except (OSError, ValueError, sqlite3.Error) as exc:
            raise PrivacyStorageError("Не удалось открыть базу данных хранилища ПДн.") from exc

    def _configure_connection(self) -> None:
        """Применяет обязательные настройки изоляции, блокировок и устойчивости SQLite."""
        try:
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA mmap_size = 0")
            self._conn.execute("PRAGMA busy_timeout = 5000")
            self._conn.execute("PRAGMA synchronous = FULL")
            if self._db_path is not None:
                sqlite_utils._restrict_sqlite_files(self._db_path)
        except sqlite3.Error as exc:
            raise PrivacyStorageError("Не удалось настроить параметры безопасности SQLite.") from exc

    @contextmanager
    def _write_tx(self) -> Iterator[sqlite3.Connection]:
        """Выполняет запись внутри короткой исключительной транзакции ``BEGIN IMMEDIATE``."""
        with self._lock:
            if self._closed:
                raise PrivacyStorageError("Хранилище ПДн уже закрыто.")
            try:
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._conn.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise PrivacyStorageError("Не удалось начать транзакцию записи в хранилище ПДн.") from exc
            try:
                yield self._conn
                sqlite_utils._restrict_sqlite_files(self._db_path)
                self._conn.execute("COMMIT")
                sqlite_utils._restrict_sqlite_files(self._db_path)
            except BaseException:
                sqlite_utils._rollback_if_active(self._conn)
                raise

    @staticmethod
    def _detect_preexisting_legacy_rows(db: sqlite3.Connection) -> bool:
        """Проверяет до создания ``privacy_keys``, содержит ли БД незашифрованные строки этапа 1."""
        tables = {
            str(row[0])
            for row in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
        }
        if "privacy_keys" in tables:
            return False
        checks: tuple[tuple[str, str], ...] = (
            ("checkpoints", "SELECT 1 FROM checkpoints WHERE type != 'pickle' AND type NOT LIKE 'enc:v1:%' LIMIT 1"),
            ("bank_operations", "SELECT 1 FROM bank_operations WHERE execution_params_json NOT LIKE 'PENC1:%' LIMIT 1"),
            ("invest_operations", "SELECT 1 FROM invest_operations WHERE payload NOT LIKE 'PENC1:%' LIMIT 1"),
            (
                "invest_strategy_versions",
                "SELECT 1 FROM invest_strategy_versions WHERE payload NOT LIKE 'PENC1:%' LIMIT 1",
            ),
            ("digital_operations", "SELECT 1 FROM digital_operations WHERE payload NOT LIKE 'PENC1:%' LIMIT 1"),
            ("digital_dialog_context", "SELECT 1 FROM digital_dialog_context WHERE payload NOT LIKE 'PENC1:%' LIMIT 1"),
            ("analytics_snapshots", "SELECT 1 FROM analytics_snapshots WHERE payload NOT LIKE 'PENC1:%' LIMIT 1"),
            ("analytics_dialog_state", "SELECT 1 FROM analytics_dialog_state WHERE payload NOT LIKE 'PENC1:%' LIMIT 1"),
        )
        for table_name, sql in checks:
            if table_name in tables:
                if db.execute(sql).fetchone() is not None:
                    return True
        return False

    def _initialize_schema_and_keyring(self) -> tuple[PrivacyKeyring, bool]:
        """Создаёт таблицы и атомарно сверяет либо инициализирует ключ ПДн и режим совместимости."""
        if self._is_memory or self._key_path is None:
            keyring = PrivacyKeyring.ephemeral()
            with self._write_tx() as db:
                has_legacy = self._detect_preexisting_legacy_rows(db)
                self._ensure_schema_in_tx(db)
                existing = db.execute(
                    "SELECT kdf_version, verifier_hex, legacy_compat FROM privacy_keys WHERE key_id = ?",
                    (_PRIMARY_KEY_ID,),
                ).fetchone()
                if existing is None:
                    db.execute(
                        "INSERT INTO privacy_keys (key_id, kdf_version, verifier_hex, created_at, legacy_compat) "
                        "VALUES (?, ?, ?, ?, ?)",
                        (
                            _PRIMARY_KEY_ID,
                            _KDF_VERSION,
                            keyring.verifier_hex,
                            sqlite_utils._now_iso(),
                            1 if has_legacy else 0,
                        ),
                    )
                    return keyring, has_legacy
                return keyring, bool(existing["legacy_compat"])

        with PrivacyKeyring.acquire_lock(self._key_path):
            with self._write_tx() as db:
                has_legacy = self._detect_preexisting_legacy_rows(db)
                self._ensure_schema_in_tx(db)
                existing = db.execute(
                    "SELECT kdf_version, verifier_hex, legacy_compat FROM privacy_keys WHERE key_id = ?",
                    (_PRIMARY_KEY_ID,),
                ).fetchone()
                if existing is not None:
                    if int(existing["kdf_version"]) != _KDF_VERSION:
                        raise PrivacyKeyError("Неподдерживаемая версия формата ключа ПДн в базе данных.")
                    master_key = PrivacyKeyring.load_existing_key(self._key_path)
                    keyring = PrivacyKeyring.from_master_key(master_key, key_file=self._key_path, is_ephemeral=False)
                    if not hmac.compare_digest(keyring.verifier_hex, str(existing["verifier_hex"])):
                        raise PrivacyKeyError("Ключ файла не соответствует проверочному значению в базе ПДн.")
                    return keyring, bool(existing["legacy_compat"])

                if self._key_path.exists() or self._key_path.is_symlink():
                    master_key = PrivacyKeyring.load_existing_key(self._key_path)
                else:
                    master_key = PrivacyKeyring.create_new_key(self._key_path)

                keyring = PrivacyKeyring.from_master_key(master_key, key_file=self._key_path, is_ephemeral=False)
                db.execute(
                    "INSERT INTO privacy_keys (key_id, kdf_version, verifier_hex, created_at, legacy_compat) "
                    "VALUES (?, ?, ?, ?, ?)",
                    (
                        _PRIMARY_KEY_ID,
                        _KDF_VERSION,
                        keyring.verifier_hex,
                        sqlite_utils._now_iso(),
                        1 if has_legacy else 0,
                    ),
                )
                return keyring, has_legacy

    @staticmethod
    def _ensure_schema_in_tx(db: sqlite3.Connection) -> None:
        """Создаёт необходимые таблицы и индексы внутри текущей открытой транзакции."""
        for statement in (
            """
            CREATE TABLE IF NOT EXISTS privacy_keys (
                key_id TEXT PRIMARY KEY,
                kdf_version INTEGER NOT NULL,
                verifier_hex TEXT NOT NULL,
                created_at TEXT NOT NULL,
                legacy_compat INTEGER NOT NULL DEFAULT 0
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS privacy_mappings (
                owner_client_id TEXT NOT NULL,
                scope TEXT NOT NULL,
                scope_id TEXT NOT NULL,
                category TEXT NOT NULL,
                seq INTEGER NOT NULL,
                token TEXT NOT NULL,
                lookup_hmac TEXT NOT NULL,
                ciphertext BLOB NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT,
                PRIMARY KEY (owner_client_id, scope, scope_id, token),
                UNIQUE (owner_client_id, scope, scope_id, category, lookup_hmac)
            )
            """,
            """
            CREATE INDEX IF NOT EXISTS idx_privacy_mappings_seq
            ON privacy_mappings (owner_client_id, scope, scope_id, category, seq)
            """,
            "CREATE INDEX IF NOT EXISTS privacy_expiry ON privacy_mappings (expires_at)",
            "CREATE TABLE IF NOT EXISTS privacy_sequence (id INTEGER PRIMARY KEY, seq INTEGER NOT NULL)",
            "INSERT OR IGNORE INTO privacy_sequence VALUES (1, 0)",
            """
            CREATE TABLE IF NOT EXISTS privacy_refs (
                token TEXT NOT NULL,
                operation_id TEXT NOT NULL,
                PRIMARY KEY (token, operation_id)
            )
            """,
            """
            CREATE TABLE IF NOT EXISTS privacy_draft_bindings (
                operation_id TEXT PRIMARY KEY,
                client_id TEXT NOT NULL,
                thread_id TEXT NOT NULL,
                domain TEXT NOT NULL,
                draft_hash TEXT NOT NULL,
                details_digest TEXT NOT NULL,
                ciphertext BLOB NOT NULL,
                binding_mac TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                consumed INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL
            )
            """,
        ):
            db.execute(statement)
        cols = {str(row["name"]) for row in db.execute("PRAGMA table_info(privacy_keys)").fetchall()}
        if "legacy_compat" not in cols:
            db.execute("ALTER TABLE privacy_keys ADD COLUMN legacy_compat INTEGER NOT NULL DEFAULT 0")

    @property
    def keyring(self) -> PrivacyKeyring:
        """Возвращает активный набор криптографических ключей хранилища."""
        return self._keyring

    @property
    def state_cipher(self) -> StateCipher:
        """Возвращает шифратор прикладного состояния с подключом ``state_enc``."""
        return self._state_cipher

    def close(self) -> None:
        """Закрывает соединение SQLite, если оно принадлежит экземпляру хранилища."""
        with self._lock:
            if self._closed:
                return
            try:
                if self._db_path is not None:
                    sqlite_utils._restrict_sqlite_files(self._db_path)
            finally:
                if self._owns_conn:
                    self._conn.close()
                self._closed = True

    def __enter__(self) -> "PrivacyStore":
        """Поддерживает контекстный менеджер ``with`` для безопасного закрытия хранилища."""
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        """Закрывает ресурсы хранилища при выходе из контекстного блока."""
        self.close()

    def _compute_lookup_hmac(
        self,
        *,
        owner_client_id: str,
        scope: str,
        scope_id: str,
        category: EntityCategory,
        canonical_key: str,
    ) -> str:
        """Вычисляет слепой поисковый HMAC-индекс без сохранения открытого текста в SQLite."""
        payload = json.dumps(
            ["v1", owner_client_id, scope, scope_id, category.value, canonical_key],
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.digest(self._keyring.mac_key, payload, "sha256").hex()

    def _compute_token_mac8(
        self,
        *,
        owner_client_id: str,
        scope: str,
        scope_id: str,
        tag: str,
        seq: int,
        lookup_hmac: str,
    ) -> str:
        """Вычисляет 8-символьный криптографический суффикс подлинности токена."""
        payload = f"v1|{owner_client_id}|{scope}|{scope_id}|{tag}|{seq}|{lookup_hmac}".encode("utf-8")
        return hmac.digest(self._keyring.token_key, payload, "sha256").hex()[:8]

    @staticmethod
    def _mapping_aad(
        *,
        owner_client_id: str,
        scope: str,
        scope_id: str,
        category: EntityCategory,
        token: str,
        expires_at: str,
    ) -> bytes:
        """Формирует AAD для шифрования записи соответствия ПДн."""
        return json.dumps(
            ["v2", "privacy_mappings", owner_client_id, scope, scope_id, category.value, token, expires_at],
            separators=(",", ":"),
        ).encode("utf-8")

    def _encrypt_mapping_payload(
        self,
        *,
        owner_client_id: str,
        scope: str,
        scope_id: str,
        category: EntityCategory,
        token: str,
        original_value: str,
        canonical_key: str,
        expires_at: str,
    ) -> bytes:
        """Шифрует исходное значение, канонический ключ и токен ключом ``enc_key``."""
        payload = json.dumps(
            {
                "v": 1,
                "original_value": original_value,
                "canonical_key": canonical_key,
                "token": token,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        nonce = secrets.token_bytes(_NONCE_SIZE)
        aad = self._mapping_aad(
            owner_client_id=owner_client_id,
            scope=scope,
            scope_id=scope_id,
            category=category,
            token=token,
            expires_at=expires_at,
        )
        return nonce + self._mapping_aead.encrypt(nonce, payload, aad)

    def _decrypt_mapping_row(self, row: sqlite3.Row) -> TokenRecord:
        """Расшифровывает и проверяет целостность строки таблицы ``privacy_mappings``."""
        owner_client_id = str(row["owner_client_id"])
        scope = str(row["scope"])
        scope_id = str(row["scope_id"])
        category = EntityCategory(str(row["category"]))
        token = str(row["token"])
        blob = row["ciphertext"]
        if not isinstance(blob, (bytes, bytearray)) or len(blob) < _NONCE_SIZE + _GCM_TAG_SIZE:
            raise PrivacyStorageError("Повреждён зашифрованный блок соответствия ПДн.")
        raw_blob = bytes(blob)
        aad = self._mapping_aad(
            owner_client_id=owner_client_id,
            scope=scope,
            scope_id=scope_id,
            category=category,
            token=token,
            expires_at=str(row["expires_at"]),
        )
        try:
            plaintext = self._mapping_aead.decrypt(raw_blob[:_NONCE_SIZE], raw_blob[_NONCE_SIZE:], aad)
            data = json.loads(plaintext.decode("utf-8"))
        except (InvalidTag, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise PrivacyStorageError("Нарушена целостность или привязка записи соответствия ПДн.") from exc

        if not isinstance(data, dict) or data.get("token") != token:
            raise PrivacyStorageError("Несогласованное содержимое расшифрованной записи ПДн.")
        original_value = data.get("original_value")
        canonical_key = data.get("canonical_key")
        if not isinstance(original_value, str) or not isinstance(canonical_key, str):
            raise PrivacyStorageError("Повреждены поля расшифрованной записи ПДн.")

        expected_lookup = self._compute_lookup_hmac(
            owner_client_id=owner_client_id,
            scope=scope,
            scope_id=scope_id,
            category=category,
            canonical_key=canonical_key,
        )
        if not hmac.compare_digest(str(row["lookup_hmac"]), expected_lookup):
            raise PrivacyStorageError("Нарушена привязка поискового индекса записи ПДн.")

        return TokenRecord(
            token=token,
            category=category,
            original_value=original_value,
            canonical_key=canonical_key,
            owner_client_id=owner_client_id,
            scope=scope,
            scope_id=scope_id,
            created_at=str(row["created_at"]),
            expires_at=str(row["expires_at"]) if row["expires_at"] is not None else None,
        )

    @staticmethod
    def _is_expired(expires_at: str | None, *, now: datetime | None = None) -> bool:
        """Проверяет, истёк ли срок действия записи в часовом поясе UTC."""
        if expires_at is None:
            return False
        parsed = sqlite_utils._parse_iso_utc(expires_at)
        if parsed is None:
            return True
        current = now if now is not None else datetime.now(UTC)
        return parsed <= current

    @staticmethod
    def _release_expired_refs(db: sqlite3.Connection, now: str) -> None:
        """Снимает удержание после истечения согласия, кроме поручений, требующих сверки."""
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        keep = ["SELECT operation_id FROM privacy_draft_bindings WHERE expires_at > ?"]
        for table in ("bank_operations", "invest_operations", "digital_operations"):
            if table in tables:
                keep.append(
                    f"SELECT operation_id FROM {table} "
                    "WHERE status IN ('executing','sending','uncertain','reconciling')"
                )
        db.execute("DELETE FROM privacy_refs WHERE operation_id NOT IN (" + " UNION ".join(keep) + ")", (now,))

    def purge_expired(self) -> int:
        """Удаляет истёкшие соответствия без активных обязательств, возвращает число удалений."""
        now = sqlite_utils._now_iso()
        with self._write_tx() as db:
            if db.execute("SELECT 1 FROM privacy_mappings WHERE expires_at <= ? LIMIT 1", (now,)).fetchone() is None:
                return 0
            self._release_expired_refs(db, now)
            return db.execute(
                "DELETE FROM privacy_mappings WHERE expires_at <= ? AND token NOT IN (SELECT token FROM privacy_refs)",
                (now,),
            ).rowcount

    def delete_scope(self, principal: PrivacyPrincipal) -> int:
        """Очищает область владельца, оставляя ссылки незавершённых операций до сверки."""
        with self._write_tx() as db:
            self._release_expired_refs(db, sqlite_utils._now_iso())
            return db.execute(
                "DELETE FROM privacy_mappings WHERE owner_client_id=? AND scope=? AND scope_id=? "
                "AND token NOT IN (SELECT token FROM privacy_refs)",
                (principal.owner_client_id, principal.scope.value, principal.scope_id),
            ).rowcount

    def get_or_create_token(
        self,
        *,
        principal: PrivacyPrincipal,
        category: EntityCategory,
        original_value: str,
        canonical_key: str,
        expires_at: str | None = None,
    ) -> TokenRecord:
        """Возвращает существующий или создаёт новый обратимый токен для владельца и области.

        Аргументы:
            principal: Владелец данных и область изоляции токена.
            category: Категория псевдонимизируемой сущности.
            original_value: Исходное значение сущности.
            canonical_key: Детерминированный канонический ключ дедупликации.
            expires_at: Необязательное время истечения срока действия в формате ISO-8601 UTC.

        Возвращает:
            Запись ``TokenRecord`` с выпущенным или переиспользованным токеном.

        Вызывает:
            PrivacyStorageError: Категория не подлежит хранению, аргументы пусты или сбой SQLite.
        """
        tag = CATEGORY_TO_TAG.get(category)
        if tag is None:
            raise PrivacyStorageError(f"Категория {category.value} не подлежит сохранению в privacy_mappings.")
        if not isinstance(original_value, str) or not original_value:
            raise PrivacyStorageError("Исходное значение для токенизации должно быть непустой строкой.")
        if not isinstance(canonical_key, str) or not canonical_key:
            raise PrivacyStorageError("Канонический ключ для токенизации должен быть непустой строкой.")

        normalized_expires = (datetime.now(UTC) + _MAPPING_LIFETIME).isoformat()
        if expires_at is not None:
            parsed_exp = sqlite_utils._parse_iso_utc(expires_at)
            if parsed_exp is None:
                raise PrivacyStorageError("Некорректный формат времени expires_at.")
            normalized_expires = parsed_exp.isoformat()

        scope_str = principal.scope.value
        lookup_hmac = self._compute_lookup_hmac(
            owner_client_id=principal.owner_client_id,
            scope=scope_str,
            scope_id=principal.scope_id,
            category=category,
            canonical_key=canonical_key,
        )

        # Быстрое чтение без блокировки записи для уже выпущенных активных токенов.
        with self._lock:
            if self._closed:
                raise PrivacyStorageError("Хранилище ПДн уже закрыто.")
            try:
                cached_row = self._conn.execute(
                    """
                    SELECT owner_client_id, scope, scope_id, category, seq, token,
                           lookup_hmac, ciphertext, created_at, expires_at
                    FROM privacy_mappings
                    WHERE owner_client_id = ? AND scope = ? AND scope_id = ?
                      AND category = ? AND lookup_hmac = ?
                    """,
                    (principal.owner_client_id, scope_str, principal.scope_id, category.value, lookup_hmac),
                ).fetchone()
            except sqlite3.Error as exc:
                raise PrivacyStorageError("Ошибка чтения соответствия токена ПДн из SQLite.") from exc
            if cached_row is not None and not self._is_expired(cached_row["expires_at"]):
                expected_mac = self._compute_token_mac8(
                    owner_client_id=principal.owner_client_id,
                    scope=scope_str,
                    scope_id=principal.scope_id,
                    tag=tag,
                    seq=int(cached_row["seq"]),
                    lookup_hmac=lookup_hmac,
                )
                expected_token = f"[{tag}_{int(cached_row['seq'])}_{expected_mac}]"
                if not hmac.compare_digest(str(cached_row["token"]), expected_token):
                    raise PrivacyStorageError("Повреждён HMAC-тег сохранённого токена.")
                return self._decrypt_mapping_row(cached_row)

        try:
            with self._write_tx() as db:
                row = db.execute(
                    """
                    SELECT owner_client_id, scope, scope_id, category, seq, token,
                           lookup_hmac, ciphertext, created_at, expires_at
                    FROM privacy_mappings
                    WHERE owner_client_id = ? AND scope = ? AND scope_id = ?
                      AND category = ? AND lookup_hmac = ?
                    """,
                    (principal.owner_client_id, scope_str, principal.scope_id, category.value, lookup_hmac),
                ).fetchone()

                if row is not None:
                    if not self._is_expired(row["expires_at"]):
                        expected_mac = self._compute_token_mac8(
                            owner_client_id=principal.owner_client_id,
                            scope=scope_str,
                            scope_id=principal.scope_id,
                            tag=tag,
                            seq=int(row["seq"]),
                            lookup_hmac=lookup_hmac,
                        )
                        expected_token = f"[{tag}_{int(row['seq'])}_{expected_mac}]"
                        if not hmac.compare_digest(str(row["token"]), expected_token):
                            raise PrivacyStorageError("Повреждён HMAC-тег сохранённого токена.")
                        return self._decrypt_mapping_row(row)

                    self._release_expired_refs(db, sqlite_utils._now_iso())
                    if db.execute("SELECT 1 FROM privacy_refs WHERE token=?", (row["token"],)).fetchone():
                        raise PrivacyStorageError("Истёкший токен удерживается для сверки операции.")
                    db.execute(
                        """
                        DELETE FROM privacy_mappings
                        WHERE owner_client_id = ? AND scope = ? AND scope_id = ? AND token = ?
                        """,
                        (principal.owner_client_id, scope_str, principal.scope_id, str(row["token"])),
                    )

                # Удаление последнего соответствия не должно возвращать в обращение старый токен.
                db.execute("UPDATE privacy_sequence SET seq=seq+1 WHERE id=1")
                next_seq = db.execute("SELECT seq FROM privacy_sequence WHERE id=1").fetchone()[0]

                mac8 = self._compute_token_mac8(
                    owner_client_id=principal.owner_client_id,
                    scope=scope_str,
                    scope_id=principal.scope_id,
                    tag=tag,
                    seq=next_seq,
                    lookup_hmac=lookup_hmac,
                )
                token = f"[{tag}_{next_seq}_{mac8}]"
                ciphertext = self._encrypt_mapping_payload(
                    owner_client_id=principal.owner_client_id,
                    scope=scope_str,
                    scope_id=principal.scope_id,
                    category=category,
                    token=token,
                    original_value=original_value,
                    canonical_key=canonical_key,
                    expires_at=normalized_expires,
                )
                created_at = sqlite_utils._now_iso()
                db.execute(
                    """
                    INSERT INTO privacy_mappings (
                        owner_client_id, scope, scope_id, category, seq, token,
                        lookup_hmac, ciphertext, created_at, expires_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        principal.owner_client_id,
                        scope_str,
                        principal.scope_id,
                        category.value,
                        next_seq,
                        token,
                        lookup_hmac,
                        ciphertext,
                        created_at,
                        normalized_expires,
                    ),
                )
                return TokenRecord(
                    token=token,
                    category=category,
                    original_value=original_value,
                    canonical_key=canonical_key,
                    owner_client_id=principal.owner_client_id,
                    scope=scope_str,
                    scope_id=principal.scope_id,
                    created_at=created_at,
                    expires_at=normalized_expires,
                )
        except sqlite3.Error as exc:
            raise PrivacyStorageError("Не удалось сохранить соответствие токена ПДн в SQLite.") from exc

    def _verify_token_row(self, token: str, *, principal: PrivacyPrincipal) -> tuple[TokenRecord, sqlite3.Row] | None:
        """Проверяет токен в рамках одного принципала и возвращает запись и строку БД либо ``None``."""
        match = TOKEN_REGEX.fullmatch(token)
        if match is None:
            return None
        tag, seq_str, mac8 = match.group(1), match.group(2), match.group(3)
        category = TAG_TO_CATEGORY.get(tag)
        if category is None:
            return None
        seq = int(seq_str)
        if seq < 1:
            return None

        scope_str = principal.scope.value
        with self._lock:
            if self._closed:
                raise PrivacyStorageError("Хранилище ПДн уже закрыто.")
            try:
                row = self._conn.execute(
                    """
                    SELECT owner_client_id, scope, scope_id, category, seq, token,
                           lookup_hmac, ciphertext, created_at, expires_at
                    FROM privacy_mappings
                    WHERE owner_client_id = ? AND scope = ? AND scope_id = ? AND token = ?
                    """,
                    (principal.owner_client_id, scope_str, principal.scope_id, token),
                ).fetchone()
            except sqlite3.Error as exc:
                raise PrivacyStorageError("Ошибка чтения соответствия токена из SQLite.") from exc

        if row is None:
            return None
        if str(row["category"]) != category.value or int(row["seq"]) != seq:
            return None
        if self._is_expired(row["expires_at"]):
            return None

        expected_mac8 = self._compute_token_mac8(
            owner_client_id=principal.owner_client_id,
            scope=scope_str,
            scope_id=principal.scope_id,
            tag=tag,
            seq=seq,
            lookup_hmac=str(row["lookup_hmac"]),
        )
        if not hmac.compare_digest(mac8, expected_mac8):
            return None

        record = self._decrypt_mapping_row(row)
        return record, row

    def verify_token(
        self,
        token: str,
        *,
        principal: PrivacyPrincipal,
        allowed_principals: Sequence[PrivacyPrincipal] = (),
    ) -> TokenRecord | None:
        """Проверяет формат, принадлежность владельцу/области, срок действия и HMAC-тег токена.

        Аргументы:
            token: Проверяемая строка токена вида ``[TAG_seq_hex]``.
            principal: Основной владелец и область видимости.
            allowed_principals: Дополнительные допустимые области того же клиента.

        Возвращает:
            Расшифрованную запись ``TokenRecord`` либо ``None``, если токен невалиден или чужой.

        Вызывает:
            PrivacyStorageError: Повреждение либо подмена зашифрованной строки в SQLite.
        """
        if not isinstance(token, str) or TOKEN_REGEX.fullmatch(token) is None:
            return None

        candidates: list[PrivacyPrincipal] = [principal]
        seen: set[tuple[str, str, str]] = {(principal.owner_client_id, principal.scope.value, principal.scope_id)}
        for candidate in allowed_principals:
            # Изоляция между клиентами сохраняется даже при передаче дополнительных областей.
            if candidate.owner_client_id != principal.owner_client_id:
                continue
            key = (candidate.owner_client_id, candidate.scope.value, candidate.scope_id)
            if key not in seen:
                seen.add(key)
                candidates.append(candidate)

        for candidate in candidates:
            verified = self._verify_token_row(token, principal=candidate)
            if verified is not None:
                return verified[0]
        return None

    def resolve_token(
        self,
        token: str,
        *,
        principal: PrivacyPrincipal,
        allowed_principals: Sequence[PrivacyPrincipal] = (),
        strict: bool = False,
    ) -> TokenRecord | None:
        """Находит и проверяет запись токена с поддержкой строгого исключения при отказе.

        Аргументы:
            token: Строка токена.
            principal: Основной владелец данных.
            allowed_principals: Дополнительные области того же клиента.
            strict: Бросать ``PrivacyBindingError`` при отсутствии или недействительности токена.

        Возвращает:
            ``TokenRecord`` либо ``None`` (при ``strict=False``).

        Вызывает:
            PrivacyBindingError: Токен не найден, просрочен, подделан или принадлежит другому владельцу.
        """
        record = self.verify_token(token, principal=principal, allowed_principals=allowed_principals)
        if record is None and strict:
            raise PrivacyBindingError("Токен ПДн не подтверждён для текущего владельца и области.")
        return record

    def _compute_details_digest(self, resolved_details: Any) -> str:
        """Вычисляет детерминированный keyed HMAC-SHA256 дайджест подтверждённых деталей."""
        raw = _canonical_json_bytes(resolved_details)
        return hmac.digest(self._keyring.draft_bind_key, b"details|" + raw, "sha256").hex()

    def _compute_token_binding_digest(
        self,
        *,
        client_id: str,
        scope: str,
        scope_id: str,
        category: str,
        token: str,
        lookup_hmac: str,
    ) -> str:
        """Вычисляет криптографический дайджест привязки токена к действующей записи в БД."""
        payload = f"tok|{client_id}|{scope}|{scope_id}|{category}|{token}|{lookup_hmac}".encode("utf-8")
        return hmac.digest(self._keyring.draft_bind_key, payload, "sha256").hex()

    def _compute_binding_mac(
        self,
        *,
        operation_id: str,
        client_id: str,
        thread_id: str,
        domain: str,
        draft_hash: str,
        details_digest: str,
        token_digests: dict[str, str],
        expires_at: str,
    ) -> str:
        """Вычисляет HMAC-SHA256 подпись всех параметров привязки черновика операции."""
        sorted_tokens = [[tok, token_digests[tok]] for tok in sorted(token_digests)]
        payload = json.dumps(
            [
                "v1",
                operation_id,
                client_id,
                thread_id,
                domain,
                draft_hash,
                details_digest,
                sorted_tokens,
                expires_at,
            ],
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        return hmac.digest(self._keyring.draft_bind_key, payload, "sha256").hex()

    @staticmethod
    def _binding_aad(*, operation_id: str, client_id: str, thread_id: str, domain: str) -> bytes:
        """Формирует AAD для шифрования полезной нагрузки привязки черновика операции."""
        return f"v1|privacy_draft_bindings|{operation_id}|{client_id}|{thread_id}|{domain}".encode("utf-8")

    def create_draft_binding(
        self,
        *,
        operation_id: str,
        client_id: str,
        thread_id: str,
        domain: str,
        draft_hash: str,
        resolved_details: Any,
        tokens: Sequence[str] = (),
        expires_at: str | None = None,
        ttl_seconds: float = 900.0,
        allowed_principals: Sequence[PrivacyPrincipal] = (),
    ) -> PrivacyDraftBinding:
        """Создаёт криптографическую привязку черновика подтверждаемой операции к её деталям и токенам.

        Аргументы:
            operation_id: Идентификатор операции.
            client_id: Идентификатор клиента-владельца.
            thread_id: Идентификатор потока диалога.
            domain: Домен операции (например ``bank``, ``digital``, ``invest``).
            draft_hash: Хэш согласованного черновика.
            resolved_details: Подтверждаемые расшифрованные реквизиты и параметры операции.
            tokens: Токены ПДн, участвовавшие в подготовке черновика.
            expires_at: Необязательное явное время истечения в формате ISO-8601 UTC.
            ttl_seconds: Время жизни привязки в секундах, если ``expires_at`` не задан.
            allowed_principals: Дополнительные области того же клиента для поиска токенов.

        Возвращает:
            Созданный экземпляр ``PrivacyDraftBinding``.

        Вызывает:
            PrivacyBindingError: Некорректные параметры, отсутствующий/чужой токен или повтор ``operation_id``.
        """
        for label, value in (
            ("operation_id", operation_id),
            ("client_id", client_id),
            ("thread_id", thread_id),
            ("domain", domain),
            ("draft_hash", draft_hash),
        ):
            if not isinstance(value, str) or not value.strip():
                raise PrivacyBindingError(f"Поле {label} привязки операции должно быть непустой строкой.")

        if expires_at is not None:
            parsed_exp = sqlite_utils._parse_iso_utc(expires_at)
            if parsed_exp is None:
                raise PrivacyBindingError("Некорректный формат времени истечения привязки.")
            resolved_expires = parsed_exp.isoformat()
        else:
            if not isinstance(ttl_seconds, (int, float)) or ttl_seconds <= 0 or ttl_seconds == float("inf"):
                raise PrivacyBindingError("Время жизни привязки операции должно быть положительным.")
            resolved_expires = (datetime.now(UTC) + timedelta(seconds=float(ttl_seconds))).isoformat()

        candidate_principals: list[PrivacyPrincipal] = [
            PrivacyPrincipal(client_id, PrivacyScope.DIALOG, thread_id),
            PrivacyPrincipal(client_id, PrivacyScope.TOOL_RESULT, thread_id),
            PrivacyPrincipal(client_id, PrivacyScope.OPERATION, operation_id),
            PrivacyPrincipal(client_id, PrivacyScope.OPERATION, thread_id),
        ]
        for extra in allowed_principals:
            if extra.owner_client_id == client_id:
                candidate_principals.append(extra)

        unique_tokens: list[str] = []
        seen_tokens: set[str] = set()
        for tok in tokens:
            if not isinstance(tok, str) or not tok:
                raise PrivacyBindingError("Передан пустой токен для привязки операции.")
            if tok not in seen_tokens:
                seen_tokens.add(tok)
                unique_tokens.append(tok)

        token_digests: dict[str, str] = {}
        token_meta: dict[str, dict[str, str]] = {}
        for tok in unique_tokens:
            verified_pair: tuple[TokenRecord, sqlite3.Row] | None = None
            for cand in candidate_principals:
                verified_pair = self._verify_token_row(tok, principal=cand)
                if verified_pair is not None:
                    break
            if verified_pair is None:
                raise PrivacyBindingError("Токен черновика не найден, просрочен или принадлежит другому владельцу.")
            rec, row = verified_pair
            tok_digest = self._compute_token_binding_digest(
                client_id=client_id,
                scope=rec.scope,
                scope_id=rec.scope_id,
                category=rec.category.value,
                token=tok,
                lookup_hmac=str(row["lookup_hmac"]),
            )
            token_digests[tok] = tok_digest
            token_meta[tok] = {
                "scope": rec.scope,
                "scope_id": rec.scope_id,
                "category": rec.category.value,
                "digest": tok_digest,
            }

        details_digest = self._compute_details_digest(resolved_details)
        binding_mac = self._compute_binding_mac(
            operation_id=operation_id,
            client_id=client_id,
            thread_id=thread_id,
            domain=domain,
            draft_hash=draft_hash,
            details_digest=details_digest,
            token_digests=token_digests,
            expires_at=resolved_expires,
        )

        sealed_payload = json.dumps(
            {
                "v": 1,
                "details_digest": details_digest,
                "token_meta": token_meta,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        nonce = secrets.token_bytes(_NONCE_SIZE)
        aad = self._binding_aad(
            operation_id=operation_id,
            client_id=client_id,
            thread_id=thread_id,
            domain=domain,
        )
        ciphertext = nonce + self._binding_aead.encrypt(nonce, sealed_payload, aad)
        created_at = sqlite_utils._now_iso()

        try:
            with self._write_tx() as db:
                try:
                    db.execute(
                        """
                        INSERT INTO privacy_draft_bindings (
                            operation_id, client_id, thread_id, domain, draft_hash,
                            details_digest, ciphertext, binding_mac, expires_at, consumed, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?)
                        """,
                        (
                            operation_id,
                            client_id,
                            thread_id,
                            domain,
                            draft_hash,
                            details_digest,
                            ciphertext,
                            binding_mac,
                            resolved_expires,
                            created_at,
                        ),
                    )
                    for tok, meta in token_meta.items():
                        scope = PrivacyScope(meta["scope"])
                        owner = PrivacyPrincipal(client_id, scope, meta["scope_id"])
                        if self._verify_token_row(tok, principal=owner) is None:
                            raise PrivacyBindingError("До фиксации операции соответствие утратило силу.")
                        db.execute("INSERT INTO privacy_refs VALUES (?, ?)", (tok, operation_id))
                except sqlite3.IntegrityError as exc:
                    raise PrivacyBindingError("Привязка черновика для этой операции уже существует.") from exc
        except sqlite3.Error as exc:
            raise PrivacyStorageError("Не удалось сохранить привязку черновика в SQLite.") from exc

        return PrivacyDraftBinding(
            operation_id=operation_id,
            client_id=client_id,
            thread_id=thread_id,
            domain=domain,
            draft_hash=draft_hash,
            details_digest=details_digest,
            token_digests=token_digests,
            binding_mac=binding_mac,
            expires_at=resolved_expires,
            consumed=False,
        )

    def verify_draft_binding(
        self,
        *,
        operation_id: str,
        client_id: str,
        thread_id: str,
        domain: str,
        draft_hash: str,
        resolved_details: Any,
        consume: bool = False,
        allow_consumed: bool = False,
    ) -> PrivacyDraftBinding:
        """Проверяет привязку подтверждаемой операции, актуальность токенов и опционально погашает её.

        Аргументы:
            operation_id: Идентификатор операции.
            client_id: Идентификатор клиента-владельца.
            thread_id: Идентификатор потока диалога.
            domain: Домен операции.
            draft_hash: Хэш черновика операции.
            resolved_details: Фактические расшифрованные параметры, передаваемые на исполнение.
            consume: Атомарно пометить привязку использованной в этой же транзакции.
            allow_consumed: Допускать уже погашенную привязку только для read-only сверки.

        Возвращает:
            Подтверждённый экземпляр ``PrivacyDraftBinding``.

        Вызывает:
            PrivacyBindingError: Любое расхождение реквизитов, владельца, просрочка, повтор или сбой токенов.
        """
        if consume and allow_consumed:
            raise PrivacyBindingError("Режим allow_consumed=True допустим только для проверки без погашения привязки.")
        for label, value in (
            ("operation_id", operation_id),
            ("client_id", client_id),
            ("thread_id", thread_id),
            ("domain", domain),
            ("draft_hash", draft_hash),
        ):
            if not isinstance(value, str) or not value.strip():
                raise PrivacyBindingError(f"Поле {label} для проверки привязки должно быть непустой строкой.")

        expected_details_digest = self._compute_details_digest(resolved_details)

        try:
            with self._write_tx() as db:
                row = db.execute(
                    """
                    SELECT operation_id, client_id, thread_id, domain, draft_hash,
                           details_digest, ciphertext, binding_mac, expires_at, consumed
                    FROM privacy_draft_bindings
                    WHERE operation_id = ?
                    """,
                    (operation_id,),
                ).fetchone()
                if row is None:
                    raise PrivacyBindingError("Привязка для подтверждаемой операции не найдена.")

                if (
                    not hmac.compare_digest(str(row["client_id"]).encode(), client_id.encode())
                    or not hmac.compare_digest(str(row["thread_id"]).encode(), thread_id.encode())
                    or not hmac.compare_digest(str(row["domain"]).encode(), domain.encode())
                    or not hmac.compare_digest(str(row["draft_hash"]).encode(), draft_hash.encode())
                ):
                    raise PrivacyBindingError("Параметры владельца, диалога, домена или хэша черновика не совпадают.")

                was_consumed = int(row["consumed"]) != 0
                if was_consumed and not allow_consumed:
                    raise PrivacyBindingError("Привязка подтверждения этой операции уже была использована.")

                expires_at = str(row["expires_at"])
                expired = self._is_expired(expires_at)
                if expired and not allow_consumed:
                    raise PrivacyBindingError("Срок действия привязки подтверждения операции истёк.")

                if not hmac.compare_digest(str(row["details_digest"]), expected_details_digest):
                    raise PrivacyBindingError("Подтверждаемые реквизиты не совпадают с привязкой черновика.")

                blob = row["ciphertext"]
                if not isinstance(blob, (bytes, bytearray)) or len(blob) < _NONCE_SIZE + _GCM_TAG_SIZE:
                    raise PrivacyBindingError("Повреждён шифротекст привязки операции.")
                raw_blob = bytes(blob)
                aad = self._binding_aad(
                    operation_id=operation_id,
                    client_id=client_id,
                    thread_id=thread_id,
                    domain=domain,
                )
                try:
                    decrypted = self._binding_aead.decrypt(raw_blob[:_NONCE_SIZE], raw_blob[_NONCE_SIZE:], aad)
                    payload = json.loads(decrypted.decode("utf-8"))
                except (InvalidTag, UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise PrivacyBindingError("Нарушена целостность зашифрованной привязки операции.") from exc

                if not isinstance(payload, dict):
                    raise PrivacyBindingError("Некорректный формат полезной нагрузки привязки операции.")
                if not hmac.compare_digest(str(payload.get("details_digest", "")), expected_details_digest):
                    raise PrivacyBindingError("Внутренний дайджест деталей привязки не совпадает.")

                token_meta = payload.get("token_meta")
                if not isinstance(token_meta, dict):
                    raise PrivacyBindingError("Отсутствуют метаданные токенов в привязке операции.")

                token_digests: dict[str, str] = {}
                for tok, meta in token_meta.items():
                    if not isinstance(tok, str) or not isinstance(meta, dict):
                        raise PrivacyBindingError("Некорректная запись токена в привязке операции.")
                    scope_str = str(meta.get("scope", ""))
                    scope_id = str(meta.get("scope_id", ""))
                    stored_digest = str(meta.get("digest", ""))
                    try:
                        scope_enum = PrivacyScope(scope_str)
                        tok_principal = PrivacyPrincipal(client_id, scope_enum, scope_id)
                    except ValueError as exc:
                        raise PrivacyBindingError("Некорректная область токена в привязке операции.") from exc

                    # Для чтения старой квитанции проверяет подписанные дайджесты без раскрытия токенов.
                    if allow_consumed and (expired or was_consumed):
                        token_digests[tok] = stored_digest
                        continue
                    verified_pair = self._verify_token_row(tok, principal=tok_principal)
                    if verified_pair is None:
                        raise PrivacyBindingError("Связанный с черновиком токен отсутствует, истёк или отозван.")
                    rec, tok_row = verified_pair
                    recomputed_tok_digest = self._compute_token_binding_digest(
                        client_id=client_id,
                        scope=rec.scope,
                        scope_id=rec.scope_id,
                        category=rec.category.value,
                        token=tok,
                        lookup_hmac=str(tok_row["lookup_hmac"]),
                    )
                    if not hmac.compare_digest(stored_digest, recomputed_tok_digest):
                        raise PrivacyBindingError("Дайджест привязанного токена не совпадает с текущим состоянием.")
                    token_digests[tok] = stored_digest

                expected_binding_mac = self._compute_binding_mac(
                    operation_id=operation_id,
                    client_id=client_id,
                    thread_id=thread_id,
                    domain=domain,
                    draft_hash=draft_hash,
                    details_digest=expected_details_digest,
                    token_digests=token_digests,
                    expires_at=expires_at,
                )
                if not hmac.compare_digest(str(row["binding_mac"]), expected_binding_mac):
                    raise PrivacyBindingError("Нарушена подпись привязки подтверждаемой операции.")

                if consume:
                    cursor = db.execute(
                        "UPDATE privacy_draft_bindings SET consumed = 1 WHERE operation_id = ? AND consumed = 0",
                        (operation_id,),
                    )
                    if cursor.rowcount != 1:
                        raise PrivacyBindingError("Привязка подтверждения операции уже использована конкурентно.")

                return PrivacyDraftBinding(
                    operation_id=operation_id,
                    client_id=client_id,
                    thread_id=thread_id,
                    domain=domain,
                    draft_hash=draft_hash,
                    details_digest=expected_details_digest,
                    token_digests=token_digests,
                    binding_mac=expected_binding_mac,
                    expires_at=expires_at,
                    consumed=bool(was_consumed or consume),
                    read_only=expired or was_consumed,
                )
        except sqlite3.Error as exc:
            raise PrivacyStorageError("Ошибка проверки привязки подтверждаемой операции в SQLite.") from exc

    def consume_draft_binding(
        self,
        *,
        operation_id: str,
        client_id: str,
        thread_id: str,
        domain: str,
        draft_hash: str,
        resolved_details: Any,
    ) -> PrivacyDraftBinding:
        """Проверяет и атомарно погашает одноразовую привязку подтверждаемой операции.

        Аргументы:
            operation_id: Идентификатор операции.
            client_id: Идентификатор клиента-владельца.
            thread_id: Идентификатор потока диалога.
            domain: Домен операции.
            draft_hash: Хэш черновика операции.
            resolved_details: Фактические расшифрованные параметры, передаваемые на исполнение.

        Возвращает:
            Погашенный экземпляр ``PrivacyDraftBinding`` с ``consumed=True``.

        Вызывает:
            PrivacyBindingError: Привязка отсутствует, недействительна, просрочена либо уже погашена.
        """
        return self.verify_draft_binding(
            operation_id=operation_id,
            client_id=client_id,
            thread_id=thread_id,
            domain=domain,
            draft_hash=draft_hash,
            resolved_details=resolved_details,
            consume=True,
        )
