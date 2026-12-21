"""Общие константы, пути, очистка, манифест и проверка состава комплектов клиента."""

from __future__ import annotations

import argparse
from hashlib import file_digest
import json
from pathlib import Path
import platform
import shutil
import sys
from typing import Any

REPO_ROOT: Path = Path(__file__).resolve().parents[5]
CLIENT_ROOT: Path = Path(__file__).resolve().parents[2]

APP_VERSION: str = "0.2.0"
PRODUCT_NAME: str = "Finance AI Admin"
SUPPORTED_RIDS: tuple[str, ...] = ("win-x64", "osx-arm64", "linux-x64")
SUPPORTED_CONFIGURATIONS: tuple[str, ...] = ("Release", "Debug")
SUPPORTED_STAGES: tuple[str, ...] = ("backend", "frontend", "bundle", "installer")

FORBIDDEN_DIR_NAMES: frozenset[str] = frozenset(
    {
        "__pycache__",
        ".pytest_cache",
        ".git",
        ".secrets",
        "certs",
        ".cache",
        ".runtime-locks",
    }
)
FORBIDDEN_DIR_SUFFIXES: tuple[str, ...] = (".runtime-locks",)
FORBIDDEN_FILE_NAMES: frozenset[str] = frozenset(
    {
        ".env",
        "profile.json",
        "local_profile.json",
        "workstation.json",
        "admin_2fa_qr.html",
        "gcp-service-account.json",
    }
)
FORBIDDEN_RELATIVE_PATHS: tuple[tuple[str, ...], ...] = (("enrollment", "state.json"),)
FORBIDDEN_ALWAYS_FILE_PREFIXES: tuple[str, ...] = (
    ".env.",
    "isolated_backend",
    "financialadmin.tests",
    "financialadmin.smoke",
)
FORBIDDEN_NON_RUNTIME_FILE_PREFIXES: tuple[str, ...] = (
    "test_",
    "pytest",
)
FORBIDDEN_FILE_SUFFIXES: tuple[str, ...] = (
    ".pdb",
    ".pyc",
    ".pyo",
    ".key",
    ".pem",
    ".pfx",
    ".p12",
    ".crt",
    ".cer",
    ".der",
    ".p8",
    ".pk8",
    ".jks",
    ".keystore",
    ".req",
    ".sqlite3",
    ".sqlite3-wal",
    ".sqlite3-shm",
    ".sqlite3-journal",
    ".sqlite",
    ".db",
    ".db-wal",
    ".db-shm",
    ".db-journal",
    ".runtime-locks",
)
TEXT_SCAN_SUFFIXES: frozenset[str] = frozenset(
    {
        ".cfg",
        ".cmd",
        ".conf",
        ".config",
        ".desktop",
        ".ini",
        ".json",
        ".plist",
        ".ps1",
        ".py",
        ".sh",
        ".toml",
        ".txt",
        ".xml",
        ".yaml",
        ".yml",
    }
)
TEXT_SCAN_MAX_BYTES: int = 1 << 20
FORBIDDEN_TEXT_MARKERS: tuple[str, ...] = (
    "FINANCIAL_AI_ALLOW_TEST_BRIDGES",
    "PRIVATE KEY-----",
)
SSH_PARSER_DELIMITERS = (
    '_SK_START = b"-----BEGIN OPENSSH PRIVATE KEY-----"',
    '_SK_END = b"-----END OPENSSH PRIVATE KEY-----"',
)


def validate_rid(rid: str) -> str:
    """Проверяет, что идентификатор платформы входит в поддерживаемый список.

    Аргументы:
        rid: Идентификатор целевой платформы (`win-x64`, `osx-arm64`, `linux-x64`).

    Возвращает:
        Проверенный идентификатор платформы.

    Вызывает:
        ValueError: Если платформа не поддерживается.
    """
    if rid not in SUPPORTED_RIDS:
        supported = ", ".join(SUPPORTED_RIDS)
        raise ValueError(f"Неподдерживаемая платформа '{rid}'. Допустимые значения: {supported}.")
    return rid


def validate_configuration(configuration: str) -> str:
    """Проверяет допустимость имени конфигурации сборки.

    Аргументы:
        configuration: Конфигурация сборки (`Release` или `Debug`).

    Возвращает:
        Проверенное имя конфигурации.

    Вызывает:
        ValueError: Если конфигурация не поддерживается.
    """
    if configuration not in SUPPORTED_CONFIGURATIONS:
        supported = ", ".join(SUPPORTED_CONFIGURATIONS)
        raise ValueError(f"Неподдерживаемая конфигурация '{configuration}'. Допустимые значения: {supported}.")
    return configuration


def detect_host_rid() -> str:
    """Определяет поддерживаемый идентификатор RID для текущей ОС и архитектуры.

    Возвращает:
        Идентификатор платформы (`win-x64`, `osx-arm64` или `linux-x64`).

    Вызывает:
        RuntimeError: Если текущая ОС или архитектура не поддерживаются.
    """
    machine = platform.machine().lower()
    if sys.platform == "win32" and machine in {"amd64", "x86_64"}:
        return "win-x64"
    if sys.platform == "darwin" and machine in {"arm64", "aarch64"}:
        return "osx-arm64"
    if sys.platform.startswith("linux") and machine in {"x86_64", "amd64"}:
        return "linux-x64"
    raise RuntimeError(f"Неподдерживаемая платформа хоста: platform={sys.platform}, machine={machine}.")


def artifacts_client_root(repo_root: Path = REPO_ROOT) -> Path:
    """Возвращает канонический корень артефактов клиента `<repo_root>/artifacts/client`."""
    return (repo_root / "artifacts" / "client").resolve()


def output_root(rid: str, configuration: str = "Release", repo_root: Path = REPO_ROOT) -> Path:
    """Возвращает выходной каталог для пары `<rid>/<configuration>`."""
    valid_rid = validate_rid(rid)
    valid_cfg = validate_configuration(configuration)
    return artifacts_client_root(repo_root) / valid_rid / valid_cfg


def stage_dir(
    rid: str,
    configuration: str,
    stage: str,
    repo_root: Path = REPO_ROOT,
) -> Path:
    """Возвращает каталог этапа сборки `artifacts/client/<rid>/<configuration>/<stage>`.

    Аргументы:
        rid: Идентификатор целевой платформы.
        configuration: Конфигурация сборки.
        stage: Этап (`backend`, `frontend`, `bundle`, `installer`).
        repo_root: Корень репозитория.

    Возвращает:
        Путь к каталогу этапа.

    Вызывает:
        ValueError: При недопустимых `rid`, `configuration` или `stage`.
    """
    if stage not in SUPPORTED_STAGES:
        supported = ", ".join(SUPPORTED_STAGES)
        raise ValueError(f"Неподдерживаемый этап '{stage}'. Допустимые значения: {supported}.")
    return output_root(rid, configuration, repo_root=repo_root) / stage


def is_within_client_artifacts(target: Path, repo_root: Path = REPO_ROOT) -> bool:
    """Проверяет, что целевой путь строго расположен внутри `artifacts/client`."""
    base = artifacts_client_root(repo_root)
    resolved = target.resolve()
    return resolved != base and resolved.is_relative_to(base)


def clean_output_dir(target: Path, repo_root: Path = REPO_ROOT) -> Path:
    """Безопасно очищает и создаёт выходной каталог строго внутри `artifacts/client/`.

    Аргументы:
        target: Путь к очищаемому каталогу.
        repo_root: Корень репозитория для вычисления границы `artifacts/client/`.

    Возвращает:
        Канонический путь к созданному пустому каталогу.

    Вызывает:
        ValueError: Если путь выходит за пределы `artifacts/client/` или совпадает с ним.

    Побочные эффекты:
        Удаляет существующее содержимое целевого каталога и создаёт пустой каталог заново.
    """
    if not is_within_client_artifacts(target, repo_root=repo_root):
        base = artifacts_client_root(repo_root)
        raise ValueError(
            f"Очистка запрещена вне каталога артефактов клиента: target='{target}', base='{base}'."
        )
    resolved = target.resolve()
    if resolved.exists():
        if resolved.is_dir():
            shutil.rmtree(resolved)
        else:
            resolved.unlink()
    resolved.mkdir(parents=True, exist_ok=True)
    return resolved


def sha256_file(path: Path) -> str:
    """Вычисляет SHA-256 файла и возвращает шестнадцатеричную строку в нижнем регистре."""
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def write_manifest(
    root: Path,
    target_file: Path,
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Записывает детерминированный JSON-манифест с SHA-256 всех файлов каталога.

    Аргументы:
        root: Каталог с артефактами.
        target_file: Путь к создаваемому JSON-файлу манифеста.
        metadata: Дополнительные метаданные сборки.

    Возвращает:
        Словарь записанного манифеста.

    Вызывает:
        FileNotFoundError: Если каталог `root` не существует или не является каталогом.
        ValueError: Если внутри `root` обнаружена запрещённая символическая ссылка.

    Побочные эффекты:
        Записывает файл манифеста в кодировке UTF-8.
    """
    resolved_root = root.resolve()
    if not resolved_root.is_dir():
        raise FileNotFoundError(f"Каталог для формирования манифеста не найден: '{resolved_root}'.")
    resolved_target = target_file.resolve()

    entries: list[tuple[str, str]] = []
    for candidate in sorted(resolved_root.rglob("*")):
        rel_posix = candidate.relative_to(resolved_root).as_posix()
        if candidate.is_symlink():
            raise ValueError(f"Обнаружена запрещённая символическая ссылка при записи манифеста: '{rel_posix}'.")
        if not candidate.is_file():
            continue
        if candidate.resolve() == resolved_target:
            continue
        entries.append((rel_posix, sha256_file(candidate)))
    entries.sort(key=lambda item: item[0])

    files = {rel_path: digest for rel_path, digest in entries}
    manifest: dict[str, Any] = {
        "app_version": APP_VERSION,
        "file_count": len(files),
        "files": files,
        "product_name": PRODUCT_NAME,
    }
    if metadata:
        manifest["metadata"] = dict(metadata)

    resolved_target.parent.mkdir(parents=True, exist_ok=True)
    resolved_target.write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    return manifest


def _check_text_markers(path: Path, rel_posix: str) -> list[str]:
    """Проверяет текстовые и конфигурационные файлы на наличие запрещённых тестовых маркеров."""
    if path.suffix.lower() not in TEXT_SCAN_SUFFIXES:
        return []
    try:
        if path.stat().st_size > TEXT_SCAN_MAX_BYTES:
            return []
        content = path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return []
    if rel_posix.endswith("/cryptography/hazmat/primitives/serialization/ssh.py"):
        # Парсер объявляет границы OpenSSH. Остальные строки проверяем как обычно.
        content = "\n".join(line for line in content.splitlines() if line not in SSH_PARSER_DELIMITERS)
    found: list[str] = []
    for marker in FORBIDDEN_TEXT_MARKERS:
        if marker in content:
            found.append(f"{rel_posix}: запрещённый тестовый маркер '{marker}'")
    return found


def _is_forbidden_dir_name(name_lower: str) -> bool:
    """Проверяет, является ли имя каталога запрещённым для включения в поставку."""
    return name_lower in FORBIDDEN_DIR_NAMES or any(
        name_lower.endswith(suffix) for suffix in FORBIDDEN_DIR_SUFFIXES
    )


def _is_inside_processor_runtime(rel_parts_lower: tuple[str, ...]) -> bool:
    """Определяет, расположен ли файл внутри поддерева `processor/runtime/`."""
    for index in range(len(rel_parts_lower) - 1):
        if rel_parts_lower[index] == "processor" and rel_parts_lower[index + 1] == "runtime":
            return True
    return False


def _is_allowed_certifi_bundle(rel_parts_lower: tuple[str, ...]) -> bool:
    """Разрешает исключительно корневой комплект сертификатов `certifi/cacert.pem`."""
    return len(rel_parts_lower) >= 2 and rel_parts_lower[-2:] == ("certifi", "cacert.pem")


def find_bundle_violations(root: Path) -> list[str]:
    """Ищет запрещённые файлы, каталоги, симлинки и маркеры внутри каталога поставки.

    Аргументы:
        root: Проверяемый каталог поставки.

    Возвращает:
        Отсортированный список текстовых описаний нарушений (пустой при чистом комплекте).

    Вызывает:
        FileNotFoundError: Если каталог `root` не существует или не является каталогом.
    """
    resolved_root = root.resolve()
    if not resolved_root.is_dir():
        raise FileNotFoundError(f"Каталог комплекта не найден: '{resolved_root}'.")

    violations: list[str] = []
    for path in sorted(resolved_root.rglob("*")):
        rel = path.relative_to(resolved_root)
        rel_posix = rel.as_posix()
        rel_parts_lower = tuple(part.lower() for part in rel.parts)

        if path.is_symlink():
            violations.append(f"{rel_posix}: запрещённая символическая ссылка")
            continue

        if path.is_dir():
            if _is_forbidden_dir_name(path.name.lower()):
                violations.append(f"{rel_posix}: запрещённый каталог '{path.name}'")
            continue

        if not path.is_file():
            continue

        if any(_is_forbidden_dir_name(part) for part in rel_parts_lower[:-1]):
            violations.append(f"{rel_posix}: файл внутри запрещённого каталога")
            continue

        name_lower = path.name.lower()
        if name_lower in FORBIDDEN_FILE_NAMES:
            violations.append(f"{rel_posix}: запрещённый файл состояния или секретов '{path.name}'")
            continue

        matched_rel = next(
            (
                pattern
                for pattern in FORBIDDEN_RELATIVE_PATHS
                if len(rel_parts_lower) >= len(pattern) and rel_parts_lower[-len(pattern) :] == pattern
            ),
            None,
        )
        if matched_rel is not None:
            violations.append(f"{rel_posix}: запрещённый файл состояния '{'/'.join(matched_rel)}'")
            continue

        matched_prefix = next(
            (prefix for prefix in FORBIDDEN_ALWAYS_FILE_PREFIXES if name_lower.startswith(prefix)),
            None,
        )
        if matched_prefix is not None:
            violations.append(f"{rel_posix}: запрещённый тестовый или отладочный артефакт (префикс '{matched_prefix}')")
            continue

        if not _is_inside_processor_runtime(rel_parts_lower):
            matched_runtime_prefix = next(
                (prefix for prefix in FORBIDDEN_NON_RUNTIME_FILE_PREFIXES if name_lower.startswith(prefix)),
                None,
            )
            if matched_runtime_prefix is not None:
                violations.append(
                    f"{rel_posix}: запрещённый тестовый или отладочный артефакт (префикс '{matched_runtime_prefix}')"
                )
                continue

        matched_suffix = next((suffix for suffix in FORBIDDEN_FILE_SUFFIXES if name_lower.endswith(suffix)), None)
        if matched_suffix is not None:
            if matched_suffix == ".pem" and _is_allowed_certifi_bundle(rel_parts_lower):
                continue
            violations.append(f"{rel_posix}: запрещённое расширение '{matched_suffix}'")
            continue

        violations.extend(_check_text_markers(path, rel_posix))

    return sorted(violations)


def verify_bundle_contents(root: Path) -> None:
    """Проверяет чистоту комплекта и поднимает `ValueError` при обнаружении нарушений.

    Аргументы:
        root: Проверяемый каталог комплекта.

    Вызывает:
        FileNotFoundError: Если каталог не существует.
        ValueError: Если в комплекте обнаружены запрещённые файлы или маркеры.
    """
    violations = find_bundle_violations(root)
    if violations:
        details = "\n".join(f"- {item}" for item in violations)
        raise ValueError(f"Обнаружены запрещённые элементы в комплекте '{root}':\n{details}")


def _build_cli_parser() -> argparse.ArgumentParser:
    """Создаёт CLI-парсер для вызова проверок и записи манифеста из shell-скриптов."""
    parser = argparse.ArgumentParser(description="Проверка комплекта клиента и запись manifest.json.")
    parser.add_argument("command", choices=("verify", "manifest", "verify-and-manifest"))
    parser.add_argument("--root", type=Path, required=True, help="Каталог комплекта.")
    parser.add_argument("--manifest", type=Path, help="Путь к manifest.json.")
    parser.add_argument("--rid", choices=SUPPORTED_RIDS, help="Целевой RID для метаданных.")
    parser.add_argument("--configuration", choices=SUPPORTED_CONFIGURATIONS, help="Конфигурация сборки.")
    parser.add_argument("--stage", choices=SUPPORTED_STAGES, help="Этап сборки.")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Точка входа CLI для shell-скриптов сборки комплектов."""
    parser = _build_cli_parser()
    args = parser.parse_args(argv)
    if args.command in {"verify", "verify-and-manifest"}:
        verify_bundle_contents(args.root)
    if args.command in {"manifest", "verify-and-manifest"}:
        manifest_path = args.manifest or (args.root / "manifest.json")
        metadata = {
            key: value
            for key, value in (
                ("rid", args.rid),
                ("configuration", args.configuration),
                ("stage", args.stage),
            )
            if value is not None
        }
        write_manifest(args.root, manifest_path, metadata=metadata or None)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
