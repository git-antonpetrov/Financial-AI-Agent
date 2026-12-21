"""Независимая публикация Avalonia-оболочки административного клиента."""

from __future__ import annotations

import argparse
from pathlib import Path
import re
import shutil
import subprocess
import sys

SCRIPTS_ROOT: Path = Path(__file__).resolve().parents[1]
if str(SCRIPTS_ROOT) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_ROOT))

from shared.packaging import (  # noqa: E402
    CLIENT_ROOT,
    REPO_ROOT,
    SUPPORTED_CONFIGURATIONS,
    SUPPORTED_RIDS,
    clean_output_dir,
    detect_host_rid,
    stage_dir,
    validate_configuration,
    validate_rid,
    verify_bundle_contents,
    write_manifest,
)

DESKTOP_CSPROJ: Path = CLIENT_ROOT / "frontend" / "desktop" / "FinancialAdmin.csproj"
MIN_DOTNET_MAJOR: int = 10


def build_parser() -> argparse.ArgumentParser:
    """Создаёт парсер аргументов командной строки для публикации Avalonia-оболочки."""
    parser = argparse.ArgumentParser(description="Независимая публикация Avalonia-оболочки клиента.")
    parser.add_argument(
        "--rid",
        choices=SUPPORTED_RIDS,
        default=None,
        help="Целевая платформа (по умолчанию определяется по текущей ОС).",
    )
    parser.add_argument(
        "--configuration",
        choices=SUPPORTED_CONFIGURATIONS,
        default="Release",
        help="Конфигурация сборки (по умолчанию Release).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help=(
            "Выходной каталог внутри artifacts/client/ "
            "(по умолчанию artifacts/client/<rid>/<configuration>/frontend)."
        ),
    )
    parser.add_argument(
        "--no-restore",
        action="store_true",
        help="Пропустить шаг восстановления NuGet-пакетов перед публикацией.",
    )
    parser.add_argument(
        "--single-file",
        action="store_true",
        help="Опубликовать оболочку одним самораспаковывающимся исполняемым файлом.",
    )
    return parser


def check_dotnet_sdk(min_major: int = MIN_DOTNET_MAJOR) -> str:
    """Проверяет наличие `dotnet` и минимальную версию SDK (>= 10).

    Аргументы:
        min_major: Минимальная допустимая мажорная версия .NET SDK.

    Возвращает:
        Разрешённый путь к исполняемому файлу `dotnet`.

    Вызывает:
        FileNotFoundError: Если команда `dotnet` не найдена в `PATH`.
        RuntimeError: Если версия .NET SDK ниже минимальной или не распознана.
    """
    dotnet_exe = shutil.which("dotnet")
    if dotnet_exe is None:
        raise FileNotFoundError("Исполняемый файл 'dotnet' не найден в PATH. Установите .NET 10 SDK.")

    result = subprocess.run(
        [dotnet_exe, "--version"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"Не удалось определить версию .NET SDK: {details}")

    version_text = result.stdout.strip().splitlines()[0] if result.stdout.strip() else ""
    match = re.match(r"^(\d+)\.", version_text)
    if match is None:
        raise RuntimeError(f"Не удалось разобрать версию .NET SDK: '{version_text}'.")
    major = int(match.group(1))
    if major < min_major:
        raise RuntimeError(
            f"Требуется .NET SDK версии >= {min_major}, обнаружена версия '{version_text}'."
        )
    return str(Path(dotnet_exe).resolve())


def build_publish_command(
    dotnet_exe: str,
    *,
    rid: str,
    configuration: str,
    output_dir: Path,
    no_restore: bool = False,
    single_file: bool = False,
    csproj: Path = DESKTOP_CSPROJ,
) -> list[str]:
    """Формирует команду `dotnet publish` для автономной публикации Avalonia-оболочки."""
    cmd: list[str] = [
        dotnet_exe,
        "publish",
        str(csproj),
        "-c",
        configuration,
        "-r",
        rid,
        "--self-contained",
        "true",
        "-p:DebugType=None",
        "-p:DebugSymbols=false",
        "-o",
        str(output_dir),
    ]
    if no_restore:
        cmd.append("--no-restore")
    else:
        cmd.append("-p:RestoreLockedMode=true")
    if single_file:
        cmd.extend(
            [
                # Анализатор добавляет зависимость ILLink.Tasks от версии SDK вне packages.lock.json.
                "-p:EnableSingleFileAnalyzer=false",
                "-p:PublishSingleFile=true",
                "-p:IncludeNativeLibrariesForSelfExtract=true",
            ]
        )
    return cmd


def build_frontend(
    *,
    rid: str | None = None,
    configuration: str = "Release",
    output: Path | None = None,
    no_restore: bool = False,
    single_file: bool = False,
    repo_root: Path = REPO_ROOT,
) -> Path:
    """Выполняет публикацию Avalonia-оболочки, проверку состава и запись manifest.json.

    Аргументы:
        rid: Целевой идентификатор платформы (по умолчанию определяется по хосту).
        configuration: Конфигурация сборки (`Release` или `Debug`).
        output: Целевой каталог внутри `artifacts/client/`.
        no_restore: Пропускает восстановление пакетов NuGet.
        single_file: Публикует оболочку в виде одного исполняемого файла.
        repo_root: Корень репозитория.

    Возвращает:
        Путь к каталогу с опубликованной оболочкой и `manifest.json`.

    Вызывает:
        FileNotFoundError: Если `dotnet` или файл проекта не найдены.
        RuntimeError: Если версия .NET SDK не соответствует требованиям.
        ValueError: При недопустимом каталоге вывода или нарушениях состава комплекта.
        subprocess.CalledProcessError: При ошибке `dotnet publish`.
    """
    target_rid = validate_rid(rid or detect_host_rid())
    target_cfg = validate_configuration(configuration)
    if not DESKTOP_CSPROJ.is_file():
        raise FileNotFoundError(f"Файл проекта Avalonia не найден: '{DESKTOP_CSPROJ}'.")

    dotnet_exe = check_dotnet_sdk()
    target_dir = output if output is not None else stage_dir(target_rid, target_cfg, "frontend", repo_root=repo_root)
    output_dir = clean_output_dir(target_dir, repo_root=repo_root)

    cmd = build_publish_command(
        dotnet_exe,
        rid=target_rid,
        configuration=target_cfg,
        output_dir=output_dir,
        no_restore=no_restore,
        single_file=single_file,
    )
    subprocess.run(cmd, cwd=REPO_ROOT, check=True)

    verify_bundle_contents(output_dir)
    write_manifest(
        output_dir,
        output_dir / "manifest.json",
        metadata={
            "configuration": target_cfg,
            "rid": target_rid,
            "single_file": single_file,
            "stage": "frontend",
        },
    )
    return output_dir


def main(argv: list[str] | None = None) -> int:
    """Точка входа CLI для независимой публикации Avalonia-оболочки."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result_dir = build_frontend(
            rid=args.rid,
            configuration=args.configuration,
            output=args.output,
            no_restore=args.no_restore,
            single_file=args.single_file,
        )
    except Exception as exc:
        print(f"Ошибка публикации оболочки: {exc}", file=sys.stderr)
        return 1
    print(f"Публикация оболочки завершена: {result_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
