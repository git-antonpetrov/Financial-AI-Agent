"""Независимая сборка Python-бэкенда административного клиента через PyInstaller."""

from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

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

SPEC_PATH: Path = Path(__file__).resolve().with_name("admin-backend.spec")
BUILD_PROCESSOR_SCRIPT: Path = REPO_ROOT / "scripts" / "workstation" / "build_processor.py"
LEGACY_BACKEND_DIST: Path = CLIENT_ROOT / "backend" / "dist"


def build_parser() -> argparse.ArgumentParser:
    """Создаёт парсер аргументов командной строки для сборки Python-бэкенда."""
    parser = argparse.ArgumentParser(description="Независимая сборка Python-бэкенда клиента.")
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
        "--python",
        default=sys.executable,
        help="Путь к интерпретатору Python с установленным PyInstaller.",
    )
    parser.add_argument(
        "--with-processor",
        action="store_true",
        help="Собрать локальный обработчик документов и включить его манифест в бэкенд.",
    )
    parser.add_argument(
        "--processor-runtime",
        type=Path,
        default=None,
        help="Путь к предварительно подготовленному переносимому Python для обработчика.",
    )
    parser.add_argument(
        "--poi-bundle",
        type=Path,
        default=None,
        help="Путь к предварительно подготовленному комплекту Apache POI.",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Выходной каталог внутри artifacts/client/ (по умолчанию artifacts/client/<rid>/<configuration>/backend).",
    )
    return parser


def resolve_python_executable(python_arg: str) -> str:
    """Проверяет доступность указанного интерпретатора Python и возвращает его путь.

    Аргументы:
        python_arg: Имя команды или путь к интерпретатору Python.

    Возвращает:
        Разрешённый путь к исполняемому файлу Python.

    Вызывает:
        FileNotFoundError: Если интерпретатор не найден.
    """
    candidate = Path(python_arg)
    if candidate.is_file():
        return str(candidate.resolve())
    resolved = shutil.which(python_arg)
    if resolved is None:
        raise FileNotFoundError(f"Интерпретатор Python не найден: '{python_arg}'.")
    return str(Path(resolved).resolve())


def check_pyinstaller(python_exe: str) -> None:
    """Проверяет наличие модуля PyInstaller в выбранном интерпретаторе Python.

    Аргументы:
        python_exe: Путь к исполняемому файлу Python.

    Вызывает:
        RuntimeError: Если PyInstaller недоступен в указанном окружении.
    """
    result = subprocess.run(
        [python_exe, "-c", "import PyInstaller; print(PyInstaller.__version__)"],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        details = (result.stderr or result.stdout).strip()
        raise RuntimeError(
            f"PyInstaller недоступен в интерпретаторе '{python_exe}'. Установите зависимости упаковки. {details}"
        )


def _prepare_processor(
    python_exe: str,
    output_dir: Path,
    processor_runtime: Path | None,
    poi_bundle: Path | None,
) -> Path:
    """Запускает сборку локального обработчика и переносит его артефакты в выходной каталог."""
    cmd: list[str] = [python_exe, "-X", "utf8", str(BUILD_PROCESSOR_SCRIPT)]
    if processor_runtime is not None:
        cmd.extend(["--runtime", str(processor_runtime.resolve())])
    if poi_bundle is not None:
        cmd.extend(["--poi", str(poi_bundle.resolve())])
    subprocess.run(cmd, cwd=REPO_ROOT, check=True)

    source_processor = LEGACY_BACKEND_DIST / "processor"
    source_manifest = LEGACY_BACKEND_DIST / "processor.json"
    if not source_processor.is_dir() or not source_manifest.is_file():
        raise FileNotFoundError(
            f"Сборка обработчика не создала ожидаемые артефакты в '{LEGACY_BACKEND_DIST}'."
        )

    target_processor = output_dir / "processor"
    shutil.copytree(source_processor, target_processor)
    target_manifest = output_dir / "processor.json"
    shutil.copy2(source_manifest, target_manifest)
    return target_manifest


def _copy_unix_backend(source: Path, destination: Path) -> None:
    """Заменяет внутренние ссылки PyInstaller копиями и отклоняет выход за пределы сборки и циклы."""
    if source.is_symlink():
        raise ValueError("Каталог сборки не должен быть ссылкой")
    root = source.resolve(strict=True)

    def copy_directory(directory: Path, target: Path, parents: set[Path]) -> None:
        """Копирует файлы и каталоги, проверяя путь каждой зависимости до чтения содержимого."""
        target.mkdir()
        for entry in directory.iterdir():
            resolved = entry.resolve(strict=True)
            if not resolved.is_relative_to(root) or resolved in parents:
                raise ValueError(f"Недопустимая ссылка PyInstaller: {entry.name}")
            if resolved.is_dir():
                copy_directory(resolved, target / entry.name, parents | {resolved})
            elif resolved.is_file():
                shutil.copy2(resolved, target / entry.name)
            else:
                raise ValueError(f"Неизвестный тип файла PyInstaller: {entry.name}")

    copy_directory(root, destination, {root})


def build_backend(
    *,
    rid: str | None = None,
    configuration: str = "Release",
    python_arg: str = sys.executable,
    with_processor: bool = False,
    processor_runtime: Path | None = None,
    poi_bundle: Path | None = None,
    output: Path | None = None,
    repo_root: Path = REPO_ROOT,
) -> Path:
    """Выполняет независимую сборку Python-бэкенда, проверку состава и запись manifest.json.

    Аргументы:
        rid: Целевой идентификатор платформы (по умолчанию определяется по хосту).
        configuration: Конфигурация сборки (`Release` или `Debug`).
        python_arg: Интерпретатор Python с установленным PyInstaller.
        with_processor: Включает сборку и упаковку локального обработчика документов.
        processor_runtime: Путь к готовому runtime Python для обработчика.
        poi_bundle: Путь к готовому комплекту Apache POI.
        output: Целевой каталог внутри `artifacts/client/`.
        repo_root: Корень репозитория.

    Возвращает:
        Путь к каталогу с собранным бэкендом и `manifest.json`.

    Вызывает:
        RuntimeError: При несовпадении хоста с `rid` или отсутствии PyInstaller.
        ValueError: При недопустимом каталоге вывода или нарушениях состава комплекта.
        subprocess.CalledProcessError: При ошибке PyInstaller или сборщика обработчика.
    """
    host_rid = detect_host_rid()
    target_rid = validate_rid(rid or host_rid)
    target_cfg = validate_configuration(configuration)
    if target_rid != host_rid:
        raise RuntimeError(
            f"Кросс-сборка Python-бэкенда не поддерживается: хост='{host_rid}', запрошено='{target_rid}'."
        )

    python_exe = resolve_python_executable(python_arg)
    check_pyinstaller(python_exe)

    include_processor = with_processor or processor_runtime is not None or poi_bundle is not None
    if include_processor and target_rid != "win-x64":
        raise RuntimeError("Флаг --with-processor поддерживается только при сборке для win-x64.")

    target_dir = output if output is not None else stage_dir(target_rid, target_cfg, "backend", repo_root=repo_root)
    output_dir = clean_output_dir(target_dir, repo_root=repo_root)

    spec_args: list[str] = []
    if include_processor:
        processor_manifest = _prepare_processor(python_exe, output_dir, processor_runtime, poi_bundle)
        spec_args = ["--", "--with-processor", "--processor-manifest", str(processor_manifest)]

    with TemporaryDirectory(prefix="pyinstaller-backend-") as work_dir:
        dist = output_dir if target_rid == "win-x64" else Path(work_dir) / "dist"
        cmd = [
            python_exe,
            "-m",
            "PyInstaller",
            "--noconfirm",
            "--clean",
            "--distpath",
            str(dist),
            "--workpath",
            work_dir,
            str(SPEC_PATH),
            *spec_args,
        ]
        subprocess.run(cmd, cwd=CLIENT_ROOT / "backend", check=True)
        if target_rid != "win-x64":
            _copy_unix_backend(dist / "backend", output_dir / "backend")

    verify_bundle_contents(output_dir)
    write_manifest(
        output_dir,
        output_dir / "manifest.json",
        metadata={
            "configuration": target_cfg,
            "rid": target_rid,
            "stage": "backend",
            "with_processor": include_processor,
        },
    )
    return output_dir


def main(argv: list[str] | None = None) -> int:
    """Точка входа CLI для независимой сборки Python-бэкенда."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        result_dir = build_backend(
            rid=args.rid,
            configuration=args.configuration,
            python_arg=args.python,
            with_processor=args.with_processor,
            processor_runtime=args.processor_runtime,
            poi_bundle=args.poi_bundle,
            output=args.output,
        )
    except Exception as exc:
        print(f"Ошибка сборки бэкенда: {exc}", file=sys.stderr)
        return 1
    print(f"Сборка бэкенда завершена: {result_dir}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
