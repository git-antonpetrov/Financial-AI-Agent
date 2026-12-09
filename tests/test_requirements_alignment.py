"""Проверяет единые версии прямых зависимостей во всех requirements.txt."""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

REQUIREMENT_FILES = (
    ROOT / "requirements.txt",
    ROOT / "scripts" / "host-requirements.txt",
    ROOT / "src" / "pki" / "requirements.txt",
    ROOT / "src" / "admin_client" / "backend" / "requirements.txt",
    ROOT / "src" / "admin_server" / "fastapi" / "requirements.txt",
    ROOT / "src" / "admin_server" / "vectors" / "requirements.txt",
    ROOT / "src" / "agent_runtime" / "requirements.txt",
    ROOT / "src" / "simulations" / "api" / "requirements.txt",
    ROOT / "src" / "simulations" / "workers" / "bank_eod" / "requirements.txt",
    ROOT / "src" / "simulations" / "workers" / "invest_eod" / "requirements.txt",
    ROOT / "src" / "simulations" / "workers" / "digital_eod" / "requirements.txt",
)


def requirement_specs(path: Path) -> dict[str, str]:
    """Возвращает имя пакета и закреплённую версию из файла зависимостей.

    Аргументы:
        path: Путь к requirements.txt.

    Возвращает:
        Словарь, где ключ — имя пакета без extras, а значение — строка версии.

    Вызывает:
        AssertionError: Строка не закрепляет версию через == или пакет повторён.
    """
    specs: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        assert "==" in line, f"{path.name}: диапазон вместо точной версии: {line}"
        name, version = line.split("==", 1)
        base_name = name.split("[", 1)[0].strip().lower()
        assert base_name not in specs, f"{path}: пакет {base_name} указан дважды"
        specs[base_name] = version.strip()
    return specs


def test_requirements_share_one_exact_version() -> None:
    """Проверяет, что одна библиотека имеет одну версию во всех сервисах и в корне."""
    root_specs = requirement_specs(REQUIREMENT_FILES[0])
    assert list(root_specs) == sorted(root_specs)

    seen: dict[str, str] = {}
    for path in REQUIREMENT_FILES:
        specs = requirement_specs(path)
        assert list(specs) == sorted(specs), f"{path} не отсортирован по имени пакета"
        assert set(specs) <= set(root_specs), f"{path} содержит пакет, которого нет в корне"
        for name, version in specs.items():
            assert root_specs[name] == version, f"{path}: {name}=={version}, в корне {root_specs[name]}"
            previous = seen.get(name)
            assert previous in (None, version), f"{name}: {previous} и {version}"
            seen[name] = version

    assert seen.keys() == root_specs.keys()


def test_service_requirements_cover_direct_imports() -> None:
    """Проверяет пакеты, без которых процесс сервиса падает на импорте."""
    api = requirement_specs(ROOT / "src" / "simulations" / "api" / "requirements.txt")
    bank = requirement_specs(ROOT / "src" / "simulations" / "workers" / "bank_eod" / "requirements.txt")
    invest = requirement_specs(ROOT / "src" / "simulations" / "workers" / "invest_eod" / "requirements.txt")
    digital = requirement_specs(ROOT / "src" / "simulations" / "workers" / "digital_eod" / "requirements.txt")
    admin_api = requirement_specs(ROOT / "src" / "admin_server" / "fastapi" / "requirements.txt")
    vectors = requirement_specs(ROOT / "src" / "admin_server" / "vectors" / "requirements.txt")

    assert "redis" in api
    assert "tzdata" in api
    assert "cryptography" in bank
    assert "cryptography" in invest
    assert "cryptography" in digital
    assert "tzdata" in digital
    assert "google-auth" in admin_api
    assert "google-auth" in vectors
    assert "httpx" not in digital


def _file_imports_zoneinfo(py_path: Path) -> bool:
    """Проверяет через AST, импортирует ли Python-файл модуль ``zoneinfo`` или символ ``ZoneInfo``."""
    tree = ast.parse(py_path.read_text(encoding="utf-8"), filename=str(py_path))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            if any(alias.name == "zoneinfo" or alias.name.startswith("zoneinfo.") for alias in node.names):
                return True
        elif isinstance(node, ast.ImportFrom):
            module_name = node.module or ""
            if module_name == "zoneinfo" or module_name.startswith("zoneinfo."):
                return True
            if any(alias.name == "ZoneInfo" for alias in node.names):
                return True
    return False


def test_services_using_zoneinfo_require_tzdata() -> None:
    """Проверяет, что каждый сервис с импортом zoneinfo/ZoneInfo закрепляет tzdata в своём requirements.txt."""
    service_sources: dict[Path, tuple[Path, ...]] = {
        ROOT / "src" / "pki" / "requirements.txt": (ROOT / "src" / "pki",),
        ROOT / "src" / "admin_client" / "backend" / "requirements.txt": (
            ROOT / "src" / "admin_client" / "backend",
            ROOT / "src" / "common",
        ),
        ROOT / "src" / "admin_server" / "fastapi" / "requirements.txt": (
            ROOT / "src" / "admin_server" / "fastapi",
            ROOT / "src" / "admin_server" / "core",
            ROOT / "src" / "common",
        ),
        ROOT / "src" / "admin_server" / "vectors" / "requirements.txt": (
            ROOT / "src" / "admin_server" / "vectors",
            ROOT / "src" / "admin_server" / "core",
            ROOT / "src" / "common",
        ),
        ROOT / "src" / "agent_runtime" / "requirements.txt": (
            ROOT / "src" / "agent_runtime",
            ROOT / "src" / "common",
        ),
        ROOT / "src" / "simulations" / "api" / "requirements.txt": (
            ROOT / "src" / "simulations" / "api",
            ROOT / "src" / "simulations" / "core",
            ROOT / "src" / "simulations" / "db",
            ROOT / "src" / "common",
        ),
        ROOT / "src" / "simulations" / "workers" / "bank_eod" / "requirements.txt": (
            ROOT / "src" / "simulations" / "workers" / "bank_eod",
            ROOT / "src" / "simulations" / "core",
            ROOT / "src" / "simulations" / "db",
            ROOT / "src" / "common",
        ),
        ROOT / "src" / "simulations" / "workers" / "invest_eod" / "requirements.txt": (
            ROOT / "src" / "simulations" / "workers" / "invest_eod",
            ROOT / "src" / "simulations" / "core",
            ROOT / "src" / "simulations" / "db",
            ROOT / "src" / "common",
        ),
        ROOT / "src" / "simulations" / "workers" / "digital_eod" / "requirements.txt": (
            ROOT / "src" / "simulations" / "workers" / "digital_eod",
            ROOT / "src" / "simulations" / "core",
            ROOT / "src" / "simulations" / "db",
            ROOT / "src" / "common",
        ),
    }

    covered_dirs = {directory.resolve() for dirs in service_sources.values() for directory in dirs}
    zoneinfo_files = [
        py_file
        for py_file in sorted((ROOT / "src").rglob("*.py"))
        if _file_imports_zoneinfo(py_file)
    ]
    assert zoneinfo_files, "Ожидается наличие модулей, использующих zoneinfo/ZoneInfo"
    for py_file in zoneinfo_files:
        resolved = py_file.resolve()
        assert any(resolved == root_dir or root_dir in resolved.parents for root_dir in covered_dirs), (
            f"Файл {py_file} использует zoneinfo/ZoneInfo, но не сопоставлен ни одному requirements.txt"
        )

    detected_services: list[Path] = []
    for req_path, source_dirs in service_sources.items():
        uses_tz = any(
            _file_imports_zoneinfo(py_file)
            for source_dir in source_dirs
            for py_file in sorted(source_dir.rglob("*.py"))
        )
        if uses_tz:
            detected_services.append(req_path)
            specs = requirement_specs(req_path)
            assert "tzdata" in specs, f"{req_path} обязан включать tzdata из-за использования zoneinfo/ZoneInfo"

    assert {
        ROOT / "src" / "agent_runtime" / "requirements.txt",
        ROOT / "src" / "simulations" / "api" / "requirements.txt",
        ROOT / "src" / "simulations" / "workers" / "digital_eod" / "requirements.txt",
    } <= set(detected_services)
