"""Проверяет единые версии прямых зависимостей во всех requirements.txt."""

import ast
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

REQUIREMENT_FILES = (
    ROOT / "requirements.txt",
    ROOT / "scripts" / "requirements.txt",
    ROOT / "src" / "pki" / "requirements.txt",
    ROOT / "src" / "admin" / "client" / "backend" / "requirements.txt",
    ROOT / "src" / "admin" / "servers" / "app" / "requirements.txt",
    ROOT / "src" / "admin" / "servers" / "rag" / "api" / "requirements.txt",
    ROOT / "src" / "admin" / "servers" / "rag" / "workers" / "vectors" / "requirements.txt",
    ROOT / "src" / "admin" / "servers" / "rag" / "workers" / "documents" / "requirements.txt",
    ROOT / "src" / "agent_runtime" / "requirements.txt",
    ROOT / "src" / "connectors" / "requirements.txt",
    ROOT / "src" / "admin" / "document_processing" / "requirements.txt",
    ROOT / "src" / "admin" / "document_processing" / "ocr" / "requirements.txt",
    ROOT / "src" / "admin" / "document_processing" / "correction" / "requirements.txt",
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


def test_search_apis_include_embedding_dependencies() -> None:
    """Проверяет зависимости семантического поиска и индексации в RAG-контуре."""
    for service in ("rag/api", "rag/workers/vectors"):
        specs = requirement_specs(ROOT / "src/admin/servers" / service / "requirements.txt")
        assert {"litellm", "google-auth", "google-cloud-aiplatform"} <= specs.keys()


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
    connector = requirement_specs(ROOT / "src" / "connectors" / "requirements.txt")
    admin_api = requirement_specs(ROOT / "src" / "admin" / "servers" / "app" / "requirements.txt")
    rag_api = requirement_specs(ROOT / "src" / "admin" / "servers" / "rag" / "api" / "requirements.txt")
    vectors = requirement_specs(
        ROOT / "src" / "admin" / "servers" / "rag" / "workers" / "vectors" / "requirements.txt"
    )

    assert {"fastapi", "httpx", "cryptography", "pydantic", "uvicorn"} <= connector.keys()
    assert {"fastapi", "sqlalchemy", "asyncpg", "psycopg2-binary", "redis", "minio", "pymorphy3", "uvicorn"} <= admin_api.keys()
    assert {"google-auth", "google-cloud-aiplatform", "litellm", "httpx"}.isdisjoint(admin_api.keys())
    assert {"fastapi", "sqlalchemy", "asyncpg", "psycopg2-binary", "redis", "cryptography", "uvicorn"} <= rag_api.keys()
    assert "google-auth" in rag_api
    assert "google-auth" in vectors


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
        ROOT / "src" / "admin" / "client" / "backend" / "requirements.txt": (
            ROOT / "src" / "admin" / "client" / "backend",
            ROOT / "src" / "common",
        ),
        ROOT / "src" / "admin" / "servers" / "app" / "requirements.txt": (
            ROOT / "src" / "admin" / "servers" / "app",
            ROOT / "src" / "admin" / "servers" / "shared",
            ROOT / "src" / "admin" / "servers" / "rag" / "engine",
            ROOT / "src" / "admin" / "servers" / "rag" / "workers" / "shared",
            ROOT / "src" / "common",
        ),
        ROOT / "src" / "admin" / "servers" / "rag" / "api" / "requirements.txt": (
            ROOT / "src" / "admin" / "servers" / "rag" / "api",
            ROOT / "src" / "admin" / "servers" / "rag" / "engine",
            ROOT / "src" / "admin" / "servers" / "rag" / "workers" / "shared",
            ROOT / "src" / "admin" / "servers" / "shared",
            ROOT / "src" / "common",
        ),
        ROOT / "src" / "admin" / "servers" / "rag" / "workers" / "documents" / "requirements.txt": (
            ROOT / "src" / "admin" / "servers" / "rag" / "workers" / "documents",
            ROOT / "src" / "admin" / "servers" / "rag" / "workers" / "shared",
            ROOT / "src" / "admin" / "servers" / "shared" / "documents",
            ROOT / "src" / "common",
        ),
        ROOT / "src" / "admin" / "servers" / "rag" / "workers" / "vectors" / "requirements.txt": (
            ROOT / "src" / "admin" / "servers" / "rag" / "workers" / "vectors",
            ROOT / "src" / "admin" / "servers" / "rag" / "workers" / "shared",
            ROOT / "src" / "admin" / "servers" / "rag" / "engine",
            ROOT / "src" / "admin" / "servers" / "shared",
            ROOT / "src" / "common",
        ),
        ROOT / "src" / "agent_runtime" / "requirements.txt": (
            ROOT / "src" / "agent_runtime",
            ROOT / "src" / "common",
        ),
        ROOT / "src" / "connectors" / "requirements.txt": (
            ROOT / "src" / "connectors",
            ROOT / "src" / "common",
        ),
    }

    covered_dirs = {directory.resolve() for dirs in service_sources.values() for directory in dirs}
    zoneinfo_files = [
        py_file
        for py_file in sorted((ROOT / "src").rglob("*.py"))
        if "build" not in py_file.relative_to(ROOT).parts and _file_imports_zoneinfo(py_file)
    ]
    assert zoneinfo_files, "Ожидается наличие модулей, использующих zoneinfo/ZoneInfo"
    for py_file in zoneinfo_files:
        resolved = py_file.resolve()
        assert any(resolved == root_dir or root_dir in resolved.parents for root_dir in covered_dirs), (
            f"Файл {py_file} использует zoneinfo/ZoneInfo, но не сопоставлен ни одному requirements.txt"
        )

    detected_services: list[Path] = []
    for req_path, source_dirs in service_sources.items():
        uses_tz = any(source_dir in py_file.parents for source_dir in source_dirs for py_file in zoneinfo_files)
        if uses_tz:
            detected_services.append(req_path)
            specs = requirement_specs(req_path)
            assert "tzdata" in specs, f"{req_path} обязан включать tzdata из-за использования zoneinfo/ZoneInfo"

    assert ROOT / "src" / "agent_runtime" / "requirements.txt" in detected_services
