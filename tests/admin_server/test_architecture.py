"""Проверяет архитектурные границы пакетов и роутеров в `src/admin/servers/`."""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SERVERS_ROOT = REPO_ROOT / "src" / "admin" / "servers"
SERVERS_PACKAGE = "src.admin.servers"

EXCLUDED_PYTHON_DIRS = frozenset({"build", "dist", "__pycache__", ".venv"})


@dataclass(frozen=True)
class ArchitectureViolation:
    """Описывает одно нарушение архитектурной границы для отчёта проверки."""

    boundary: str
    source: str
    dependency: str
    symbol: str

    def format(self) -> str:
        """Форматирует нарушение в читаемую строку с границей, источником, зависимостью и символом."""
        return (
            f"[{self.boundary}] источник={self.source}; "
            f"зависимость={self.dependency}; символ={self.symbol}"
        )


def _format_violations(violations: list[ArchitectureViolation]) -> str:
    """Собирает список нарушений в единый диагностический отчёт."""
    return "\n".join(item.format() for item in violations)


def _iter_python_modules(root: Path, base_package: str) -> dict[str, tuple[Path, bool]]:
    """Находит все исходные модули Python в каталоге с исключением служебных папок."""
    modules: dict[str, tuple[Path, bool]] = {}
    for path in sorted(root.rglob("*.py")):
        rel_parts = path.relative_to(root).parts
        if any(part in EXCLUDED_PYTHON_DIRS for part in rel_parts):
            continue
        parts = list(path.relative_to(root).with_suffix("").parts)
        is_package = parts[-1] == "__init__"
        if is_package:
            parts = parts[:-1]
        module_name = ".".join([base_package, *parts]) if parts else base_package
        modules[module_name] = (path, is_package)
    return modules


def _resolve_import_from(current_module: str, is_package: bool, node: ast.ImportFrom) -> tuple[str, list[str]]:
    """Преобразует узел `from ... import ...` в базовый путь модуля и список импортируемых целей."""
    if node.level > 0:
        package = current_module if is_package else current_module.rsplit(".", 1)[0]
        package_parts = package.split(".")
        anchor_depth = max(0, len(package_parts) - node.level + 1)
        anchor = ".".join(package_parts[:anchor_depth])
        if node.module:
            base = f"{anchor}.{node.module}" if anchor else node.module
        else:
            base = anchor
    else:
        base = node.module or ""
    candidates = [f"{base}.{alias.name}" if base else alias.name for alias in node.names]
    return base, candidates


def _is_under_prefix(module_name: str, prefix: str) -> bool:
    """Проверяет, совпадает ли имя модуля с префиксом пакета или лежит внутри него."""
    return module_name == prefix or module_name.startswith(f"{prefix}.")


def _check_dependency(
    source_module: str,
    imported: str,
    symbol: str,
    base_package: str,
    violations: list[ArchitectureViolation],
) -> None:
    """Проверяет одно ребро импорта на соответствие архитектурным границам `src/admin/servers`."""
    workers_prefix = f"{base_package}.rag.workers"
    shared_prefix = f"{base_package}.shared"
    app_prefix = f"{base_package}.app"
    app_services_prefix = f"{base_package}.app.services"
    app_entrypoint = f"{base_package}.app.app"
    rag_prefix = f"{base_package}.rag"
    rag_api_prefix = f"{base_package}.rag.api"
    app_routers_prefix = f"{base_package}.app.routers"
    rag_routers_prefix = f"{base_package}.rag.api.routers"

    # 1. shared, app и rag.api не зависят от rag.workers.
    if (
        _is_under_prefix(source_module, shared_prefix)
        or _is_under_prefix(source_module, app_prefix)
        or _is_under_prefix(source_module, rag_api_prefix)
    ) and _is_under_prefix(imported, workers_prefix):
        violations.append(
            ArchitectureViolation(
                boundary="no-workers-dependency-inversion",
                source=source_module,
                dependency=imported,
                symbol=symbol,
            )
        )

    # 1a. app-server не зависит от контура rag (api, engine, workers).
    if _is_under_prefix(source_module, app_prefix) and _is_under_prefix(imported, rag_prefix):
        violations.append(
            ArchitectureViolation(
                boundary="no-app-to-rag-imports",
                source=source_module,
                dependency=imported,
                symbol=symbol,
            )
        )

    # 1b. shared не зависит от контуров rag и app.
    if _is_under_prefix(source_module, shared_prefix) and (
        _is_under_prefix(imported, rag_prefix) or _is_under_prefix(imported, app_prefix)
    ):
        violations.append(
            ArchitectureViolation(
                boundary="no-shared-to-rag-or-app-imports",
                source=source_module,
                dependency=imported,
                symbol=symbol,
            )
        )

    # 1c. app.services не зависит от точки входа app.app (исключает цикл инициализации).
    if _is_under_prefix(source_module, app_services_prefix) and _is_under_prefix(imported, app_entrypoint):
        violations.append(
            ArchitectureViolation(
                boundary="no-app-services-to-app-imports",
                source=source_module,
                dependency=imported,
                symbol=symbol,
            )
        )

    # 2. Роутеры app не импортируют друг друга.
    if _is_under_prefix(source_module, app_routers_prefix) and source_module != app_routers_prefix:
        if _is_under_prefix(imported, app_routers_prefix) and not _is_under_prefix(imported, source_module):
            violations.append(
                ArchitectureViolation(
                    boundary="no-app-cross-router-imports",
                    source=source_module,
                    dependency=imported,
                    symbol=symbol,
                )
            )

    # 3. Роутеры rag.api не импортируют друг друга.
    if _is_under_prefix(source_module, rag_routers_prefix) and source_module != rag_routers_prefix:
        if _is_under_prefix(imported, rag_routers_prefix) and not _is_under_prefix(imported, source_module):
            violations.append(
                ArchitectureViolation(
                    boundary="no-rag-cross-router-imports",
                    source=source_module,
                    dependency=imported,
                    symbol=symbol,
                )
            )


def analyze_servers_architecture(
    root: Path,
    *,
    base_package: str = SERVERS_PACKAGE,
) -> list[ArchitectureViolation]:
    """Строит AST-анализ импортов `src/admin/servers/` и возвращает список нарушений границ."""
    modules = _iter_python_modules(root, base_package)
    violations: list[ArchitectureViolation] = []

    for module_name, (path, is_package) in modules.items():
        source_text = path.read_text(encoding="utf-8")
        tree = ast.parse(source_text, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    _check_dependency(module_name, alias.name, alias.name, base_package, violations)
            elif isinstance(node, ast.ImportFrom):
                base, candidates = _resolve_import_from(module_name, is_package, node)
                if base:
                    _check_dependency(module_name, base, base, base_package, violations)
                for candidate in candidates:
                    symbol = candidate.rsplit(".", 1)[-1]
                    _check_dependency(module_name, candidate, symbol, base_package, violations)

    # Убираем дубликаты при совпадении базового и символьного пути.
    return list(dict.fromkeys(violations))


def test_admin_servers_architecture_boundaries() -> None:
    """Проверяет отсутствие инверсии зависимостей на воркеры и межроутерных импортов."""
    violations = analyze_servers_architecture(SERVERS_ROOT, base_package=SERVERS_PACKAGE)
    assert not violations, "Нарушены архитектурные границы `src/admin/servers/`:\n" + _format_violations(violations)


def test_architecture_detects_workers_import_from_shared_and_app(tmp_path: Path) -> None:
    """Обнаруживает запрещённый импорт `rag.workers` из `shared/` и `app/`."""
    (tmp_path / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "shared").mkdir()
    (tmp_path / "shared" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "shared" / "store.py").write_text(
        "from sample_servers.rag.workers.shared.worker_store import connect\n",
        encoding="utf-8",
    )
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "app" / "service.py").write_text(
        "import sample_servers.rag.workers.documents.worker\n",
        encoding="utf-8",
    )

    violations = analyze_servers_architecture(tmp_path, base_package="sample_servers")
    report = _format_violations(violations)
    boundaries = [item.boundary for item in violations]
    assert boundaries.count("no-workers-dependency-inversion") >= 2, report
    assert "sample_servers.shared.store" in report
    assert "sample_servers.app.service" in report


def test_architecture_detects_app_cross_router_import(tmp_path: Path) -> None:
    """Обнаруживает абсолютный и относительный межроутерный импорт в `app/routers/`."""
    routers_dir = tmp_path / "app" / "routers"
    routers_dir.mkdir(parents=True)
    (tmp_path / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "app" / "__init__.py").write_text("", encoding="utf-8")
    (routers_dir / "__init__.py").write_text("", encoding="utf-8")
    (routers_dir / "auth.py").write_text(
        "from sample_servers.app.routers.two_factor import helper\n",
        encoding="utf-8",
    )
    (routers_dir / "two_factor.py").write_text(
        "from . import auth\n",
        encoding="utf-8",
    )

    violations = analyze_servers_architecture(tmp_path, base_package="sample_servers")
    report = _format_violations(violations)
    cross = [item for item in violations if item.boundary == "no-app-cross-router-imports"]
    assert len(cross) >= 2, report
    assert "sample_servers.app.routers.auth" in report
    assert "sample_servers.app.routers.two_factor" in report


def test_architecture_detects_rag_cross_router_import(tmp_path: Path) -> None:
    """Обнаруживает межроутерный импорт в `rag/api/routers/`."""
    routers_dir = tmp_path / "rag" / "api" / "routers"
    routers_dir.mkdir(parents=True)
    (tmp_path / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "rag" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "rag" / "api" / "__init__.py").write_text("", encoding="utf-8")
    (routers_dir / "__init__.py").write_text("", encoding="utf-8")
    (routers_dir / "search.py").write_text(
        "from .runtime import runtime_report\n",
        encoding="utf-8",
    )
    (routers_dir / "runtime.py").write_text("", encoding="utf-8")

    violations = analyze_servers_architecture(tmp_path, base_package="sample_servers")
    report = _format_violations(violations)
    assert any(item.boundary == "no-rag-cross-router-imports" for item in violations), report
    assert "sample_servers.rag.api.routers.search" in report


def test_architecture_detects_shared_to_rag_or_app_and_services_to_app(tmp_path: Path) -> None:
    """Обнаруживает импорты `rag`/`app` из `shared/` и импорт `app.app` из `app/services/`."""
    (tmp_path / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "shared").mkdir()
    (tmp_path / "shared" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "shared" / "bad_rag.py").write_text(
        "from sample_servers.rag.engine import validity\n",
        encoding="utf-8",
    )
    (tmp_path / "shared" / "bad_app.py").write_text(
        "from sample_servers.app.security import settings\n",
        encoding="utf-8",
    )
    services_dir = tmp_path / "app" / "services"
    services_dir.mkdir(parents=True)
    (tmp_path / "app" / "__init__.py").write_text("", encoding="utf-8")
    (services_dir / "__init__.py").write_text("", encoding="utf-8")
    (services_dir / "store.py").write_text(
        "from sample_servers.app.app import minio_client\n",
        encoding="utf-8",
    )

    violations = analyze_servers_architecture(tmp_path, base_package="sample_servers")
    report = _format_violations(violations)
    shared_violations = [item for item in violations if item.boundary == "no-shared-to-rag-or-app-imports"]
    services_violations = [item for item in violations if item.boundary == "no-app-services-to-app-imports"]
    assert len(shared_violations) >= 2, report
    assert len(services_violations) >= 1, report
    assert "sample_servers.shared.bad_rag" in report
    assert "sample_servers.shared.bad_app" in report
    assert "sample_servers.app.services.store" in report
