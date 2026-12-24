"""Проверяет архитектурные границы Python-бэкенда, C#-оболочки, IPC и очереди заданий."""

from __future__ import annotations

import ast
import asyncio
from dataclasses import dataclass
import json
from pathlib import Path
import re
import secrets
from threading import Event
from time import monotonic, sleep
from typing import Any
from unittest.mock import Mock
from uuid import uuid4
import xml.etree.ElementTree as ET

from fastapi.testclient import TestClient
import pytest
import requests

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = REPO_ROOT / "src" / "admin" / "client" / "backend"
BACKEND_PACKAGE = "src.admin.client.backend"
BACKEND_SPEC = REPO_ROOT / "src" / "admin" / "client" / "scripts" / "backend" / "admin-backend.spec"
DESKTOP_CSPROJ = REPO_ROOT / "src" / "admin" / "client" / "frontend" / "desktop" / "FinancialAdmin.csproj"

EXCLUDED_PYTHON_DIRS = frozenset({"build", "dist", "__pycache__", ".venv"})
EXCLUDED_CSHARP_DIRS = frozenset({"bin", "obj"})

PLATFORM_LIBRARIES = frozenset(
    {
        "winreg",
        "msvcrt",
        "ctypes",
        "objc",
        "Security",
        "CoreFoundation",
        "secretstorage",
        "dbus",
        "fcntl",
        "termios",
    }
)
PLATFORM_MODULE_PREFIXES = ("platforms.windows", "platforms.macos", "platforms.linux")
TEST_SWITCH_TOKENS = ("FINANCIAL_AI_ALLOW_TEST_BRIDGES", "isolated_backend")

CSHARP_HTTP_TRANSPORT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("new HttpClient", re.compile(r"\bnew\s+(?:System\.Net\.Http\.)?HttpClient\b")),
    ("HttpClient = new(", re.compile(r"\b(?:System\.Net\.Http\.)?HttpClient\b[^;=\n]*=\s*new\s*\(")),
    ("System.Net.Http.HttpClient", re.compile(r"\bSystem\.Net\.Http\.HttpClient\b")),
    ("new SocketsHttpHandler", re.compile(r"\bnew\s+(?:System\.Net\.Http\.)?SocketsHttpHandler\b")),
    ("new HttpClientHandler", re.compile(r"\bnew\s+(?:System\.Net\.Http\.)?HttpClientHandler\b")),
    ("HttpMessageInvoker", re.compile(r"\bHttpMessageInvoker\b")),
    ("ClientWebSocket", re.compile(r"\bClientWebSocket\b")),
    ("WebRequest", re.compile(r"\bWebRequest\b")),
    ("HttpWebRequest", re.compile(r"\bHttpWebRequest\b")),
)
CSHARP_FORBIDDEN_UI_SYMBOLS: tuple[str, ...] = (
    "X509Store",
    "X509Certificate",
    "SslStream",
    "ClientCertificates",
    "access_token",
    "refresh_token",
    "Authorization",
    "Bearer",
    "FINANCIAL_AI_ALLOW_TEST_BRIDGES",
    "ApiStub",
    "isolated_backend",
)
CSHARP_IPC_REQUIRED_LITERALS: tuple[str, ...] = (
    "127.0.0.1",
    "X-Local-Secret",
    "UseProxy = false",
    "AllowAutoRedirect = false",
)
CSHARP_IPC_FORBIDDEN_LITERALS: tuple[str, ...] = ("?secret=", "&secret=")

SECRET_FIELD_NAMES = frozenset(
    {
        "access_token",
        "refresh_token",
        "local_secret",
        "password",
        "private_key",
        "totp_secret",
    }
)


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
    """Находит все исходные модули Python в каталоге с исключением сборочных и служебных папок."""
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


def _resolve_internal_target(target: str, modules: dict[str, tuple[Path, bool]]) -> str | None:
    """Находит ближайший существующий внутренний модуль для указанного импорта."""
    probe = target
    while probe:
        if probe in modules:
            return probe
        if "." not in probe:
            return None
        probe = probe.rsplit(".", 1)[0]
    return None


def _is_platform_adapter_module(module_name: str, base_package: str) -> bool:
    """Определяет, принадлежит ли модуль пакету платформенных адаптеров `platforms/`."""
    prefix = f"{base_package}.platforms"
    return module_name == prefix or module_name.startswith(f"{prefix}.")


def _check_python_platform_boundary(
    module_name: str,
    base_package: str,
    imported: str,
    symbol: str,
    violations: list[ArchitectureViolation],
) -> None:
    """Фиксирует прямой импорт платформенных библиотек или ОС-адаптеров из общих модулей."""
    if _is_platform_adapter_module(module_name, base_package):
        return
    top_level = imported.split(".", 1)[0]
    if top_level in PLATFORM_LIBRARIES:
        violations.append(
            ArchitectureViolation(
                boundary="python-platform-isolation",
                source=module_name,
                dependency=imported,
                symbol=symbol,
            )
        )
        return
    for suffix in PLATFORM_MODULE_PREFIXES:
        full_prefix = f"{base_package}.{suffix}"
        if imported == full_prefix or imported.startswith(f"{full_prefix}."):
            violations.append(
                ArchitectureViolation(
                    boundary="python-platform-isolation",
                    source=module_name,
                    dependency=imported,
                    symbol=symbol,
                )
            )
            return


def _check_python_tests_boundary(
    module_name: str,
    imported: str,
    symbol: str,
    violations: list[ArchitectureViolation],
) -> None:
    """Фиксирует зависимость рабочего кода от пакета `tests`."""
    if imported == "tests" or imported.startswith("tests."):
        violations.append(
            ArchitectureViolation(
                boundary="python-no-tests-dependency",
                source=module_name,
                dependency=imported,
                symbol=symbol,
            )
        )


def _find_import_cycles(graph: dict[str, set[str]]) -> list[list[str]]:
    """Находит циклы импортов в ориентированном графе модулей."""
    state: dict[str, int] = {}
    stack: list[str] = []
    cycles: list[list[str]] = []
    seen_cycles: set[tuple[str, ...]] = set()

    def dfs(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for neighbor in sorted(graph[node]):
            neighbor_state = state.get(neighbor, 0)
            if neighbor_state == 0:
                dfs(neighbor)
            elif neighbor_state == 1:
                cycle = stack[stack.index(neighbor) :]
                canonical = min(tuple(cycle[i:] + cycle[:i]) for i in range(len(cycle)))
                if canonical not in seen_cycles:
                    seen_cycles.add(canonical)
                    cycles.append([*cycle, neighbor])
        stack.pop()
        state[node] = 2

    for module_name in sorted(graph):
        if state.get(module_name, 0) == 0:
            dfs(module_name)
    return cycles


def analyze_python_architecture(
    root: Path,
    *,
    base_package: str = BACKEND_PACKAGE,
    spec_paths: tuple[Path, ...] = (),
) -> list[ArchitectureViolation]:
    """Строит AST-граф импортов Python и проверяет архитектурные границы рабочего кода."""
    modules = _iter_python_modules(root, base_package)
    graph: dict[str, set[str]] = {module_name: set() for module_name in modules}
    violations: list[ArchitectureViolation] = []

    for module_name, (path, is_package) in modules.items():
        source_text = path.read_text(encoding="utf-8")
        tree = ast.parse(source_text, filename=str(path))
        for token in TEST_SWITCH_TOKENS:
            if token in source_text:
                violations.append(
                    ArchitectureViolation(
                        boundary="python-no-test-switches",
                        source=module_name,
                        dependency=str(path),
                        symbol=token,
                    )
                )

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported = alias.name
                    _check_python_platform_boundary(module_name, base_package, imported, imported, violations)
                    _check_python_tests_boundary(module_name, imported, imported, violations)
                    internal = _resolve_internal_target(imported, modules)
                    if internal is not None and internal != module_name:
                        graph[module_name].add(internal)
            elif isinstance(node, ast.ImportFrom):
                base, candidates = _resolve_import_from(module_name, is_package, node)
                for candidate in candidates:
                    symbol = candidate.rsplit(".", 1)[-1]
                    _check_python_platform_boundary(module_name, base_package, candidate, symbol, violations)
                    _check_python_tests_boundary(module_name, candidate, symbol, violations)
                    internal = _resolve_internal_target(candidate, modules)
                    if internal is None and base:
                        internal = _resolve_internal_target(base, modules)
                    if internal is not None and internal != module_name:
                        graph[module_name].add(internal)

    for cycle in _find_import_cycles(graph):
        violations.append(
            ArchitectureViolation(
                boundary="python-no-import-cycles",
                source=cycle[0],
                dependency=" -> ".join(cycle),
                symbol=cycle[-1],
            )
        )

    for spec_path in spec_paths:
        spec_text = spec_path.read_text(encoding="utf-8")
        for token in TEST_SWITCH_TOKENS:
            if token in spec_text:
                violations.append(
                    ArchitectureViolation(
                        boundary="python-no-test-switches",
                        source=spec_path.name,
                        dependency=str(spec_path),
                        symbol=token,
                    )
                )

    return violations


def _expand_msbuild_glob(project_dir: Path, pattern: str) -> list[Path]:
    """Разворачивает путь или маску `<Compile Include=...>` относительно каталога `.csproj`."""
    normalized = pattern.replace("\\", "/")
    parts = normalized.split("/")
    anchor = project_dir
    index = 0
    while index < len(parts) and parts[index] in {".", ".."}:
        anchor = anchor / parts[index]
        index += 1
    anchor = anchor.resolve()
    remainder = "/".join(parts[index:])
    if not remainder:
        return []
    if "*" in remainder or "?" in remainder:
        return sorted(path.resolve() for path in anchor.glob(remainder) if path.is_file())
    candidate = (anchor / remainder).resolve()
    return [candidate] if candidate.is_file() else []


def collect_csproj_csharp_files(csproj_path: Path) -> list[Path]:
    """Собирает все исходные `.cs` файлы проекта, включая `<Compile Include=...>`."""
    project_dir = csproj_path.parent.resolve()
    files: set[Path] = set()
    for path in project_dir.rglob("*.cs"):
        rel_parts = path.relative_to(project_dir).parts
        if any(part in EXCLUDED_CSHARP_DIRS for part in rel_parts):
            continue
        files.add(path.resolve())

    tree = ET.parse(csproj_path)
    root = tree.getroot()
    for element in root.iter():
        tag = element.tag.rsplit("}", 1)[-1]
        if tag != "Compile":
            continue
        include_attr = element.attrib.get("Include")
        if include_attr:
            for item in include_attr.split(";"):
                pattern = item.strip()
                if pattern:
                    files.update(_expand_msbuild_glob(project_dir, pattern))
        remove_attr = element.attrib.get("Remove")
        if remove_attr:
            for item in remove_attr.split(";"):
                pattern = item.strip()
                if pattern:
                    files.difference_update(_expand_msbuild_glob(project_dir, pattern))

    return sorted(files)


def _strip_csharp_comments(source: str) -> str:
    """Удаляет однострочные и многострочные комментарии C#, сохраняя строковые литералы."""
    result: list[str] = []
    i = 0
    length = len(source)
    while i < length:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < length else ""
        if ch == "@" and nxt == '"':
            result.append('@"')
            i += 2
            while i < length:
                if source[i] == '"':
                    if i + 1 < length and source[i + 1] == '"':
                        result.append('""')
                        i += 2
                        continue
                    result.append('"')
                    i += 1
                    break
                result.append(source[i])
                i += 1
            continue
        if ch == "'":
            result.append("'")
            i += 1
            while i < length:
                if source[i] == "\\" and i + 1 < length:
                    result.append(source[i : i + 2])
                    i += 2
                    continue
                result.append(source[i])
                if source[i] == "'":
                    i += 1
                    break
                i += 1
            continue
        if ch == '"':
            result.append('"')
            i += 1
            while i < length:
                if source[i] == "\\" and i + 1 < length:
                    result.append(source[i : i + 2])
                    i += 2
                    continue
                result.append(source[i])
                if source[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < length and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < length and not (source[i] == "*" and source[i + 1] == "/"):
                i += 1
            i += 2
            continue
        result.append(ch)
        i += 1
    return "".join(result)


def analyze_csharp_architecture(csproj_path: Path) -> list[ArchitectureViolation]:
    """Проверяет изоляцию HTTP-транспорта, запрещённые символы UI и инварианты слоя IPC в C#."""
    files = collect_csproj_csharp_files(csproj_path)
    violations: list[ArchitectureViolation] = []
    ipc_files = [path for path in files if path.name == "LocalApi.cs"]
    if not ipc_files:
        violations.append(
            ArchitectureViolation(
                boundary="csharp-ipc-layer",
                source=str(csproj_path),
                dependency="LocalApi.cs",
                symbol="LocalApi.cs",
            )
        )

    for path in files:
        code = _strip_csharp_comments(path.read_text(encoding="utf-8"))
        is_ipc = path.name == "LocalApi.cs"

        if not is_ipc:
            for symbol, pattern in CSHARP_HTTP_TRANSPORT_PATTERNS:
                if pattern.search(code):
                    violations.append(
                        ArchitectureViolation(
                            boundary="csharp-http-transport-isolation",
                            source=str(path),
                            dependency="System.Net.Http",
                            symbol=symbol,
                        )
                    )

        for symbol in CSHARP_FORBIDDEN_UI_SYMBOLS:
            if re.search(rf"\b{re.escape(symbol)}\b", code):
                violations.append(
                    ArchitectureViolation(
                        boundary="csharp-ui-zero-trust",
                        source=str(path),
                        dependency="forbidden-security-or-test-symbol",
                        symbol=symbol,
                    )
                )

        if is_ipc:
            for required in CSHARP_IPC_REQUIRED_LITERALS:
                if required not in code:
                    violations.append(
                        ArchitectureViolation(
                            boundary="csharp-ipc-hardening",
                            source=str(path),
                            dependency="LocalApi",
                            symbol=required,
                        )
                    )
            for forbidden in CSHARP_IPC_FORBIDDEN_LITERALS:
                if forbidden in code:
                    violations.append(
                        ArchitectureViolation(
                            boundary="csharp-ipc-hardening",
                            source=str(path),
                            dependency="LocalApi",
                            symbol=forbidden,
                        )
                    )

    return violations


def _find_secret_leaks(payload: Any, secret_values: set[str], prefix: str = "$") -> list[str]:
    """Рекурсивно ищет секретные имена ключей и известные секретные значения в JSON-ответе."""
    leaks: list[str] = []
    if isinstance(payload, dict):
        for key, value in payload.items():
            key_str = str(key)
            path = f"{prefix}.{key_str}"
            if key_str.lower() in SECRET_FIELD_NAMES:
                leaks.append(f"secret-key:{path}")
            leaks.extend(_find_secret_leaks(value, secret_values, path))
    elif isinstance(payload, list):
        for index, item in enumerate(payload):
            leaks.extend(_find_secret_leaks(item, secret_values, f"{prefix}[{index}]"))
    elif isinstance(payload, str):
        lowered = payload.lower()
        for name in SECRET_FIELD_NAMES:
            if name in lowered:
                leaks.append(f"secret-token:{prefix}:{name}")
        for secret_value in secret_values:
            if secret_value and secret_value in payload:
                leaks.append(f"secret-value:{prefix}")
    return leaks


# ---------------------------------------------------------------------------
# 1. Граф импортов Python (`src/admin/client/backend`)
# ---------------------------------------------------------------------------


def test_python_backend_architecture_boundaries() -> None:
    """Проверяет отсутствие циклов, платформенных утечек, зависимостей от тестов и тестовых флагов."""
    violations = analyze_python_architecture(
        BACKEND_ROOT,
        base_package=BACKEND_PACKAGE,
        spec_paths=(BACKEND_SPEC,),
    )
    assert not violations, "Нарушены архитектурные границы Python-бэкенда:\n" + _format_violations(violations)


def test_python_architecture_detects_import_cycle(tmp_path: Path) -> None:
    """Обнаруживает намеренный цикл импортов и указывает границу и цепочку модулей."""
    (tmp_path / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "alpha.py").write_text("from .beta import value\n", encoding="utf-8")
    (tmp_path / "beta.py").write_text("from .alpha import value\n", encoding="utf-8")

    violations = analyze_python_architecture(tmp_path, base_package="sample_backend")
    report = _format_violations(violations)
    assert any(item.boundary == "python-no-import-cycles" for item in violations), report
    assert "sample_backend.alpha" in report and "sample_backend.beta" in report


def test_python_architecture_detects_platform_import_outside_platforms(tmp_path: Path) -> None:
    """Обнаруживает прямой импорт платформенной библиотеки и ОС-модуля вне каталога `platforms/`."""
    (tmp_path / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "platforms" / "windows").mkdir(parents=True)
    (tmp_path / "platforms" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "platforms" / "windows" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "platforms" / "windows" / "native.py").write_text("import winreg\n", encoding="utf-8")
    (tmp_path / "common_feature.py").write_text(
        "import ctypes\nfrom .platforms.windows import native\n",
        encoding="utf-8",
    )

    violations = analyze_python_architecture(tmp_path, base_package="sample_backend")
    report = _format_violations(violations)
    platform_violations = [item for item in violations if item.boundary == "python-platform-isolation"]
    assert len(platform_violations) >= 2, report
    assert "sample_backend.common_feature" in report
    assert "ctypes" in report
    assert "sample_backend.platforms.windows" in report
    assert all(item.source != "sample_backend.platforms.windows.native" for item in platform_violations)


def test_python_architecture_detects_tests_dependency(tmp_path: Path) -> None:
    """Обнаруживает зависимость рабочего модуля Python от пакета `tests`."""
    (tmp_path / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "leak.py").write_text("from tests.helpers import stub\n", encoding="utf-8")

    violations = analyze_python_architecture(tmp_path, base_package="sample_backend")
    report = _format_violations(violations)
    assert any(item.boundary == "python-no-tests-dependency" for item in violations), report
    assert "sample_backend.leak" in report and "tests.helpers" in report


def test_python_architecture_detects_test_switches(tmp_path: Path) -> None:
    """Обнаруживает тестовые переключатели в рабочем коде Python и в spec-файле сборки."""
    (tmp_path / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "bridge.py").write_text(
        "import os\nENABLED = os.getenv('FINANCIAL_AI_ALLOW_TEST_BRIDGES') == '1'\n",
        encoding="utf-8",
    )
    spec = tmp_path / "admin-backend.spec"
    spec.write_text("hiddenimports = ['isolated_backend']\n", encoding="utf-8")

    violations = analyze_python_architecture(tmp_path, base_package="sample_backend", spec_paths=(spec,))
    report = _format_violations(violations)
    switch_violations = [item for item in violations if item.boundary == "python-no-test-switches"]
    assert len(switch_violations) == 2, report
    assert "FINANCIAL_AI_ALLOW_TEST_BRIDGES" in report
    assert "isolated_backend" in report


def test_python_architecture_allows_moving_module_to_neighbor_folder(tmp_path: Path) -> None:
    """Не даёт ложного срабатывания при переносе общего модуля в соседнюю папку без нарушения контракта."""
    (tmp_path / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "platforms").mkdir()
    (tmp_path / "platforms" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "platforms" / "adapter.py").write_text("import fcntl\n", encoding="utf-8")
    (tmp_path / "feature_moved").mkdir()
    (tmp_path / "feature_moved" / "__init__.py").write_text("", encoding="utf-8")
    (tmp_path / "feature_moved" / "service.py").write_text(
        "from ..platforms import adapter\n",
        encoding="utf-8",
    )

    violations = analyze_python_architecture(tmp_path, base_package="sample_backend")
    assert violations == []


# ---------------------------------------------------------------------------
# 2. Статический анализ зависимостей C# (`src/admin/client/frontend/desktop`)
# ---------------------------------------------------------------------------


def _write_minimal_csharp_project(root: Path, *, ipc_body: str | None = None) -> Path:
    """Создаёт изолированный минимальный C#-проект с валидным слоем IPC для тестов правил."""
    desktop = root / "desktop"
    shared = root / "shared"
    (desktop / "Features" / "Overview").mkdir(parents=True)
    shared.mkdir(parents=True)
    csproj = desktop / "FinancialAdmin.csproj"
    csproj.write_text(
        (
            '<Project Sdk="Microsoft.NET.Sdk">\n'
            "  <ItemGroup>\n"
            '    <Compile Include="../shared/LocalApi.cs" Link="LocalApi.cs" />\n'
            "  </ItemGroup>\n"
            "</Project>\n"
        ),
        encoding="utf-8",
    )
    default_ipc = (
        "namespace FinancialAdmin;\n"
        "internal sealed class LocalApi {\n"
        "  private readonly HttpClient client = new HttpClient(new SocketsHttpHandler {\n"
        "    AllowAutoRedirect = false,\n"
        "    UseProxy = false,\n"
        "  }) { BaseAddress = new Uri(\"http://127.0.0.1:8000/\") };\n"
        "  public LocalApi(string secret) { client.DefaultRequestHeaders.Add(\"X-Local-Secret\", secret); }\n"
        "}\n"
    )
    (shared / "LocalApi.cs").write_text(ipc_body if ipc_body is not None else default_ipc, encoding="utf-8")
    (desktop / "Features" / "Overview" / "OverviewViewModel.cs").write_text(
        "namespace FinancialAdmin;\ninternal sealed class OverviewViewModel {}\n",
        encoding="utf-8",
    )
    return csproj


def test_csharp_desktop_architecture_boundaries() -> None:
    """Проверяет реальный C#-проект desktop на изоляцию HTTP, отсутствие секретов/PKI и hardening IPC."""
    violations = analyze_csharp_architecture(DESKTOP_CSPROJ)
    assert not violations, "Нарушены архитектурные границы C#-оболочки:\n" + _format_violations(violations)


def test_csharp_architecture_detects_http_client_in_features(tmp_path: Path) -> None:
    """Обнаруживает создание `new HttpClient()` в слое `Features/` вне `LocalApi.cs`."""
    csproj = _write_minimal_csharp_project(tmp_path)
    bad_file = tmp_path / "desktop" / "Features" / "Overview" / "LeakyViewModel.cs"
    bad_file.write_text(
        "namespace FinancialAdmin;\ninternal sealed class LeakyViewModel { object x = new HttpClient(); }\n",
        encoding="utf-8",
    )

    violations = analyze_csharp_architecture(csproj)
    report = _format_violations(violations)
    assert any(item.boundary == "csharp-http-transport-isolation" for item in violations), report
    assert "LeakyViewModel.cs" in report and "new HttpClient" in report


def test_csharp_architecture_detects_x509_store_in_ui(tmp_path: Path) -> None:
    """Обнаруживает обращение к `X509Store` в UI-коде."""
    csproj = _write_minimal_csharp_project(tmp_path)
    bad_file = tmp_path / "desktop" / "Features" / "Overview" / "CertViewModel.cs"
    bad_file.write_text(
        "namespace FinancialAdmin;\ninternal sealed class CertViewModel { object s = typeof(X509Store); }\n",
        encoding="utf-8",
    )

    violations = analyze_csharp_architecture(csproj)
    report = _format_violations(violations)
    assert any(item.boundary == "csharp-ui-zero-trust" for item in violations), report
    assert "CertViewModel.cs" in report and "X509Store" in report


def test_csharp_architecture_detects_access_token_leak(tmp_path: Path) -> None:
    """Обнаруживает утечку `access_token` в C#-исходниках UI."""
    csproj = _write_minimal_csharp_project(tmp_path)
    bad_file = tmp_path / "desktop" / "Features" / "Overview" / "AuthLeak.cs"
    bad_file.write_text(
        'namespace FinancialAdmin;\ninternal sealed class AuthLeak { string k = "access_token"; }\n',
        encoding="utf-8",
    )

    violations = analyze_csharp_architecture(csproj)
    report = _format_violations(violations)
    assert any(item.boundary == "csharp-ui-zero-trust" for item in violations), report
    assert "AuthLeak.cs" in report and "access_token" in report


def test_csharp_architecture_detects_redirect_in_ipc(tmp_path: Path) -> None:
    """Обнаруживает отсутствие `AllowAutoRedirect = false` в слое IPC (`LocalApi.cs`)."""
    bad_ipc = (
        "namespace FinancialAdmin;\n"
        "internal sealed class LocalApi {\n"
        "  private readonly HttpClient client = new HttpClient(new SocketsHttpHandler {\n"
        "    AllowAutoRedirect = true,\n"
        "    UseProxy = false,\n"
        "  }) { BaseAddress = new Uri(\"http://127.0.0.1:8000/\") };\n"
        "  public LocalApi(string secret) { client.DefaultRequestHeaders.Add(\"X-Local-Secret\", secret); }\n"
        "}\n"
    )
    csproj = _write_minimal_csharp_project(tmp_path, ipc_body=bad_ipc)

    violations = analyze_csharp_architecture(csproj)
    report = _format_violations(violations)
    assert any(item.boundary == "csharp-ipc-hardening" for item in violations), report
    assert "LocalApi.cs" in report and "AllowAutoRedirect = false" in report


def test_csharp_architecture_allows_moving_screen_to_neighbor_folder(tmp_path: Path) -> None:
    """Не даёт ложного срабатывания при переносе экрана в соседнюю папку без нарушения контракта."""
    csproj = _write_minimal_csharp_project(tmp_path)
    moved_dir = tmp_path / "desktop" / "Screens" / "MovedSection"
    moved_dir.mkdir(parents=True)
    (moved_dir / "MovedView.axaml.cs").write_text(
        "namespace FinancialAdmin;\ninternal sealed class MovedView {}\n",
        encoding="utf-8",
    )

    violations = analyze_csharp_architecture(csproj)
    assert violations == []


# ---------------------------------------------------------------------------
# 3. Отсутствие секретов в ответах IPC и поведенческая граница очереди
# ---------------------------------------------------------------------------


def _make_json_response(payload: dict[str, Any], status_code: int = 200) -> requests.Response:
    """Создаёт синтетический `requests.Response` с JSON-телом для изолированного удалённого клиента."""
    response = requests.Response()
    response.status_code = status_code
    response._content = json.dumps(payload).encode("utf-8")
    response.headers["Content-Type"] = "application/json"
    return response


def _make_remote_mock() -> Mock:
    """Создаёт изолированный макет удалённого клиента с сериализуемыми ответами для SessionMonitor."""
    remote = Mock()
    remote.session = requests.Session()
    remote.public_identity.return_value = (1, True, "operator-1", "operator")
    remote.is_authenticated.return_value = True
    remote.has_bound_server.return_value = True
    remote.get_mtls_status.return_value = {"ready": True, "certificate_loaded": True, "needs_renewal": False}
    remote.probe_mtls.return_value = True
    remote.upload_credentials.return_value = ("https://test.invalid", "synthetic-bearer")
    return remote


def test_ipc_responses_contain_no_secrets(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Проверяет отсутствие секретных полей и значений в `/ipc/state` и рабочих ответах IPC."""
    from src.admin.client.backend.app import create_app

    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path / "station"))
    local_secret = f"local-{secrets.token_hex(16)}"
    access_token = f"access-{secrets.token_hex(16)}"
    refresh_token = f"refresh-{secrets.token_hex(16)}"
    password_value = f"pass-{secrets.token_hex(12)}"
    totp_secret = f"totp-{secrets.token_hex(12)}"

    remote = _make_remote_mock()
    remote.request.return_value = _make_json_response({"limit": 3})
    remote.access_token = access_token
    remote.refresh_token = refresh_token
    remote.password = password_value
    remote.totp_secret = totp_secret

    secret_values = {local_secret, access_token, refresh_token, password_value, totp_secret}
    with TestClient(create_app(local_secret, remote_client=remote), headers={"X-Local-Secret": local_secret}) as ipc:
        for route in ("/ipc/state", "/api/local/workstation", "/api/local/documents/processing-limit"):
            response = ipc.get(route)
            assert response.status_code == 200, (route, response.text)
            payload = response.json()
            leaks = _find_secret_leaks(payload, secret_values)
            assert not leaks, f"Обнаружена утечка секрета в ответе {route}: {leaks}"


def test_queue_boundary_same_command_survives_sse_close_and_limit_update(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверяет единую команду постановки, работу планировщика после закрытия SSE и смену лимита без UI."""
    from src.admin.client.backend.api import uploads
    from src.admin.client.backend.app import create_app
    from src.admin.client.backend.documents import temporary_files
    from src.admin.client.backend.documents.progress import progress_events
    from src.admin.document_processing.contracts.upload import Receipt

    monkeypatch.setenv("FAA_WORKSTATION_ROOT", str(tmp_path / "station"))
    incoming = tmp_path / "incoming"
    monkeypatch.setattr(temporary_files, "_root", lambda: incoming)

    server_limit = {"limit": 2}
    remote = _make_remote_mock()

    def fake_remote_request(method: str, path: str, **kwargs: Any) -> requests.Response:
        if path == "/api/documents/processing-limit" and method == "PUT":
            server_limit["limit"] = kwargs["json"]["limit"]
            return _make_json_response(server_limit)
        if path == "/api/documents/processing-limit" and method == "GET":
            return _make_json_response(server_limit)
        if path.startswith("/api/documents/registry/") and path.endswith("/status"):
            return _make_json_response({"status": "completed", "stage": "indexed", "publication": "published"})
        raise AssertionError(f"Неожиданный удалённый запрос: {method} {path}")

    remote.request.side_effect = fake_remote_request

    first_started = Event()
    second_started = Event()
    release_first = Event()
    upload_calls: list[str] = []

    def make_upload_client(*_args: Any, **_kwargs: Any) -> Mock:
        client = Mock(session=requests.Session(), active_upload_id=None)

        def fake_upload(
            source: Path,
            *,
            upload_id: str,
            **_extra: Any,
        ) -> Receipt:
            upload_calls.append(upload_id)
            if len(upload_calls) == 1:
                first_started.set()
                assert release_first.wait(timeout=10), "Тестовый барьер первой загрузки не был снят"
            elif len(upload_calls) == 2:
                second_started.set()
            return Receipt(
                upload_id=upload_id,
                receipt_id=str(uuid4()),
                revision_id=str(uuid4()),
                document_id=str(uuid4()),
                status="queued",
                route="extraction",
                reason=None,
                result_id=None,
                original_offset=source.stat().st_size,
                artifact_offset=0,
                manifest_sha256="0" * 64,
            )

        client.upload.side_effect = fake_upload
        return client

    monkeypatch.setattr(uploads, "get_active_windows_identity", Mock())
    monkeypatch.setattr(uploads, "create_upload_client", make_upload_client)

    secret = str(uuid4())
    app = create_app(secret, remote_client=remote)
    with TestClient(app, headers={"X-Local-Secret": secret}) as ipc:
        # 0. Ограничиваем слот передачи до 1, чтобы гарантированно проверить занятый обработчик.
        initial_limit = ipc.post(
            "/api/local/workstation",
            json={"action": "save", "location": "server", "model": "qwen3-vl-4b", "limit": 1, "transfer_limit": 1},
        )
        assert initial_limit.status_code == 200
        assert initial_limit.json()["limits"]["transfer"]["value"] == 1

        # 1. Первая постановка при свободном слоте через POST /api/local/process.
        first = ipc.post(
            "/api/local/process",
            data={"agent_name": "bank"},
            files={"file": ("first.txt", b"first document", "text/plain")},
        )
        assert first.status_code == 200
        first_job_id = first.json()["job_id"]
        assert first_started.wait(timeout=5), "Первое задание не дошло до обработчика"

        # 2. Вторая постановка при занятом слоте через ту же команду POST /api/local/process.
        second = ipc.post(
            "/api/local/process",
            data={"agent_name": "bank"},
            files={"file": ("second.txt", b"second document", "text/plain")},
        )
        assert second.status_code == 200
        second_job_id = second.json()["job_id"]
        assert second_job_id != first_job_id

        # Убеждаемся, что при transfer_limit=1 второе задание ждёт в очереди и не запущено.
        wait_deadline = monotonic() + 5.0
        while monotonic() < wait_deadline:
            jobs = {item["job_id"]: item["status"] for item in ipc.get("/ipc/state").json()["jobs"]}
            if jobs.get(second_job_id) == "waiting":
                break
            sleep(0.05)
        assert not second_started.wait(timeout=0.3), "Второе задание не должно стартовать при занятом слоте"
        assert len(upload_calls) == 1
        jobs_before_raise = {item["job_id"]: item["status"] for item in ipc.get("/ipc/state").json()["jobs"]}
        assert jobs_before_raise.get(second_job_id) == "waiting"

        # 3. Открываем SSE-подписку через progress_events, читаем первое событие и досрочно закрываем читателя.
        async def _read_first_sse_and_close() -> dict[str, Any]:
            job = app.state.jobs.get(first_job_id)
            assert job is not None
            stream = progress_events(app.state.monitor, job)
            try:
                async for chunk in stream:
                    if chunk.startswith("data:"):
                        return json.loads(chunk[5:])
            finally:
                await stream.aclose()
            raise AssertionError("Поток progress_events не выдал ни одного события")

        first_event = asyncio.run(_read_first_sse_and_close())
        assert first_event["status"] in {"receiving", "waiting", "processing", "transferring"}

        # 4. Повышаем transfer_limit без открытого экрана и проверяем реальное пробуждение планировщика.
        raised_limit = ipc.post(
            "/api/local/workstation",
            json={"action": "save", "location": "server", "model": "qwen3-vl-4b", "limit": 1, "transfer_limit": 2},
        )
        assert raised_limit.status_code == 200
        assert raised_limit.json()["limits"]["transfer"]["value"] == 2
        assert second_started.wait(timeout=5), "Планировщик не запустил второе задание после повышения transfer_limit"

        # 5. Отпускаем барьер первого задания и проверяем, что оба доходят до completed без открытого SSE.
        release_first.set()
        deadline = monotonic() + 10.0
        while monotonic() < deadline:
            jobs = {item["job_id"]: item["status"] for item in ipc.get("/ipc/state").json()["jobs"]}
            if jobs.get(first_job_id) == "completed" and jobs.get(second_job_id) == "completed":
                break
            sleep(0.05)
        else:
            pytest.fail(f"Задания не дошли до completed после закрытия SSE: {ipc.get('/ipc/state').json()['jobs']}")

        # 6. Изменение серверного лимита также действует через локальный IPC без открытого экрана.
        updated_server_limit = ipc.post("/api/local/documents/processing-limit", json={"limit": 5})
        assert updated_server_limit.status_code == 200
        assert updated_server_limit.json()["limit"] == 5
        assert updated_server_limit.json()["limits"]["server"]["value"] == 5
        assert ipc.get("/api/local/documents/processing-limit").json()["limit"] == 5
