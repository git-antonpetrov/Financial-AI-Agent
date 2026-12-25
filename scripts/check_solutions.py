"""Собирает решения Visual Studio по границам проектов и сверяет их с индексом Git."""

import argparse
import csv
import posixpath
import re
import subprocess
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath
from typing import NamedTuple

ROOT = Path(__file__).resolve().parents[1]
PROFILES = {
    "C": "Admin.Client",
    "S": "Admin.Servers",
    "D": "DocumentProcessing",
    "R": "AgentRuntime",
    "K": "Connectors",
    "P": "Platform",
    "U": "Tools",
    "T": "Tests",
}
PYTHON_TYPE = "888888a0-9f3d-457c-b088-3a5042f75d52"
DOTNET_EXTENSIONS = {".cs", ".xaml", ".axaml", ".ico"}
PYTHON_PROJECT_NAMES = {
    "Admin.Api": "Admin API",
    "Admin.Backend": "Local Backend",
    "Admin.Package": "Admin Package",
    "Admin.Shared": "Shared Server Modules",
    "Client.Scripts": "Client Build Scripts",
    "Common": "Shared Libraries",
    "Connectors": "Service Connectors",
    "Documents": "Document Processing Pipeline",
    "Pki": "Certificate Services",
    "Rag.Api": "RAG API",
    "Rag.Documents": "Document Worker",
    "Rag.Engine": "RAG Engine",
    "Rag.Vectors": "Vector Worker",
    "Rag.Workers.Shared": "RAG Worker Shared",
    "Runtime": "Agent Runtime Services",
    "Solutions": "Solution Generator",
    "Tests": "Python Tests",
    "Tools": "Repository Tools",
    "Workstation": "Workstation Tools",
}


class Group(NamedTuple):
    """Описывает границу проекта или папки с материалами решения."""

    name: str
    source: str
    profiles: str
    kind: str

    @property
    def project(self) -> str:
        """Возвращает путь к общему проекту от корня репозитория."""
        if self.kind == "csproj":
            return f"{self.source}/{self.name}.csproj"
        return f"solutions/python/{PYTHON_PROJECT_NAMES.get(self.name, self.name)}.pyproj"


def inventory() -> set[str]:
    """Берёт только файлы из индекса без локальных настроек и результатов сборок."""
    output = subprocess.check_output(["git", "ls-files", "-z"], cwd=ROOT)
    return set(output.decode("utf-8").split("\0")) - {""}


def assign(groups: list[Group], files: set[str]) -> dict[Group, list[str]]:
    """Закрепляет каждый путь за наиболее конкретным источником в реестре."""
    result: dict[Group, list[str]] = {}
    for group in groups:
        if (
            not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*", group.name)
            or not re.fullmatch(r"[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*", group.source)
            or any(part in {".", ".."} for part in group.source.split("/"))
            or len(set(group.profiles)) != len(group.profiles)
            or not group.profiles
            or set(group.profiles) - PROFILES.keys()
            or group.kind not in {"csproj", "pyproj", "items"}
        ):
            raise ValueError(f"Недопустимая группа: {group}")
        if any(group.source == other.source for other in result):
            raise ValueError(f"Повтор пути: {group.source}")
        result[group] = []
    ordered = sorted(groups, key=lambda group: len(group.source), reverse=True)
    for path in sorted(files):
        if path.endswith((".pyproj", ".slnx")):
            continue
        for group in ordered:
            if path == group.source or path.startswith(group.source + "/"):
                if path.endswith(".py") and group.kind != "pyproj":
                    raise ValueError(f"Нет проекта Python: {path}")
                if path.lower().endswith((".cs", ".xaml", ".axaml")) and group.kind != "csproj":
                    raise ValueError(f"Нет проекта .NET: {path}")
                if path.endswith(".csproj") and (group.kind != "csproj" or path != group.project):
                    raise ValueError(f"Нет проекта .NET: {path}")
                if group.kind == "csproj" and path not in {group.project, f"{group.source}/packages.lock.json"}:
                    if PurePosixPath(path).suffix.lower() not in DOTNET_EXTENSIONS:
                        raise ValueError(f"Не определён способ подключения файла к проекту .NET: {path}")
                result[group].append(path)
                break
        else:
            raise ValueError(f"Путь вне реестра: {path}")
    for group, paths in result.items():
        if not paths or group.kind == "csproj" and group.project not in paths:
            raise ValueError(f"Источник отсутствует: {group.source}")
    return result


def validate_table(members: dict[Group, list[str]], text: str) -> None:
    """Сверяет реальные пути и коды профилей в справочнике с владельцами исходников."""
    required = {
        group
        for group in members
        if group.source.startswith(("src/", "scripts", "tests")) or group.source in {".github", "docker-compose.yml"}
    }
    rows: set[tuple[str, ...]] = set()
    for line in text.splitlines():
        if not line.startswith("| `"):
            continue
        fields = [value.strip().strip("`") for value in line.strip("|").split("|")]
        if len(fields) < 7 or not all(fields[:7]):
            raise ValueError(f"Неполная строка таблицы: {line}")
        if tuple(fields) in rows:
            raise ValueError(f"Повтор строки таблицы: {line}")
        rows.add(tuple(fields))
        name, path, _, profiles = fields[:4]
        owners = [
            group
            for group, paths in members.items()
            if group.name == name and any(file == path or file.startswith(path + "/") for file in paths)
        ]
        if len(owners) != 1 or "".join(profiles.split()) != owners[0].profiles:
            raise ValueError(f"Проверьте путь и профили для {name}: {path}")
        if path == owners[0].source:
            required.discard(owners[0])
    if required:
        raise ValueError(f"Нет строк в таблице: {sorted(group.source for group in required)}")


def xml(root: ET.Element) -> str:
    """Обеспечивает одинаковый формат XML в Windows и Linux."""
    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="unicode") + "\n"


LABELS = {
    **{key.lower(): key for key in "AI API DB EN IPC LLM MCP OCR PDF PKI RAG RU TLS".split()},
    "src": "Source Code", "docs": "Documentation", "infra": "Infrastructure", "app": "Application",
    "deploy": "Deployment", "e2e": "End-to-End", "postgres": "PostgreSQL", "minio": "MinIO",
    "poi": "Apache POI", "lib": "Libraries", "db": "Database",
    "pki-and-tls": "PKI and TLS",
}
VIRTUAL_ROOTS = {
    ".agents": "Automation/AI Agents",
    ".codex": "Automation/AI Agents/Codex",
    ".cursor": "Automation/AI Agents/Cursor",
    ".gemini": "Automation/AI Agents/Gemini",
    ".github": "Automation/GitHub",
    ".github/workflows": "Automation/GitHub Actions",
    ".vscode": "Configuration/Development/VS Code",
    "solutions": "Configuration/Development/Visual Studio",
}
ROOT_FILES = {
    "README.md": "Documentation/Repository",
    "LICENSE": "Documentation/Repository",
    "AGENTS.md": "Automation/AI Agents",
    ".gitignore": "Configuration/Git",
    ".gitattributes": "Configuration/Git",
    ".flake8": "Configuration/Code Quality",
    "pyproject.toml": "Configuration/Code Quality",
    "pyrightconfig.json": "Configuration/Code Quality",
    "pytest.ini": "Configuration/Testing",
    "docker-compose.yml": "Configuration/Containers",
    ".dockerignore": "Configuration/Containers",
}


def label(name: str) -> str:
    """Оформляет имя каталога с учётом сокращений и названий продуктов."""
    words = re.split(r"[-_]+", name)
    return LABELS.get(name, " ".join(LABELS.get(word, word.capitalize()) for word in words))


def folder_name(directory: PurePosixPath) -> str:
    """Отображает физический каталог в общем дереве папок Visual Studio."""
    for parent in (directory, *directory.parents):
        if str(parent) in VIRTUAL_ROOTS:
            parts = directory.relative_to(parent).parts
            return "/".join([VIRTUAL_ROOTS[str(parent)], *map(label, parts)])
    return "/".join(map(label, directory.parts))


def project_directory(group: Group) -> PurePosixPath:
    """Находит каталог исходников, включая проекты для одиночных модулей."""
    source = PurePosixPath(group.source)
    return source.parent if group.source.endswith(".py") else source


def python_project_id(group: Group) -> uuid.UUID:
    """Связывает ProjectGuid и Id во всех решениях со стабильным именем группы."""
    return uuid.uuid5(uuid.NAMESPACE_URL, "Financial-AI-Agent/" + group.name)


def python_project(group: Group, paths: list[str]) -> str:
    """Ссылается на файлы вне каталога проекта без привязки к установленному Python."""
    root = ET.Element(
        "Project",
        ToolsVersion="4.0",
        DefaultTargets="Build",
        xmlns="http://schemas.microsoft.com/developer/msbuild/2003",
    )
    properties = ET.SubElement(root, "PropertyGroup")
    ET.SubElement(properties, "Configuration", Condition="'$(Configuration)' == ''").text = "Debug"
    ET.SubElement(properties, "SchemaVersion").text = "2.0"
    for key, value in {
        "ProjectGuid": "{" + str(python_project_id(group)).upper() + "}",
        "Name": PurePosixPath(group.project).stem,
        "ProjectHome": ".",
        "WorkingDirectory": "..\\..",
        "SearchPath": "..\\..\\",
        "OutputPath": ".",
        "LaunchProvider": "Standard Python launcher",
    }.items():
        ET.SubElement(properties, key).text = value
    for mode in ("Debug", "Release"):
        config = ET.SubElement(root, "PropertyGroup", Condition=f"'$(Configuration)' == '{mode}'")
        ET.SubElement(config, "DebugSymbols").text = "true"
        ET.SubElement(config, "EnableUnmanagedDebugging").text = "false"
    entries = ET.SubElement(root, "ItemGroup")
    directory = project_directory(group)
    links: set[str] = set()
    folders: dict[str, None] = {}
    for path in paths:
        link = path.replace("/", "\\")
        entry = ET.SubElement(entries, "Compile", Include="..\\..\\" + link)
        relative = PurePosixPath(path).relative_to(directory)
        prefix = ""
        for part in relative.parent.parts:
            prefix += label(part) + "\\"
            folders[prefix] = None
        display = prefix + relative.name
        if display.casefold() in links:
            raise ValueError(f"Повтор ссылки в {group.project}: {display}")
        links.add(display.casefold())
        ET.SubElement(entry, "Link").text = display
    # При сохранении проекта Visual Studio перечисляет папки в порядке появления ссылок.
    if folders:
        directories = ET.SubElement(root, "ItemGroup")
        for name in folders:
            ET.SubElement(directories, "Folder", Include=name)
    ET.SubElement(
        root,
        "Import",
        Project=r"$(MSBuildExtensionsPath32)\Microsoft\VisualStudio\v$(VisualStudioVersion)"
        r"\Python Tools\Microsoft.PythonTools.targets",
    )
    ET.SubElement(root, "Target", Name="BeforeBuild")
    ET.SubElement(root, "Target", Name="AfterBuild")
    return xml(root).removesuffix("\n")


def solution(profile: str, members: dict[Group, list[str]]) -> str:
    """Собирает профиль или общее решение с теми же проектами и относительными ссылками."""
    root = ET.Element("Solution")
    folders: dict[str, ET.Element] = {}

    def solution_path(path: str) -> str:
        """Записывает кратчайший относительный путь от каталога решения с разделителем Visual Studio."""
        return posixpath.relpath(path, "solutions") if profile else path

    def folder(name: str) -> ET.Element:
        """Создаёт недостающие уровни пути от корня к листу."""
        current = root
        path = "/"
        for part in name.split("/") if name else ():
            path += part + "/"
            if path not in folders:
                folders[path] = ET.SubElement(root, "Folder", Name=path)
            current = folders[path]
        return current

    for group, paths in members.items():
        included = not profile or profile in group.profiles
        if included and group.kind != "items":
            parent = folder(folder_name(project_directory(group)))
            if group.kind == "csproj":
                ET.SubElement(parent, "Project", Path=solution_path(group.project))
                continue
            project = ET.SubElement(
                parent,
                "Project",
                Path=solution_path(group.project),
                Type=PYTHON_TYPE,
                Id=str(python_project_id(group)),
            )
            ET.SubElement(project, "Build", Project="false")
        for path in paths:
            file = PurePosixPath(path)
            if not included and not (profile == "P" and file.name.startswith("Dockerfile")):
                continue
            if path.endswith(".py"):
                continue
            name = folder_name(file.parent) or ROOT_FILES.get(path, "Configuration/Development")
            ET.SubElement(folder(name), "File", Path=solution_path(path))
    # Статические ссылки не зависят от наличия локальных файлов вне индекса Git.
    ET.SubElement(folder("Configuration/Local"), "File", Path=solution_path(".env"))
    ET.SubElement(folder("Configuration/Local/Data"), "File", Path=solution_path("data/gcp-service-account.json"))
    root[:] = sorted(root, key=lambda node: node.get("Name", ""))
    for parent in folders.values():
        parent[:] = sorted(parent, key=lambda node: node.tag != "File")
    return xml(root)


def generate(members: dict[Group, list[str]]) -> dict[str, str]:
    """Строит ожидаемый набор решений и описаний проектов Python."""
    directories = {parent for paths in members.values() for path in paths for parent in PurePosixPath(path).parents}
    owners: dict[str, PurePosixPath] = {}
    for directory in sorted(directories):
        display = folder_name(directory)
        owner = owners.setdefault(display.casefold(), directory)
        if owner != directory:
            raise ValueError(f"Совпадают имена папок {display}: {owner} и {directory}")
    outputs = {"Financial-AI-Agent.slnx": solution("", members)}
    for profile, name in PROFILES.items():
        outputs[f"solutions/{name}.slnx"] = solution(profile, members)
    for group, paths in members.items():
        if group.kind == "pyproj":
            if group.project in outputs:
                raise ValueError(f"Повтор проекта: {group.project}")
            modules = [path for path in paths if path.endswith(".py")]
            if not modules:
                raise ValueError(f"Нет файлов Python: {group.source}")
            outputs[group.project] = python_project(group, modules)
    return outputs


def main() -> int:
    """Обновляет только производные файлы по запросу, в CI выполняет сравнение."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="обновить решения и проекты Python")
    args = parser.parse_args()
    with (ROOT / "solutions/coverage.csv").open(encoding="utf-8", newline="") as stream:
        groups = [Group(**row) for row in csv.DictReader(stream)]
    files = inventory()
    for path in files:
        if not (ROOT / path).is_file():
            raise ValueError(f"Файл из индекса отсутствует: {path}")
    members = assign(groups, files)
    if not args.write:
        validate_table(members, (ROOT / "docs/development/visual-studio.md").read_text(encoding="utf-8"))
    outputs = generate(members)
    errors = sorted(path for path in files if path.endswith((".slnx", ".pyproj")) and path not in outputs)
    for path, body in outputs.items():
        target = ROOT / path
        if target.resolve() != target:
            raise ValueError(f"Файл за пределами репозитория: {path}")
        # Чтение в текстовом режиме сохраняет время изменения при совпадении XML с CRLF или LF.
        matches = target.is_file() and target.read_text(encoding="utf-8") == body
        if args.write and not matches:
            target.parent.mkdir(parents=True, exist_ok=True)
            newline = "\r\n" if path.endswith(".slnx") else "\n"
            target.write_text(body, encoding="utf-8", newline=newline)
        elif not args.write and (path not in files or not matches):
            errors.append(path)
    if errors:
        print("Check solution coverage and run python scripts/check_solutions.py --write:")
        print("\n".join(errors))
        return 1
    print(f"Coverage OK: {len(groups)} groups, {1 + len(PROFILES)} solutions.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
