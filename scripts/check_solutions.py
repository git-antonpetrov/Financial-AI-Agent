"""Собирает решения Visual Studio по границам проектов и сверяет их с индексом Git."""

import argparse
import csv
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
PYTHON_TYPE = "888888A0-9F3D-457C-B088-3A5042F75D52"
DOTNET_EXTENSIONS = {".cs", ".xaml", ".ico"}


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
        return f"solutions/python/{self.name}.pyproj"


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
                if group.kind == "csproj" and path != group.project:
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
    project_id = uuid.uuid5(uuid.NAMESPACE_URL, "Financial-AI-Agent/" + group.name)
    for key, value in {
        "ProjectGuid": "{" + str(project_id).upper() + "}",
        "Name": group.name,
        "ProjectHome": ".",
        "WorkingDirectory": "..\\..",
        "SearchPath": "..\\..",
        "OutputPath": ".",
        "LaunchProvider": "Standard Python launcher",
    }.items():
        ET.SubElement(properties, key).text = value
    for mode in ("Debug", "Release"):
        config = ET.SubElement(root, "PropertyGroup", Condition=f"'$(Configuration)' == '{mode}'")
        ET.SubElement(config, "DebugSymbols").text = "true"
        ET.SubElement(config, "EnableUnmanagedDebugging").text = "false"
    entries = ET.SubElement(root, "ItemGroup")
    for path in paths:
        link = path.replace("/", "\\")
        entry = ET.SubElement(entries, "Compile", Include="..\\..\\" + link)
        ET.SubElement(entry, "Link").text = link
    ET.SubElement(
        root,
        "Import",
        Project=r"$(MSBuildExtensionsPath32)\Microsoft\VisualStudio\v$(VisualStudioVersion)"
        r"\Python Tools\Microsoft.PythonTools.targets",
    )
    ET.SubElement(root, "Target", Name="BeforeBuild")
    ET.SubElement(root, "Target", Name="AfterBuild")
    return xml(root)


def solution(profile: str, members: dict[Group, list[str]]) -> str:
    """Собирает профиль или общее решение с теми же проектами и относительными ссылками."""
    root = ET.Element("Solution")
    prefix = "../" if profile else ""
    folders: dict[str, list[str]] = {}
    for group, paths in members.items():
        if profile and profile not in group.profiles:
            if profile == "P":
                for path in paths:
                    if PurePosixPath(path).name.startswith("Dockerfile"):
                        folders.setdefault(f"/Containers/{PurePosixPath(path).parent}/", []).append(path)
            continue
        if group.kind == "csproj":
            ET.SubElement(root, "Project", Path=prefix + group.project)
            continue
        if group.kind == "pyproj":
            project = ET.SubElement(
                root,
                "Project",
                Path=group.project.removeprefix("solutions/") if profile else group.project,
                Type=PYTHON_TYPE,
            )
            ET.SubElement(project, "Build", Project="false")
        for path in paths:
            if path.endswith(".py"):
                continue
            parent = PurePosixPath(path).parent
            name = "Containers" if parent.name and "Dockerfile" in PurePosixPath(path).name else group.name
            if group.kind == "pyproj" and name != "Containers":
                name = f"Resources/{name}"
            folder = f"/{name}/" + (f"{parent}/" if parent.parts else "")
            folders.setdefault(folder, []).append(path)
    for folder in list(folders):
        for parent in PurePosixPath(folder).parents:
            if parent != PurePosixPath("/"):
                folders.setdefault(f"{parent}/", [])
    for name, paths in sorted(folders.items()):
        folder = ET.SubElement(root, "Folder", Name=name)
        for path in sorted(paths):
            ET.SubElement(folder, "File", Path=prefix + path)
    return xml(root)


def generate(members: dict[Group, list[str]]) -> dict[str, str]:
    """Строит ожидаемый набор решений и описаний проектов Python."""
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
        if args.write:
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body, encoding="utf-8", newline="\n")
        elif path not in files or not target.is_file() or target.read_text(encoding="utf-8") != body:
            errors.append(path)
    if errors:
        print("Check solution coverage and run python scripts/check_solutions.py --write:")
        print("\n".join(errors))
        return 1
    print(f"Coverage OK: {len(groups)} groups, {1 + len(PROFILES)} solutions.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
