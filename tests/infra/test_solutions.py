"""Проверяет границы профилей Visual Studio без установленной IDE."""

import xml.etree.ElementTree as ET

import pytest

from scripts.check_solutions import PROFILES, Group, assign, generate, validate_table


def test_nested_sources_have_one_owner_and_relative_links() -> None:
    """Более узкая группа владеет файлом, оба уровня ссылаются на один проект."""
    tools = Group("Tools", "scripts", "U", "pyproj")
    station = Group("Station", "scripts/station", "CU", "pyproj")
    paths = {"scripts/example.py", "scripts/station/app.py", "scripts/station/Reader.java"}
    members = assign([tools, station], paths)
    assert members[tools] == ["scripts/example.py"]
    outputs = generate(members)
    assert len([name for name in outputs if name.endswith(".slnx")]) == 9
    project = ET.fromstring(outputs["solutions/python/Station.pyproj"])
    assert [item.get("Include") for item in project.findall(".//{*}Compile")] == [r"..\..\scripts\station\app.py"]
    assert project.findtext(".//{*}Compile/{*}Link") == "app.py"
    assert project.find(".//{*}StartupFile") is None

    root = ET.fromstring(outputs["Financial-AI-Agent.slnx"])
    client = ET.fromstring(outputs["solutions/Admin.Client.slnx"])
    assert sorted(item.get("Path") for item in root.iter("Project")) == [
        "solutions/python/Repository Tools.pyproj",
        "solutions/python/Station.pyproj",
    ]
    assert [item.get("Path") for item in client.iter("Project")] == ["python/Station.pyproj"]
    assert [item.get("Path") for item in client.iter("File")] == [
        "../.env",
        "../data/gcp-service-account.json",
        "../scripts/station/Reader.java",
    ]
    assert client.find("Folder/Project/Build").get("Project") == "false"
    assert client.find("Folder[@Name='/Scripts/Station/']/File") is not None


@pytest.mark.parametrize(("kind", "extension"), [("pyproj", "py"), ("items", "md")])
def test_distinct_source_directories_cannot_merge(kind: str, extension: str) -> None:
    """Отклоняет слияние папок даже при разных именах файлов и вложенных каталогов."""
    group = Group("Tools", "scripts", "U", kind)
    paths = {f"scripts/admin-api/first/a.{extension}", f"scripts/admin_api/second/b.{extension}"}
    with pytest.raises(ValueError, match="Scripts/Admin API: scripts/admin-api и scripts/admin_api"):
        generate(assign([group], paths))


def test_local_links_without_tracked_secrets() -> None:
    """Проверяет ссылки на локальные файлы и отдельный шаблон во всех решениях."""
    group = Group("Configuration", ".env.example", "".join(PROFILES), "items")
    outputs = generate(assign([group], {".env.example"}))
    for path, body in outputs.items():
        root = ET.fromstring(body)
        prefix = "../" if path.startswith("solutions/") else ""
        local = root.findall("Folder[@Name='/Configuration/Local/']/File")
        assert [file.get("Path") for file in local] == [prefix + ".env"]
        data = root.findall("Folder[@Name='/Configuration/Local/Data/']/File")
        assert [file.get("Path") for file in data] == [prefix + "data/gcp-service-account.json"]
        template = root.find("Folder[@Name='/Configuration/Development/']/File")
        assert template is not None and template.get("Path") == prefix + ".env.example"


def test_pyproject_is_in_code_quality() -> None:
    """Проверяет размещение настроек Ruff в решении."""
    group = Group("Configuration", "pyproject.toml", "U", "items")
    outputs = generate(assign([group], {"pyproject.toml"}))
    root = ET.fromstring(outputs["Financial-AI-Agent.slnx"])
    assert root.find("Folder[@Name='/Configuration/Code Quality/']/File[@Path='pyproject.toml']") is not None


def test_skill_folder_preserves_acronyms() -> None:
    """Проверяет отображение сокращений в имени навыка."""
    group = Group("Automation", ".agents", "U", "items")
    outputs = generate(assign([group], {".agents/skills/pki-and-tls/SKILL.md"}))
    root = ET.fromstring(outputs["Financial-AI-Agent.slnx"])
    assert root.find("Folder[@Name='/Automation/AI Agents/Skills/PKI and TLS/']/File") is not None


def test_profile_preserves_source_hierarchy_and_acronyms() -> None:
    """Сверяет виртуальные пути проекта, ресурсов и исходников в обоих решениях."""
    group = Group("Documents", "src/admin/document_processing", "C", "pyproj")
    module = f"{group.source}/rag/api/reader.py"
    outputs = generate(assign([group], {module, f"{group.source}/Dockerfile"}))
    project = ET.fromstring(outputs["solutions/python/Document Processing Pipeline.pyproj"])
    assert project.findtext(".//{*}Name") == "Document Processing Pipeline"
    assert project.findtext(".//{*}ProjectGuid") == "{BBE147EE-F582-58DD-87A8-8CA265B55F5D}"
    assert project.findtext(".//{*}Compile/{*}Link") == r"RAG\API\reader.py"
    assert project.find(".//{*}Compile").get("Include") == "..\\..\\" + module.replace("/", "\\")
    for path in ("Financial-AI-Agent.slnx", "solutions/Admin.Client.slnx"):
        solution = ET.fromstring(outputs[path])
        assert solution.find("Folder[@Name='/Source Code/Admin/Document Processing/']/File") is not None
        assert solution.find("Folder/Project") is not None
        assert solution.find("Project") is None


@pytest.mark.parametrize(
    "files",
    [
        {"src/admin/client/frontend/wpf/FinancialAdmin.csproj", "new/tool.py"},
        {"src/admin/client/desktop/FinancialAdmin.csproj"},
        {"src/admin/client/frontend/wpf/FinancialAdmin.csproj", "src/admin/client/frontend/wpf/Extra.csproj"},
    ],
)
def test_unassigned_or_moved_project_is_rejected(files: set[str]) -> None:
    """Обнаруживает утрату старой точки входа и появление новых без профиля."""
    with pytest.raises(ValueError):
        assign([Group("FinancialAdmin", "src/admin/client/frontend/wpf", "CT", "csproj")], files)


@pytest.mark.parametrize("filename", ["Reader.java", "tool.rs", "build.sh", "Dockerfile"])
def test_dotnet_project_rejects_unregistered_file_types(filename: str) -> None:
    """Исключает молчаливую потерю файлов других языков в каталоге проекта .NET."""
    group = Group("FinancialAdmin", "src/admin/client/frontend/wpf", "CT", "csproj")
    with pytest.raises(ValueError, match="Не определён способ подключения"):
        assign([group], {group.project, f"{group.source}/{filename}"})


@pytest.mark.parametrize("filename", ["App.cs", "App.xaml", "App.axaml"])
def test_dotnet_sources_require_project(filename: str) -> None:
    """Отклоняет исходник интерфейса, попавший только в папку решения."""
    with pytest.raises(ValueError, match="Нет проекта .NET"):
        assign([Group("ClientPackaging", "src/admin/client", "CT", "items")], {f"src/admin/client/{filename}"})


def test_duplicate_source_is_rejected() -> None:
    """Ссылка на один и тот же исходник не дублируется в двух проектах."""
    with pytest.raises(ValueError, match="Повтор пути"):
        assign([Group("First", "src", "U", "pyproj"), Group("Other", "src", "T", "pyproj")], {"src/main.py"})


@pytest.mark.parametrize(
    ("name", "source"),
    [("../outside", "src"), ("C:/outside", "src"), ("Example", "src/../scripts"), ("Example", "/src")],
)
def test_project_paths_stay_in_repository(name: str, source: str) -> None:
    """Реестр не может задать абсолютный путь или выход за пределы проекта."""
    with pytest.raises(ValueError, match="Недопустимая группа"):
        assign([Group(name, source, "T", "pyproj")], {source + "/app.py"})


def test_table_must_match_owner_and_profiles() -> None:
    """Смена профиля, потеря строки или удалённый файл делают справочник неактуальным."""
    group = Group("Tools", "scripts", "UT", "pyproj")
    members = assign([group], {"scripts/example.py"})
    row = "| `Tools` | `scripts` | Python | U T | . | pytest | Python 3.11 |"
    validate_table(members, row)
    for invalid in (
        "",
        row.replace("U T", "T"),
        row + "\n" + row.replace("scripts", "scripts/missing.py"),
        row + "\n" + row,
    ):
        with pytest.raises(ValueError):
            validate_table(members, invalid)
