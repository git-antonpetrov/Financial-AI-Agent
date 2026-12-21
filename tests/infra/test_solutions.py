"""Проверяет границы профилей Visual Studio без установленной IDE."""

import xml.etree.ElementTree as ET

import pytest

from scripts.check_solutions import Group, assign, generate, validate_table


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
    assert project.find(".//{*}StartupFile") is None

    root = ET.fromstring(outputs["Financial-AI-Agent.slnx"])
    client = ET.fromstring(outputs["solutions/Admin.Client.slnx"])
    assert [item.get("Path") for item in root.iter("Project")] == [
        "solutions/python/Tools.pyproj",
        "solutions/python/Station.pyproj",
    ]
    assert [item.get("Path") for item in client.iter("Project")] == ["python/Station.pyproj"]
    assert [item.get("Path") for item in client.iter("File")] == ["../scripts/station/Reader.java"]
    assert client.find("Project/Build").get("Project") == "false"
    assert [item.get("Name") for item in client.iter("Folder")] == [
        "/Resources/",
        "/Resources/Station/",
        "/Resources/Station/scripts/",
        "/Resources/Station/scripts/station/",
    ]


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
