"""Проверяет общие утилиты упаковки, скрипты сборки и чистоту комплектов клиента."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
import sys
from types import ModuleType

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_ROOT = REPO_ROOT / "src" / "admin" / "client" / "scripts"
SHARED_PACKAGING_PATH = SCRIPTS_ROOT / "shared" / "packaging.py"
BACKEND_BUILD_PATH = SCRIPTS_ROOT / "backend" / "build.py"
BACKEND_SPEC_PATH = SCRIPTS_ROOT / "backend" / "admin-backend.spec"
FRONTEND_BUILD_PATH = SCRIPTS_ROOT / "frontend" / "build.py"
MACOS_BUILD_PATH = SCRIPTS_ROOT / "macos" / "build.sh"
LINUX_BUILD_PATH = SCRIPTS_ROOT / "linux" / "build.sh"


def _load_module(module_name: str, path: Path) -> ModuleType:
    """Загружает Python-модуль по пути без зависимости от серверных фикстур."""
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


packaging = _load_module("client_scripts_shared_packaging", SHARED_PACKAGING_PATH)
backend_build = _load_module("client_scripts_backend_build", BACKEND_BUILD_PATH)
frontend_build = _load_module("client_scripts_frontend_build", FRONTEND_BUILD_PATH)


def test_packaging_constants_and_stage_paths(tmp_path: Path) -> None:
    """Проверяет определение корня репозитория, констант и единой схемы каталогов артефактов."""
    assert packaging.REPO_ROOT == REPO_ROOT
    assert packaging.CLIENT_ROOT == REPO_ROOT / "src" / "admin" / "client"
    assert packaging.APP_VERSION == "0.2.0"
    assert packaging.PRODUCT_NAME == "Finance AI Admin"
    assert packaging.SUPPORTED_RIDS == ("win-x64", "osx-arm64", "linux-x64")
    assert packaging.SUPPORTED_CONFIGURATIONS == ("Release", "Debug")

    expected = (tmp_path / "artifacts" / "client" / "win-x64" / "Release" / "frontend").resolve()
    assert packaging.stage_dir("win-x64", "Release", "frontend", repo_root=tmp_path) == expected

    with pytest.raises(ValueError):
        packaging.stage_dir("freebsd-x64", "Release", "frontend", repo_root=tmp_path)
    with pytest.raises(ValueError):
        packaging.stage_dir("win-x64", "Staging", "frontend", repo_root=tmp_path)
    with pytest.raises(ValueError):
        packaging.stage_dir("win-x64", "Release", "unknown", repo_root=tmp_path)


def test_clean_output_dir_allows_nested_client_artifacts_only(tmp_path: Path) -> None:
    """Проверяет очистку внутри `artifacts/client/...` и запрет выхода за границы каталога."""
    target = tmp_path / "artifacts" / "client" / "win-x64" / "Release" / "backend"
    stale_file = target / "stale.bin"
    target.mkdir(parents=True)
    stale_file.write_bytes(b"old-data")

    cleaned = packaging.clean_output_dir(target, repo_root=tmp_path)
    assert cleaned == target.resolve()
    assert cleaned.is_dir()
    assert not stale_file.exists()

    forbidden_targets = [
        tmp_path,
        tmp_path / "artifacts",
        tmp_path / "artifacts" / "client",
        tmp_path / "artifacts" / "client" / "..",
        tmp_path / "artifacts" / "client" / "win-x64" / ".." / ".." / "other",
        tmp_path / "src" / "admin",
    ]
    for bad_path in forbidden_targets:
        with pytest.raises(ValueError):
            packaging.clean_output_dir(bad_path, repo_root=tmp_path)


def test_write_manifest_and_verify_valid_bundle(tmp_path: Path) -> None:
    """Проверяет детерминированную запись manifest.json и прохождение чистого комплекта."""
    bundle = tmp_path / "bundle"
    (bundle / "backend" / "certifi").mkdir(parents=True)
    app_file = bundle / "FinancialAdmin.bin"
    sidecar_file = bundle / "backend" / "admin-backend"
    ca_file = bundle / "backend" / "certifi" / "cacert.pem"
    app_file.write_bytes(b"frontend-payload")
    sidecar_file.write_bytes(b"backend-payload")
    ca_file.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n", encoding="utf-8")

    packaging.verify_bundle_contents(bundle)

    manifest_path = bundle / "manifest.json"
    manifest = packaging.write_manifest(
        bundle,
        manifest_path,
        metadata={"rid": "linux-x64", "configuration": "Release", "stage": "bundle"},
    )
    assert manifest_path.is_file()
    parsed = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert parsed == manifest
    assert parsed["app_version"] == packaging.APP_VERSION
    assert parsed["product_name"] == packaging.PRODUCT_NAME
    assert parsed["file_count"] == 3
    assert "manifest.json" not in parsed["files"]
    assert list(parsed["files"].keys()) == [
        "FinancialAdmin.bin",
        "backend/admin-backend",
        "backend/certifi/cacert.pem",
    ]
    assert parsed["files"]["FinancialAdmin.bin"] == hashlib.sha256(b"frontend-payload").hexdigest()
    assert parsed["files"]["backend/admin-backend"] == hashlib.sha256(b"backend-payload").hexdigest()
    assert parsed["metadata"] == {"configuration": "Release", "rid": "linux-x64", "stage": "bundle"}


@pytest.mark.parametrize(
    ("rel_path", "content", "expected_fragment"),
    [
        (".env", "SECRET=1\n", ".env"),
        ("config/.env.local", "SECRET=1\n", ".env."),
        ("certs/server.key", "PRIVATE", ".key"),
        ("certs/client.pem", "CERT", ".pem"),
        ("evil_certifi/cacert.pem", "CERT", ".pem"),
        ("backend/isolated_backend.exe", "BIN", "isolated_backend"),
        ("app.pdb", "PDB", ".pdb"),
        ("FinancialAdmin.Tests.dll", "DLL", "financialadmin.tests"),
        ("backend/__pycache__/x.pyc", "PYC", "__pycache__"),
        ("state/profile.json", "{}", "profile.json"),
        ("state/workstation.json", "{}", "workstation.json"),
        ("admin_2fa_qr.html", "<html></html>", "admin_2fa_qr.html"),
        ("gcp-service-account.json", "{}", "gcp-service-account.json"),
        ("enrollment/state.json", "{}", "enrollment/state.json"),
        ("data.sqlite3-wal", "WAL", ".sqlite3-wal"),
        ("certs/ca.crt", "CRT", "certs"),
        (".secrets/token", "TOK", ".secrets"),
        ("state.runtime-locks/lock", "LOCK", ".runtime-locks"),
        ("processor/runtime/secret.key", "KEY", ".key"),
        ("config/settings.json", '{"flag": "FINANCIAL_AI_ALLOW_TEST_BRIDGES"}', "FINANCIAL_AI_ALLOW_TEST_BRIDGES"),
        ("config/leak.txt", "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----\n", "PRIVATE KEY-----"),
    ],
)
def test_verify_bundle_contents_rejects_forbidden_artifacts(
    tmp_path: Path,
    rel_path: str,
    content: str,
    expected_fragment: str,
) -> None:
    """Проверяет отклонение комплекта с секретами, отладочными файлами и тестовыми маркерами."""
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    (bundle / "FinancialAdmin.bin").write_bytes(b"ok")

    bad_file = bundle / rel_path
    bad_file.parent.mkdir(parents=True, exist_ok=True)
    bad_file.write_text(content, encoding="utf-8")

    with pytest.raises(ValueError) as exc_info:
        packaging.verify_bundle_contents(bundle)

    message = str(exc_info.value)
    assert expected_fragment in message


def test_verify_bundle_contents_checks_ssh_parser(tmp_path: Path) -> None:
    """Разрешает константы парсера OpenSSH, но отклоняет ключ в том же файле."""
    bundle = tmp_path / "bundle"
    runtime = bundle / "processor/runtime/Lib/site-packages"
    parser = runtime / "cryptography/hazmat/primitives/serialization/ssh.py"
    parser.parent.mkdir(parents=True)
    constants = (
        '_SK_START = b"-----BEGIN OPENSSH PRIVATE KEY-----"\n'
        '_SK_END = b"-----END OPENSSH PRIVATE KEY-----"\n'
    )
    parser.write_text(constants, encoding="utf-8")
    packaging.verify_bundle_contents(bundle)

    key = 'data = b"""-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----"""'
    parser.write_text(constants + key, encoding="utf-8")
    with pytest.raises(ValueError, match="PRIVATE KEY-----"):
        packaging.verify_bundle_contents(bundle)


def test_verify_bundle_contents_allows_processor_runtime_test_modules(tmp_path: Path) -> None:
    """Разрешает сторонние модули `test_*` и `pytest*` внутри `processor/runtime/`, но запрещает их вне его."""
    bundle = tmp_path / "bundle"
    (bundle / "processor" / "runtime" / "Lib").mkdir(parents=True)
    (bundle / "backend" / "processor" / "runtime" / "Lib").mkdir(parents=True)
    (bundle / "processor" / "runtime" / "Lib" / "test_helper.py").write_text("x = 1\n", encoding="utf-8")
    (bundle / "backend" / "processor" / "runtime" / "Lib" / "pytest_plugin.py").write_text("y = 2\n", encoding="utf-8")

    packaging.verify_bundle_contents(bundle)

    outside = bundle / "backend" / "test_helper.py"
    outside.write_text("z = 3\n", encoding="utf-8")
    with pytest.raises(ValueError) as exc_info:
        packaging.verify_bundle_contents(bundle)
    assert "test_" in str(exc_info.value)


def test_symlinks_rejected_in_verify_and_write_manifest_mocked(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Проверяет отклонение символических ссылок в `verify_bundle_contents` и `write_manifest`."""
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    link_like = bundle / "linked_secret"
    link_like.write_text("data", encoding="utf-8")
    expected_link = link_like.resolve()

    original_is_symlink = Path.is_symlink

    def fake_is_symlink(self: Path) -> bool:
        if self == expected_link:
            return True
        return original_is_symlink(self)

    monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)

    with pytest.raises(ValueError) as verify_exc:
        packaging.verify_bundle_contents(bundle)
    assert "символическая ссылка" in str(verify_exc.value)

    with pytest.raises(ValueError) as manifest_exc:
        packaging.write_manifest(bundle, bundle / "manifest.json")
    assert "символическая ссылка" in str(manifest_exc.value)


def test_unix_backend_copies_only_internal_links(tmp_path: Path) -> None:
    """Проверяет копирование библиотек PyInstaller и отказ при цикле или внешней ссылке."""
    source = tmp_path / "dist"
    version = source / "Versions" / "3.11"
    version.mkdir(parents=True)
    (version / "Python").write_bytes(b"library")
    try:
        (source / "Versions" / "Current").symlink_to("3.11", target_is_directory=True)
    except OSError:
        pytest.skip("Создание символических ссылок недоступно в текущей среде без повышенных прав.")
    (source / "Python").symlink_to(Path("Versions") / "Current" / "Python")
    target = tmp_path / "copy"
    backend_build._copy_unix_backend(source, target)
    packaging.verify_bundle_contents(target)
    assert (target / "Python").read_bytes() == b"library"
    assert (target / "Versions" / "Current" / "Python").read_bytes() == b"library"

    (source / "loop").symlink_to(".", target_is_directory=True)
    with pytest.raises(ValueError, match="loop"):
        backend_build._copy_unix_backend(source, tmp_path / "cycle")
    (source / "loop").unlink()
    (source / "outside").symlink_to(target / "Python")
    with pytest.raises(ValueError, match="outside"):
        backend_build._copy_unix_backend(source, tmp_path / "escape")


def test_symlinks_rejected_in_verify_and_write_manifest_real(tmp_path: Path) -> None:
    """Проверяет отклонение реального симлинка на файловой системе, если ОС позволяет его создать."""
    external = tmp_path / "outside.txt"
    external.write_text("outside", encoding="utf-8")
    bundle = tmp_path / "bundle"
    bundle.mkdir()
    link_path = bundle / "escape.txt"
    try:
        link_path.symlink_to(external)
    except OSError:
        pytest.skip("Создание символических ссылок недоступно в текущей среде без повышенных прав.")

    with pytest.raises(ValueError):
        packaging.verify_bundle_contents(bundle)
    with pytest.raises(ValueError):
        packaging.write_manifest(bundle, bundle / "manifest.json")


def test_admin_backend_spec_icon_processor_manifest_and_excludes() -> None:
    """Проверяет обновление иконки, аргумента `--processor-manifest` и чистоту `admin-backend.spec`."""
    spec_text = BACKEND_SPEC_PATH.read_text(encoding="utf-8")
    icon_rel = "frontend/desktop/Resources/Icons/icon.ico"
    assert icon_rel in spec_text
    assert (REPO_ROOT / "src" / "admin" / "client" / icon_rel).is_file()
    assert "--processor-manifest" in spec_text
    assert "isolated_backend" not in spec_text
    assert "FINANCIAL_AI_ALLOW_TEST_BRIDGES" not in spec_text
    for excluded in ("'pdb'", "'unittest'", "'test'"):
        assert excluded in spec_text


def test_backend_and_frontend_build_cli_parsers_and_publish_command(tmp_path: Path) -> None:
    """Проверяет аргументы CLI и формирование команды `dotnet publish` без запуска сборки."""
    backend_args = backend_build.build_parser().parse_args(
        ["--rid", "win-x64", "--configuration", "Debug", "--with-processor"]
    )
    assert backend_args.rid == "win-x64"
    assert backend_args.configuration == "Debug"
    assert backend_args.with_processor is True
    assert backend_build.REPO_ROOT == REPO_ROOT
    assert backend_build.SPEC_PATH == BACKEND_SPEC_PATH

    frontend_args = frontend_build.build_parser().parse_args(
        ["--rid", "linux-x64", "--configuration", "Release", "--no-restore", "--single-file"]
    )
    assert frontend_args.rid == "linux-x64"
    assert frontend_args.configuration == "Release"
    assert frontend_args.no_restore is True
    assert frontend_args.single_file is True
    assert frontend_build.REPO_ROOT == REPO_ROOT
    assert frontend_build.DESKTOP_CSPROJ.is_file()

    cmd = frontend_build.build_publish_command(
        "dotnet",
        rid="win-x64",
        configuration="Release",
        output_dir=tmp_path / "out",
        no_restore=True,
        single_file=True,
    )
    assert "-p:DebugType=None" in cmd
    assert "-p:DebugSymbols=false" in cmd
    assert "--no-restore" in cmd
    assert "-p:RestoreLockedMode=true" not in cmd
    assert "-p:EnableSingleFileAnalyzer=false" in cmd
    assert "-p:PublishSingleFile=true" in cmd
    assert "-p:IncludeNativeLibrariesForSelfExtract=true" in cmd

    cmd_restore = frontend_build.build_publish_command(
        "dotnet",
        rid="linux-x64",
        configuration="Release",
        output_dir=tmp_path / "out",
    )
    assert "-p:RestoreLockedMode=true" in cmd_restore
    assert "--no-restore" not in cmd_restore


@pytest.mark.parametrize("script_path", [MACOS_BUILD_PATH, LINUX_BUILD_PATH])
def test_unix_build_scripts_have_lf_and_no_windows_references(script_path: Path) -> None:
    """Проверяет LF-переводы строк и отсутствие упоминаний Windows-инструментов в Unix-скриптах."""
    raw = script_path.read_bytes()
    assert b"\r\n" not in raw, f"Обнаружен CRLF в {script_path}"
    text = raw.decode("utf-8")
    lowered = text.lower()
    for forbidden in ("makensis", "win-x64", ".exe"):
        assert forbidden not in lowered, f"Запрещённое упоминание '{forbidden}' в {script_path}"
