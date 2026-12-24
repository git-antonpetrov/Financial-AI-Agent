"""Готовит llama-mtmd-cli для поставки обработчика без весов моделей."""

from hashlib import file_digest
import os
from pathlib import Path
import platform
import shutil
from urllib.request import urlopen
from zipfile import ZipFile
import tarfile

ROOT = Path(__file__).resolve().parents[2]
_RELEASE = "b13669"
_ARCHIVES = {
    ("Windows", "amd64"): (
        "llama-b13669-bin-win-cpu-x64.zip",
        "8ab8b659deda9eb9c47d3188f835b55a455a0d03be3cfe2035c7c85f8fcc825e",
    ),
    ("Windows", "x86_64"): (
        "llama-b13669-bin-win-cpu-x64.zip",
        "8ab8b659deda9eb9c47d3188f835b55a455a0d03be3cfe2035c7c85f8fcc825e",
    ),
    ("Linux", "x86_64"): (
        "llama-b13669-bin-ubuntu-x64.tar.gz",
        "87287bb056f515fed0b15a4613ba8339b918941804a544fdce7323ea39c11192",
    ),
    ("Linux", "amd64"): (
        "llama-b13669-bin-ubuntu-x64.tar.gz",
        "87287bb056f515fed0b15a4613ba8339b918941804a544fdce7323ea39c11192",
    ),
    ("Linux", "aarch64"): (
        "llama-b13669-bin-ubuntu-arm64.tar.gz",
        "b00a490c07dd80a748ce6c23b677e399b9f571623c6b4c71ca41cb52ad6ab274",
    ),
    ("Linux", "arm64"): (
        "llama-b13669-bin-ubuntu-arm64.tar.gz",
        "b00a490c07dd80a748ce6c23b677e399b9f571623c6b4c71ca41cb52ad6ab274",
    ),
}
_CLI = {"llama-mtmd-cli", "llama-mtmd-cli.exe"}
_LIBRARY_SUFFIXES = {".dll", ".so", ".dylib"}


def _digest(path: Path) -> str:
    """Вычисляет SHA-256 архива llama.cpp."""
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def _runtime_file(path: Path) -> bool:
    """Отбирает CLI и нативные библиотеки, включая версионированные .so."""
    name = path.name.lower()
    return (
        path.name in _CLI
        or path.suffix.lower() in _LIBRARY_SUFFIXES
        or ".so." in name
        or name.startswith("lib")
    )


def _cli_path(folder: Path) -> Path | None:
    """Возвращает найденный llama-mtmd-cli в каталоге поставки или во вложенном архиве."""
    for name in _CLI:
        candidate = folder / name
        if candidate.is_file():
            return candidate
        nested = next((path for path in folder.rglob(name) if path.is_file()), None)
        if nested is not None:
            return nested
    return None


def _copy_runtime(source: Path, destination: Path) -> None:
    """Копирует CLI и нативные библиотеки без вспомогательных утилит."""
    destination.mkdir(parents=True, exist_ok=True)
    for path in source.rglob("*"):
        if not path.is_file() or not _runtime_file(path):
            continue
        target = destination / path.name
        shutil.copy2(path, target)
        if path.suffix.lower() not in {".dll", ".exe"}:
            target.chmod(0o755)
    if _cli_path(destination) is None:
        raise ValueError("В поставке нет llama-mtmd-cli")
    libraries = [
        path for path in destination.iterdir()
        if path.is_file() and path.name not in _CLI and _runtime_file(path)
    ]
    if not libraries:
        raise ValueError("В поставке нет библиотек llama-mtmd-cli")


def prepare(destination: Path) -> Path:
    """Кладёт llama-mtmd-cli и библиотеки в каталог поставки обработчика."""
    local_override = os.environ.get("FAA_LLAMA_DIR")
    if local_override:
        local = Path(local_override)
        if _cli_path(local) is None:
            raise ValueError("В FAA_LLAMA_DIR нет llama-mtmd-cli")
        if destination.exists():
            shutil.rmtree(destination)
        _copy_runtime(local, destination)
        return destination
    key = (platform.system(), platform.machine().lower())
    if key not in _ARCHIVES:
        raise ValueError("Нет закреплённой сборки llama.cpp для этой платформы")
    name, digest = _ARCHIVES[key]
    cache = ROOT / ".cache" / "llama" / name
    cache.parent.mkdir(parents=True, exist_ok=True)
    if not cache.is_file() or _digest(cache) != digest:
        url = f"https://github.com/ggml-org/llama.cpp/releases/download/{_RELEASE}/{name}"
        with urlopen(url, timeout=120) as response:
            if not response.geturl().startswith("https://"):
                raise ValueError("Загрузка llama.cpp перенаправлена не на HTTPS")
            with cache.open("wb") as output:
                shutil.copyfileobj(response, output)
        if _digest(cache) != digest:
            cache.unlink(missing_ok=True)
            raise ValueError("Контрольная сумма llama.cpp не совпала")
    extract = cache.parent / "extract"
    if extract.exists():
        shutil.rmtree(extract)
    extract.mkdir()
    if name.endswith(".zip"):
        with ZipFile(cache) as archive:
            archive.extractall(extract)
    else:
        with tarfile.open(cache) as archive:
            archive.extractall(extract)
    if destination.exists():
        shutil.rmtree(destination)
    _copy_runtime(extract, destination)
    return destination


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    prepare(parser.parse_args().destination)
