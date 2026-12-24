"""Собирает Windows-обработчик без весов и фиксирует контрольные суммы для sidecar."""

import argparse
from hashlib import file_digest
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
from urllib.request import urlopen
from zipfile import ZipFile

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DIST = ROOT / "src/admin/client/backend/dist"
DOCUMENTS = ROOT / "src/admin/document_processing"
PYTHON_URL = "https://api.nuget.org/v3-flatcontainer/python/3.11.9/python.3.11.9.nupkg"
PYTHON_SHA256 = "9283876d58c017e0e846f95b490da3bca0fc0a6ee1134b2870677cfb7eec3c67"
PYTHON_MAX_BYTES = 128 << 20


def _digest(path: Path) -> str:
    """Вычисляет SHA-256 файла и возвращает шестнадцатеричную строку."""
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def _runtime(work: Path) -> Path:
    """Устанавливает CPU-зависимости в отдельный Python 3.11 x64 из проверенного NuGet."""
    archive = work / "python.zip"
    with urlopen(PYTHON_URL, timeout=120) as response, archive.open("xb") as output:
        if not response.geturl().startswith("https://"):
            raise ValueError("Загрузка Python 3.11.9 перенаправлена не на HTTPS")
        downloaded = 0
        while chunk := response.read(65536):
            downloaded += len(chunk)
            if downloaded > PYTHON_MAX_BYTES:
                raise ValueError("Архив Python 3.11.9 превышает допустимый размер")
            output.write(chunk)
    if _digest(archive) != PYTHON_SHA256:
        raise ValueError("Контрольная сумма Python 3.11.9 не совпала")
    with ZipFile(archive) as package:
        package.extractall(work)
    tools = work / "tools"
    pip = [tools / "python.exe", "-I", "-X", "utf8", "-m", "pip", "install", "--no-compile"]
    dependencies = [
        "-r", DOCUMENTS / "requirements.txt",
        "-r", DOCUMENTS / "ocr" / "requirements.txt",
        "-r", DOCUMENTS / "correction" / "requirements.txt",
    ]
    subprocess.run(
        [*pip, *dependencies],
        env={**os.environ, "CMAKE_ARGS": "-DGGML_NATIVE=OFF -DGGML_CUDA=OFF", "CMAKE_BUILD_PARALLEL_LEVEL": "4"},
        check=True,
    )
    return tools


def _poi(work: Path) -> Path:
    """Собирает изолированную среду Apache POI во временном каталоге."""
    destination = work / "poi"
    subprocess.run(
        [sys.executable, ROOT / "scripts/workstation/poi/build.py"], check=True,
        env={**os.environ, "DOCUMENT_POI_HOME": str(destination)},
    )
    return destination


def _assemble(destination: Path, runtime: Path, poi: Path) -> None:
    """Использует ту же контрольную страницу, что и подготовка подписанных пакетов."""
    ignore = shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo")
    packages = runtime / "Lib/site-packages"

    def ignore_runtime(folder: str, names: list[str]) -> set[str]:
        """Исключает заголовки для компиляции расширений, пути которых превышают MAX_PATH в NSIS."""
        skipped = set(ignore(folder, names))
        if Path(folder) in (packages / "paddle", packages / "torch"):
            skipped.add("include")
        return skipped

    shutil.copytree(runtime, destination / "runtime", ignore=ignore_runtime)
    shutil.copytree(poi, destination / "poi", ignore=ignore)
    shutil.copytree(DOCUMENTS, destination / "src/admin/document_processing", ignore=ignore)
    shutil.copyfile(ROOT / "src/admin/__init__.py", destination / "src/admin/__init__.py")
    shutil.copyfile(ROOT / "scripts/workstation/processor.py", destination / "processor.py")
    from scripts.workstation.prepare_llama import prepare as prepare_llama

    prepare_llama(destination / "llama")
    image = Image.new("RGB", (1100, 500), "white")
    pen = ImageDraw.Draw(image)
    face = ImageFont.truetype(str(Path(os.environ["WINDIR"]) / "Fonts/arial.ttf"), 44)
    pen.text((90, 100), "Банковский договор", "black", font=face)
    pen.text((90, 260), "Сумма платежа 12500 рублей", "black", font=face)
    image.save(destination / "sample.png")


def _validate(destination: Path) -> None:
    """Запускает обработчики после переноса, без программ из пользовательского PATH."""
    env = {**os.environ, "PATH": str(Path(os.environ["WINDIR"]) / "System32")}
    lib = destination / "poi/lib"
    subprocess.run(
        [destination / "poi/runtime/bin/java.exe", "-cp", f"{lib};{lib / '*'}", "OfficeReader"],
        check=True, env=env,
    )
    cli = destination / "llama" / "llama-mtmd-cli.exe"
    if not cli.is_file():
        raise ValueError("В обработчике нет llama-mtmd-cli")
    subprocess.run([cli, "--version"], check=True, env=env, cwd=cli.parent)
    for statement in (
        "import paddle",
    ):
        subprocess.run(
            [destination / "runtime/python.exe", "-I", "-B", "-c", statement],
            check=True, cwd=destination, env=env,
        )


def prepare(runtime: Path | None, poi: Path | None) -> None:
    """Публикует проверенную среду в выходном каталоге сборки."""
    DIST.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=DIST) as temporary:
        work = Path(temporary)
        processor = work / "processor"
        _assemble(processor, runtime or _runtime(work), poi or _poi(work))
        _validate(processor)
        index = {p.relative_to(processor).as_posix(): _digest(p) for p in processor.rglob("*") if p.is_file()}
        if "llama/llama-mtmd-cli.exe" not in index:
            raise ValueError("Индекс обработчика не содержит llama-mtmd-cli")
        if not any(name.startswith("llama/") and name.lower().endswith(".dll") for name in index):
            raise ValueError("Индекс обработчика не содержит библиотеки llama-mtmd-cli")
        output = DIST / "processor"
        if output.exists():
            shutil.rmtree(output)
        processor.rename(output)
        (DIST / "processor.json").write_text(json.dumps(index, sort_keys=True), encoding="utf8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--runtime", type=Path)
    parser.add_argument("--poi", type=Path)
    options = parser.parse_args()
    prepare(options.runtime, options.poi)
