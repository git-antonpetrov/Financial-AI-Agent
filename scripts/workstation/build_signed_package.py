"""Собирает подписанный пакет локального обработчика из подготовленных компонентов."""

import argparse
from base64 import b64encode
from hashlib import sha256
import json
from pathlib import Path
import sys
from tempfile import NamedTemporaryFile, TemporaryDirectory

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.admin.document_processing.correction.models import DEEPSEEK, QWEN_MODELS, model_spec, verify  # noqa: E402
from src.admin.document_processing.ocr.models import verify_models  # noqa: E402
from src.admin.document_processing.packages.manager import target  # noqa: E402


def publish(destination: Path, model: str, key: Ed25519PrivateKey, files: dict[str, Path]) -> Path:
    """Подписывает список файлов, хеш потока и платформу. Ключ не попадает в пакет."""
    for path in files.values():
        if path.stat().st_size == 32 and path.read_bytes() == key.private_bytes_raw():
            raise ValueError("Ключ подписи внутри пакета")
    destination.mkdir(parents=True, exist_ok=True)
    entries = []
    total = sha256()
    with NamedTemporaryFile(dir=destination, delete=False) as output:
        for name, path in sorted(files.items()):
            digest = sha256()
            length = 0
            with path.open("rb") as stream:
                while chunk := stream.read(1 << 20):
                    digest.update(chunk)
                    total.update(chunk)
                    output.write(chunk)
                    length += len(chunk)
            entries.append([name, length, digest.hexdigest(), bool(path.stat().st_mode & 0o111)])
    Path(output.name).replace(destination / (total.hexdigest() + ".bin"))
    manifest = dict(schema=1, target=target(), model=model, files=entries, sha256=total.hexdigest())
    raw = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()
    envelope = dict(manifest=manifest, signature=b64encode(key.sign(raw)).decode())
    path = destination / f"{target()}-{model}.json"
    with NamedTemporaryFile(dir=destination, delete=False) as header:
        header.write(json.dumps(envelope, separators=(",", ":")).encode())
    Path(header.name).replace(path)
    return path


def build(
    destination: Path,
    model: str,
    key: Ed25519PrivateKey,
    runtime: Path,
    ocr: Path,
    correction: Path,
    poi: Path,
    font: Path,
    llama: Path | None = None,
) -> Path:
    """Проверяет совместимость весов и включает локальный эталон для первого запуска."""
    verify_models(ocr)
    spec = model_spec(model)
    verify(correction / "qwen.gguf", spec.sha256)
    if spec.vision:
        verify(correction / "qwen.mmproj.gguf", spec.mmproj_sha256)
    verify(correction / "deepseek.gguf", DEEPSEEK.sha256)
    verify(correction / "deepseek.mmproj.gguf", DEEPSEEK.mmproj_sha256)
    identity = (correction / "qwen.id").read_text(encoding="ascii").strip()
    if identity != model:
        raise ValueError("Маркер модели не совпадает с пакетом")
    files = {
        "processor.py": ROOT / "scripts/workstation/processor.py",
        "src/admin/__init__.py": ROOT / "src/admin/__init__.py",
    }
    if llama is None:
        from scripts.workstation.prepare_llama import prepare as prepare_llama

        llama = ROOT / ".cache" / "llama-runtime"
        prepare_llama(llama)
    for prefix, folder in (
        ("runtime", runtime),
        ("ocr", ocr),
        ("correction", correction),
        ("poi", poi),
        ("llama", llama),
        ("src/admin/document_processing", ROOT / "src/admin/document_processing"),
    ):
        if not folder.is_dir():
            raise ValueError("Отсутствует компонент " + prefix)
        if destination.resolve().is_relative_to(folder.resolve()):
            raise ValueError("Каталог публикации внутри компонента " + prefix)
        for path in folder.rglob("*"):
            if path.is_file() and "__pycache__" not in path.parts and path.suffix != ".pyc":
                files[prefix + "/" + path.relative_to(folder).as_posix()] = path
    if not {"llama/llama-mtmd-cli", "llama/llama-mtmd-cli.exe"} & files.keys():
        raise ValueError("В пакете нет llama-mtmd-cli")
    if not any(
        name.startswith("llama/") and (name.lower().endswith(".dll") or ".so" in Path(name).name.lower())
        for name in files
    ):
        raise ValueError("В пакете нет библиотек llama-mtmd-cli")
    with TemporaryDirectory() as temp:
        sample = Path(temp) / "sample.png"
        image = Image.new("RGB", (1100, 500), "white")
        pen = ImageDraw.Draw(image)
        face = ImageFont.truetype(str(font), 44)
        pen.text((90, 100), "Банковский договор", "black", font=face)
        pen.text((90, 260), "Сумма платежа 12500 рублей", "black", font=face)
        image.save(sample)
        files["sample.png"] = sample
        return publish(destination, model, key, files)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", choices=QWEN_MODELS)
    for arg in ("destination", "key", "runtime", "ocr", "correction", "poi", "font"):
        parser.add_argument("--" + arg, required=True, type=Path)
    parser.add_argument("--llama", type=Path)
    args = vars(parser.parse_args())
    args["key"] = Ed25519PrivateKey.from_private_bytes(args["key"].read_bytes())
    print(build(**args))
