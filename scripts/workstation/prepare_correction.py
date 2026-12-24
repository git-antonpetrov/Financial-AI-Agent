"""Собирает автономный пакет каскада вне процесса обработки документов."""

import argparse
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.request import urlopen

from src.admin.document_processing.correction.models import DEEPSEEK, model_spec, verify, write_identity


def _download(target: Path, source: str, digest: str) -> None:
    """Скачивает отсутствующий файл и сверяет контрольную сумму."""
    if target.exists():
        verify(target, digest)
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = NamedTemporaryFile(dir=target.parent, delete=False)
    path = Path(temp.name)
    try:
        with temp, urlopen(source if "?" in source else source + "?download=true", timeout=120) as response:
            while data := response.read(1 << 20):
                if temp.tell() + len(data) > 6 << 30:
                    raise ValueError("Превышен размер файла модели")
                temp.write(data)
        verify(path, digest)
        path.replace(target)
    finally:
        path.unlink(missing_ok=True)


def prepare(directory: Path, *, model: str = "qwen3-vl-2b") -> None:
    """Скачивает веса выбранной модели Qwen и общие веса DeepSeek-OCR-2."""
    spec = model_spec(model)
    _download(directory / "qwen.gguf", spec.url, spec.sha256)
    if spec.vision:
        _download(directory / "qwen.mmproj.gguf", spec.mmproj_url, spec.mmproj_sha256)
    _download(directory / "deepseek.gguf", DEEPSEEK.url, DEEPSEEK.sha256)
    _download(directory / "deepseek.mmproj.gguf", DEEPSEEK.mmproj_url, DEEPSEEK.mmproj_sha256)
    write_identity(directory, model)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--model", default="qwen3-vl-2b")
    args = parser.parse_args()
    prepare(args.directory, model=args.model)
