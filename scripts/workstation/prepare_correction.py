"""Собирает автономный пакет коррекции вне процесса обработки документов."""

import argparse
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.request import urlopen

from src.admin.document_processing.correction.models import QWEN_MODELS, SAGE, SAGE_FILES, verify


def _download(target: Path, source: str, digest: str) -> None:
    if target.exists():
        verify(target, digest)
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    temp = NamedTemporaryFile(dir=target.parent, delete=False)
    path = Path(temp.name)
    try:
        with temp, urlopen(f"https://huggingface.co/{source}", timeout=120) as response:
            while data := response.read(1 << 20):
                if temp.tell() + len(data) > 5 << 30:
                    raise ValueError("Превышен размер файла модели")
                temp.write(data)
        verify(path, digest)
        path.replace(target)
    finally:
        path.unlink(missing_ok=True)


def prepare(directory: Path, *, sage: bool = True, model: str = "qwen3-1.7b") -> None:
    """Скачивает только отсутствующие файлы и проверяет уже полученные."""
    if not sage and (directory / "sage").exists():
        raise ValueError("Для пакета без SAGE выбери каталог без подкаталога sage")
    if sage:
        for name, digest in SAGE_FILES.items():
            _download(directory / "sage" / name, f"{SAGE}/{name}", digest)
    _, _, digest, source = QWEN_MODELS[model]
    _download(directory / "qwen.gguf", source, digest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--without-sage", action="store_true")
    parser.add_argument("--model", choices=QWEN_MODELS, default="qwen3-1.7b")
    args = parser.parse_args()
    prepare(args.directory, sage=not args.without_sage, model=args.model)
