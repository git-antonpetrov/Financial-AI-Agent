"""Собирает автономный пакет коррекции вне процесса обработки документов."""

import argparse
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.request import urlopen

from src.document_processing.correction_models import QWEN, QWEN_HASH, SAGE, SAGE_FILES, verify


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
                if temp.tell() + len(data) > 1200 << 20:
                    raise ValueError("Превышен размер файла модели")
                temp.write(data)
        verify(path, digest)
        path.replace(target)
    finally:
        path.unlink(missing_ok=True)


def prepare(directory: Path, *, sage: bool = True) -> None:
    """Скачивает только отсутствующие файлы и проверяет уже полученные."""
    if not sage and (directory / "sage").exists():
        raise ValueError("Для пакета без SAGE выбери каталог без подкаталога sage")
    if sage:
        for name, digest in SAGE_FILES.items():
            _download(directory / "sage" / name, f"{SAGE}/{name}", digest)
    _download(directory / "qwen.gguf", QWEN, QWEN_HASH)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--without-sage", action="store_true")
    args = parser.parse_args()
    prepare(args.directory, sage=not args.without_sage)
