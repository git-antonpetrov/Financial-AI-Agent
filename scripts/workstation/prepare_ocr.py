"""Собирает автономный каталог весов из закреплённых ревизий PaddlePaddle."""

import argparse
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.request import urlopen

from src.admin.document_processing.ocr.models import MODELS, verify_file, verify_models


def prepare(directory: Path) -> None:
    """Публикует каждый файл атомарно после сверки контрольной суммы."""
    for name, (revision, files) in MODELS.items():
        folder = directory / name
        folder.mkdir(parents=True, exist_ok=True)
        for filename, (digest, _) in files.items():
            target = folder / filename
            if target.exists():
                verify_file(target, digest)
                continue
            url = f"https://huggingface.co/PaddlePaddle/{name}/resolve/{revision}/{filename}"
            temp = NamedTemporaryFile(dir=folder, delete=False)
            path = Path(temp.name)
            try:
                with temp, urlopen(url, timeout=120) as response:
                    while chunk := response.read(1 << 20):
                        if temp.tell() + len(chunk) > 130 << 20:
                            raise ValueError("Превышен допустимый размер файла модели.")
                        temp.write(chunk)
                verify_file(path, digest)
                path.replace(target)
            finally:
                path.unlink(missing_ok=True)
    verify_models(directory)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    prepare(parser.parse_args().directory)
