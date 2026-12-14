"""Формирует манифест Gramine direct в Linux-образе с фиксированными хешами кода."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import tomllib

_TEMPLATE = Path(__file__).with_name("runtime.manifest")
_OUTPUT = Path("/app/runtime.manifest")
_TRUSTED_PATHS = (
    Path("/usr/local/bin/python3.11"),
    Path("/usr/local/lib"),
    Path("/usr/lib/x86_64-linux-gnu"),
    Path("/etc/ssl/certs/ca-certificates.crt"),
    Path("/app/src"),
)


def _sha256(path: Path) -> str:
    """Вычисляет SHA-256 файла образа без загрузки всего содержимого в память."""
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def main() -> None:
    """Формирует список неизменяемых файлов образа для проверки в LibOS."""
    template = _TEMPLATE.read_text(encoding="utf-8")
    loader_uri = tomllib.loads(template)["loader"]["entrypoint"]["uri"]
    loader_hash = _sha256(Path(loader_uri.removeprefix("file:")))
    with _OUTPUT.open("w", encoding="utf-8") as output:
        output.write(template)
        output.write(f'\nloader.entrypoint.sha256 = "{loader_hash}"\n')
        output.write("sgx.trusted_files = [\n")
        for root in _TRUSTED_PATHS:
            entries = sorted(root.rglob("*")) if root.is_dir() else [root]
            for path in entries:
                # Загрузчик открывает также символьные ссылки библиотек по их собственному имени.
                if not path.is_file():
                    continue
                uri = json.dumps(f"file:{path}", ensure_ascii=False)
                output.write(f'    {{ uri = {uri}, sha256 = "{_sha256(path)}" }},\n')
        output.write("]\n")


if __name__ == "__main__":
    main()
