"""Фиксирует проверенную сборку CPU-моделей, доступную без сети."""

from hashlib import file_digest
from pathlib import Path

MODELS = {
    "eslav_PP-OCRv5_mobile_rec": (
        "7553801264d3379d8d2e854971989e5e26c22e03",
        {
            "inference.json": ("3fb6e2e658f5139ff16e35260de8f0577f106a9505c902e1dfc1f4f1d03cc9cb", 217712),
            "inference.yml": ("025039bac23eb4a308efcefa4d58eab3af440767815c6ba6938468bf6353ee5a", 4538),
            "inference.pdiparams": ("f11057b05d8517868bca505271278973d706600d9dcc184cbcf5c4512091c32b", 7811519),
        },
    ),
    "PP-OCRv5_mobile_det": (
        "0d63e78e2b680928f6b1747d76a08db6e645efb7",
        {
            "inference.json": ("05feef1acb00aa4cd7362b15f7f501fc4f99d7b1fa73c1c871e0c7b1504b0f5c", 229777),
            "inference.yml": ("98069072e1b6b37d727fd9d9f11725faa46d6ea0de012f2ed26caea011c37699", 903),
            "inference.pdiparams": ("afa1820cb16c1fd0dad589d0f8b389139061c1ef6d68019685fd07be997dda5b", 4692937),
        },
    ),
    "PP-DocLayout-S": (
        "8ac289e66575bb9bba6e15c53719d8b15cc9b3b2",
        {
            "inference.json": ("ac09e931895d4c442e5379ab3b7e9b583baf288e816ab7675ca519da9eb2a9d7", 339876),
            "inference.yml": ("6f690098c438214c67822239a568f0bc2bbe97a8f02fba93e492d4f2c47523c3", 1579),
            "inference.pdiparams": ("491c3382d84ca04d2033afbee0c105942ed82fea392bb4a19170646adebe088a", 4804904),
        },
    ),
    "RT-DETR-L_wired_table_cell_det": (
        "e2bd53c06b3a815d86acbf5c6779dada58819cfe",
        {
            "inference.json": ("abea237f1e53d3dc3bf7ea1321dfebe78552a6070e567dfc94028b622fd575e8", 1081363),
            "inference.yml": ("edf6d6180f2b9e3e666c744ee5ded38a72c6ef9056cd193250e3e55ba268acef", 1630),
            "inference.pdiparams": ("357321c2845f0a035e8d118622649685a3cdb89d28b09a64e45a5a3df7a9fedc", 128841073),
        },
    ),
}


def catalog_size() -> int:
    """Возвращает суммарный размер файлов закреплённого каталога PaddleOCR в байтах."""
    return sum(size for _, files in MODELS.values() for _, size in files.values())


def verify_file(path: Path, checksum: str) -> None:
    """Проверяет модель до чтения конфигурации и загрузки нативного графа."""
    with path.open("rb") as stream:
        if file_digest(stream, "sha256").hexdigest() != checksum:
            raise ValueError(f"Неверная сумма SHA-256 для {path.parent.name}/{path.name}")


def verify_models(directory: Path) -> None:
    """Требует все четыре локальные модели одной фиксированной сборки."""
    for name, (_, files) in MODELS.items():
        for filename, (checksum, _) in files.items():
            verify_file(directory / name / filename, checksum)
