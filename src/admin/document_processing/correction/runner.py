"""Проверяет приватность каталога контрольных точек каскада."""

import os
from pathlib import Path
import stat


def private_path(path: Path, *, directory: bool = False) -> None:
    """Отклоняет подмены и открытый для других пользователей кэш POSIX."""
    if directory:
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = path.lstat()
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode) or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise ValueError("Недопустимый объект контрольной точки")
    if os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
        raise PermissionError("Для контрольной точки нужен приватный каталог и закрытые файлы")
