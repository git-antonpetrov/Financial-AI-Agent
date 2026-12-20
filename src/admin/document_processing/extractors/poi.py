"""Читает блоки Apache POI из отдельного JVM-процесса с закрытым потоком команд."""

from base64 import b64decode
from collections.abc import Iterator
import os
from pathlib import Path
import subprocess
from threading import Timer

from ..contracts import Block, Cell, Table


def bundle_path() -> Path:
    """Возвращает каталог компонента, собранного для текущей платформы."""
    default = Path(__file__).resolve().parents[4] / ".cache" / "poi" / "bundle"
    return Path(os.environ.get("DOCUMENT_POI_HOME", default)).resolve()


def extract(path: Path, fmt: str) -> Iterator[Block]:
    """Запускает только упакованную Java и возвращает таблицы построчно без вычисления формул."""
    if fmt not in {"doc", "xls", "ppt", "docx", "xlsx", "pptx"}:
        raise ValueError("Неизвестный формат Office")
    root = bundle_path()
    java = root / "runtime" / "bin" / ("java.exe" if os.name == "nt" else "java")
    lib = root / "lib"
    if not java.is_file() or not (lib / "OfficeReader.class").is_file():
        raise FileNotFoundError("Не установлен компонент извлечения Apache POI")
    args = [
        java,
        "-Xmx384m",
        "-XX:ActiveProcessorCount=1",
        "-Djava.awt.headless=true",
        "-Djavax.xml.accessExternalDTD=",
        "-Djavax.xml.accessExternalSchema=",
        "-Djavax.xml.accessExternalStylesheet=",
        "-cp",
        f"{lib}{os.pathsep}{lib / '*'}",
        "OfficeReader",
        fmt,
        path.resolve(),
    ]
    env = {k: os.environ[k] for k in ("SYSTEMROOT", "TEMP", "TMP", "LANG") if k in os.environ}
    with subprocess.Popen(
        args,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    ) as child:
        timer = Timer(90, child.kill)
        timer.start()
        try:
            order = 0
            while line := child.stdout.readline(8_000_003):
                if not line.endswith(b"\n"):
                    raise ValueError("Слишком большая запись Apache POI")
                kind, address, *encoded = line.rstrip(b"\r\n").split(b"\t")
                values = [b64decode(value, validate=True).decode() for value in encoded]
                table = None
                if kind == b"table":
                    if len(values) > 16384:
                        raise ValueError("Превышен предел столбцов Office")
                    cells = tuple(Cell(row=0, column=i, text=text) for i, text in enumerate(values) if text)
                    table = Table(rows=1, columns=len(values), cells=cells)
                elif not any(values):
                    continue
                yield Block(
                    block_id=f"office-{order}",
                    reading_order=order,
                    source_address=address.decode(),
                    block_type=kind.decode(),
                    raw_text="\t".join(values),
                    table=table,
                )
                order += 1
            if child.wait() or not order:
                raise ValueError("Apache POI не смог извлечь содержимое документа")
        finally:
            timer.cancel()
            if child.poll() is None:
                child.kill()
