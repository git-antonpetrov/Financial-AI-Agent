"""Определяет тип источника до передачи прикладному парсеру."""

import codecs
import csv
from pathlib import Path
import re
from zipfile import ZipFile

MAX_SOURCE = 256 << 20
_ALIASES = {"jpg": "jpeg", "tif": "tiff", "markdown": "md", "htm": "html", "tsv": "csv", "text": "txt"}
_MAGIC = (
    (b"%PDF-", "pdf"),
    (b"\x89PNG\r\n\x1a\n", "png"),
    (b"\xff\xd8\xff", "jpeg"),
    (b"II*\0", "tiff"),
    (b"MM\0*", "tiff"),
    (b"II+\0", "tiff"),
    (b"MM\0+", "tiff"),
)
_MARKDOWN = re.compile(r"(?m)^(?:#{1,6} |[-*+] |\x60{3}|> )|!?\[[^\]\n]+\]\([^)]+\)")


def _package(path: Path) -> str:
    """Проверяет каталог, размеры и однозначность корневой части пакета без распаковки."""
    with ZipFile(path) as archive:
        names: set[str] = set()
        total = 0
        for item in archive.infolist():
            name = item.filename
            total += item.file_size
            if (
                name.startswith("/")
                or "\\" in name
                or ".." in name.split("/")
                or name in names
                or item.flag_bits & 1
                or item.file_size > MAX_SOURCE
                or total > 512 << 20
                or len(names) >= 10000
            ):
                raise ValueError("Опасная структура или превышение лимита ZIP")
            names.add(name)
        roots = {"word/document.xml": "docx", "xl/workbook.xml": "xlsx", "ppt/presentation.xml": "pptx"}
        candidates = [fmt for part, fmt in roots.items() if part in names and "[Content_Types].xml" in names]
        if "content.xml" in names and "mimetype" in names:
            with archive.open("mimetype") as mime:
                if mime.read(96) == b"application/vnd.oasis.opendocument.text":
                    candidates.append("odt")
        if len(candidates) == 1:
            return candidates[0]
    raise ValueError("Неизвестная или неоднозначная структура ZIP")


def encoding(data: bytes, *, final: bool = False) -> str:
    """Проверяет BOM, декларацию кодировки и статистику нулевых байтов."""
    for prefix, value in (
        (codecs.BOM_UTF32_LE, "utf-32"),
        (codecs.BOM_UTF32_BE, "utf-32"),
        (codecs.BOM_UTF16_LE, "utf-16"),
        (codecs.BOM_UTF16_BE, "utf-16"),
    ):
        if data.startswith(prefix):
            return value
    if b"\0" in data or (len(data) >= 6 and len(data) % 2 == 0 and b"\x04" in data):
        for parity, value in ((1, "utf-16-le"), (0, "utf-16-be")):
            sample = data[parity::2]
            if sample and sample.count(0) + sample.count(4) > len(sample) * 0.6:
                return value
        raise ValueError("Неизвестные бинарные данные")
    declared = re.search(rb"""(?i)<(?:\?xml|meta)\b[^>]*?(?:charset|encoding)\s*=\s*["']?([\w.-]+)""", data[:4096])
    if declared:
        name = codecs.lookup(declared[1].decode("ascii")).name
        if name.startswith(("cp", "iso8859-", "koi8-", "utf-8", "shift_jis", "gb", "big5")):
            return name
        raise ValueError("Недопустимая кодировка")
    try:
        codecs.getincrementaldecoder("utf-8-sig")().decode(data, final=final)
        return "utf-8-sig"
    except UnicodeDecodeError:
        from charset_normalizer import from_bytes

        best = from_bytes(data).best()
        if best and (best.encoding in {"cp866", "koi8_r", "koi8_u", "cp1251"} or best.coherence > 0.3):
            return best.encoding
        return "cp1251"


def delimiter(sample: str) -> str | None:
    """Определяет разделитель по нескольким строкам таблицы."""
    try:
        return csv.Sniffer().sniff(sample[:16384], delimiters=",;\t|").delimiter
    except csv.Error:
        return None


def _type(path: Path, data: bytes, suffix: str) -> str:
    for prefix, fmt in _MAGIC:
        if data.startswith(prefix):
            return fmt
    if data.startswith(b"RIFF") and data[8:12] == b"WEBP":
        return "webp"
    if data.startswith(b"BM") and len(data) >= 18 and data[6:10] == bytes(4):
        return "bmp"
    if b"%PDF-" in data[:1024] and suffix == "pdf":
        return "pdf"
    if data.startswith(b"PK\x03\x04"):
        return _package(path)
    if data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
        import olefile

        with olefile.OleFileIO(str(path)) as ole:
            streams = {"WordDocument": "doc", "PowerPoint Document": "ppt", "Workbook": "xls", "Book": "xls"}
            found = {fmt for name, fmt in streams.items() if ole.exists(name)}
            if len(found) == 1:
                return found.pop()
        raise ValueError("Неизвестный контейнер OLE")
    if data.startswith(b"{\\rtf"):
        return "rtf"
    text = codecs.getincrementaldecoder(encoding(data))().decode(data).lstrip()
    if re.match(r"(?i)^<(?:!doctype\s+html|html|head|body|div|h[1-6]|p|table|article|ul|ol)\b", text):
        return "html" if suffix != "xml" else "xml"
    if re.match(r"<(?:\?xml|!DOCTYPE|!--|[\w:.-]+[ >/\r\n\t])", text):
        return "html" if suffix == "html" else "xml"
    if suffix == "csv" and delimiter(text):
        return "csv"
    if suffix == "md" or (suffix != "txt" and _MARKDOWN.search(text)):
        return "md"
    if suffix != "txt" and "\n" in text and delimiter(text):
        return "csv"
    return "txt"


def detect_format(path: Path) -> str:
    """Распознаёт источник, используя расширение для различения совместимых текстовых форм."""
    suffix = path.suffix.lower().lstrip(".")
    suffix = _ALIASES.get(suffix, suffix)
    if not path.is_file() or not 0 < path.stat().st_size <= MAX_SOURCE:
        raise ValueError("Необходим непустой файл размером до 256 МиБ")
    with path.open("rb") as source:
        fmt = _type(path, source.read(65536), suffix)
    if suffix and suffix != fmt:
        raise ValueError("Расширение не соответствует содержимому файла")
    return fmt
