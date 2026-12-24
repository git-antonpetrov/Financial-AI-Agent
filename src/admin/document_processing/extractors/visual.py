"""Извлекает цифровое содержимое PDF и адреса кадров для дальнейшего OCR."""

from collections.abc import Iterable, Iterator
from contextlib import ExitStack, closing
from io import BytesIO
from mmap import ACCESS_READ, mmap
from pathlib import Path
import re
from tempfile import TemporaryDirectory, TemporaryFile
from typing import BinaryIO
import warnings

from ..contracts import Block, BoundingBox, Page, Preparation, ProblemArea, Retry
from ..pipeline.progress import mark
from .pdf.analysis import OCR, analyze_page
from .pdf.inventory import check_size, has_eof, matches, pdf_inventory
from .pdf.tables import borderless, ruled

_MAX_PAGES = 10_000
_MAX_PIXELS = 50_000_000
_Output = tuple[tuple[Page, ...], Iterable[Block], tuple[str, ...]]


class _Rejected(ValueError):
    """Запрещает обход ограничений через другой парсер."""


class PasswordRequired(_Rejected):
    """Требует отдельного ввода пароля до анализа."""


def _count(number: int) -> None:
    if not 1 <= number <= _MAX_PAGES:
        raise _Rejected("Число страниц вне допустимого диапазона.")


def _raster(path: Path, fmt: str, spool: BinaryIO, ocr: OCR | None) -> _Output:
    """Декодирует кадры по одному, сохраняя номера в исходном контейнере."""
    from PIL import Image

    pages = []
    order = 0
    notices: set[str] = set()
    with warnings.catch_warnings(), Image.open(path, formats=[fmt.upper()]) as image:
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        while True:
            number = len(pages) + 1
            _count(number)
            width, height = image.size
            if width * height > _MAX_PIXELS:
                raise _Rejected("Кадр превышает предел в 50 мегапикселей.")
            if fmt == "bmp":
                # OpenCV читает растровую матрицу после проверки размеров заголовка Pillow.
                import cv2
                import numpy as np

                with path.open("rb") as stream, mmap(stream.fileno(), 0, access=ACCESS_READ) as data:
                    bitmap = cv2.imdecode(np.frombuffer(data, dtype=np.uint8), cv2.IMREAD_GRAYSCALE)
                if bitmap is None or bitmap.shape != (height, width):
                    raise ValueError("Не удалось декодировать BMP.")
            else:
                image.load()
            orientation = {3: 180, 6: 90, 8: 270}.get(image.getexif().get(274), 0)
            dpi = image.info.get("dpi", (72, 72))
            pages.append(
                Page(
                    number=number,
                    width=width * 72 / (dpi[0] or 72),
                    height=height * 72 / (dpi[1] or 72),
                    orientation=orientation,
                    content_type="image_only",
                    method="none",
                    coverage=0,
                )
            )
            if ocr:
                page = pages[-1]
                box = BoundingBox(left=0, top=0, right=page.width, bottom=page.height)
                if fmt == "bmp":
                    frame = Image.fromarray(bitmap)
                else:
                    rgba = image.convert("RGBA")
                    frame = Image.new("RGB", image.size, "white")
                    frame.paste(rgba, mask=rgba.getchannel("A"))
                frame.thumbnail((4000, 4000))
                buffer = BytesIO()
                frame.save(buffer, format="PNG")
                found = []
                mark("ocr")
                for item in ocr(buffer.getvalue(), number, box):
                    item = Block.model_validate(item)
                    if item.page_number != number or not item.bounding_box or len(found) >= 10000:
                        raise ValueError("Некорректный ответ OCR для кадра")
                    page.check_bounds(item.bounding_box)
                    found.append(item)
                has_text = any(item.block_type not in {"image", "chart"} and item.raw_text.strip() for item in found)
                ok = has_text and not any("ocr_uncertain" in item.quality_flags for item in found)
                if not ok:
                    notices.add("ocr_uncertain" if has_text else "ocr_required")
                if not found:
                    found.append(
                        Block(
                            block_id="frame",
                            reading_order=0,
                            block_type="image",
                            page_number=number,
                            bounding_box=box,
                            raw_text="[Изображение]",
                        )
                    )
                for item in found:
                    _write(
                        spool,
                        item.model_copy(
                            update={
                                "reading_order": order,
                                "block_id": f"frame-{order}",
                                "source_address": f"frame:{number - 1}",
                                "parent_id": None,
                            }
                        ),
                    )
                    order += 1
                retry = Retry(
                    engine="ocr",
                    region=box,
                    preparation=Preparation(dpi=max(1, round(frame.width * 72 / page.width))),
                    confidence=min((i.confidence for i in found if i.confidence is not None), default=None),
                    warning=None if ok else "ocr_uncertain" if has_text else "ocr_failed",
                )
                pages[-1] = page.model_copy(
                    update={
                        "coverage": int(has_text),
                        "method": "ocr" if has_text else "none",
                        "content_type": "scanned" if has_text else "image_only",
                        "retries": (retry,),
                        "problem_areas": () if ok else (ProblemArea(region=box, reason=retry.warning),),
                    }
                )
            try:
                image.seek(number)
            except EOFError:
                break

    if ocr:
        return tuple(pages), _read(spool), tuple(sorted(notices))
    spool.close()
    blocks = (
        Block(
            block_id=f"frame-{page.number}",
            reading_order=page.number - 1,
            block_type="image",
            page_number=page.number,
            source_address=f"frame:{page.number - 1}",
            raw_text="[Изображение]",
            quality_flags=("ocr_required",),
        )
        for page in pages
    )
    return tuple(pages), blocks, ("ocr_required",)


def _tables(page) -> Iterator[tuple]:
    """Возвращает сетки с исходными координатами без повторного вывода их текста."""
    found = page.find_tables()
    try:
        for grid in found:
            result = ruled(grid)
            if result:
                yield result
        yield from borderless(page, [grid.bbox for grid in found])
    except OverflowError as error:
        raise _Rejected("Слишком большая таблица PDF.") from error


def _text_kind(text: str, size: float, normal: float) -> str:
    """Размечает явные признаки структуры, сохраняя исходный текст."""
    if re.match(r"^(?:рис(?:унок|\.)|таблица|график|диаграмма|схема|figure)\s*\d", text, re.I):
        return "caption"
    if re.match(r"^(?:[•●▪–-]|\d+[.)]|[а-яa-z]\))\s+", text, re.I):
        return "list_item"
    if size < normal * 0.85 and re.match(r"^(?:[*¹²³]|\d+)", text):
        return "footnote"
    if size > normal * 1.2:
        return "heading"
    return "text"


def _native(page, grids: list) -> Iterator[tuple]:
    """Обходит текст, изображения и аннотации без запуска действий и переходов по URI."""
    import pymupdf

    data = page.get_text("dict", flags=pymupdf.TEXTFLAGS_DICT & ~pymupdf.TEXT_PRESERVE_IMAGES)
    sizes: dict[float, int] = {}
    for block in data["blocks"]:
        for line in block.get("lines", []):
            for span in line["spans"]:
                size = span["size"]
                sizes[size] = sizes.get(size, 0) + len(span["text"])
    normal = max(sizes, key=sizes.get, default=12)
    for block in data["blocks"]:
        for line in block.get("lines", []):
            x, y, right, bottom = line["bbox"]
            if any(a <= (x + right) / 2 <= c and b <= (y + bottom) / 2 <= d for (a, b, c, d), _, _ in grids):
                continue
            text = "".join(span["text"] for span in line["spans"]).strip()
            if text:
                kind = _text_kind(text, max(span["size"] for span in line["spans"]), normal)
                yield line["bbox"], kind, text, None, f"line:{block['number']}:{x}:{y}"
    for rect, table, text in grids:
        yield rect, "table", text, table, f"grid:{rect[0]}:{rect[1]}"
    for info in page.get_image_info():
        rect = info["bbox"]
        yield rect, "image", "[Изображение]", None, f"image:{info['number']}"
    for index, link in enumerate(page.get_links()):
        target = link.get("uri")
        if not target and link.get("page", -1) >= 0:
            target = f"#page={link['page'] + 1}"
        if target:
            rect = link["from"]
            yield rect, "text", target, None, f"link:{index}"


def _write(spool: BinaryIO, entry: Block) -> None:
    """Ограничивает временную копию до передачи блоков в общий конвейер."""
    data = entry.model_dump_json().encode() + b"\n"
    if len(data) > 16 << 20 or spool.tell() + len(data) > 512 << 20 or entry.reading_order >= 500000:
        raise _Rejected("Превышен лимит блоков PDF.")
    spool.write(data)


def _pdf(path: Path, spool: BinaryIO, ocr: OCR | None = None) -> tuple[list[Page], list[str]]:
    """Записывает блоки во временный поток, чтобы заголовок предшествовал страницам.

    ``pdf_incomplete`` ставится только если страницы или содержимое нельзя
    прочитать: отказ реестра, расхождение числа страниц, недоступная страница,
    ошибка разбора, пустая непустая страница или расхождение размера.
    Предупреждения синтаксиса и признак восстановления PyMuPDF сами по себе
    неполнотой не считаются.
    """
    import pdfplumber
    import pymupdf

    pages, notices = [], []
    order = 0
    with pymupdf.open(path, filetype="pdf") as pdf:
        if pdf.needs_pass:
            raise PasswordRequired("PDF защищён паролем.")
        _count(len(pdf))
        try:
            inventory = pdf_inventory(path)
        except MemoryError:
            raise
        except Exception as exc:
            inventory = ()
            reason = str(exc) if type(exc) is ValueError and str(exc).startswith("pdf_") else "pdf_inventory_error"
            notices.extend(["pdf_incomplete", reason])
        if len(inventory) != len(pdf):
            notices.extend(["pdf_incomplete", "pdf_page_count_unverified"])
        if pdf.is_repaired:
            notices.append("pdf_repaired")
        try:
            layout = pdfplumber.open(path)
        except MemoryError:
            raise
        except Exception:
            layout = None
            notices.append("pdf_tables_unavailable")
        try:
            for number in range(1, len(pdf) + 1):
                try:
                    page = pdf[number - 1]
                    size = page.rect.width, page.rect.height
                except MemoryError:
                    raise
                except Exception:
                    size = inventory[number - 1] if number <= len(inventory) else (1, 1)
                    pages.append(
                        Page(
                            number=number,
                            width=size[0],
                            height=size[1],
                            method="none",
                            content_type="unreadable",
                            coverage=0,
                        )
                    )
                    notices.extend(["pdf_incomplete", f"pdf_page_unavailable:{number}"])
                    continue
                if number <= len(inventory) and not matches(size, inventory[number - 1]):
                    notices.extend(["pdf_incomplete", f"pdf_page_size:{number}"])
                grids = []
                if page.rotation:
                    notices.append(f"pdf_tables_unavailable:{number}")
                elif layout:
                    try:
                        with closing(layout.pages[number - 1]) as sheet:
                            grids = list(_tables(sheet))
                    except (_Rejected, MemoryError):
                        raise
                    except Exception:
                        notices.append(f"pdf_tables_unavailable:{number}")

                def alternative():
                    import pypdfium2

                    with (
                        closing(pypdfium2.PdfDocument(path)) as engine,
                        closing(engine[number - 1]) as other,
                        closing(other.get_textpage()) as layer,
                    ):
                        return layer.get_text_bounded()

                try:
                    report, items, warnings = analyze_page(page, list(_native(page, grids)), alternative, ocr)
                except MemoryError:
                    raise
                except Exception as exc:
                    notices.extend(["pdf_incomplete", f"pdf_page_error:{number}:{type(exc).__name__}"])
                    pages.append(
                        Page(
                            number=number,
                            width=size[0],
                            height=size[1],
                            method="none",
                            content_type="unreadable",
                            coverage=0,
                        )
                    )
                    continue
                pages.append(report)
                notices.extend(warnings)
                if (
                    report.content_type != "blank"
                    and not report.problem_areas
                    and (report.coverage <= 0 or not any(i.block_type != "image" and i.raw_text.strip() for i in items))
                ):
                    notices.extend(["pdf_incomplete", f"pdf_missing_content:{number}"])
                for block in items:
                    entry = block.model_copy(update={"reading_order": order, "block_id": f"pdf-{order}"})
                    _write(spool, entry)
                    order += 1
        finally:
            if layout:
                layout.close()
    return pages, notices


def _alternative(path: Path, spool: BinaryIO, engine: str) -> tuple[list[Page], list[str]]:
    """Сохраняет цифровой текст при отказе основного движка, отмечая потерю разметки."""
    pages, notices = [], [f"pdf_text_only:{engine}"]
    with ExitStack() as stack:
        if engine == "pdfium":
            import pypdfium2

            pdf = stack.enter_context(closing(pypdfium2.PdfDocument(path)))
        else:
            from pypdf import PdfReader

            reader = PdfReader(stack.enter_context(path.open("rb")))
            if reader.is_encrypted:
                raise _Rejected("PDF защищён паролем.")
            pdf = reader.pages
        _count(len(pdf))
        order = 0
        for index in range(len(pdf)):
            size = (1, 1)
            try:
                if engine == "pdfium":
                    with closing(pdf[index]) as page:
                        width, height = page.get_size()
                        check_size((width, height))
                        size = (width, height)
                        with closing(page.render(scale=min(1, 2000 / max(width, height)), grayscale=True)) as preview:
                            if preview.width <= 0 or preview.height <= 0:
                                raise ValueError("Не удалось отрисовать страницу PDFium.")
                        with closing(page.get_textpage()) as layer:
                            text = layer.get_text_bounded()
                else:
                    page = pdf[index]
                    width, height = float(page.mediabox.width), float(page.mediabox.height)
                    check_size((width, height))
                    size = (width, height)
                    text = page.extract_text() or ""
            except MemoryError:
                raise
            except Exception:
                notices.extend(["pdf_incomplete", f"pdf_page_unavailable:{index + 1}"])
                pages.append(
                    Page(
                        number=index + 1,
                        width=size[0],
                        height=size[1],
                        method="none",
                        content_type="unreadable",
                        coverage=0,
                    )
                )
                continue
            pages.append(
                Page(
                    number=index + 1,
                    width=width,
                    height=height,
                    content_type="digital" if text.strip() else "ambiguous",
                    method="native" if text.strip() else "none",
                    coverage=int(bool(text.strip())),
                )
            )
            if not text.strip():
                notices.append("ocr_required")
                continue
            entry = Block(block_id=f"pdf-{order}", reading_order=order, page_number=index + 1, raw_text=text)
            _write(spool, entry)
            order += 1
    return pages, notices


def _recover(path: Path, spool: BinaryIO, ocr: OCR | None = None) -> tuple[list[Page], list[str]]:
    """Пробует восстановить структуру копии через qpdf без изменения оригинала.

    Если после восстановления страницы читаются и текст есть, возвращает
    ``qpdf_repaired`` без автоматического ``pdf_incomplete``. Обрыв оригинала
    без ``%%EOF`` остаётся ``pdf_incomplete`` и ``pdf_truncated``, даже если
    qpdf собрал читаемую копию. Резерв PDFium или pypdf по-прежнему отмечает
    неполноту основного разбора.

    Аргументы:
        path: Путь к оригиналу. Маркер ``%%EOF`` проверяется по этому пути.
        spool: Временный поток блоков извлечения.
        ocr: Необязательный обработчик областей.

    Возвращает:
        Страницы и предупреждения после восстановления копии или резервного
        чтения оригинала.
    """
    import pikepdf

    with TemporaryDirectory() as directory:
        repaired = Path(directory) / "repaired.pdf"
        try:
            with pikepdf.open(path, attempt_recovery=True) as source:
                _count(len(source.pages))
                source.save(repaired)
            pages, notes = _pdf(repaired, spool, ocr) if ocr else _pdf(repaired, spool)
            if not has_eof(path):
                notes = ["pdf_incomplete", "pdf_truncated", *notes]
            return pages, ["qpdf_repaired", *notes]
        except pikepdf.PasswordError as exc:
            raise PasswordRequired("PDF защищён паролем.") from exc
        except (_Rejected, MemoryError):
            raise
        except Exception:
            pass
    for engine in ("pdfium", "pypdf"):
        spool.seek(0)
        spool.truncate()
        try:
            pages, notes = _alternative(path, spool, engine)
            return pages, ["pdf_incomplete", *notes]
        except (_Rejected, MemoryError):
            raise
        except Exception as exc:
            if engine == "pypdf":
                raise ValueError("Не удалось прочитать PDF.") from exc


def _read(spool: BinaryIO) -> Iterator[Block]:
    with spool:
        spool.seek(0)
        for line in spool:
            yield Block.model_validate_json(line)


def extract(path: Path, fmt: str, ocr: OCR | None = None) -> _Output:
    """Читает один источник внутри ограниченного процесса извлечения."""
    spool = TemporaryFile()
    try:
        if fmt != "pdf":
            return _raster(path, fmt, spool, ocr)
        try:
            pages, notes = _pdf(path, spool, ocr) if ocr else _pdf(path, spool)
        except (_Rejected, MemoryError):
            raise
        except Exception:
            spool.seek(0)
            spool.truncate()
            pages, notes = _recover(path, spool, ocr)
        return tuple(pages), _read(spool), tuple(dict.fromkeys(notes))
    except BaseException:
        spool.close()
        raise
