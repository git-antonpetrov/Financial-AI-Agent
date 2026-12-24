"""Прогоняет каждую страницу через PaddleOCR, DeepSeek-OCR-2 и итоговый Qwen."""

from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory

from ..contracts import Block, BoundingBox, Component, Document, Page, Result, Stage
from ..correction.models import CASCADE_STAGES, DEEPSEEK, VISUAL_FORMATS, identify, verify
from ..ocr.pipeline import LocalOCR
from ..pipeline.formats import detect_format
from .engine import deepseek_page, qwen_page

_SKIP = {"[Нераспознанная область]", "[Изображение]"}
_KEEP_TYPES = {"image", "chart"}
_COPY_SUFFIX = {"png": ".png", "jpeg": ".jpg", "bmp": ".bmp", "webp": ".webp"}


def paddle_pages(blocks: list[Block]) -> dict[int, str]:
    """Собирает сырой текст PaddleOCR по номеру страницы."""
    pages: dict[int, list[str]] = {}
    for block in blocks:
        if block.page_number is None or block.block_type in _KEEP_TYPES:
            continue
        text = (block.raw_text or "").strip()
        if not text or text in _SKIP:
            continue
        pages.setdefault(block.page_number, []).append(text)
    return {number: "\n".join(lines) for number, lines in pages.items()}


def render_pages(source: Path, directory: Path, fmt: str | None = None) -> dict[int, Path]:
    """Сохраняет страницы PDF или кадры изображения для зрительных моделей.

    Аргументы:
        source: Снимок оригинала. Расширение имени может отсутствовать.
        directory: Каталог для записи растров страниц.
        fmt: Фактический формат из заголовка документа. Если не задан,
            формат определяется по содержимому файла.

    Возвращает:
        Словарь «номер страницы → путь к растру».

    Вызывает:
        ValueError: Если формат не относится к PDF или изображению.
    """
    if fmt is None:
        fmt = detect_format(source)
    if fmt in _COPY_SUFFIX:
        target = directory / f"page1{_COPY_SUFFIX[fmt]}"
        target.write_bytes(source.read_bytes())
        return {1: target}
    if fmt == "tiff":
        from PIL import Image

        pages = {}
        with Image.open(source) as image:
            index = 1
            while True:
                path = directory / f"page{index}.png"
                image.convert("RGB").save(path)
                pages[index] = path
                try:
                    image.seek(image.tell() + 1)
                except EOFError:
                    break
                index += 1
        return pages
    if fmt != "pdf":
        raise ValueError("Для каскада нужен PDF или изображение")
    import pypdfium2 as pdfium

    pages = {}
    document = pdfium.PdfDocument(str(source))
    try:
        for index, page in enumerate(document, 1):
            image = page.render(scale=2).to_pil()
            path = directory / f"page{index}.png"
            image.save(path)
            pages[index] = path
    finally:
        document.close()
    return pages


def _page_png(image: Path) -> tuple[bytes, float, float]:
    """Готовит PNG растра страницы и размеры кадра в пикселях."""
    from PIL import Image

    with Image.open(image) as frame:
        rgb = frame.convert("RGB")
        width, height = rgb.size
        buffer = BytesIO()
        rgb.save(buffer, format="PNG")
    return buffer.getvalue(), float(width), float(height)


def paddle_page(ocr: LocalOCR, image: Path, number: int, page: Page | None) -> str:
    """Распознаёт растр страницы локальным PaddleOCR и возвращает текст строк.

    Аргументы:
        ocr: Локальный обработчик PaddleOCR.
        image: Файл растра страницы.
        number: Номер страницы от единицы.
        page: Реестр страницы с размерами в пунктах, если он известен.

    Возвращает:
        Текст PaddleOCR без маркеров рисунков. Пустая строка означает, что модель
        не нашла текста, но сам проход OCR выполнен.
    """
    png, width, height = _page_png(image)
    region = BoundingBox(
        left=0,
        top=0,
        right=page.width if page is not None else width,
        bottom=page.height if page is not None else height,
    )
    blocks = ocr.recognize(png, number, region, table=False)
    return paddle_pages(blocks).get(number, "")


def _ocr_models(ocr_dir: Path | None) -> LocalOCR:
    """Открывает каталог PaddleOCR или отклоняет каскад без доступных моделей."""
    if ocr_dir is None or not Path(ocr_dir).is_dir():
        raise ValueError("Для каскада PDF и изображений нужен каталог моделей OCR")
    return LocalOCR(Path(ocr_dir))


def _digital(header: Document, blocks: list[Block], result: Result) -> tuple[Document, list[Block], Result]:
    """Сохраняет цифровое извлечение и отмечает каскад как пропущенный."""
    updated = []
    for block in blocks:
        text = next(
            (value for value in (block.corrected_text, block.normalized_text, block.raw_text) if value is not None),
            "",
        )
        updated.append(
            block.model_copy(
                update={"corrected_text": block.corrected_text if block.corrected_text is not None else text}
            )
        )
    stages = [stage for stage in result.stages if stage.name not in {*CASCADE_STAGES, "rules", "sage", "verify"}]
    stages.extend(Stage(name=name, status="skipped") for name in CASCADE_STAGES)
    return header, updated, Result(stages=tuple(stages), warnings=result.warnings)


def apply(
    source: Path,
    header: Document,
    blocks: list[Block],
    result: Result,
    models: Path,
    timeout: float = 600,
    ocr_dir: Path | None = None,
) -> tuple[Document, list[Block], Result]:
    """Заменяет текст страниц ответом Qwen и сохраняет метаданные документа.

    Для PDF и изображений каждая непустая страница проходит PaddleOCR на растре.
    Нативный текст PDF не подменяет результат PaddleOCR. Пустые страницы
    пропускаются. TXT, CSV и Office сохраняют цифровое извлечение.
    """
    if header.actual_format not in VISUAL_FORMATS:
        return _digital(header, blocks, result)
    spec = identify(models)
    verify(models / "deepseek.gguf", DEEPSEEK.sha256)
    verify(models / "deepseek.mmproj.gguf", DEEPSEEK.mmproj_sha256)
    ocr = _ocr_models(ocr_dir)
    kept = [block for block in blocks if block.block_type in _KEEP_TYPES]
    final_blocks: list[Block] = []
    with TemporaryDirectory(prefix="cascade-") as temporary:
        images = render_pages(source, Path(temporary), header.actual_format)
        numbers = sorted(set(images) | {page.number for page in header.pages})
        order = 0
        for number in numbers:
            page = next((item for item in header.pages if item.number == number), None)
            if page is not None and page.content_type == "blank":
                continue
            image = images.get(number)
            if image is None:
                raise ValueError("Нет растра страницы для каскада")
            paddle_text = paddle_page(ocr, image, number, page)
            deepseek_text = deepseek_page(models, image, timeout)
            text = qwen_page(models, image, paddle_text, deepseek_text, spec, timeout)
            final_blocks.append(
                Block(
                    block_id=f"page-{number}",
                    reading_order=order,
                    page_number=number,
                    source_address=f"page:{number}",
                    raw_text=text,
                    corrected_text=text,
                )
            )
            order += 1
        for block in kept:
            final_blocks.append(block.model_copy(update={"reading_order": order}))
            order += 1
    pages = tuple(
        page.model_copy(
            update={
                "problem_areas": (),
                "coverage": 1 if page.content_type != "blank" else page.coverage,
                "method": (
                    page.method
                    if page.content_type == "blank"
                    else ("ocr" if page.method == "none" else page.method)
                ),
            }
        )
        for page in header.pages
    )
    known = {item.name for item in header.models}
    ocr_used = tuple(item for item in ocr.models if item.name not in known)
    models_used = (
        *header.models,
        *ocr_used,
        Component(name="DeepSeek-OCR-2", version=DEEPSEEK.title),
        Component(name="qwen", version=spec.title),
    )
    warnings = tuple(
        warning
        for warning in header.warnings
        if warning not in {"ocr_uncertain", "correction_uncertain", "ocr_required"}
    )
    header = header.model_copy(update={"models": models_used, "warnings": warnings, "pages": pages})
    stages = [
        stage
        for stage in result.stages
        if stage.name not in {*CASCADE_STAGES, "rules", "sage", "verify", "ocr"}
    ]
    if any(page.method in {"ocr", "mixed"} for page in pages) or header.actual_format != "pdf":
        stages.append(Stage(name="ocr", status="completed"))
    stages.extend(Stage(name=name, status="completed") for name in CASCADE_STAGES)
    return header, final_blocks, Result(stages=tuple(stages), warnings=())
