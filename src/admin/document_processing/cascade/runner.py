"""Прогоняет каждую страницу через PaddleOCR, DeepSeek-OCR-2 и итоговый Qwen."""

from contextlib import suppress
from io import BytesIO
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
import json
import os
import warnings

from ..contracts import Block, BoundingBox, Component, Document, Page, Result, Stage
from ..correction.models import CASCADE_STAGES, DEEPSEEK, VISUAL_FORMATS, identify, verify
from ..ocr.pipeline import LocalOCR
from ..pipeline.formats import detect_format
from ..pipeline.progress import mark
from .engine import deepseek_page, qwen_page

_SKIP = {"[Нераспознанная область]", "[Изображение]"}
_KEEP_TYPES = {"image", "chart"}
_COPY_SUFFIX = {"png": ".png", "jpeg": ".jpg", "bmp": ".bmp", "webp": ".webp"}
_MAX_PIXELS = 50_000_000
_MAX_RENDER_SIDE = 4000
_MAX_RENDER_SCALE = 2.0
_OCR_PAGE_TYPES = frozenset(
    {"scanned", "image_only", "outlined_text", "broken_text_layer", "unreadable", "ambiguous", "mixed"}
)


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


def _pdf_scale(width: float, height: float) -> float:
    """Ограничивает масштаб растеризации PDF предельной длиной стороны кадра."""
    longest = max(float(width), float(height), 1.0)
    return min(_MAX_RENDER_SCALE, _MAX_RENDER_SIDE / longest)


def _save_checked_frame(frame, path: Path) -> Path:
    """Проверяет лимит пикселей, уменьшает слишком крупный кадр и сохраняет PNG."""
    width, height = frame.size
    if width * height > _MAX_PIXELS:
        raise ValueError("Кадр изображения превышает предел в 50 мегапикселей")
    rgb = frame.convert("RGB")
    if max(width, height) > _MAX_RENDER_SIDE:
        ratio = _MAX_RENDER_SIDE / max(width, height)
        rgb = rgb.resize((max(1, int(width * ratio)), max(1, int(height * ratio))))
    rgb.save(path)
    return path


def _source_page_numbers(source: Path, fmt: str) -> list[int]:
    """Определяет номера страниц источника без одновременного рендера всех растров."""
    if fmt in _COPY_SUFFIX:
        return [1]
    if fmt == "tiff":
        from PIL import Image

        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            previous_max = Image.MAX_IMAGE_PIXELS
            Image.MAX_IMAGE_PIXELS = _MAX_PIXELS
            try:
                with Image.open(source) as image:
                    count = getattr(image, "n_frames", 1)
                    return list(range(1, max(1, int(count)) + 1))
            finally:
                Image.MAX_IMAGE_PIXELS = previous_max
    if fmt != "pdf":
        raise ValueError("Для каскада нужен PDF или изображение")
    import pypdfium2 as pdfium

    document = pdfium.PdfDocument(str(source))
    try:
        return list(range(1, len(document) + 1))
    finally:
        document.close()


def _render_single_page(source: Path, directory: Path, fmt: str, number: int) -> Path:
    """Растеризует одну страницу PDF или кадр изображения с защитой от переполнения ОЗУ."""
    if fmt in _COPY_SUFFIX:
        if number != 1:
            raise ValueError("Нет растра страницы для каскада")
        target = directory / f"page1{_COPY_SUFFIX[fmt]}"
        target.write_bytes(source.read_bytes())
        return target
    if fmt == "tiff":
        from PIL import Image

        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            previous_max = Image.MAX_IMAGE_PIXELS
            Image.MAX_IMAGE_PIXELS = _MAX_PIXELS
            try:
                with Image.open(source) as image:
                    try:
                        image.seek(number - 1)
                    except EOFError:
                        raise ValueError("Нет растра страницы для каскада") from None
                    return _save_checked_frame(image, directory / f"page{number}.png")
            finally:
                Image.MAX_IMAGE_PIXELS = previous_max
    if fmt != "pdf":
        raise ValueError("Для каскада нужен PDF или изображение")
    import pypdfium2 as pdfium

    document = pdfium.PdfDocument(str(source))
    try:
        if not 1 <= number <= len(document):
            raise ValueError("Нет растра страницы для каскада")
        page = document[number - 1]
        width, height = page.get_size()
        image = page.render(scale=_pdf_scale(width, height)).to_pil()
        path = directory / f"page{number}.png"
        image.save(path)
        return path
    finally:
        document.close()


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
        ValueError: Если формат не относится к PDF или изображению либо кадр превышает лимит пикселей.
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
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)
            previous_max = Image.MAX_IMAGE_PIXELS
            Image.MAX_IMAGE_PIXELS = _MAX_PIXELS
            try:
                with Image.open(source) as image:
                    index = 1
                    while True:
                        pages[index] = _save_checked_frame(image, directory / f"page{index}.png")
                        try:
                            image.seek(image.tell() + 1)
                        except EOFError:
                            break
                        index += 1
            finally:
                Image.MAX_IMAGE_PIXELS = previous_max
        return pages
    if fmt != "pdf":
        raise ValueError("Для каскада нужен PDF или изображение")
    import pypdfium2 as pdfium

    pages = {}
    document = pdfium.PdfDocument(str(source))
    try:
        for index, page in enumerate(document, 1):
            width, height = page.get_size()
            image = page.render(scale=_pdf_scale(width, height)).to_pil()
            path = directory / f"page{index}.png"
            image.save(path)
            pages[index] = path
    finally:
        document.close()
    return pages


_DEFAULT_RENDER_PAGES = render_pages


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


def _require_ocr_dir(ocr_dir: Path | None) -> Path:
    """Проверяет каталог моделей OCR до запуска стадии PaddleOCR."""
    if ocr_dir is None or not Path(ocr_dir).is_dir():
        raise ValueError("Для каскада PDF и изображений нужен каталог моделей OCR")
    return Path(ocr_dir)


def page_needs_ocr(page: Page) -> bool:
    """Определяет, нужна ли странице зрительная обработка вместо цифрового текста."""
    if page.content_type == "blank":
        return False
    if page.problem_areas:
        return True
    if page.content_type in _OCR_PAGE_TYPES:
        return True
    return page.method == "none" or page.coverage <= 0


def needs_cascade(header: Document, result: Result) -> bool:
    """Решает, запускать ли каскад после первого прохода без OCR.

    Цифровой PDF без ``ocr_required`` и форматы без растра каскад не запускают.
    Изображения и сканы требуют одного постраничного прохода.
    """
    if header.actual_format not in VISUAL_FORMATS:
        return False
    if header.actual_format != "pdf":
        return any(page.content_type != "blank" for page in header.pages) or not header.pages
    if "ocr_required" in header.warnings:
        return True
    if any(stage.name == "ocr" and stage.status == "pending" for stage in result.stages):
        return True
    if not header.pages:
        return True
    return any(page_needs_ocr(page) for page in header.pages)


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
    stages = [stage for stage in result.stages if stage.name not in CASCADE_STAGES]
    stages.extend(Stage(name=name, status="skipped") for name in CASCADE_STAGES)
    return header, updated, Result(stages=tuple(stages), warnings=result.warnings)


def _job_overrides() -> dict:
    """Возвращает дополнительные поля задания стадии. В рабочем каскаде словарь пуст."""
    return {}


def _page_from_job(item: dict) -> Page | None:
    """Восстанавливает размеры страницы из задания стадии."""
    payload = item.get("page")
    if payload is None:
        return None
    return Page.model_validate_json(json.dumps(payload, ensure_ascii=False))


def _double_stage(stage: str, job: dict) -> dict:
    """Возвращает учебный текст стадии без загрузки моделей. Нужен проверкам изоляции процессов."""
    pause = float(job.get("double_pause") or 0)
    if pause > 0:
        sleep(pause)
    fake = job.get("double_texts") or {}
    texts: dict[str, str] = {}
    for item in job["pages"]:
        number = str(item["number"])
        if stage == "qwen":
            paddle = item.get("paddle") or fake.get("paddle") or "paddle"
            deepseek = item.get("deepseek") or fake.get("deepseek") or "deepseek"
            texts[number] = fake.get("qwen") or f"итог:{paddle}:{deepseek}"
        else:
            texts[number] = fake.get(stage) or stage
    return {"pid": os.getpid(), "texts": texts, "models": []}


def _execute_stage(stage: str, job: dict) -> dict:
    """Выполняет одну стадию каскада в текущем процессе и возвращает тексты страниц.

    Аргументы:
        stage: Имя стадии paddle, deepseek или qwen.
        job: Задание с путями растров и параметрами модели.

    Возвращает:
        Словарь с PID процесса, текстами страниц и списком использованных моделей OCR.

    Вызывает:
        ValueError: Если имя стадии неизвестно.
    """
    if job.get("double"):
        return _double_stage(stage, job)
    texts: dict[str, str] = {}
    models: list[dict] = []
    if stage == "paddle":
        ocr = _ocr_models(Path(job["ocr_dir"]))
        for item in job["pages"]:
            texts[str(item["number"])] = paddle_page(
                ocr, Path(item["image"]), int(item["number"]), _page_from_job(item)
            )
        models = [component.model_dump(mode="json") for component in ocr.models]
    elif stage == "deepseek":
        timeout = float(job.get("timeout") or 600)
        models_dir = Path(job["models"])
        for item in job["pages"]:
            texts[str(item["number"])] = deepseek_page(models_dir, Path(item["image"]), timeout)
    elif stage == "qwen":
        from ..correction.models import ModelSpec

        timeout = float(job.get("timeout") or 600)
        models_dir = Path(job["models"])
        spec = ModelSpec(
            title=str(job["spec_title"]),
            size=0,
            sha256="",
            url="",
            vision=True,
            thinking=bool(job.get("thinking")),
        )
        for item in job["pages"]:
            texts[str(item["number"])] = qwen_page(
                models_dir,
                Path(item["image"]),
                str(item.get("paddle") or ""),
                str(item.get("deepseek") or ""),
                spec,
                timeout,
            )
    else:
        raise ValueError("Неизвестная стадия каскада")
    return {"pid": os.getpid(), "texts": texts, "models": models}


def _stage_process_main(stage: str, job_path: str, result_path: str) -> None:
    """Точка входа дочернего процесса стадии. На Windows её вызывает spawn."""
    result = Path(result_path)
    try:
        from ..pipeline.offline import offline

        offline()
        job = json.loads(Path(job_path).read_text(encoding="utf-8"))
        payload = _execute_stage(stage, job)
        result.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    except Exception as exc:
        # Между процессами передаётся только имя класса ошибки, без текста модели.
        result.with_suffix(".error").write_text(type(exc).__name__, encoding="utf-8")
        raise SystemExit(1) from None


def _kill_tree(pid: int) -> None:
    """Останавливает процесс стадии и его потомков, включая llama-mtmd-cli."""
    import psutil

    with suppress(psutil.NoSuchProcess):
        process = psutil.Process(pid)
        descendants = process.children(recursive=True)
        for child in descendants:
            with suppress(psutil.NoSuchProcess):
                child.kill()
        with suppress(psutil.NoSuchProcess):
            process.kill()
        psutil.wait_procs([process, *descendants], timeout=3)


def _spawn_stage(stage: str, job: dict, directory: Path, *, timeout: float | None = None) -> dict:
    """Запускает стадию в отдельном процессе и ждёт его завершения с ограничением времени.

    Аргументы:
        stage: Имя стадии paddle, deepseek или qwen.
        job: Сериализуемое задание стадии.
        directory: Рабочий каталог для задания и результата.
        timeout: Необязательный предел ожидания процесса в секундах. По умолчанию
            берётся из ``job["timeout"]``.

    Возвращает:
        Результат стадии после выхода дочернего процесса.

    Вызывает:
        TimeoutError: Если процесс стадии не завершился за отведённое время.
        ValueError: Если процесс стадии завершился с ошибкой или не записал результат.

    Побочные эффекты:
        Создаёт spawn-процесс, дожидается его выхода и при необходимости гасит дерево потомков.
        После возврата модель стадии в памяти не остаётся.
    """
    job_path = directory / f"{stage}.job.json"
    result_path = directory / f"{stage}.result.json"
    error_path = result_path.with_suffix(".error")
    if result_path.exists():
        result_path.unlink()
    if error_path.exists():
        error_path.unlink()
    job_path.write_text(json.dumps(job, ensure_ascii=False), encoding="utf-8")
    raw_timeout = timeout if timeout is not None else job.get("timeout")
    join_timeout = float(raw_timeout) if raw_timeout is not None else None
    child = get_context("spawn").Process(
        target=_stage_process_main,
        args=(stage, str(job_path), str(result_path)),
    )
    child.start()
    try:
        child.join(timeout=join_timeout)
        if child.is_alive():
            _kill_tree(child.pid)
            child.kill()
            child.join(timeout=5)
            raise TimeoutError(f"Превышено время ожидания стадии каскада ({stage})")
        if child.exitcode != 0 or not result_path.is_file():
            reason = error_path.read_text(encoding="utf-8")[:64] if error_path.is_file() else "сбой стадии"
            raise ValueError(f"Не удалось выполнить стадию каскада ({reason})")
        payload = json.loads(result_path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict) or "texts" not in payload:
            raise ValueError("Стадия каскада вернула некорректный результат")
        return payload
    finally:
        if child.is_alive():
            _kill_tree(child.pid)
            child.kill()
            child.join(timeout=5)
        if not child.is_alive():
            child.close()


def _load_page_checkpoint(
    checkpoint_dir: Path | None,
    header: Document,
    model_title: str,
) -> tuple[dict[int, str], list[dict]]:
    """Читает сохранённый постраничный прогресс каскада для того же документа и модели."""
    if checkpoint_dir is None:
        return {}, []
    progress_file = checkpoint_dir / "cascade_pages.json"
    if not progress_file.is_file():
        return {}, []
    try:
        saved = json.loads(progress_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}, []
    if (
        not isinstance(saved, dict)
        or saved.get("document_id") != header.document_id
        or saved.get("original_sha256") != header.original_sha256
        or saved.get("model") != model_title
        or not isinstance(saved.get("pages"), dict)
    ):
        return {}, []
    pages = {int(number): str(text) for number, text in saved["pages"].items()}
    models = list(saved.get("ocr_models") or []) if isinstance(saved.get("ocr_models"), list) else []
    return pages, models


def _save_page_checkpoint(
    checkpoint_dir: Path | None,
    header: Document,
    model_title: str,
    qwen_texts: dict[int, str],
    ocr_models: list[dict],
) -> None:
    """Атомарно сохраняет готовые страницы каскада, чтобы не терять прогресс при таймауте."""
    if checkpoint_dir is None:
        return
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    progress_file = checkpoint_dir / "cascade_pages.json"
    temp_file = progress_file.with_suffix(".tmp")
    payload = {
        "document_id": header.document_id,
        "original_sha256": header.original_sha256,
        "model": model_title,
        "pages": {str(number): text for number, text in sorted(qwen_texts.items())},
        "ocr_models": ocr_models,
    }
    temp_file.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    os.replace(temp_file, progress_file)


def _texts_by_page(payload: dict) -> dict[int, str]:
    """Переводит тексты стадии из JSON-ключей в номера страниц."""
    return {int(number): str(text) for number, text in payload.get("texts", {}).items()}


def apply(
    source: Path,
    header: Document,
    blocks: list[Block],
    result: Result,
    models: Path,
    timeout: float = 600,
    ocr_dir: Path | None = None,
    checkpoint_dir: Path | None = None,
) -> tuple[Document, list[Block], Result]:
    """Заменяет текст страниц ответом Qwen и сохраняет метаданные документа.

    Цифровой PDF без нужды в OCR и форматы без растра сохраняют извлечение,
    стадии каскада получают ``skipped``. Иначе каждая страница, которой нужен
    OCR, проходит PaddleOCR, DeepSeek-OCR-2 и Qwen по очереди: после стадии
    процесс завершается, одновременно жива только одна модель. Пустые страницы
    и цифровые страницы без ``ocr_required`` пропускаются. Растр страницы
    готовится по одной странице и удаляется после её завершения. При передаче
    ``checkpoint_dir`` прогресс по страницам сохраняется после каждой страницы.
    Итоговый текст страницы каскада — ответ Qwen. После успешного PDF
    ``pdf_validation`` становится ``completed``, блокирующие ``problem_areas``
    и ``retries`` снимаются.
    """
    if not needs_cascade(header, result):
        return _digital(header, blocks, result)
    spec = identify(models)
    verify(models / "deepseek.gguf", DEEPSEEK.sha256)
    verify(models / "deepseek.mmproj.gguf", DEEPSEEK.mmproj_sha256)
    ocr_directory = _require_ocr_dir(ocr_dir)
    final_blocks: list[Block] = []
    qwen_texts, ocr_models = _load_page_checkpoint(checkpoint_dir, header, spec.title)
    cascaded: set[int] = set()
    with TemporaryDirectory(prefix="cascade-") as temporary:
        work = Path(temporary)
        lazy_render = render_pages is _DEFAULT_RENDER_PAGES
        if lazy_render:
            images: dict[int, Path] = {}
            source_numbers = _source_page_numbers(source, header.actual_format)
        else:
            images = render_pages(source, work, header.actual_format)
            source_numbers = list(images)
        numbers = sorted(set(source_numbers) | {page.number for page in header.pages})
        pages_meta = {page.number: page for page in header.pages}
        extras = _job_overrides()
        for number in numbers:
            page = pages_meta.get(number)
            if page is not None and not page_needs_ocr(page) and header.actual_format == "pdf":
                continue
            if page is not None and page.content_type == "blank":
                continue
            if number in qwen_texts:
                cascaded.add(number)
                continue
            if lazy_render:
                image = _render_single_page(source, work, header.actual_format, number)
            else:
                image = images.get(number)
                if image is None:
                    raise ValueError("Нет растра страницы для каскада")
            item = {
                "number": number,
                "image": str(image),
                "page": page.model_dump(mode="json") if page is not None else None,
            }
            try:
                mark("paddle")
                paddle_result = _spawn_stage(
                    "paddle",
                    {"ocr_dir": str(ocr_directory), "timeout": timeout, "pages": [item], **extras},
                    work,
                )
                paddle_text = _texts_by_page(paddle_result).get(number, "")
                if paddle_result.get("models"):
                    ocr_models = list(paddle_result.get("models") or [])
                mark("deepseek")
                deepseek_result = _spawn_stage(
                    "deepseek",
                    {
                        "models": str(models),
                        "timeout": timeout,
                        "pages": [{"number": number, "image": item["image"]}],
                        **extras,
                    },
                    work,
                )
                deepseek_text = _texts_by_page(deepseek_result).get(number, "")
                mark("qwen")
                qwen_result = _spawn_stage(
                    "qwen",
                    {
                        "models": str(models),
                        "timeout": timeout,
                        "thinking": spec.thinking,
                        "spec_title": spec.title,
                        "pages": [
                            {
                                "number": number,
                                "image": item["image"],
                                "paddle": paddle_text,
                                "deepseek": deepseek_text,
                            }
                        ],
                        **extras,
                    },
                    work,
                )
                qwen_texts[number] = _texts_by_page(qwen_result).get(number, "")
                cascaded.add(number)
                _save_page_checkpoint(checkpoint_dir, header, spec.title, qwen_texts, ocr_models)
            finally:
                if image.parent == work:
                    with suppress(OSError):
                        image.unlink(missing_ok=True)
        if checkpoint_dir is not None:
            with suppress(OSError):
                (checkpoint_dir / "cascade_pages.json").unlink(missing_ok=True)
        order = 0
        emitted: set[int] = set()
        for number in numbers:
            if number in cascaded:
                text = qwen_texts[number]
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
                for block in blocks:
                    if block.page_number == number and block.block_type in _KEEP_TYPES:
                        final_blocks.append(block.model_copy(update={"reading_order": order}))
                        order += 1
                emitted.add(number)
                continue
            for block in blocks:
                if block.page_number == number:
                    final_blocks.append(block.model_copy(update={"reading_order": order}))
                    order += 1
                    emitted.add(number)
        for block in blocks:
            if block.page_number is None or block.page_number not in emitted:
                if block.page_number in cascaded and block.block_type not in _KEEP_TYPES:
                    continue
                if block.page_number in emitted:
                    continue
                final_blocks.append(block.model_copy(update={"reading_order": order}))
                order += 1
    pages = tuple(_finalize_page(page, page.number in cascaded) for page in header.pages)
    known = {item.name for item in header.models}
    ocr_used = tuple(
        Component.model_validate(item) for item in ocr_models if item.get("name") not in known
    )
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
        if stage.name not in {*CASCADE_STAGES, "ocr", "pdf_validation"}
    ]
    if header.actual_format == "pdf":
        stages.append(Stage(name="pdf_validation", status="completed"))
    if any(page.method in {"ocr", "mixed"} for page in pages) or header.actual_format != "pdf":
        stages.append(Stage(name="ocr", status="completed"))
    stages.extend(Stage(name=name, status="completed") for name in CASCADE_STAGES)
    return header, final_blocks, Result(stages=tuple(stages), warnings=())


def _finalize_page(page: Page, cascaded: bool) -> Page:
    """Готовит реестр страницы к публикации после каскада или цифрового пропуска."""
    if not cascaded:
        return page
    content_type = page.content_type
    if content_type in {"unreadable", "ambiguous", "image_only"}:
        content_type = "scanned"
    method = page.method
    if page.content_type != "blank":
        if method in {"none", "ocr"}:
            method = "ocr"
        elif method == "native":
            method = "mixed"
    return page.model_copy(
        update={
            "content_type": content_type,
            "problem_areas": (),
            "retries": (),
            "coverage": 1 if page.content_type != "blank" else page.coverage,
            "method": method if page.content_type != "blank" else page.method,
        }
    )
