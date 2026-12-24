"""Прогоняет каждую страницу через PaddleOCR, DeepSeek-OCR-2 и итоговый Qwen."""

from contextlib import suppress
from io import BytesIO
from multiprocessing import get_context
from pathlib import Path
from tempfile import TemporaryDirectory
from time import sleep
import json
import os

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


def _require_ocr_dir(ocr_dir: Path | None) -> Path:
    """Проверяет каталог моделей OCR до запуска стадии PaddleOCR."""
    if ocr_dir is None or not Path(ocr_dir).is_dir():
        raise ValueError("Для каскада PDF и изображений нужен каталог моделей OCR")
    return Path(ocr_dir)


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


def _spawn_stage(stage: str, job: dict, directory: Path) -> dict:
    """Запускает стадию в отдельном процессе и ждёт его завершения.

    Аргументы:
        stage: Имя стадии paddle, deepseek или qwen.
        job: Сериализуемое задание стадии.
        directory: Рабочий каталог для задания и результата.

    Возвращает:
        Результат стадии после выхода дочернего процесса.

    Вызывает:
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
    child = get_context("spawn").Process(
        target=_stage_process_main,
        args=(stage, str(job_path), str(result_path)),
    )
    child.start()
    try:
        child.join()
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
            child.join()
        child.close()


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
) -> tuple[Document, list[Block], Result]:
    """Заменяет текст страниц ответом Qwen и сохраняет метаданные документа.

    Для PDF и изображений каждая непустая страница проходит PaddleOCR на растре.
    Нативный текст PDF не подменяет результат PaddleOCR. Пустые страницы
    пропускаются. TXT, CSV и Office сохраняют цифровое извлечение.
    Стадии PaddleOCR, DeepSeek-OCR-2 и Qwen выполняются последовательно в
    отдельных процессах: после стадии процесс завершается и выгружает модель.
    """
    if header.actual_format not in VISUAL_FORMATS:
        return _digital(header, blocks, result)
    spec = identify(models)
    verify(models / "deepseek.gguf", DEEPSEEK.sha256)
    verify(models / "deepseek.mmproj.gguf", DEEPSEEK.mmproj_sha256)
    ocr_directory = _require_ocr_dir(ocr_dir)
    kept = [block for block in blocks if block.block_type in _KEEP_TYPES]
    final_blocks: list[Block] = []
    ocr_models: list[dict] = []
    with TemporaryDirectory(prefix="cascade-") as temporary:
        work = Path(temporary)
        images = render_pages(source, work, header.actual_format)
        numbers = sorted(set(images) | {page.number for page in header.pages})
        pages_job: list[dict] = []
        for number in numbers:
            page = next((item for item in header.pages if item.number == number), None)
            if page is not None and page.content_type == "blank":
                continue
            image = images.get(number)
            if image is None:
                raise ValueError("Нет растра страницы для каскада")
            pages_job.append(
                {
                    "number": number,
                    "image": str(image),
                    "page": page.model_dump(mode="json") if page is not None else None,
                }
            )
        qwen_texts: dict[int, str] = {}
        if pages_job:
            extras = _job_overrides()
            paddle_result = _spawn_stage(
                "paddle",
                {"ocr_dir": str(ocr_directory), "pages": pages_job, **extras},
                work,
            )
            paddle_texts = _texts_by_page(paddle_result)
            ocr_models = list(paddle_result.get("models") or [])
            deepseek_pages = [{"number": item["number"], "image": item["image"]} for item in pages_job]
            deepseek_result = _spawn_stage(
                "deepseek",
                {"models": str(models), "timeout": timeout, "pages": deepseek_pages, **extras},
                work,
            )
            deepseek_texts = _texts_by_page(deepseek_result)
            qwen_pages = [
                {
                    "number": item["number"],
                    "image": item["image"],
                    "paddle": paddle_texts.get(item["number"], ""),
                    "deepseek": deepseek_texts.get(item["number"], ""),
                }
                for item in pages_job
            ]
            qwen_result = _spawn_stage(
                "qwen",
                {
                    "models": str(models),
                    "timeout": timeout,
                    "thinking": spec.thinking,
                    "spec_title": spec.title,
                    "pages": qwen_pages,
                    **extras,
                },
                work,
            )
            qwen_texts = _texts_by_page(qwen_result)
        order = 0
        for item in pages_job:
            number = int(item["number"])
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
        if stage.name not in {*CASCADE_STAGES, "rules", "sage", "verify", "ocr"}
    ]
    if any(page.method in {"ocr", "mixed"} for page in pages) or header.actual_format != "pdf":
        stages.append(Stage(name="ocr", status="completed"))
    stages.extend(Stage(name=name, status="completed") for name in CASCADE_STAGES)
    return header, final_blocks, Result(stages=tuple(stages), warnings=())
