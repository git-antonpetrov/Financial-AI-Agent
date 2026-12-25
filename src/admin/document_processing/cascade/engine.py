"""Запускает локальный llama-mtmd-cli для DeepSeek-OCR-2 и Qwen."""

from contextlib import suppress
from pathlib import Path
import os
import re
import shutil
import subprocess
import sys
import tempfile

from ..correction.models import ModelSpec

_THINK = re.compile(r"<think>.*?</think>", re.DOTALL)
_SYSTEM = (
    "Ты восстанавливаешь текст одной страницы документа. "
    "Верни только текст этой страницы, без пояснений, без markdown и без перевода. "
    "Не добавляй сведений, которых нет на странице, и не строй домыслов. "
    "Если переданы предыдущие распознавания, используй их только как подсказку и сверь с изображением."
)


def cli_path(models: Path) -> Path:
    """Находит llama-mtmd-cli в поставке обработчика, рядом с весами или в PATH."""
    override = os.environ.get("FAA_LLAMA_MTMD")
    if override:
        path = Path(override)
        if path.is_file():
            return path
    names = ("llama-mtmd-cli.exe", "llama-mtmd-cli")
    roots = [
        models / "llama",
        models,
        models.parent / "llama",
        Path(sys.executable).resolve().parent / "llama",
        Path(sys.executable).resolve().parent.parent / "llama",
        Path(__file__).resolve().parents[1] / "llama",
    ]
    for folder in roots:
        for name in names:
            candidate = folder / name
            if candidate.is_file():
                return candidate
    found = shutil.which("llama-mtmd-cli") or shutil.which("llama-mtmd-cli.exe")
    if found:
        return Path(found)
    raise FileNotFoundError("Не найден llama-mtmd-cli")


def _clean(text: str) -> str:
    """Оставляет только текст страницы без служебного вывода CLI и блока рассуждения."""
    text = _THINK.sub("", text)
    lines = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith(("llama_", "clip_", "mtmd", "main:", "load_", "print_info", "system_info")):
            continue
        lines.append(line.rstrip())
    return "\n".join(lines).strip()


def complete(
    models: Path,
    weights: Path,
    prompt: str,
    *,
    image: Path | None = None,
    mmproj: Path | None = None,
    thinking: bool = False,
    deepseek: bool = False,
    timeout: float = 600,
) -> str:
    """Возвращает детерминированный текст модели при нулевой температуре.

    Аргументы:
        models: Каталог весов каскада.
        weights: Файл GGUF выбранной модели.
        prompt: Текст запроса страницы.
        image: Растр страницы для зрительной модели.
        mmproj: Проектор зрительной модели.
        thinking: Включает расширенный лимит токенов для режима рассуждения.
        deepseek: Добавляет параметры шаблона DeepSeek-OCR-2.
        timeout: Предел ожидания CLI в секундах.

    Возвращает:
        Очищенный текст страницы в UTF-8.

    Вызывает:
        ValueError: Если CLI завершился с ошибкой или вернул пустой текст.
        FileNotFoundError: Если llama-mtmd-cli недоступен.

    Побочные эффекты:
        Запускает llama-mtmd-cli и читает только stdout. Журнал CLI остаётся в stderr.
    """
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", prefix="prompt-", suffix=".txt", delete=False
    ) as prompt_file:
        prompt_path = Path(prompt_file.name)
        with suppress(OSError):
            os.chmod(prompt_path, 0o600)
        prompt_file.write(prompt)
    try:
        command = [
            str(cli_path(models)),
            "-m",
            str(weights),
            "-f",
            str(prompt_path),
            "--temp",
            "0",
            "-n",
            "4096" if thinking else "2048",
            "--no-warmup",
            "-t",
            "8",
        ]
        if image is not None:
            command.extend(["--image", str(image)])
        if mmproj is not None:
            command.extend(["--mmproj", str(mmproj)])
        if deepseek:
            command.extend(
                [
                    "--chat-template",
                    "deepseek-ocr",
                    "--no-jinja",
                    "--flash-attn",
                    "off",
                    "--dry-multiplier",
                    "0.8",
                    "--dry-base",
                    "1.75",
                    "--dry-allowed-length",
                    "2",
                    "--dry-penalty-last-n",
                    "64",
                    "--dry-sequence-breaker",
                    "none",
                ]
            )
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            timeout=timeout,
            check=False,
        )
    finally:
        with suppress(OSError):
            prompt_path.unlink(missing_ok=True)
    if result.returncode != 0:
        raise ValueError("Модель не завершила распознавание страницы")
    text = _clean(result.stdout)
    if not text:
        raise ValueError("Модель вернула пустой текст страницы")
    return text


def deepseek_page(models: Path, image: Path, timeout: float = 600) -> str:
    """Распознаёт страницу через DeepSeek-OCR-2."""
    return complete(
        models,
        models / "deepseek.gguf",
        "Free OCR.",
        image=image,
        mmproj=models / "deepseek.mmproj.gguf",
        deepseek=True,
        timeout=timeout,
    )


def qwen_page(
    models: Path,
    image: Path | None,
    paddle: str,
    deepseek: str,
    spec: ModelSpec,
    timeout: float = 600,
) -> str:
    """Собирает итоговый текст страницы выбранной моделью Qwen."""
    mode = "/think" if spec.thinking else "/no_think"
    prompt = (
        f"{_SYSTEM}\n{mode}\n"
        f"Текст PaddleOCR:\n{paddle or '—'}\n\n"
        f"Текст DeepSeek-OCR-2:\n{deepseek or '—'}\n"
    )
    return complete(
        models,
        models / "qwen.gguf",
        prompt,
        image=image,
        mmproj=models / "qwen.mmproj.gguf",
        thinking=spec.thinking,
        timeout=timeout,
    )
