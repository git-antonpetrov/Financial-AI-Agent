"""Получает только файлы моделей из закреплённых ревизий Hugging Face."""

from collections.abc import Callable
from hashlib import file_digest
from pathlib import Path
import re
import stat
from time import monotonic, sleep
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from ..correction.models import DEEPSEEK, model_spec
from ..ocr.models import MODELS

_HUB = "https://huggingface.co/"
_CHUNK = 1 << 20
_MAX_ATTEMPTS = 4
_MAX_RETRY_DELAY = 4
_Progress = Callable[[int, int], None]


def files(model: str) -> dict[str, tuple[str, str]]:
    """Сопоставляет пути обработчика с адресами и локально закреплёнными SHA-256."""
    spec = model_spec(model)
    entries = {
        "correction/qwen.gguf": (spec.url, spec.sha256),
        "correction/deepseek.gguf": (DEEPSEEK.url, DEEPSEEK.sha256),
        "correction/deepseek.mmproj.gguf": (DEEPSEEK.mmproj_url, DEEPSEEK.mmproj_sha256),
    }
    if spec.vision:
        entries["correction/qwen.mmproj.gguf"] = (spec.mmproj_url, spec.mmproj_sha256)
    for folder, (revision, items) in MODELS.items():
        for name, (checksum, _) in items.items():
            url = f"{_HUB}PaddlePaddle/{folder}/resolve/{revision}/{name}"
            entries[f"ocr/{folder}/{name}"] = (url, checksum)
    return entries


def identity_bytes(model: str) -> bytes:
    """Возвращает содержимое маркера выбранной модели."""
    model_spec(model)
    return (model + "\n").encode("ascii")


class _HubRedirect(HTTPRedirectHandler):
    """Ограничивает каждый переход доменами хранилищ Hugging Face."""

    def redirect_request(self, req, fp, code, msg, headers, newurl) -> Request | None:
        """Проверяет адрес до передачи заголовка Range следующему узлу."""
        target = urlsplit(newurl)
        if target.scheme != "https" or not re.fullmatch(
            r"(?:[a-z0-9-]+\.)*(?:huggingface\.co|hf\.co)(?::443)?",
            target.netloc.lower(),
        ):
            if fp is not None:
                fp.close()
            raise ValueError("Недопустимое перенаправление при загрузке модели")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _regular_size(path: Path) -> int:
    """Запрещает запись в ссылку или разделяемый файл через временное имя."""
    try:
        info = path.lstat()
    except FileNotFoundError:
        return 0
    if (
        not stat.S_ISREG(info.st_mode)
        or info.st_nlink != 1
        or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError("Недопустимый файл модели")
    return info.st_size


def _matches(path: Path, digest: str) -> bool:
    """Сверяет все байты, включая уже существовавшие до запроса."""
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest() == digest


def _transfer(url: str, path: Path, offset: int, limit: int, progress: _Progress | None) -> bool:
    """Скачивает оставшиеся байты и возвращает признак использования старой части."""
    request = Request(url if "?" in url else url + "?download=true", headers={"Accept-Encoding": "identity"})
    if offset:
        request.add_header("Range", f"bytes={offset}-")
    with build_opener(_HubRedirect()).open(request, timeout=120) as response:
        length = int(response.headers.get("Content-Length", 0))
        if response.status == 200:
            offset, total = 0, length
        elif response.status == 206:
            match = re.fullmatch(r"bytes (\d+)-(\d+)/(\d+)", response.headers.get("Content-Range", ""))
            if not match:
                raise ValueError("Не указан диапазон байтов модели")
            start, end, total = map(int, match.groups())
            if start != offset or end != total - 1 or start > end or (length and length != total - start):
                raise ValueError("Неверный диапазон байтов модели")
        else:
            raise ValueError("Не получены данные модели")
        if not 0 <= total <= limit or response.headers.get("Content-Encoding", "identity") != "identity":
            raise ValueError("Недопустимый размер или кодирование модели")
        received = offset
        last = 0.0
        with path.open("ab" if offset else "wb") as stream:
            while data := response.read(_CHUNK):
                received += len(data)
                if received > (total or limit):
                    raise ValueError("Превышен размер файла модели")
                stream.write(data)
                now = monotonic()
                if progress and now - last >= 0.25:
                    progress(received, total)
                    last = now
        if total and received != total:
            raise OSError("Загрузка модели прервана")
    return bool(offset)


def _is_retryable_http(code: int) -> bool:
    """Определяет временные коды ответа HTTP, допускающие повторную попытку."""
    return code == 429 or 500 <= code < 600


def download(url: str, digest: str, path: Path, progress: _Progress | None = None) -> None:
    """Под внешней блокировкой публикует файл только после проверки SHA-256.

    Повторяет загрузку до 4 раз при временных сетевых ошибках и ответах HTTP 429/5xx,
    сохраняя .part и пересчитывая смещение. Повреждённую часть один раз заменяет
    полной загрузкой. Прогресс указан в байтах, неизвестный размер равен нулю.
    """
    if not url.startswith(_HUB) or not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Неверный адрес или SHA-256 модели")
    limit = 130 << 20 if url.startswith(_HUB + "PaddlePaddle/") else 5 << 30
    path.parent.mkdir(parents=True, exist_ok=True)
    partial = path.with_name(path.name + ".part")
    if 0 < _regular_size(path) <= limit and _matches(path, digest):
        partial.unlink(missing_ok=True)
        return
    for _ in range(2):
        resumed = False
        for attempt in range(_MAX_ATTEMPTS):
            offset = _regular_size(partial)
            if offset > limit:
                partial.unlink()
                offset = 0
            if offset and _matches(partial, digest):
                partial.replace(path)
                return
            try:
                resumed = _transfer(url, partial, offset, limit, progress)
            except HTTPError as error:
                error.close()
                if error.code == 416 and offset:
                    resumed = True
                    break
                if _is_retryable_http(error.code) and attempt + 1 < _MAX_ATTEMPTS:
                    sleep(min(2**attempt, _MAX_RETRY_DELAY))
                    continue
                raise OSError(f"Загрузка модели недоступна (HTTP {error.code})") from None
            except OSError:
                if attempt + 1 >= _MAX_ATTEMPTS:
                    raise
                sleep(min(2**attempt, _MAX_RETRY_DELAY))
                continue
            if _matches(partial, digest):
                partial.replace(path)
                return
            break
        partial.unlink(missing_ok=True)
        if not resumed:
            break
    raise ValueError(f"Неверная сумма SHA-256 для {path.name}")
