"""Проверяет целостность загрузки моделей без обращения в интернет."""

import re
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from unittest.mock import Mock, call
from urllib.error import HTTPError, URLError
from urllib.request import Request

import pytest

from src.admin.document_processing.correction.models import QWEN_MODELS
from src.admin.document_processing.packages import hub_download as hub
from src.admin.document_processing.packages.manager import TransferCancelledError

URL = "https://huggingface.co/example/model"
DIGEST = sha256(b"abcdef").hexdigest()


class Reply(BytesIO):
    """Имитирует поток ответа с заголовками HTTP."""

    def __init__(self, body: bytes, interval: str = "", total: int = 0):
        """Задаёт длину ответа независимо от числа фактически полученных байтов."""
        super().__init__(body)
        self.status = 206 if interval else 200
        self.headers = {"Content-Length": str(total or len(body)), "Content-Range": interval}


@pytest.fixture
def get(monkeypatch: pytest.MonkeyPatch) -> Mock:
    """Изолирует транспорт, отключает реальные паузы и сохраняет фактические запросы."""
    opener = Mock()
    monkeypatch.setattr(hub, "build_opener", lambda handler: opener)
    monkeypatch.setattr(hub, "sleep", lambda _: None)
    return opener.open


def test_pinned_files() -> None:
    """Проверяет полноту перечня и фиксацию коммитов для каждой модели."""
    for name, spec in QWEN_MODELS.items():
        entries = hub.files(name)
        expected = 15 + int(spec.vision)
        assert len(entries) == expected
        assert entries["correction/qwen.gguf"][1] == spec.sha256
        assert "correction/deepseek.gguf" in entries
        assert "correction/sage" not in "".join(entries)
        for url, checksum in entries.values():
            assert re.fullmatch(r"https://huggingface\.co/[^/]+/[^/]+/resolve/[a-f0-9]{40}/[^/]+", url)
            assert re.fullmatch("[a-f0-9]{64}", checksum)


def test_resume_and_repair(get: Mock, tmp_path: Path) -> None:
    """Восстанавливает оборванную загрузку и перепроверяет готовый файл при повторе."""
    target = tmp_path / "nested/model"
    get.side_effect = [
        Reply(b"abc", total=6),
        TimeoutError("timed out"),
        URLError("reset"),
        OSError("broken pipe"),
        Reply(b"def", "bytes 3-5/6"),
        Reply(b"abcdef"),
    ]
    with pytest.raises(OSError):
        hub.download(URL, DIGEST, target)
    assert not target.exists()
    assert target.with_suffix(".part").read_bytes() == b"abc"
    progress = Mock()
    hub.download(URL, DIGEST, target, progress)
    progress.assert_called_once_with(6, 6)
    assert get.call_args.args[0].full_url == URL + "?download=true"
    assert get.call_args.kwargs["timeout"] == 120
    assert get.call_args.args[0].get_header("Range") == "bytes=3-"
    assert target.read_bytes() == b"abcdef"
    hub.download(URL, DIGEST, target)
    assert get.call_count == 5
    target.write_bytes(b"broken")
    hub.download(URL, DIGEST, target)
    assert target.read_bytes() == b"abcdef"
    assert get.call_count == 6


def test_retries_transient_network_errors(
    get: Mock, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Повторяет загрузку после URLError и TimeoutError, сохраняя .part и пересчитывая смещение."""
    sleeps = Mock()
    monkeypatch.setattr(hub, "sleep", sleeps)
    target = tmp_path / "model"
    get.side_effect = [
        URLError("temporary dns error"),
        Reply(b"abc", total=6),
        TimeoutError("The handshake operation timed out"),
        Reply(b"def", "bytes 3-5/6"),
    ]
    hub.download(URL, DIGEST, target)
    assert target.read_bytes() == b"abcdef"
    assert not target.with_suffix(".part").exists()
    assert get.call_count == 4
    assert get.call_args_list[0].args[0].get_header("Range") is None
    assert get.call_args_list[1].args[0].get_header("Range") is None
    assert get.call_args_list[2].args[0].get_header("Range") == "bytes=3-"
    assert get.call_args_list[3].args[0].get_header("Range") == "bytes=3-"
    assert sleeps.call_args_list == [call(1), call(2), call(4)]


def test_retries_http_429_and_5xx(
    get: Mock, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Повторяет загрузку при ответах HTTP 429 и 5xx и не повторяет при 404."""
    sleeps = Mock()
    monkeypatch.setattr(hub, "sleep", sleeps)
    target = tmp_path / "model"
    get.side_effect = [
        HTTPError(URL, 429, "too many requests", {}, BytesIO()),
        HTTPError(URL, 503, "service unavailable", {}, BytesIO()),
        Reply(b"abcdef"),
    ]
    hub.download(URL, DIGEST, target)
    assert target.read_bytes() == b"abcdef"
    assert sleeps.call_args_list == [call(1), call(2)]

    other = tmp_path / "missing"
    sleeps.reset_mock()
    get.reset_mock()
    get.side_effect = [HTTPError(URL, 404, "not found", {}, BytesIO())]
    with pytest.raises(OSError, match="HTTP 404"):
        hub.download(URL, DIGEST, other)
    assert get.call_count == 1
    sleeps.assert_not_called()


def test_fails_after_max_attempts_preserving_part(
    get: Mock, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """После исчерпания 4 попыток пробрасывает исходную ошибку и сохраняет .part."""
    sleeps = Mock()
    monkeypatch.setattr(hub, "sleep", sleeps)
    target = tmp_path / "model"
    get.side_effect = [
        Reply(b"abc", total=6),
        TimeoutError("handshake 1"),
        TimeoutError("handshake 2"),
        TimeoutError("handshake 3"),
    ]
    with pytest.raises(TimeoutError, match="handshake 3"):
        hub.download(URL, DIGEST, target)
    assert not target.exists()
    assert target.with_suffix(".part").read_bytes() == b"abc"
    assert get.call_count == 4
    assert sleeps.call_args_list == [call(1), call(2), call(4)]


def test_cancel_stops_immediately_without_retries(
    get: Mock, monkeypatch: pytest.MonkeyPatch, tmp_path: Path,
) -> None:
    """Немедленно прерывает загрузку при TransferCancelledError без повторных попыток."""
    sleeps = Mock()
    monkeypatch.setattr(hub, "sleep", sleeps)
    target = tmp_path / "model"
    get.side_effect = [Reply(b"abcdef")]

    def cancel(_received: int, _total: int) -> None:
        raise TransferCancelledError("Установка модели отменена.")

    with pytest.raises(TransferCancelledError):
        hub.download(URL, DIGEST, target, cancel)
    assert not target.exists()
    assert get.call_count == 1
    sleeps.assert_not_called()


@pytest.mark.parametrize("response", ["range", "ignored", "rejected"])
def test_stale_partial(get: Mock, tmp_path: Path, response: str) -> None:
    """Заменяет испорченное начало при разных вариантах обработки Range."""
    target = tmp_path / "model"
    target.with_suffix(".part").write_bytes(b"bad")
    first = {
        "range": lambda: Reply(b"def", "bytes 3-5/6"),
        "ignored": lambda: Reply(b"abcdef"),
        "rejected": lambda: HTTPError(URL, 416, "range", {}, BytesIO()),
    }
    get.side_effect = [first[response](), Reply(b"abcdef")]
    hub.download(URL, DIGEST, target)
    assert target.read_bytes() == b"abcdef"
    assert not target.with_suffix(".part").exists()
    assert get.call_count == (1 if response == "ignored" else 2)


def test_rejects_corruption(get: Mock, tmp_path: Path) -> None:
    """Запрещает публикацию с несовпадающей суммой и запись вне ожидаемого диапазона."""
    target = tmp_path / "model"
    partial = target.with_suffix(".part")
    target.write_bytes(b"old")
    get.side_effect = [Reply(b"broken"), Reply(b"def", "bytes 1-3/4"), Reply(b"", total=6 << 30)]
    with pytest.raises(ValueError, match="SHA-256"):
        hub.download(URL, DIGEST, target)
    assert target.read_bytes() == b"old"
    assert not partial.exists()
    partial.write_bytes(b"abc")
    for _ in range(2):
        with pytest.raises(ValueError):
            hub.download(URL, DIGEST, target)
        assert partial.read_bytes() == b"abc"
    assert target.read_bytes() == b"old"


def test_redirects() -> None:
    """Сохраняет Range при переходе на CDN и отклоняет посторонние адреса."""
    handler = hub._HubRedirect()
    request = Request(URL, headers={"Range": "bytes=3-"})
    for cdn in ("https://cas-bridge.xethub.hf.co/blob", "https://us.aws.cdn.hf.co/file"):
        result = handler.redirect_request(request, None, 302, "", {}, cdn)
        assert result.full_url == cdn and result.get_header("Range") == "bytes=3-"
    for url in ("http://huggingface.co/a", "https://hf.co.example.org/file", "https://user@hf.co/file"):
        fp = BytesIO()
        with pytest.raises(ValueError):
            handler.redirect_request(request, fp, 302, "", {}, url)
        assert fp.closed
