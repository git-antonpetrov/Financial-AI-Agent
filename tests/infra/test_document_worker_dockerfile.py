"""Проверяет копирование llama.cpp и резолв SONAME в Dockerfile document-worker."""

from pathlib import Path
import re

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DOCKERFILE = PROJECT_ROOT / "src" / "admin" / "servers" / "rag" / "workers" / "documents" / "Dockerfile"
_FIND_LLAMA = re.compile(r"find\s+/tmp/llama\b(?:[^\n\\]|\\.)*")
_PRESERVE_LINKS = re.compile(r"\bcp\s+(?:-[a-zA-Z]*a[a-zA-Z]*|-[a-zA-Z]*P[a-zA-Z]*|--archive|--no-dereference)\b")
_LDD_CHECK = re.compile(r"LD_LIBRARY_PATH=/opt/llama\s+ldd\s+/opt/llama/llama-mtmd-cli")


def _dockerfile_text() -> str:
    """Читает Dockerfile document-worker и отклоняет CRLF."""
    raw = DOCKERFILE.read_bytes()
    assert b"\r\n" not in raw, "Dockerfile не должен содержать CRLF"
    return raw.decode("utf-8")


def _llama_find_commands(text: str) -> list[str]:
    """Возвращает команды find, которые отбирают файлы комплекта llama.cpp."""
    commands = [match.group(0) for match in _FIND_LLAMA.finditer(text)]
    assert commands, "Dockerfile должен отбирать файлы llama.cpp командой find /tmp/llama"
    return commands


def test_document_worker_dockerfile_keeps_llama_soname_links() -> None:
    """Не даёт сборке отбросить SONAME-ссылки библиотек llama-mtmd-cli."""
    text = _dockerfile_text()
    commands = _llama_find_commands(text)

    for command in commands:
        selects_regular_files = re.search(r"-type\s+f\b", command) is not None
        selects_links = re.search(r"-type\s+l\b", command) is not None
        assert not (selects_regular_files and not selects_links), (
            "find -type f без символических ссылок не копирует SONAME вроде libllama-common.so.1"
        )
        assert selects_links, "Копирование llama.cpp должно включать символические ссылки SONAME"
        assert _PRESERVE_LINKS.search(command), (
            "Копирование llama.cpp должно сохранять сами ссылки через cp -a, cp -P или эквивалент"
        )

    ldd_match = _LDD_CHECK.search(text)
    assert ldd_match is not None, "Сборка должна явно задавать LD_LIBRARY_PATH и вызывать ldd для llama-mtmd-cli"
    assert "not found" in text[ldd_match.start() :], "Сборка должна падать, если ldd сообщает not found"
    assert ldd_match.start() < text.index("USER 10001:10001")
    assert "FAA_LLAMA_MTMD=/opt/llama/llama-mtmd-cli" in text
    assert "LD_LIBRARY_PATH=/opt/llama" in text
