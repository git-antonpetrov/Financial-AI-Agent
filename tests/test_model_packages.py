"""Проверяет поставку моделей на временных пакетах без сети и реальных ключей."""

from base64 import b64encode
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from scripts.prepare_workstation import publish
from src.document_processing import model_packages as packages

MODEL = "qwen3-1.7b"


def test_no_signing_key_in_output(tmp_path):
    key = Ed25519PrivateKey.generate()
    path = tmp_path / "key"
    path.write_bytes(key.private_bytes_raw())
    with pytest.raises(ValueError, match="Ключ"):
        publish(tmp_path / "output", MODEL, key, {"runtime/copied": path})
    assert not (tmp_path / "output").exists()


@pytest.fixture
def local(tmp_path, monkeypatch):
    key = Ed25519PrivateKey.generate()
    source = tmp_path / "source"
    monkeypatch.setenv("FAA_MODELS_SOURCE", str(source))
    monkeypatch.setenv("FAA_MODELS_PUBLIC_KEY", b64encode(key.public_key().public_bytes_raw()).decode())
    manager = packages.PackageManager(tmp_path / "installed")

    def put(content=b"first", extra=None):
        path = tmp_path / "sample"
        path.write_bytes(content)
        interpreter = "runtime/python.exe" if packages.os.name == "nt" else "runtime/bin/python3"
        return publish(
            source,
            MODEL,
            key,
            {"processor.py": path, interpreter: path, "correction/qwen.gguf": path, **({extra: path} if extra else {})},
        )

    return manager, put


def test_lifecycle(local):
    """Не активирует сбойную версию и не удаляет пакет в ходе работы."""
    manager, put = local
    assert len(manager.catalog()) == 4
    assert not any(item["available"] for item in manager.catalog())
    put()
    assert [item["size"] for item in manager.catalog() if item["available"]] == [15]
    first = manager.install(MODEL)
    with manager.lease(MODEL) as directory:
        assert directory == first
        with pytest.raises(ValueError, match="используется"):
            manager.remove(MODEL)
    put(b"second")

    def fail(_: Path):
        raise RuntimeError("Нестабильный запуск")

    with pytest.raises(RuntimeError):
        manager.install(MODEL, fail)
    assert manager.verify(MODEL) == first
    second = manager.install(MODEL)
    with pytest.raises(RuntimeError):
        manager.rollback(MODEL, fail)
    assert manager.verify(MODEL) == second
    assert manager.rollback(MODEL) == first
    assert manager.rollback(MODEL) == second
    (second / "processor.py").write_bytes(b"fake")
    with pytest.raises(ValueError):
        manager.verify(MODEL)
    manager.install(MODEL)
    assert (manager.verify(MODEL) / "processor.py").read_bytes() == b"second"
    manager.remove(MODEL)
    assert not manager.catalog()[0]["installed"]


def test_resume(local):
    manager, put = local
    path = put()
    archive = next(path.parent.glob("*.bin"))
    original = archive.read_bytes()
    archive.write_bytes(original[:4])
    with pytest.raises(ValueError, match="прервана"):
        manager.install(MODEL)
    archive.write_bytes(b"xxxx" + original[4:])
    assert manager.install(MODEL).is_dir()


@pytest.mark.parametrize(
    "bad", ["../outside", "C:/outside", "/root", "a/../b", "a:stream", "a\\b", "CON", "processor.PY"]
)
def test_unsafe_paths(local, bad):
    manager, put = local
    put(extra=bad)
    with pytest.raises(ValueError):
        manager.install(MODEL)


@pytest.mark.parametrize("bad", ["signature", "archive", "target"])
def test_reject(local, bad, monkeypatch):
    manager, put = local
    path = put()
    if bad == "signature":
        envelope = json.loads(path.read_bytes())
        envelope["manifest"]["files"][0][3] = True
        path.write_text(json.dumps(envelope))
    elif bad == "archive":
        archive = next(path.parent.glob("*.bin"))
        archive.write_bytes(b"x" * archive.stat().st_size)
    else:
        monkeypatch.setattr(packages, "target", lambda: "unknown-x64")
        path.rename(path.parent / f"unknown-x64-{MODEL}.json")
    with pytest.raises(ValueError):
        manager.install(MODEL)


@pytest.mark.parametrize(
    "system,arch,expected",
    [
        ("Windows", "AMD64", "windows-x64"),
        ("Linux", "x86_64", "linux-x64"),
        ("Linux", "aarch64", "linux-arm64"),
        ("Darwin", "arm64", "macos-arm64"),
        ("Darwin", "x86_64", "macos-x64"),
    ],
)
def test_target(monkeypatch, system, arch, expected):
    monkeypatch.setattr(packages.platform, "system", lambda: system)
    monkeypatch.setattr(packages.platform, "machine", lambda: arch)
    assert packages.target() == expected
