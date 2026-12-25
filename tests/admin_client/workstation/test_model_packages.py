"""Проверяет поставку моделей на временных пакетах без сети и реальных ключей."""

import json
import os
from base64 import b64encode
from hashlib import sha256
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from scripts.workstation.build_signed_package import publish
from src.admin.document_processing.packages import manager as packages

MODEL = "qwen3-vl-2b"


@pytest.fixture
def direct(tmp_path, monkeypatch):
    """Заменяет только доверенный комплект, каталог весов и сетевой ответ."""
    monkeypatch.delenv("FAA_MODELS_SOURCE", raising=False)
    monkeypatch.delenv("FAA_MODELS_PUBLIC_KEY", raising=False)
    processor = tmp_path / "processor"
    interpreter = packages.runtime.interpreter(packages.target())
    (processor / interpreter).parent.mkdir(parents=True)
    index = tmp_path / "processor.json"
    hashes = {}
    for name in (interpreter, "processor.py", "sample.png"):
        (processor / name).write_bytes(b"known")
        hashes[name] = sha256(b"known").hexdigest()
    index.write_text(json.dumps(hashes), encoding="utf8")
    monkeypatch.setattr(packages, "_processor", lambda: (processor, index))
    from src.admin.document_processing.correction.models import ModelSpec

    for name, spec in packages.QWEN_MODELS.items():
        monkeypatch.setitem(
            packages.QWEN_MODELS,
            name,
            ModelSpec(spec.title, len(name), sha256(name.encode()).hexdigest(), spec.url, spec.vision, spec.thinking),
        )
    calls = []

    def files(model):
        return {
            name: (f"https://huggingface.co/{value}", sha256(value.encode()).hexdigest())
            for name, value in (("correction/qwen.gguf", model), ("ocr/sample", "common"))
        }

    def transfer(url, path, offset, limit, progress):
        calls.append(url)
        path.write_bytes(url.rsplit("/", 1)[1].encode())
        return False

    monkeypatch.setattr(packages.hub_download, "files", files)
    monkeypatch.setattr(packages.hub_download, "_transfer", transfer)
    return packages.PackageManager(tmp_path / "installed"), calls, processor


def test_direct_install_and_repair(direct):
    """Не доверяет изменённым файлам и не скачивает общие данные при смене модели."""
    manager, calls, processor = direct
    catalog = manager.catalog()
    assert [item["id"] for item in catalog] == [
        "qwen3-vl-2b",
        "qwen3-vl-4b",
        "qwen3-vl-8b-instruct",
        "qwen3-vl-8b-thinking",
    ]
    assert all(item["available"] and item["provider"] == "huggingface" for item in catalog)
    assert not calls
    first = manager.install(MODEL)
    assert packages.processor_command(first)[-2:] == ["--weights", str(first.resolve())]
    assert len(calls) == 2
    manager.install("qwen3-vl-4b")
    assert len(calls) == 3
    (first / "correction/qwen.gguf").write_bytes(b"wrong")
    with pytest.raises(ValueError, match="целостность"):
        manager.verify(MODEL)
    second = manager.install(MODEL)
    assert second == manager.verify(MODEL) and len(calls) == 4
    (processor / "processor.py").write_bytes(b"wrong")
    with pytest.raises(ValueError, match="целостность"):
        with manager.lease(MODEL):
            pytest.fail("Запущена повреждённая среда")
    manager.remove(MODEL)
    assert not manager.catalog()[0]["installed"]


def test_direct_checks_after_benchmark(direct):
    """Ошибка контрольного прогона сохраняет предыдущее активное поколение."""
    manager, _, _ = direct
    first = manager.install(MODEL)

    def corrupt(path):
        (path / "ocr/sample").write_bytes(b"broken")

    with pytest.raises(ValueError, match="целостность"):
        manager.install(MODEL, check=corrupt)
    assert manager.verify(MODEL) == first
    second = manager.install(MODEL)
    assert second != first and manager.rollback(MODEL) == first


@pytest.mark.parametrize("stage", ["benchmark", "before_publish", "after_publish"])
def test_direct_restart(direct, monkeypatch, stage: str) -> None:
    """Повторяет установку после прерывания без потери скачанных файлов и активной версии."""
    manager, calls, _ = direct
    folder = manager.root / "huggingface" / MODEL
    staging = folder / "weights"
    publish = packages._publish
    if stage == "after_publish":
        first = manager.install(MODEL)
        second = manager.install(MODEL)
        unrelated = folder / ("a" * 32)
        unrelated.mkdir()
        (unrelated / "keep").write_bytes(b"unrelated")

    def benchmark(path: Path) -> None:
        assert path == staging
        if stage == "benchmark":
            raise InterruptedError

    def interrupted(path: Path, content: bytes) -> None:
        if path.name == "active" and stage == "before_publish":
            raise InterruptedError
        publish(path, content)
        if path.name == "active":
            raise InterruptedError

    with monkeypatch.context() as patch:
        patch.setattr(packages, "_publish", interrupted)
        with pytest.raises(InterruptedError):
            manager.install(MODEL, check=benchmark)
    restarted = packages.PackageManager(manager.root)
    if stage == "after_publish":
        previous = restarted.verify(MODEL)
        assert first.exists() and second.exists()
    else:
        assert not restarted.catalog()[0]["installed"]
    checks = []
    installed = restarted.install(MODEL, check=checks.append)
    assert checks == [staging] and len(calls) == 2
    assert restarted.verify(MODEL) == installed
    assert not (folder / "pending").exists()
    if stage == "after_publish":
        assert not first.parent.exists() and not second.parent.exists()
        assert (unrelated / "keep").read_bytes() == b"unrelated"
        assert restarted.rollback(MODEL) == previous
    else:
        assert [item for item in folder.iterdir() if item.is_dir()] == [installed.parent]


def test_direct_disk_limit(direct, monkeypatch):
    """Останавливает загрузку до запроса при нехватке диска под веса и учитывает staging."""
    manager, calls, _ = direct
    usage = packages.shutil.disk_usage(manager.root.parent)
    common = packages._COMMON_WEIGHTS_SIZE
    monkeypatch.setattr(packages.shutil, "disk_usage", lambda path: usage._replace(free=common + len(MODEL) - 1))
    with pytest.raises(ValueError, match="Недостаточно места"):
        manager.install(MODEL)
    assert not calls
    partial = manager.root / "huggingface" / MODEL / "weights" / "correction/qwen.gguf.part"
    partial.parent.mkdir(parents=True, exist_ok=True)
    partial.write_bytes(b"x" * len(MODEL))
    monkeypatch.setattr(packages.shutil, "disk_usage", lambda path: usage._replace(free=common))
    assert manager.install(MODEL) == manager.verify(MODEL)
    assert len(calls) == 2


def test_direct_catalog_size_covers_cascade(direct) -> None:
    """Прямой каталог оценивает не меньше суммы выбранного Qwen, DeepSeek-OCR-2 и PaddleOCR."""
    manager, calls, _ = direct
    from src.admin.document_processing.correction.models import DEEPSEEK
    from src.admin.document_processing.ocr.models import catalog_size

    catalog = manager.catalog()
    assert not calls
    common = DEEPSEEK.package_size + catalog_size()
    for item in catalog:
        expected = packages.QWEN_MODELS[item["id"]].package_size + common
        assert item["size"] >= expected
        assert item["provider"] == "huggingface"


def test_direct_catalog_uses_pinned_sizes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Прямая оценка без подмены каталога равна сумме закреплённых весов каскада."""
    monkeypatch.delenv("FAA_MODELS_SOURCE", raising=False)
    monkeypatch.delenv("FAA_MODELS_PUBLIC_KEY", raising=False)
    from src.admin.document_processing.correction.models import DEEPSEEK, QWEN_MODELS
    from src.admin.document_processing.ocr.models import catalog_size

    manager = packages.PackageManager(tmp_path / "installed")
    common = DEEPSEEK.package_size + catalog_size()
    for item in manager.catalog():
        assert item["size"] == QWEN_MODELS[item["id"]].package_size + common
        assert item["provider"] == "huggingface"


def test_https_catalog_size_without_manifest(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Без локального манифеста HTTPS-каталог оценивает не меньше суммы закреплённых весов."""
    monkeypatch.setenv("FAA_MODELS_SOURCE", "https://packages.example/models")
    monkeypatch.setenv("FAA_MODELS_PUBLIC_KEY", "dGVzdA==")

    def reject_network(*_args, **_kwargs):
        """Запрещает сетевой запрос при просмотре каталога."""
        raise AssertionError("Просмотр каталога не обращается к сети")

    monkeypatch.setattr(packages.requests, "get", reject_network)
    from src.admin.document_processing.correction.models import DEEPSEEK, QWEN_MODELS
    from src.admin.document_processing.ocr.models import catalog_size

    manager = packages.PackageManager(tmp_path / "installed")
    catalog = manager.catalog()
    common = DEEPSEEK.package_size + catalog_size()
    assert [item["id"] for item in catalog] == list(QWEN_MODELS)
    for item in catalog:
        assert item["provider"] == "signed"
        assert item["size"] >= QWEN_MODELS[item["id"]].package_size + common


def test_direct_cleans_staging(direct):
    """Удаляет посторонние файлы и пустые подкаталоги в staging до загрузки весов."""
    manager, _, _ = direct
    staging = manager.root / "huggingface" / MODEL / "weights"
    obsolete = staging / "old_dir/nested/stale.bin"
    obsolete.parent.mkdir(parents=True, exist_ok=True)
    obsolete.write_bytes(b"stale")
    (staging / "obsolete.bin").write_bytes(b"extra")
    installed = manager.install(MODEL)
    assert installed == manager.verify(MODEL)
    assert not (installed / "obsolete.bin").exists()
    assert not (installed / "old_dir").exists()


def test_direct_publishes_initial_progress_before_download(direct, monkeypatch: pytest.MonkeyPatch) -> None:
    """Публикует начальный прогресс с именем файла и размером .part до начала скачивания."""
    manager, _, _ = direct
    staging = manager.root / "huggingface" / MODEL / "weights"
    partial = staging / "ocr/sample.part"
    partial.parent.mkdir(parents=True, exist_ok=True)
    partial.write_bytes(b"co")

    events: list[tuple[str, object]] = []
    manager.progress = lambda name, done, total: events.append(("progress", (name, done, total)))

    def transfer(url: str, path: Path, offset: int, limit: int, progress) -> bool:
        events.append(("download", (url.rsplit("/", 1)[1], offset)))
        payload = url.rsplit("/", 1)[1].encode()
        path.write_bytes(payload)
        if progress:
            progress(len(payload), len(payload))
        return False

    monkeypatch.setattr(packages.hub_download, "_transfer", transfer)
    installed = manager.install(MODEL)
    assert installed == manager.verify(MODEL)
    assert events == [
        ("progress", ("correction/qwen.gguf", 0, 0)),
        ("download", (MODEL, 0)),
        ("progress", ("correction/qwen.gguf", len(MODEL), len(MODEL))),
        ("progress", ("ocr/sample", 2, 0)),
        ("download", ("common", 2)),
        ("progress", ("ocr/sample", len("common"), len("common"))),
    ]


def test_verify_tree_rejects_hardlink(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Отклоняет файл с дополнительной жёсткой ссылкой при проверке дерева пакета."""
    directory = tmp_path / "pkg"
    directory.mkdir()
    target = directory / "item.bin"
    target.write_bytes(b"data")
    with monkeypatch.context() as patch:
        try:
            os.link(target, tmp_path / "alias.bin")
        except OSError:
            real_fstat = os.fstat

            def fake_fstat(fd: int) -> os.stat_result:
                info = real_fstat(fd)
                return os.stat_result((*info[:3], 2, *info[4:]))

            patch.setattr(packages.os, "fstat", fake_fstat)
        with pytest.raises(ValueError, match="Ссылки"):
            packages._verify_tree(directory, {"item.bin": sha256(b"data").hexdigest()})


def test_direct_and_signed_are_independent(direct, local):
    """При смене способа поставки сохраняет оба проверенных поколения."""
    manager, _, _ = direct
    signed, put = local
    put()
    old = signed.install(MODEL)
    assert not manager.catalog()[0]["installed"]
    weights = manager.install(MODEL)
    assert old != weights and signed.verify(MODEL) == old
    manager.remove(MODEL)
    assert signed.verify(MODEL) == old


@pytest.mark.parametrize("name", ["FAA_MODELS_SOURCE", "FAA_MODELS_PUBLIC_KEY"])
def test_direct_does_not_override_policy(direct, monkeypatch, name):
    """Даже частичная настройка подписанной поставки исключает прямую загрузку."""
    manager, calls, _ = direct
    monkeypatch.setenv(name, "invalid")
    restricted = packages.PackageManager(manager.root)
    assert not any(item["available"] for item in restricted.catalog())
    with pytest.raises(ValueError):
        restricted.install(MODEL)
    assert not calls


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
            {
                "processor.py": path,
                interpreter: path,
                "correction/qwen.gguf": path,
                "correction/deepseek.gguf": path,
                **({extra: path} if extra else {}),
            },
        )

    return manager, put


def test_lifecycle(local):
    """Не активирует сбойную версию и не удаляет пакет в ходе работы."""
    manager, put = local
    assert len(manager.catalog()) == 4
    assert not any(item["available"] for item in manager.catalog())
    put()
    assert [item["size"] for item in manager.catalog() if item["available"]] == [20]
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

    monkeypatch.setenv("FAA_MODELS_SOURCE", "local")
    command = packages.processor_command(Path("installed"))
    expected_runtime = "runtime/python.exe" if system == "Windows" else "runtime/bin/python3"
    assert Path(command[0]).as_posix().endswith("/" + expected_runtime)
    assert command[1:3] == ["-I", "-B"]


def test_unknown_target_rejected(monkeypatch):
    """Неподдерживаемая архитектура не получает интерпретатор соседней платформы."""
    monkeypatch.setenv("FAA_MODELS_SOURCE", "local")
    monkeypatch.setattr(packages, "target", lambda: "linux-unknown")
    with pytest.raises(ValueError, match="обработчик"):
        packages.processor_command(Path("installed"))


def test_publish_cleans_up_temp_file_on_replace_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Удаляет временный файл, если атомарная замена _publish завершилась ошибкой."""
    target_path = tmp_path / "active"

    def fail_replace(self: Path, _target: Path) -> Path:
        raise OSError("replace failed")

    monkeypatch.setattr(Path, "replace", fail_replace)
    with pytest.raises(OSError, match="replace failed"):
        packages._publish(target_path, b"payload")
    assert list(tmp_path.iterdir()) == []
