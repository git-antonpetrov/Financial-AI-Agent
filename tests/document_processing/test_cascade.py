"""Проверяет постраничный каскад PaddleOCR, DeepSeek-OCR-2 и Qwen."""

from hashlib import sha256
from io import BytesIO
from pathlib import Path
from types import SimpleNamespace

import pytest

from src.admin.document_processing import Block, Document, Page, Result, Stage, detect_format, extract_file, read_artifact
from src.admin.document_processing.cascade import engine, runner
from src.admin.document_processing.cascade.engine import complete, qwen_page
from src.admin.document_processing.cascade.runner import apply, paddle_pages, render_pages
from src.admin.document_processing.correction.models import QWEN_MODELS, identify, model_spec, write_identity
from src.admin.document_processing.packages.hub_download import files


def _header(**changes) -> Document:
    """Собирает минимальный заголовок для проверки каскада."""
    data = dict(document_id="fixed", original_sha256="a" * 64, filename="scan.png", actual_format="png")
    data.update(changes)
    return Document(**data)


def test_catalog_replaces_text_8b_with_vl() -> None:
    """Оставляет в каталоге только зрительные модели Qwen3 VL с отдельным проектором."""
    assert tuple(QWEN_MODELS) == (
        "qwen3-vl-2b",
        "qwen3-vl-4b",
        "qwen3-vl-8b-instruct",
        "qwen3-vl-8b-thinking",
    )
    for name in ("qwen3-8b-instruct", "qwen3-8b-thinking"):
        with pytest.raises(ValueError, match="Неизвестная модель"):
            model_spec(name)
    instruct = QWEN_MODELS["qwen3-vl-8b-instruct"]
    thinking = QWEN_MODELS["qwen3-vl-8b-thinking"]
    assert instruct.vision is True and thinking.vision is True
    assert instruct.thinking is False and thinking.thinking is True
    assert instruct.size != thinking.size
    assert instruct.sha256 != thinking.sha256
    assert instruct.mmproj_sha256 != thinking.mmproj_sha256
    assert instruct.mmproj_url.endswith("/mmproj-Qwen3VL-8B-Instruct-Q8_0.gguf")
    assert thinking.mmproj_url.endswith("/mmproj-Qwen3VL-8B-Thinking-Q8_0.gguf")
    for spec in QWEN_MODELS.values():
        assert spec.vision is True
        assert spec.mmproj_size > 0
        assert spec.mmproj_sha256
        assert spec.mmproj_url


def test_hub_files_include_vl_8b_projector() -> None:
    """Включает проектор Qwen3 VL 8B в список загрузки Hugging Face."""
    for name in ("qwen3-vl-8b-instruct", "qwen3-vl-8b-thinking"):
        spec = QWEN_MODELS[name]
        entries = files(name)
        assert entries["correction/qwen.gguf"] == (spec.url, spec.sha256)
        assert entries["correction/qwen.mmproj.gguf"] == (spec.mmproj_url, spec.mmproj_sha256)


def test_identify_distinguishes_vl_8b_weights(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Различает Instruct и Thinking Qwen3 VL 8B по маркеру, размеру и проектору."""
    payloads = {
        "qwen3-vl-8b-instruct": (b"vl-8b-instruct", b"mmproj-instruct"),
        "qwen3-vl-8b-thinking": (b"vl-8b-thinking!", b"mmproj-thinking"),
    }
    for name, (weights, projector) in payloads.items():
        spec = QWEN_MODELS[name]
        monkeypatch.setitem(
            QWEN_MODELS,
            name,
            spec.__class__(
                spec.title,
                len(weights),
                sha256(weights).hexdigest(),
                spec.url,
                True,
                spec.thinking,
                len(projector),
                sha256(projector).hexdigest(),
                spec.mmproj_url,
            ),
        )
    (tmp_path / "qwen.gguf").write_bytes(payloads["qwen3-vl-8b-thinking"][0])
    (tmp_path / "qwen.mmproj.gguf").write_bytes(payloads["qwen3-vl-8b-thinking"][1])
    assert identify(tmp_path).thinking is True
    write_identity(tmp_path, "qwen3-vl-8b-thinking")
    assert identify(tmp_path).thinking is True
    (tmp_path / "qwen.gguf").write_bytes(payloads["qwen3-vl-8b-instruct"][0])
    (tmp_path / "qwen.mmproj.gguf").write_bytes(payloads["qwen3-vl-8b-instruct"][1])
    write_identity(tmp_path, "qwen3-vl-8b-instruct")
    identified = identify(tmp_path)
    assert identified.thinking is False
    assert identified.vision is True


def test_digital_text_skips_cascade(tmp_path: Path) -> None:
    """Сохраняет цифровое извлечение без вызова зрительных моделей."""
    source = tmp_path / "act.txt"
    source.write_text("договор 12500", encoding="utf8")
    block = Block(block_id="b", reading_order=0, source_address="line:1", raw_text="договор 12500")
    header, blocks, result = apply(
        source,
        _header(filename="act.txt", actual_format="txt"),
        [block],
        Result(stages=(Stage(name="extraction", status="completed"),)),
        tmp_path,
    )
    assert blocks[0].raw_text == "договор 12500"
    assert blocks[0].corrected_text == "договор 12500"
    assert [stage.name for stage in result.stages] == ["extraction", "paddle", "deepseek", "qwen"]
    assert all(stage.status in {"completed", "skipped"} for stage in result.stages)
    assert header.pages == ()


def _run_stage_here(stage: str, job: dict, directory: Path) -> dict:
    """Выполняет стадию в текущем процессе, чтобы подмены моделей оставались видимыми."""
    del directory
    return runner._execute_stage(stage, job)


def _patch_visual(monkeypatch: pytest.MonkeyPatch, source: Path, paddle: str = "paddle") -> dict[str, object]:
    """Подменяет зрительные модели и PaddleOCR, сохраняя текст, переданный в Qwen."""
    captured: dict[str, object] = {}

    def fake_qwen(models, image, paddle_text, deepseek, spec, timeout=600):
        """Запоминает тексты каскада и возвращает итоговую строку страницы."""
        captured.update(paddle=paddle_text, deepseek=deepseek)
        return f"итог:{paddle_text}:{deepseek}"

    monkeypatch.setattr("src.admin.document_processing.cascade.runner.identify", lambda _: QWEN_MODELS["qwen3-vl-2b"])
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.verify", lambda *_: None)
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.render_pages", lambda *_: {1: source})
    monkeypatch.setattr("src.admin.document_processing.cascade.runner._spawn_stage", _run_stage_here)
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.paddle_page", lambda *_: paddle)
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.deepseek_page", lambda *_: "deepseek")
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.qwen_page", fake_qwen)
    return captured


def test_visual_page_uses_qwen_answer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Подставляет ответ Qwen как итоговый текст страницы и сохраняет номер страницы."""
    source = tmp_path / "scan.png"
    source.write_bytes(b"png")
    captured = _patch_visual(monkeypatch, source)
    blocks = [
        Block(block_id="p", reading_order=0, page_number=1, source_address="page:1", raw_text="native"),
        Block(block_id="img", reading_order=1, page_number=1, source_address="page:1/image", raw_text="", block_type="image"),
    ]
    header, result_blocks, result = apply(
        source,
        _header(),
        blocks,
        Result(stages=(Stage(name="extraction", status="completed"), Stage(name="ocr", status="completed"))),
        tmp_path,
        ocr_dir=tmp_path,
    )
    assert captured["paddle"] == "paddle"
    assert result_blocks[0].corrected_text == "итог:paddle:deepseek"
    assert result_blocks[0].page_number == 1
    assert result_blocks[1].block_type == "image"
    assert [stage.name for stage in result.stages][-3:] == ["paddle", "deepseek", "qwen"]
    assert header.warnings == ()


def test_digital_page_skips_cascade(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Сохраняет нативный текст цифрового PDF и не вызывает PaddleOCR."""
    source = tmp_path / "act.pdf"
    source.write_bytes(b"%PDF")
    calls = {"count": 0}

    def fake_paddle(*_args):
        """Фиксирует недопустимый вызов PaddleOCR на цифровой странице."""
        calls["count"] += 1
        return "paddle-ocr"

    monkeypatch.setattr("src.admin.document_processing.cascade.runner.paddle_page", fake_paddle)
    page = Page(number=1, width=100, height=100, content_type="digital", method="native", coverage=1)
    blocks = [Block(block_id="n", reading_order=0, page_number=1, source_address="page:1", raw_text="native-text")]
    _, result_blocks, result = apply(
        source,
        _header(filename="act.pdf", actual_format="pdf", pages=(page,)),
        blocks,
        Result(stages=(Stage(name="extraction", status="completed"), Stage(name="pdf_validation", status="completed"))),
        tmp_path,
        ocr_dir=tmp_path,
    )
    assert calls["count"] == 0
    assert result_blocks[0].raw_text == "native-text"
    assert result_blocks[0].corrected_text == "native-text"
    assert [stage.status for stage in result.stages if stage.name in {"paddle", "deepseek", "qwen"}] == [
        "skipped",
        "skipped",
        "skipped",
    ]


def test_visual_cascade_requires_ocr_models(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Не отмечает paddle completed, если для PDF нет каталога моделей OCR."""
    source = tmp_path / "act.pdf"
    source.write_bytes(b"%PDF")
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.identify", lambda _: QWEN_MODELS["qwen3-vl-2b"])
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.verify", lambda *_: None)
    with pytest.raises(ValueError, match="каталог моделей OCR"):
        apply(
            source,
            _header(filename="act.pdf", actual_format="pdf"),
            [Block(block_id="n", reading_order=0, page_number=1, source_address="page:1", raw_text="native-text")],
            Result(stages=(Stage(name="extraction", status="completed"),)),
            tmp_path,
        )


def _patch_cascade_models(monkeypatch: pytest.MonkeyPatch, paddle: str = "paddle") -> None:
    """Подменяет зрительные модели и PaddleOCR, оставляя настоящую растеризацию."""
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.identify", lambda _: QWEN_MODELS["qwen3-vl-2b"])
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.verify", lambda *_: None)
    monkeypatch.setattr("src.admin.document_processing.cascade.runner._spawn_stage", _run_stage_here)
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.paddle_page", lambda *_: paddle)
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.deepseek_page", lambda *_: "deepseek")
    monkeypatch.setattr(
        "src.admin.document_processing.cascade.runner.qwen_page",
        lambda *_args, **_kwargs: f"итог:{paddle}:deepseek",
    )


def test_png_without_extension_runs_cascade(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Растеризует PNG без расширения по фактическому формату и не открывает его как PDF."""
    from PIL import Image

    source = tmp_path / "scan"
    Image.new("RGB", (32, 16), "white").save(source, format="PNG")
    assert source.suffix == ""
    assert detect_format(source) == "png"
    _patch_cascade_models(monkeypatch)
    page = Page(number=1, width=32, height=16, content_type="image_only", method="none", coverage=0)
    _, result_blocks, result = apply(
        source,
        _header(filename="scan", actual_format="png", pages=(page,)),
        [Block(block_id="p", reading_order=0, page_number=1, source_address="frame:0", raw_text="[Изображение]")],
        Result(stages=(Stage(name="extraction", status="completed"), Stage(name="ocr", status="pending"))),
        tmp_path,
        ocr_dir=tmp_path,
    )
    assert result_blocks[0].corrected_text == "итог:paddle:deepseek"
    assert [stage.name for stage in result.stages][-3:] == ["paddle", "deepseek", "qwen"]


def test_pdf_without_extension_still_rasterizes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Растеризует PDF без расширения через pypdfium2, не принимая его за изображение."""
    import pymupdf

    source = tmp_path / "act"
    with pymupdf.open() as pdf:
        pdf.new_page()
        pdf.save(source)
    assert source.suffix == ""
    assert detect_format(source) == "pdf"
    pages_dir = tmp_path / "pages"
    pages_dir.mkdir()
    pages = render_pages(source, pages_dir)
    assert list(pages) == [1]
    assert pages[1].read_bytes().startswith(b"\x89PNG")
    _patch_cascade_models(monkeypatch)
    page = Page(number=1, width=100, height=100, content_type="scanned", method="none", coverage=0)
    _, result_blocks, result = apply(
        source,
        _header(
            filename="act",
            actual_format="pdf",
            pages=(page,),
            warnings=("ocr_required",),
        ),
        [Block(block_id="n", reading_order=0, page_number=1, source_address="page:1", raw_text="[Изображение]")],
        Result(stages=(Stage(name="extraction", status="completed"), Stage(name="pdf_validation", status="pending"))),
        tmp_path,
        ocr_dir=tmp_path,
    )
    assert result_blocks[0].corrected_text == "итог:paddle:deepseek"
    assert [stage.name for stage in result.stages][-3:] == ["paddle", "deepseek", "qwen"]
    assert {stage.name: stage.status for stage in result.stages}["pdf_validation"] == "completed"


def test_paddle_pages_keep_ocr_text() -> None:
    """Собирает текст страницы из блоков PaddleOCR без маркеров рисунков."""
    blocks = [
        Block(block_id="a", reading_order=0, page_number=1, raw_text="строка"),
        Block(block_id="b", reading_order=1, page_number=1, raw_text="[Изображение]", block_type="image"),
    ]
    assert paddle_pages(blocks) == {1: "строка"}


def test_extract_file_runs_cascade_for_text(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Пропускает зрительный каскад для TXT и возвращает завершённые стадии."""
    path = tmp_path / "act.txt"
    path.write_text("готовый текст", encoding="utf8")
    models = tmp_path / "models"
    models.mkdir()
    output = BytesIO()
    extract_file(path, output, correction_dir=models, document_id="fixed")
    output.seek(0)
    blocks = []
    with path.open("rb") as original:
        _, result, _ = read_artifact(output, original, blocks.append)
    assert blocks[0].corrected_text == "готовый текст"
    assert {stage.name for stage in result.stages} >= {"extraction", "paddle", "deepseek", "qwen"}


def test_cascade_checkpoint_resumes(tmp_path: Path) -> None:
    """Повторно использует полный cascade.jsonl того же документа и оригинала."""
    path = tmp_path / "act.txt"
    path.write_text("готовый текст", encoding="utf8")
    models = tmp_path / "models"
    models.mkdir()
    checkpoint = tmp_path / "checkpoint"
    first = BytesIO()
    extract_file(path, first, correction_dir=models, checkpoint_dir=checkpoint, document_id="fixed")
    saved = checkpoint / "cascade.jsonl"
    before = saved.read_bytes()
    stamp = saved.stat().st_mtime_ns
    second = BytesIO()
    extract_file(path, second, correction_dir=models, checkpoint_dir=checkpoint, document_id="fixed")
    assert saved.read_bytes() == before
    assert saved.stat().st_mtime_ns == stamp
    second.seek(0)
    blocks = []
    with path.open("rb") as original:
        header, result, _ = read_artifact(second, original, blocks.append)
    assert header.document_id == "fixed"
    assert blocks[0].corrected_text == "готовый текст"
    assert {stage.name for stage in result.stages} >= {"paddle", "deepseek", "qwen"}


def test_cascade_checkpoint_rebuilds_invalid(tmp_path: Path) -> None:
    """Отбрасывает битый или чужой cascade.jsonl и выполняет каскад заново."""
    path = tmp_path / "act.txt"
    path.write_text("готовый текст", encoding="utf8")
    models = tmp_path / "models"
    models.mkdir()
    checkpoint = tmp_path / "checkpoint"
    extract_file(path, BytesIO(), correction_dir=models, checkpoint_dir=checkpoint, document_id="fixed")
    saved = checkpoint / "cascade.jsonl"
    saved.write_text("broken", encoding="utf8")
    output = BytesIO()
    extract_file(path, output, correction_dir=models, checkpoint_dir=checkpoint, document_id="fixed")
    output.seek(0)
    with path.open("rb") as original:
        header, _, _ = read_artifact(output, original, lambda _: None)
    assert header.document_id == "fixed"
    extract_file(path, BytesIO(), correction_dir=models, checkpoint_dir=checkpoint, document_id="other")
    with saved.open("rb") as artifact, path.open("rb") as original:
        header, _, _ = read_artifact(artifact, original, lambda _: None)
    assert header.document_id == "other"


def test_complete_uses_zero_temperature(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Запускает llama-mtmd-cli с нулевой температурой и читает вывод как UTF-8."""
    captured: dict[str, object] = {}

    def fake_run(command, **kwargs):
        """Запоминает аргументы CLI без запуска модели."""
        captured["command"] = list(command)
        captured["kwargs"] = kwargs
        return SimpleNamespace(returncode=0, stdout="Договор № 12")

    monkeypatch.setattr("src.admin.document_processing.cascade.engine.cli_path", lambda _: tmp_path / "llama-mtmd-cli")
    monkeypatch.setattr("src.admin.document_processing.cascade.engine.subprocess.run", fake_run)
    text = complete(tmp_path, tmp_path / "qwen.gguf", "prompt")
    command = captured["command"]
    kwargs = captured["kwargs"]
    assert text == "Договор № 12"
    assert command[command.index("--temp") + 1] == "0"
    assert kwargs["encoding"] == "utf-8"
    assert kwargs["text"] is True
    assert kwargs["capture_output"] is True
    assert "--log-disable" not in command


def test_complete_keeps_page_text_and_drops_cli_logs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Оставляет распознанный текст страницы и отсекает служебные строки CLI из stdout."""
    captured: dict[str, object] = {}

    def fake_run(command, **kwargs):
        """Возвращает смесь журнала CLI и текста страницы без запуска модели."""
        captured["command"] = list(command)
        captured["kwargs"] = kwargs
        return SimpleNamespace(
            returncode=0,
            stdout=(
                "llama_model_loader: loaded meta data\n"
                "clip_init: loaded mmproj\n"
                "mtmd_cli: processing image\n"
                "main: generated tokens\n"
                "load_backend: cpu\n"
                "print_info: n_ctx = 2048\n"
                "system_info: AVX2\n"
                "Банковский договор\n"
                "12500\n"
            ),
            stderr="llama_perf: prompt eval time",
        )

    monkeypatch.setattr("src.admin.document_processing.cascade.engine.cli_path", lambda _: tmp_path / "llama-mtmd-cli")
    monkeypatch.setattr("src.admin.document_processing.cascade.engine.subprocess.run", fake_run)
    text = complete(tmp_path, tmp_path / "qwen.gguf", "prompt")
    assert "--log-disable" not in captured["command"]
    assert captured["kwargs"]["capture_output"] is True
    assert text == "Банковский договор\n12500"
    assert "llama_perf" not in text
    assert "llama_model_loader" not in text


@pytest.mark.parametrize(
    ("name", "thinking", "mode"),
    [
        ("qwen3-vl-2b", False, "/no_think"),
        ("qwen3-vl-8b-instruct", False, "/no_think"),
        ("qwen3-vl-8b-thinking", True, "/think"),
    ],
)
def test_qwen_vl_model_receives_image(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str, thinking: bool, mode: str
) -> None:
    """Передаёт зрительной модели изображение страницы, проектор и два предыдущих текста."""
    captured: dict[str, object] = {}

    def fake_complete(models, weights, prompt, *, image=None, mmproj=None, thinking=False, timeout=600, **_):
        """Запоминает вход зрительной модели без вызова CLI."""
        captured.update(prompt=prompt, image=image, mmproj=mmproj, thinking=thinking)
        return "итог страницы"

    monkeypatch.setattr("src.admin.document_processing.cascade.engine.complete", fake_complete)
    image = tmp_path / "page.png"
    image.write_bytes(b"png")
    text = qwen_page(tmp_path, image, "paddle", "deepseek", QWEN_MODELS[name])
    assert text == "итог страницы"
    assert captured["image"] == image
    assert captured["mmproj"] == tmp_path / "qwen.mmproj.gguf"
    assert captured["thinking"] is thinking
    assert "paddle" in str(captured["prompt"])
    assert "deepseek" in str(captured["prompt"])
    assert mode in str(captured["prompt"])
    assert "не строй домыслов" in str(captured["prompt"])


def _pid_alive(pid: int) -> bool:
    """Проверяет, жив ли процесс стадии после её завершения."""
    import psutil

    return psutil.pid_exists(pid)


def test_cascade_stages_run_sequentially_in_exiting_processes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Запускает стадии отдельными процессами и не начинает следующую до выхода предыдущей."""
    source = tmp_path / "scan.png"
    source.write_bytes(b"png")
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.identify", lambda _: QWEN_MODELS["qwen3-vl-2b"])
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.verify", lambda *_: None)
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.render_pages", lambda *_: {1: source})
    monkeypatch.setattr(
        "src.admin.document_processing.cascade.runner._job_overrides",
        lambda: {
            "double": True,
            "double_pause": 0.05,
            "double_texts": {"paddle": "paddle", "deepseek": "deepseek", "qwen": "итог:paddle:deepseek"},
        },
    )
    seen: list[tuple[str, int]] = []
    real_spawn = runner._spawn_stage

    def tracking_spawn(stage: str, job: dict, directory: Path) -> dict:
        """Фиксирует PID стадии и проверяет, что предыдущий процесс уже завершён."""
        if seen:
            previous_stage, previous_pid = seen[-1]
            assert previous_stage != stage
            assert not _pid_alive(previous_pid)
        payload = real_spawn(stage, job, directory)
        pid = int(payload["pid"])
        assert pid != 0
        assert not _pid_alive(pid)
        seen.append((stage, pid))
        return payload

    monkeypatch.setattr("src.admin.document_processing.cascade.runner._spawn_stage", tracking_spawn)
    _, result_blocks, result = apply(
        source,
        _header(),
        [Block(block_id="p", reading_order=0, page_number=1, source_address="page:1", raw_text="native")],
        Result(stages=(Stage(name="extraction", status="completed"),)),
        tmp_path,
        ocr_dir=tmp_path,
    )
    assert [stage for stage, _ in seen] == ["paddle", "deepseek", "qwen"]
    assert len({pid for _, pid in seen}) == 3
    assert result_blocks[0].corrected_text == "итог:paddle:deepseek"
    assert [stage.name for stage in result.stages][-3:] == ["paddle", "deepseek", "qwen"]
    assert all(stage.status == "completed" for stage in result.stages if stage.name in {"paddle", "deepseek", "qwen"})


def test_cascade_runs_page_then_kills_each_stage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Для двух страниц завершает paddle, deepseek и qwen до перехода к следующей странице."""
    source = tmp_path / "scan.png"
    source.write_bytes(b"png")
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.identify", lambda _: QWEN_MODELS["qwen3-vl-2b"])
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.verify", lambda *_: None)
    monkeypatch.setattr(
        "src.admin.document_processing.cascade.runner.render_pages",
        lambda *_: {1: source, 2: source},
    )
    monkeypatch.setattr(
        "src.admin.document_processing.cascade.runner._job_overrides",
        lambda: {
            "double": True,
            "double_pause": 0.05,
            "double_texts": {"paddle": "paddle", "deepseek": "deepseek", "qwen": "итог:paddle:deepseek"},
        },
    )
    seen: list[tuple[str, int, int]] = []
    real_spawn = runner._spawn_stage

    def tracking_spawn(stage: str, job: dict, directory: Path) -> dict:
        """Проверяет порядок страница-стадия и завершение предыдущего процесса."""
        pages = job["pages"]
        assert len(pages) == 1
        number = int(pages[0]["number"])
        if seen:
            previous_stage, previous_pid, previous_page = seen[-1]
            assert not _pid_alive(previous_pid)
            if previous_page == number:
                assert (previous_stage, stage) in {("paddle", "deepseek"), ("deepseek", "qwen")}
            else:
                assert previous_stage == "qwen" and stage == "paddle" and number == previous_page + 1
        payload = real_spawn(stage, job, directory)
        pid = int(payload["pid"])
        assert not _pid_alive(pid)
        seen.append((stage, pid, number))
        return payload

    monkeypatch.setattr("src.admin.document_processing.cascade.runner._spawn_stage", tracking_spawn)
    pages = (
        Page(number=1, width=32, height=16, content_type="image_only", method="none", coverage=0),
        Page(number=2, width=32, height=16, content_type="image_only", method="none", coverage=0),
    )
    _, result_blocks, result = apply(
        source,
        _header(pages=pages, warnings=("ocr_required",)),
        [
            Block(block_id="p1", reading_order=0, page_number=1, source_address="frame:0", raw_text="[Изображение]"),
            Block(block_id="p2", reading_order=1, page_number=2, source_address="frame:1", raw_text="[Изображение]"),
        ],
        Result(stages=(Stage(name="extraction", status="completed"), Stage(name="ocr", status="pending"))),
        tmp_path,
        ocr_dir=tmp_path,
    )
    assert [(stage, page) for stage, _, page in seen] == [
        ("paddle", 1),
        ("deepseek", 1),
        ("qwen", 1),
        ("paddle", 2),
        ("deepseek", 2),
        ("qwen", 2),
    ]
    assert [block.corrected_text for block in result_blocks] == ["итог:paddle:deepseek", "итог:paddle:deepseek"]
    assert all(stage.status == "completed" for stage in result.stages if stage.name in {"paddle", "deepseek", "qwen"})


def test_first_pass_does_not_start_local_ocr(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Первый проход с model_dir не создаёт LocalOCR и не распознаёт скан."""
    from PIL import Image

    def boom(*_args, **_kwargs):
        """Запрещает создание LocalOCR на первом проходе."""
        raise AssertionError("Первый проход не должен запускать LocalOCR")

    monkeypatch.setattr("src.admin.document_processing.ocr.pipeline.LocalOCR", boom)
    path = tmp_path / "scan.png"
    Image.new("RGB", (32, 16), "white").save(path)
    models = tmp_path / "ocr"
    models.mkdir()
    header = extract_file(path, BytesIO(), model_dir=models)
    assert "ocr_required" in header.warnings


def test_extract_file_digital_pdf_skips_cascade(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Цифровой PDF сохраняет нативный текст и не вызывает зрительные модели."""
    import pymupdf

    path = tmp_path / "act.pdf"
    with pymupdf.open() as pdf:
        pdf.new_page(width=240, height=120).insert_text((25, 50), "Contract 12500")
        pdf.save(path)
    models = tmp_path / "correction"
    models.mkdir()
    ocr = tmp_path / "ocr"
    ocr.mkdir()

    def boom(*_args, **_kwargs):
        """Запрещает каскад на цифровом PDF."""
        raise AssertionError("Цифровой PDF не должен запускать каскад")

    monkeypatch.setattr("src.admin.document_processing.cascade.runner.identify", boom)
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.paddle_page", boom)
    output = BytesIO()
    extract_file(path, output, model_dir=ocr, correction_dir=models, document_id="fixed")
    output.seek(0)
    blocks = []
    with path.open("rb") as original:
        header, result, _ = read_artifact(output, original, blocks.append)
    assert any("Contract 12500" in (block.corrected_text or block.raw_text) for block in blocks)
    statuses = {stage.name: stage.status for stage in result.stages}
    assert statuses["paddle"] == statuses["deepseek"] == statuses["qwen"] == "skipped"
    assert statuses["pdf_validation"] == "completed"
    assert "ocr_required" not in header.warnings


def test_complete_passes_prompt_via_temp_file_and_cleans_up(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Передаёт промпт через -f <файл> вместо -p и удаляет временный файл в finally."""
    captured: dict[str, object] = {}

    def fake_run(command, **_kwargs):
        """Читает файл промпта во время вызова CLI и проверяет отсутствие -p."""
        cmd = list(command)
        assert "-p" not in cmd
        prompt_file = Path(cmd[cmd.index("-f") + 1])
        captured["path"] = prompt_file
        captured["content"] = prompt_file.read_text(encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="Ответ модели")

    monkeypatch.setattr("src.admin.document_processing.cascade.engine.cli_path", lambda _: tmp_path / "llama-mtmd-cli")
    monkeypatch.setattr("src.admin.document_processing.cascade.engine.subprocess.run", fake_run)
    text = complete(tmp_path, tmp_path / "qwen.gguf", "секретный текст документа")
    assert text == "Ответ модели"
    assert captured["content"] == "секретный текст документа"
    assert not captured["path"].exists()


def test_spawn_stage_enforces_timeout_and_kills_hung_process(tmp_path: Path) -> None:
    """При зависании дочерней стадии (включая paddle) завершает дерево процессов по таймауту."""
    with pytest.raises(TimeoutError, match="paddle"):
        runner._spawn_stage(
            "paddle",
            {"double": True, "double_pause": 5.0, "timeout": 0.2, "pages": [{"number": 1}]},
            tmp_path,
        )


def test_cascade_page_checkpoint_resumes_after_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Сохраняет постраничный прогресс в checkpoint_dir и не пересчитывает готовые страницы."""
    source = tmp_path / "scan.png"
    source.write_bytes(b"png")
    checkpoint = tmp_path / "ckpt"
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.identify", lambda _: QWEN_MODELS["qwen3-vl-2b"])
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.verify", lambda *_: None)
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.render_pages", lambda *_: {1: source, 2: source})
    monkeypatch.setattr("src.admin.document_processing.cascade.runner._spawn_stage", _run_stage_here)
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.paddle_page", lambda *_: "paddle")
    monkeypatch.setattr("src.admin.document_processing.cascade.runner.deepseek_page", lambda *_: "deepseek")

    processed_pages: list[int] = []
    fail_second = {"value": True}

    def flaky_qwen(_models, _image, _paddle, _deepseek, _spec, _timeout=600):
        page_num = 1 if len(processed_pages) == 0 else 2
        processed_pages.append(page_num)
        if page_num == 2 and fail_second["value"]:
            fail_second["value"] = False
            raise TimeoutError("timeout on page 2")
        return f"готово-{page_num}"

    monkeypatch.setattr("src.admin.document_processing.cascade.runner.qwen_page", flaky_qwen)
    pages = (
        Page(number=1, width=32, height=16, content_type="image_only", method="none", coverage=0),
        Page(number=2, width=32, height=16, content_type="image_only", method="none", coverage=0),
    )
    header = _header(pages=pages, warnings=("ocr_required",))
    blocks = [
        Block(block_id="p1", reading_order=0, page_number=1, source_address="frame:0", raw_text="[Изображение]"),
        Block(block_id="p2", reading_order=1, page_number=2, source_address="frame:1", raw_text="[Изображение]"),
    ]
    report = Result(stages=(Stage(name="extraction", status="completed"), Stage(name="ocr", status="pending")))

    with pytest.raises(TimeoutError, match="page 2"):
        apply(source, header, blocks, report, tmp_path, ocr_dir=tmp_path, checkpoint_dir=checkpoint)
    assert (checkpoint / "cascade_pages.json").is_file()
    assert processed_pages == [1, 2]

    # Второй запуск пропускает уже сохранённую страницу 1 и обрабатывает только страницу 2.
    _, result_blocks, _ = apply(source, header, blocks, report, tmp_path, ocr_dir=tmp_path, checkpoint_dir=checkpoint)
    assert processed_pages == [1, 2, 2]
    assert [b.corrected_text for b in result_blocks] == ["готово-1", "готово-2"]
    assert not (checkpoint / "cascade_pages.json").exists()


def test_render_pages_caps_large_pdf_resolution(tmp_path: Path) -> None:
    """Ограничивает масштаб растеризации больших страниц PDF стороной не более 4000 пикселей."""
    import pymupdf
    from PIL import Image

    source = tmp_path / "poster.pdf"
    with pymupdf.open() as pdf:
        pdf.new_page(width=3000, height=1500)
        pdf.save(source)
    pages_dir = tmp_path / "pages"
    pages_dir.mkdir()
    pages = render_pages(source, pages_dir, "pdf")
    with Image.open(pages[1]) as img:
        assert max(img.size) <= 4000


def _patch_cgroup_paths(monkeypatch: pytest.MonkeyPatch, root: Path) -> None:
    """Перенаправляет все пути cgroup движка в изолированный временный каталог."""
    monkeypatch.setattr(engine.sys, "platform", "linux")
    monkeypatch.setattr(engine, "_CGROUP_V2_CPU", root / "cpu.max")
    monkeypatch.setattr(engine, "_CGROUP_V1_CPU_QUOTA", root / "cpu.cfs_quota_us")
    monkeypatch.setattr(engine, "_CGROUP_V1_CPU_PERIOD", root / "cpu.cfs_period_us")
    monkeypatch.setattr(engine, "_CGROUP_V2_MEMORY", root / "memory.max")
    monkeypatch.setattr(engine, "_CGROUP_V1_MEMORY", root / "memory.limit_in_bytes")


@pytest.mark.parametrize(
    ("cpu_max", "cpu_count", "expected"),
    [
        ("250000 100000\n", 16, 2),
        ("150000 100000\n", 16, 1),
        ("max 100000\n", 4, 4),
        ("max 100000\n", 16, 8),
    ],
)
def test_resolve_threads_cgroup_v2(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, cpu_max: str, cpu_count: int, expected: int
) -> None:
    """Учитывает квоту cgroup v2 и возвращается к числу ядер при значении max."""
    _patch_cgroup_paths(monkeypatch, tmp_path)
    monkeypatch.delenv("FAA_LLAMA_THREADS", raising=False)
    monkeypatch.setattr(engine.os, "cpu_count", lambda: cpu_count)
    if hasattr(engine.os, "sched_getaffinity"):
        monkeypatch.setattr(engine.os, "sched_getaffinity", lambda _pid: set(range(cpu_count)))
    (tmp_path / "cpu.max").write_text(cpu_max, encoding="utf-8")
    assert engine._resolve_threads() == expected


@pytest.mark.parametrize(
    ("quota", "period", "cpu_count", "expected"),
    [
        ("250000\n", "100000\n", 16, 2),
        ("-1\n", "100000\n", 6, 6),
    ],
)
def test_resolve_threads_cgroup_v1(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, quota: str, period: str, cpu_count: int, expected: int
) -> None:
    """Использует cgroup v1 при отсутствии cgroup v2 и игнорирует отрицательную квоту."""
    _patch_cgroup_paths(monkeypatch, tmp_path)
    monkeypatch.delenv("FAA_LLAMA_THREADS", raising=False)
    monkeypatch.setattr(engine.os, "cpu_count", lambda: cpu_count)
    if hasattr(engine.os, "sched_getaffinity"):
        monkeypatch.setattr(engine.os, "sched_getaffinity", lambda _pid: set(range(cpu_count)))
    (tmp_path / "cpu.cfs_quota_us").write_text(quota, encoding="utf-8")
    (tmp_path / "cpu.cfs_period_us").write_text(period, encoding="utf-8")
    assert engine._resolve_threads() == expected


@pytest.mark.parametrize(
    ("raw_value", "expected"),
    [
        ("6", 6),
        ("64", 32),
        ("0", 4),
        ("-2", 4),
        ("abc", 4),
    ],
)
def test_resolve_threads_env_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, raw_value: str, expected: int
) -> None:
    """Принимает валидное FAA_LLAMA_THREADS в пределах 1..32 и игнорирует некорректные значения."""
    _patch_cgroup_paths(monkeypatch, tmp_path)
    monkeypatch.setenv("FAA_LLAMA_THREADS", raw_value)
    monkeypatch.setattr(engine.os, "cpu_count", lambda: 4)
    if hasattr(engine.os, "sched_getaffinity"):
        monkeypatch.setattr(engine.os, "sched_getaffinity", lambda _pid: set(range(4)))
    assert engine._resolve_threads() == expected


def test_memory_limit_bytes_parses_cgroup_v2_and_v1(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Читает жёсткий лимит памяти из cgroup v2 или v1 и отсекает неограниченные значения."""
    _patch_cgroup_paths(monkeypatch, tmp_path)
    v2 = tmp_path / "memory.max"
    v1 = tmp_path / "memory.limit_in_bytes"

    v2.write_text("6979321856\n", encoding="utf-8")
    assert engine._memory_limit_bytes() == 6979321856

    v2.write_text("max\n", encoding="utf-8")
    assert engine._memory_limit_bytes() is None

    v2.unlink()
    v1.write_text(str(4 * 1024**3) + "\n", encoding="utf-8")
    assert engine._memory_limit_bytes() == 4 * 1024**3

    v1.write_text(str(1 << 60) + "\n", encoding="utf-8")
    assert engine._memory_limit_bytes() is None


def _capture_complete_command(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, *, thinking: bool = False, deepseek: bool = False
) -> list[str]:
    """Запускает complete() с подменённым CLI и возвращает сформированный список аргументов."""
    captured: list[str] = []

    def fake_run(command, **_kwargs):
        """Сохраняет аргументы вызова llama-mtmd-cli без запуска процесса."""
        captured.extend(command)
        return SimpleNamespace(returncode=0, stdout="Текст страницы")

    monkeypatch.setattr(engine, "cli_path", lambda _: tmp_path / "llama-mtmd-cli")
    monkeypatch.setattr(engine.subprocess, "run", fake_run)
    complete(tmp_path, tmp_path / "model.gguf", "prompt", thinking=thinking, deepseek=deepseek)
    return captured


@pytest.mark.parametrize(
    ("thinking", "deepseek", "expected_ctx"),
    [
        (False, False, "8192"),
        (True, False, "12288"),
        (False, True, "8192"),
    ],
)
def test_complete_command_unconstrained_memory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, thinking: bool, deepseek: bool, expected_ctx: str
) -> None:
    """При лимите выше 10 GiB задаёт явный -c и -t по ядрам без флагов сжатия памяти."""
    _patch_cgroup_paths(monkeypatch, tmp_path)
    monkeypatch.delenv("FAA_LLAMA_THREADS", raising=False)
    monkeypatch.setattr(engine.os, "cpu_count", lambda: 6)
    if hasattr(engine.os, "sched_getaffinity"):
        monkeypatch.setattr(engine.os, "sched_getaffinity", lambda _pid: set(range(6)))
    (tmp_path / "memory.max").write_text(str(12 * 1024**3) + "\n", encoding="utf-8")

    cmd = _capture_complete_command(tmp_path, monkeypatch, thinking=thinking, deepseek=deepseek)
    assert cmd[cmd.index("-c") + 1] == expected_ctx
    assert cmd[cmd.index("-t") + 1] == "6"
    for flag in ("-b", "-ub", "-fa", "-ctk", "-ctv"):
        assert flag not in cmd
    if deepseek:
        assert cmd[cmd.index("--flash-attn") + 1] == "off"


@pytest.mark.parametrize(
    ("thinking", "deepseek", "expected_ctx"),
    [
        (False, False, "6144"),
        (True, False, "8192"),
        (False, True, "4096"),
    ],
)
def test_complete_command_constrained_memory(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, thinking: bool, deepseek: bool, expected_ctx: str
) -> None:
    """В контейнере с памятью <= 10 GiB (включая 8.5 GiB) сжимает контекст, батчи и включает KV q8_0 только для Qwen."""
    _patch_cgroup_paths(monkeypatch, tmp_path)
    monkeypatch.delenv("FAA_LLAMA_THREADS", raising=False)
    monkeypatch.setattr(engine.os, "cpu_count", lambda: 16)
    if hasattr(engine.os, "sched_getaffinity"):
        monkeypatch.setattr(engine.os, "sched_getaffinity", lambda _pid: set(range(16)))
    (tmp_path / "cpu.max").write_text("250000 100000\n", encoding="utf-8")
    (tmp_path / "memory.max").write_text(str(8704 * 1024**2) + "\n", encoding="utf-8")

    cmd = _capture_complete_command(tmp_path, monkeypatch, thinking=thinking, deepseek=deepseek)
    assert cmd[cmd.index("-c") + 1] == expected_ctx
    assert cmd[cmd.index("-t") + 1] == "2"
    assert cmd[cmd.index("-b") + 1] == "512"
    assert cmd[cmd.index("-ub") + 1] == "256"
    if deepseek:
        assert cmd[cmd.index("--flash-attn") + 1] == "off"
        for flag in ("-fa", "-ctk", "-ctv"):
            assert flag not in cmd
    else:
        assert cmd[cmd.index("-fa") + 1] == "on"
        assert cmd[cmd.index("-ctk") + 1] == "q8_0"
        assert cmd[cmd.index("-ctv") + 1] == "q8_0"
