"""Сохраняет оригиналы и результаты обработки в постоянном закрытом бакете MinIO."""

import json
from collections.abc import Callable, Iterator
from contextlib import ExitStack, contextmanager
from hashlib import sha256
from tempfile import TemporaryFile
from typing import BinaryIO
from uuid import UUID, uuid4

from minio import Minio
from minio.error import S3Error
from minio.sse import SseCustomerKey, SseS3

from src.admin.document_processing import Block, Document, Result, read_artifact, source_sha256
from src.admin.document_processing.artifacts.presentation import present
from src.admin.document_processing.contracts import MIN_CONFIDENCE
from src.admin.document_processing.contracts.stages import GAP_MARKER
from src.admin.document_processing.correction.guard import allowed, ambiguous, normalize

from src.admin.servers.rag.workers.shared.pdf_publication import verify_pdf
from src.admin.servers.shared.documents.registry import Artifact, Registry, Revision

_BUFFER = 1024 * 1024
_CORRECTION_STAGES = frozenset({"rules", "sage", "qwen", "verify"})


class ReviewRequiredError(ValueError):
    """Сообщает о сохранённой целостности результата, требующего подтверждения оператора."""


def _verify_readings(block: Block, *, allow_review: bool = False, trusted_review: bool = False) -> bool:
    """Проверяет жёсткие инварианты блока и выявляет спорные места для подтверждения."""
    verified = "operator_verified" in block.quality_flags
    if not trusted_review and (verified or any(change.method == "operator_review" for change in block.corrections)):
        raise ValueError("Метки подтверждения доступны только при проверке редакции на сервере.")
    needs_review = False
    if "correction_uncertain" in block.quality_flags:
        if not allow_review:
            raise ReviewRequiredError("Не подтверждена коррекция текста.")
        needs_review = True
    if block.normalized_text is not None or block.corrected_text is not None or block.corrections:
        text = block.raw_text
        if block.normalized_text is not None:
            if block.normalized_text != (text if block.table else normalize(text)):
                raise ValueError("Непроверенная нормализация текста.")
            text = block.normalized_text
        for change in block.corrections:
            if change.accepted:
                if not (verified and change.method == "operator_review") and not allowed(
                    text, change.offset, change.original, change.replacement
                ):
                    raise ValueError("Недопустимая коррекция текста.")
            text = change.replay(text)
        if not verified and ambiguous(text):
            if not allow_review:
                raise ReviewRequiredError("Не подтверждена коррекция текста.")
            needs_review = True
    has_ocr_flag = "ocr_uncertain" in block.quality_flags
    has_uncertain_reading = any(
        item.uncertain or (not verified and item.confidence < MIN_CONFIDENCE) for item in block.readings
    )
    if has_ocr_flag or has_uncertain_reading:
        if not allow_review:
            raise ReviewRequiredError("Не подтверждена строка OCR.")
        needs_review = True
    return needs_review


def _verify_report(
    document: Document,
    result: Result,
    *,
    missing_correction: bool,
    allow_review: bool = False,
) -> bool:
    """Разделяет жёсткие ошибки отчёта и сигналы неопределённости OCR/коррекции."""
    needs_review = False
    statuses = {stage.name: stage.status for stage in result.stages}
    if any(status in {"failed", "running"} for status in statuses.values()):
        raise ValueError("Обработка документа завершилась ошибкой.")
    hard_ocr = {"ocr_failed", "ocr_required"}
    if (
        hard_ocr.intersection(document.warnings)
        or hard_ocr.intersection(result.warnings)
        or any(hard_ocr.intersection(stage.warnings) for stage in result.stages)
        or any(
            any(retry.warning in hard_ocr for retry in page.retries)
            or any(area.reason in hard_ocr for area in page.problem_areas)
            for page in document.pages
        )
    ):
        raise ValueError("Не подтверждена полнота OCR.")
    if _CORRECTION_STAGES.intersection(statuses):
        rules_status = statuses.get("rules")
        verify_status = statuses.get("verify")
        if rules_status not in {"completed", "pending"} or verify_status not in {"completed", "pending"}:
            raise ValueError("Не завершена коррекция текста.")
        if missing_correction:
            if not allow_review or (rules_status != "pending" and verify_status != "pending"):
                raise ValueError("Не завершена коррекция текста.")
            needs_review = True
    if statuses.get("ocr") not in {None, "completed", "skipped", "pending"}:
        raise ValueError("Не подтверждена полнота OCR.")
    risk = "correction_uncertain"
    has_correction_risk = (
        risk in document.warnings
        or risk in result.warnings
        or any(
            risk in stage.warnings
            or (stage.name in _CORRECTION_STAGES and stage.status == "pending")
            for stage in result.stages
        )
    )
    if has_correction_risk:
        if not allow_review:
            raise ReviewRequiredError("Не завершена коррекция текста.")
        needs_review = True
    has_ocr_risk = (
        "ocr_uncertain" in document.warnings
        or "ocr_uncertain" in result.warnings
        or statuses.get("ocr") == "pending"
        or any("ocr_uncertain" in stage.warnings for stage in result.stages)
        or any(
            any(retry.warning == "ocr_uncertain" for retry in page.retries)
            or any(area.reason == "ocr_uncertain" for area in page.problem_areas)
            for page in document.pages
        )
    )
    if has_ocr_risk:
        if not allow_review:
            raise ReviewRequiredError("Не подтверждена полнота OCR.")
        needs_review = True
    return needs_review


def _record_gap(block: Block, gap_pages: set[int]) -> None:
    """Разрешает неполное покрытие только при наличии проверяемой области на той же странице."""
    if "ocr_gap" not in block.quality_flags:
        return
    verified = "operator_verified" in block.quality_flags
    if (
        not block.page_number or not block.bounding_box or block.table or block.readings
        or block.raw_text != GAP_MARKER
        or (not verified and "ocr_uncertain" not in block.quality_flags)
        or (verified and (block.corrected_text is None or GAP_MARKER in block.corrected_text))
    ):
        raise ValueError("Не подтверждена область без текста OCR.")
    gap_pages.add(block.page_number)


def _contains_text(block: Block) -> bool:
    """Маркер рисунка или адрес ссылки не подтверждает извлечение текста страницы."""
    if block.block_type in {"image", "chart"} or "/link:" in (block.source_address or ""):
        return False
    if "ocr_gap" in block.quality_flags and "operator_verified" in block.quality_flags:
        return bool(block.corrected_text and block.corrected_text.strip())
    return bool(block.raw_text.strip() or (block.table and any(cell.text.strip() for cell in block.table.cells)))


def _copy(source: BinaryIO, destination: BinaryIO, *, limit: int | None = None) -> str:
    """Переносит поток в закрытый снимок и возвращает его контрольную сумму."""
    digest = sha256()
    for chunk in iter(lambda: source.read(_BUFFER), b""):
        if limit is not None and destination.tell() + len(chunk) > limit:
            raise ValueError("Размер объекта превышает размер в реестре.")
        destination.write(chunk)
        digest.update(chunk)
    return digest.hexdigest()


def _line(output: BinaryIO, **values: object) -> None:
    """Добавляет запись представления, сохраняя переводы строк внутри текста."""
    output.write(json.dumps(values, ensure_ascii=False, allow_nan=False).encode() + b"\n")


def _check_header(document: Document, revision: Revision) -> None:
    """Исключает перенос результата между разными документами с совпадающим оригиналом."""
    if (
        str(UUID(document.document_id)) != revision.document_id
        or document.filename != revision.filename
        or document.actual_format != revision.actual_format
        or document.original_sha256 != revision.sha256
    ):
        raise ValueError("Заголовок результата расходится с редакцией.")


class DocumentStore:
    """Разделяет постоянные объекты по документам, редакциям и версиям обработки."""

    def __init__(self, registry: Registry, client: Minio, bucket: str, sse_key: bytes | None = None) -> None:
        """Требует HTTPS и выбирает SSE-S3 без ключа либо SSE-C при его передаче."""
        if not client._base_url.is_https:
            raise ValueError("Для хранения документов требуется MinIO по HTTPS.")
        self.registry = registry
        self.client = client
        self.bucket = bucket
        self.ssec = SseCustomerKey(sse_key) if sse_key is not None else None

    @contextmanager
    def _open(self, artifact: Artifact) -> Iterator[BinaryIO]:
        """Отдаёт только проверенную копию и освобождает соединение до обработки."""
        with TemporaryFile() as snapshot:
            response = self.client.get_object(self.bucket, artifact.object_key, ssec=self.ssec)
            try:
                digest = _copy(response, snapshot, limit=artifact.size)
            finally:
                response.close()
                response.release_conn()
            if snapshot.tell() != artifact.size or digest != artifact.sha256:
                raise ValueError("Контрольная сумма или размер объекта расходится с реестром.")
            snapshot.seek(0)
            yield snapshot

    def _put(self, prefix: str, kind: str, data: BinaryIO) -> Artifact:
        """Проверяет существующий объект или записывает и проверяет новый до фиксации в БД."""
        data.seek(0)
        digest = source_sha256(data)
        reference = Artifact(kind, f"{prefix}/{kind}/{digest}", digest, data.tell())
        try:
            with self._open(reference):
                return reference
        except S3Error as error:
            if error.code != "NoSuchKey":
                raise
        data.seek(0)
        self.client.put_object(self.bucket, reference.object_key, data, reference.size, sse=self.ssec or SseS3())
        with self._open(reference):
            return reference

    def register(self, document: Document, revision_id: str, source: BinaryIO, *, new_document: bool = False) -> None:
        """Закрепляет оригинал за редакцией независимо от последующей обработки."""
        prefix = f"v2/{UUID(document.document_id)}"
        revision_id = str(UUID(revision_id))
        with TemporaryFile() as snapshot:
            if _copy(source, snapshot) != document.original_sha256:
                raise ValueError("Хеш загруженного оригинала не совпадает с заголовком.")

            def ensure_original() -> None:
                """Записывает проверенный снимок только после исключения конфликта редакций."""
                self._put(prefix, "original", snapshot)

            self.registry.create_revision(
                document.document_id,
                revision_id,
                document.original_sha256,
                document.filename,
                document.actual_format,
                f"{prefix}/original/{document.original_sha256}",
                snapshot.tell(),
                ensure_original=ensure_original,
                new_document=new_document,
            )

    @contextmanager
    def original(self, revision_id: str) -> Iterator[BinaryIO]:
        """Открывает сохранённый оригинал после проверки размера и SHA-256."""
        with self._open(self.registry.original(revision_id).original) as source:
            yield source

    def reprocess(self, revision_id: str, process: Callable[[BinaryIO, BinaryIO], None]) -> str:
        """Подаёт сохранённый оригинал обработчику и сохраняет новый результат без загрузки клиентом."""
        with TemporaryFile() as output:
            with self.original(revision_id) as source:
                process(source, output)
            output.seek(0)
            return self.save(revision_id, output)

    @staticmethod
    def validate(
        document: Document,
        original: BinaryIO,
        stream: BinaryIO,
        quality_report: Result,
        *,
        obsolete: bool = False,
        allow_review: bool = False,
    ) -> Document:
        """Сверяет результат с манифестом и оригиналом до регистрации редакции."""
        pages: set[int] = set()
        gap_pages: set[int] = set()
        has_content = False
        missing = False

        def observe(block: Block) -> None:
            """Отмечает страницы с извлечённым содержимым."""
            nonlocal has_content, missing
            missing |= block.corrected_text is None
            if not obsolete:
                _verify_readings(block, allow_review=allow_review)
                _record_gap(block, gap_pages)
            if _contains_text(block) or (document.actual_format != "pdf" and (block.raw_text.strip() or block.table)):
                has_content = True
                if block.page_number is not None:
                    pages.add(block.page_number)

        header, result, _ = read_artifact(stream, original, observe)
        _verify_report(header, result, missing_correction=missing, allow_review=allow_review)
        if (
            header.document_id != document.document_id
            or header.filename != document.filename
            or header.actual_format != document.actual_format
            or header.original_sha256 != document.original_sha256
            or result != quality_report
        ):
            raise ValueError("Манифест не соответствует результату обработки.")
        statuses = {stage.status for stage in result.stages}
        allowed_statuses = {"completed", "skipped", "pending"} if allow_review else {"completed", "skipped"}
        if "completed" not in statuses or statuses - allowed_statuses or not has_content:
            raise ValueError("Нет завершённой обработки с содержимым.")
        for page in header.pages:
            if page.content_type in {"unreadable", "ambiguous"} or (
                page.content_type != "blank" and page.number not in pages
            ):
                raise ValueError("Результат содержит необработанные страницы.")
        if not obsolete:
            verify_pdf(original, header, result, pages, allow_review=allow_review, gap_pages=gap_pages)
        return header

    def save(
        self,
        revision_id: str,
        stream: BinaryIO,
        *,
        result_id: str | None = None,
        allow_review: bool = False,
        review_source: tuple[str, str] | None = None,
    ) -> str:
        """Фиксирует результат и его представления после проверки всех записей и объектов."""
        revision = self.registry.original(revision_id)
        result_id = str(uuid4() if result_id is None else UUID(result_id))
        prefix = f"v2/{revision.document_id}/{revision.revision_id}/{result_id}"
        with ExitStack() as stack:
            files = {
                kind: stack.enter_context(TemporaryFile())
                for kind in ("artifact", "extracted", "ocr", "corrected", "structure", "quality")
            }
            snapshot = files["artifact"]
            _copy(stream, snapshot)
            snapshot.seek(0)
            blocks = stack.enter_context(TemporaryFile())
            populated: set[int] = set()
            gap_pages: set[int] = set()
            missing = False
            review_needed = False

            def collect(block: Block) -> None:
                """Раскладывает проверенный блок по представлениям для последующей обработки."""
                nonlocal missing, review_needed
                missing |= block.corrected_text is None
                review_needed |= _verify_readings(
                    block, allow_review=allow_review, trusted_review=review_source is not None
                )
                _record_gap(block, gap_pages)
                if block.page_number and _contains_text(block):
                    populated.add(block.page_number)
                blocks.write(block.model_dump_json().encode() + b"\n")
                _line(files["extracted"], id=block.block_id, text=block.raw_text)
                _line(
                    files["corrected"],
                    id=block.block_id,
                    normalized=block.normalized_text,
                    corrected=block.corrected_text,
                    corrections=[entry.model_dump() for entry in block.corrections],
                )
                _line(files["quality"], id=block.block_id, confidence=block.confidence, flags=block.quality_flags)

            with self._open(revision.original) as source:
                document, result, _ = read_artifact(snapshot, source, collect)
                review_needed |= _verify_report(
                    document, result, missing_correction=missing, allow_review=allow_review
                )
                verify_pdf(source, document, result, populated, allow_review=allow_review, gap_pages=gap_pages)
            _check_header(document, revision)
            _line(files["quality"], warnings=document.warnings, result=result.model_dump())
            for view in present(blocks):
                block = view.block
                _line(
                    files["structure"],
                    **block.model_dump(
                        exclude={
                            "raw_text",
                            "normalized_text",
                            "corrected_text",
                            "corrections",
                            "quality_flags",
                            "confidence",
                            "readings",
                        }
                    ),
                    markdown=view.markdown,
                    search=view.search,
                    related=view.related,
                )
                if block.page_number and document.pages[block.page_number - 1].method in ("ocr", "mixed"):
                    _line(
                        files["ocr"],
                        id=block.block_id,
                        text=block.raw_text,
                        confidence=block.confidence,
                        readings=[item.model_dump() for item in block.readings],
                    )
            _line(files["structure"], pages=[page.model_dump() for page in document.pages])
            artifacts = [self._put(prefix, kind, data) for kind, data in files.items()]
            blocks.seek(0)
            self.registry.save_result(
                revision_id,
                result_id,
                artifacts,
                (Block.model_validate_json(line) for line in blocks),
                result,
                successful=False if review_needed else None,
                review_source=review_source,
            )
        return result_id

    def read(
        self,
        revision_id: str,
        result_id: str,
        consume: Callable[[Block], None],
        *,
        allow_review: bool = False,
        on_header: Callable[[Document], None] | None = None,
    ) -> Result:
        """Проверяет привязку заголовка перед выдачей блоков из указанного результата."""
        revision = self.registry.original(revision_id)
        artifacts = self.registry.artifacts(revision_id, result_id)
        artifact = next((item for item in artifacts if item.kind == "artifact"), None)
        if artifact is None:
            raise ValueError("Результат указанной редакции отсутствует.")
        with self._open(artifact) as snapshot, self._open(revision.original) as source:
            header = Document.model_validate_json(snapshot.readline(16 * _BUFFER))
            _check_header(header, revision)
            # До выдачи первого блока проверяются в том числе чтения в конце документа.
            snapshot.seek(0)
            populated: set[int] = set()
            gap_pages: set[int] = set()
            missing = False

            def observe(block: Block) -> None:
                """Сверяет чтения и учитывает страницы с содержимым."""
                nonlocal missing
                missing |= block.corrected_text is None
                _verify_readings(block, allow_review=allow_review, trusted_review=True)
                _record_gap(block, gap_pages)
                if block.page_number and _contains_text(block):
                    populated.add(block.page_number)

            _, result, _ = read_artifact(snapshot, source, observe)
            _verify_report(header, result, missing_correction=missing, allow_review=allow_review)
            verify_pdf(source, header, result, populated, allow_review=allow_review, gap_pages=gap_pages)
            if on_header:
                on_header(header)
            source.seek(0)
            snapshot.seek(0)
            _, result, _ = read_artifact(snapshot, source, consume)
        return result

    def read_bundle(
        self,
        revision_id: str,
        result_id: str,
        *,
        allow_review: bool = False,
    ) -> tuple[Document, list[Block], Result]:
        """Возвращает проверенные заголовок, список блоков и отчёт указанного результата."""
        revision = self.registry.original(revision_id)
        artifacts = self.registry.artifacts(revision_id, result_id)
        artifact = next((item for item in artifacts if item.kind == "artifact"), None)
        if artifact is None:
            raise ValueError("Результат указанной редакции отсутствует.")
        with self._open(artifact) as snapshot, self._open(revision.original) as source:
            header = Document.model_validate_json(snapshot.readline(16 * _BUFFER))
            _check_header(header, revision)
            snapshot.seek(0)
            populated: set[int] = set()
            gap_pages: set[int] = set()
            missing = False
            blocks: list[Block] = []

            def collect(block: Block) -> None:
                """Проверяет блок и сохраняет его в список для последующего редактирования."""
                nonlocal missing
                missing |= block.corrected_text is None
                _verify_readings(block, allow_review=allow_review, trusted_review=True)
                _record_gap(block, gap_pages)
                if block.page_number and _contains_text(block):
                    populated.add(block.page_number)
                blocks.append(block)

            header, result, _ = read_artifact(snapshot, source, collect)
            _verify_report(header, result, missing_correction=missing, allow_review=allow_review)
            verify_pdf(source, header, result, populated, allow_review=allow_review, gap_pages=gap_pages)
        return header, blocks, result
