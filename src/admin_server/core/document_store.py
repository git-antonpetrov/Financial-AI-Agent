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

from src.document_processing import Block, Document, Result, read_artifact, source_sha256

from .registry import Artifact, Registry, Revision

_BUFFER = 1024 * 1024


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

    def register(self, document: Document, revision_id: str, source: BinaryIO) -> None:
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

    def save(self, revision_id: str, stream: BinaryIO) -> str:
        """Фиксирует результат и его представления после проверки всех записей и объектов."""
        revision = self.registry.original(revision_id)
        result_id = str(uuid4())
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

            def collect(block: Block) -> None:
                """Раскладывает проверенный блок по представлениям для последующей обработки."""
                blocks.write(block.model_dump_json().encode() + b"\n")
                _line(files["extracted"], id=block.block_id, text=block.raw_text)
                _line(
                    files["corrected"],
                    id=block.block_id,
                    normalized=block.normalized_text,
                    corrected=block.corrected_text,
                    corrections=[entry.model_dump() for entry in block.corrections],
                )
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
                        }
                    ),
                )
                _line(files["quality"], id=block.block_id, confidence=block.confidence, flags=block.quality_flags)

            with self._open(revision.original) as source:
                document, result, _ = read_artifact(snapshot, source, collect)
            _check_header(document, revision)
            _line(files["quality"], warnings=document.warnings, result=result.model_dump())
            _line(files["structure"], pages=[page.model_dump() for page in document.pages])
            blocks.seek(0)
            for line in blocks:
                block = Block.model_validate_json(line)
                if block.page_number and document.pages[block.page_number - 1].method in ("ocr", "mixed"):
                    _line(files["ocr"], id=block.block_id, text=block.raw_text, confidence=block.confidence)
            artifacts = [self._put(prefix, kind, data) for kind, data in files.items()]
            blocks.seek(0)
            self.registry.save_result(
                revision_id, result_id, artifacts, (Block.model_validate_json(line) for line in blocks), result
            )
        return result_id

    def read(self, revision_id: str, result_id: str, consume: Callable[[Block], None]) -> Result:
        """Проверяет привязку заголовка перед выдачей блоков из указанного результата."""
        revision = self.registry.original(revision_id)
        artifacts = self.registry.artifacts(revision_id, result_id)
        artifact = next((item for item in artifacts if item.kind == "artifact"), None)
        if artifact is None:
            raise ValueError("Результат указанной редакции отсутствует.")
        with self._open(artifact) as snapshot, self._open(revision.original) as source:
            _check_header(Document.model_validate_json(snapshot.readline(16 * _BUFFER)), revision)
            snapshot.seek(0)
            _, result, _ = read_artifact(snapshot, source, consume)
        return result
