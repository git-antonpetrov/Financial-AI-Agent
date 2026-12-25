"""Ведёт независимый реестр редакций и поколений индекса в административной БД."""

import json
import os
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from hashlib import sha256 as digest
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg2.extensions import connection as Connection
from psycopg2.extensions import cursor as Cursor

from src.admin.document_processing.artifacts.presentation import value
from src.admin.document_processing.contracts import Block, Result


@dataclass(frozen=True)
class Artifact:
    """Связывает объект с контрольной суммой и размером исходных байтов."""

    kind: str
    object_key: str
    sha256: str
    size: int


@dataclass(frozen=True)
class Revision:
    """Представляет исходную редакцию независимо от дальнейших обработок."""

    document_id: str
    revision_id: str
    sha256: str
    filename: str
    actual_format: str
    original: Artifact


class ReviewConflictError(ValueError):
    """Сообщает об изменении проверяемого результата или состояния задания."""


def _queue_review(cur: Cursor, revision: str, result: str, source: tuple[str, str]) -> None:
    """Ставит подтверждённый результат в очередь внутри транзакции его регистрации."""
    upload, previous_result = source
    cur.execute(
        """UPDATE document_registry.uploads
           SET status='queued', queued_at=clock_timestamp(), result_id=%s,
               index_result=NULL, pending_result=NULL, attempts=0, retry_at=NULL, progress=NULL
           WHERE upload_id=%s AND revision_id=%s AND status='needs_review' AND result_id=%s""",
        (result, upload, revision, previous_result),
    )
    if cur.rowcount != 1:
        raise ReviewConflictError("Задание изменилось. Обнови карточку редакции.")


def index_text(block: Block) -> str:
    """Выбирает текст одинаково для реестра и векторного индекса."""
    if block.block_type in {"header", "footer"}:
        return ""
    return value(block) or ("\n".join(cell.text for cell in block.table.cells).strip() if block.table else "")


def _lock(cur: Cursor, revision_id: str) -> None:
    """Сериализует изменения одной редакции на время транзакции."""
    cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s::uuid::text, 0))", (revision_id,))


def lock_revision(cur: Cursor, revision_id: str) -> None:
    """Сериализует изменения одной редакции на время транзакции по общему ключу реестра."""
    _lock(cur, revision_id)


def try_lock_revision(cur: Cursor, revision_id: str) -> bool:
    """Пытается взять ту же транзакционную блокировку редакции и возвращает признак успеха."""
    cur.execute(
        "SELECT pg_try_advisory_xact_lock(hashtextextended(%s::uuid::text, 0))",
        (revision_id,),
    )
    row = cur.fetchone()
    return bool(row and row[0])


def _latest(cur: Cursor, revision_id: str) -> str | None:
    """Возвращает последнюю успешную обработку по порядку записи."""
    cur.execute(
        """SELECT result_id FROM document_registry.processing_results
           WHERE revision_id=%s AND successful ORDER BY ordinal DESC LIMIT 1""",
        (revision_id,),
    )
    row = cur.fetchone()
    return str(row[0]) if row else None


def _published(cur: Cursor, revision_id: str) -> tuple[str, int] | None:
    """Находит наиболее новое из опубликованных поколений."""
    cur.execute(
        """SELECT generation_id, ordinal FROM document_registry.publications
           JOIN document_registry.index_generations USING (revision_id,generation_id)
           WHERE revision_id=%s AND status='ready' ORDER BY ordinal DESC LIMIT 1""",
        (revision_id,),
    )
    row = cur.fetchone()
    return (str(row[0]), row[1]) if row else None


class StaleGenerationError(ValueError):
    """Сообщает о подтверждённом отказе в публикации устаревшего поколения после фиксации транзакции."""


class DocumentConflict(ValueError):
    """Сигнализирует о попытке создать документ с занятым идентификатором."""


class Registry:
    """Управляет отдельной транзакцией на вызов через выделенное соединение."""

    def __init__(self, connection: Connection, key: bytes) -> None:
        """Принимает соединение соответствующей роли и ключ AES-256."""
        if len(key) != 32:
            raise ValueError("Ожидается ключ AES-256")
        self.db = connection
        self.cipher = AESGCM(key)
        self.search_key = key

    def _seal(self, value: str, aad: str) -> bytes:
        """Привязывает зашифрованное значение к назначению и владельцу записи."""
        nonce = os.urandom(12)
        return nonce + self.cipher.encrypt(nonce, value.encode(), aad.encode())

    def decrypt_filename(self, document_id: object, revision_id: object, encrypted: bytes | memoryview) -> str:
        """Расшифровывает имя файла, проверяя привязку AAD к документу и редакции."""
        data = bytes(encrypted)
        return self.cipher.decrypt(data[:12], data[12:], f"filename:{document_id}:{revision_id}".encode()).decode()

    def _read(self, cur: Cursor, revision_id: str) -> Revision | None:
        """Читает метаданные оригинала и проверяет привязку имени к редакции."""
        cur.execute(
            """SELECT document_id,revision_id,encrypted_filename,actual_format,object_key,sha256,size
               FROM document_registry.revisions JOIN document_registry.artifacts USING (revision_id)
               WHERE revision_id=%s AND kind='original'""",
            (revision_id,),
        )
        row = cur.fetchone()
        if not row:
            return None
        doc, rev, encrypted, actual_format, key, sha, size = row
        filename = self.decrypt_filename(doc, rev, encrypted)
        return Revision(str(doc), str(rev), sha, filename, actual_format, Artifact("original", key, sha, size))

    def create_revision(
        self,
        document_id: str,
        revision_id: str,
        sha256: str,
        filename: str,
        actual_format: str,
        object_key: str,
        size: int,
        *,
        ensure_original: Callable[[], None] | None = None,
        new_document: bool = False,
    ) -> None:
        """Проверяет конфликт до обращения к хранилищу и сериализует запись общего оригинала."""
        doc, rev = str(UUID(document_id)), str(UUID(revision_id))
        if object_key != f"v2/{doc}/original/{sha256}":
            raise ValueError("Неверная привязка оригинала")
        with self.db, self.db.cursor() as cur:
            _lock(cur, rev)
            existing = self._read(cur, rev)
            if existing:
                original = Artifact("original", object_key, sha256, size)
                if existing != Revision(doc, rev, sha256, filename, actual_format, original):
                    raise ValueError("Редакция уже связана с другим оригиналом")
            cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 1))", (f"{doc}:{sha256}",))
            if not existing:
                cur.execute(
                    "INSERT INTO document_registry.documents(document_id) VALUES (%s) ON CONFLICT DO NOTHING", (doc,)
                )
                if new_document and cur.rowcount == 0:
                    raise DocumentConflict("Этот идентификатор документа уже занят")
            if ensure_original is not None:
                ensure_original()
            if existing:
                return
            cur.execute(
                """INSERT INTO document_registry.revisions(revision_id,document_id,encrypted_filename,actual_format)
                   VALUES (%s,%s,%s,%s)""",
                (rev, doc, self._seal(filename, f"filename:{doc}:{rev}"), actual_format),
            )
            cur.execute(
                """INSERT INTO document_registry.artifacts(revision_id,kind,object_key,sha256,size)
                   VALUES (%s,'original',%s,%s,%s)""",
                (rev, object_key, sha256, size),
            )

    def original(self, revision_id: str) -> Revision:
        """Возвращает оригинал для верификации или повторной обработки."""
        with self.db, self.db.cursor() as cur:
            revision = self._read(cur, revision_id)
            if not revision:
                raise ValueError("Оригинал редакции отсутствует")
            return revision

    def _block(self, cur: Cursor, result_id: str, block: Block) -> None:
        """Сохраняет адрес фрагмента и зашифрованные сведения о проверке."""
        chunk = digest(block.block_id.encode()).hexdigest()
        if index_text(block):
            section = digest((block.parent_id or block.block_id).encode()).hexdigest()
            cur.execute(
                "INSERT INTO document_registry.sections(result_id,section_id) VALUES (%s,%s) ON CONFLICT DO NOTHING",
                (result_id, section),
            )
            cur.execute(
                """INSERT INTO document_registry.chunks
                   (result_id,chunk_id,section_id,page_start,page_end,reading_order) VALUES (%s,%s,%s,%s,%s,%s)""",
                (result_id, chunk, section, block.page_number, block.page_number, block.reading_order),
            )
        if block.corrections:
            history = json.dumps([change.model_dump() for change in block.corrections], ensure_ascii=False)
            cur.execute(
                "INSERT INTO document_registry.corrections VALUES (%s,%s,%s)",
                (result_id, chunk, self._seal(history, f"corrections:{result_id}:{chunk}")),
            )
        if block.quality_flags:
            flags = json.dumps(block.quality_flags, ensure_ascii=False)
            cur.execute(
                "INSERT INTO document_registry.quality_issues VALUES (%s,%s,%s)",
                (result_id, chunk, self._seal(flags, f"flags:{result_id}:{chunk}")),
            )

    def save_result(
        self,
        revision_id: str,
        result_id: str,
        artifacts: list[Artifact],
        blocks: Iterable[Block],
        result: Result,
        *,
        successful: bool | None = None,
        review_source: tuple[str, str] | None = None,
    ) -> None:
        """Атомарно сохраняет комплект производных объектов и поток проверенных блоков."""
        rev, rid = str(UUID(revision_id)), str(UUID(result_id))
        required = {"artifact", "extracted", "ocr", "corrected", "structure", "quality"}
        if len(artifacts) != len(required) or {a.kind for a in artifacts} != required:
            raise ValueError("Неполный комплект артефактов")
        is_successful = (
            all(stage.status in {"completed", "skipped"} for stage in result.stages)
            if successful is None
            else bool(successful)
        )
        with self.db, self.db.cursor() as cur:
            _lock(cur, rev)
            source = self._read(cur, rev)
            if not source:
                raise ValueError("Редакция отсутствует")
            cur.execute(
                """SELECT kind,object_key,sha256,size FROM document_registry.artifacts
                   WHERE revision_id=%s AND result_id=%s""",
                (rev, rid),
            )
            previous = {Artifact(*row) for row in cur}
            if previous:
                if previous != set(artifacts):
                    raise ValueError("Этот идентификатор результата уже закреплён за другим комплектом")
                return
            cur.execute(
                "INSERT INTO document_registry.processing_jobs(job_id,revision_id,status) VALUES (%s,%s,%s)",
                (rid, rev, "completed" if is_successful else "failed"),
            )
            cur.execute(
                """INSERT INTO document_registry.processing_results
                   (result_id,revision_id,job_id,successful,encrypted_report) VALUES (%s,%s,%s,%s,%s)""",
                (rid, rev, rid, is_successful, self._seal(result.model_dump_json(), f"report:{rev}:{rid}")),
            )
            for item in artifacts:
                if item.object_key != f"v2/{source.document_id}/{rev}/{rid}/{item.kind}/{item.sha256}":
                    raise ValueError("Неверная привязка артефакта")
                cur.execute(
                    """INSERT INTO document_registry.artifacts
                       (revision_id,result_id,kind,object_key,sha256,size) VALUES (%s,%s,%s,%s,%s,%s)""",
                    (rev, rid, item.kind, item.object_key, item.sha256, item.size),
                )
            for block in blocks:
                self._block(cur, rid, block)
            if review_source is not None:
                _queue_review(cur, rev, rid, review_source)

    def artifacts(self, revision_id: str, result_id: str) -> list[Artifact]:
        """Находит объекты только в пределах выбранной редакции и обработки."""
        with self.db, self.db.cursor() as cur:
            cur.execute(
                """SELECT kind,object_key,sha256,size FROM document_registry.artifacts
                   WHERE revision_id=%s AND result_id=%s ORDER BY kind""",
                (revision_id, result_id),
            )
            return [Artifact(*row) for row in cur]

    def start_index(self, revision_id: str) -> tuple[str, str]:
        """Закрепляет новое поколение за последним успешным результатом."""
        with self.db, self.db.cursor() as cur:
            _lock(cur, revision_id)
            rid = _latest(cur, revision_id)
            if not rid:
                raise ValueError("Нет готового результата для индексации")
            generation = str(uuid4())
            cur.execute(
                """INSERT INTO document_registry.index_generations(generation_id,revision_id,result_id)
                   VALUES (%s,%s,%s)""",
                (generation, revision_id, rid),
            )
            return generation, rid

    def finish_index(self, generation_id: str, success: bool) -> None:
        """Публикует готовое поколение без отката на более старый результат."""
        with self.db, self.db.cursor() as cur:
            cur.execute(
                "SELECT revision_id FROM document_registry.index_generations WHERE generation_id=%s", (generation_id,)
            )
            row = cur.fetchone()
            if not row:
                raise ValueError("Поколение отсутствует")
            rev = str(row[0])
            _lock(cur, rev)
            cur.execute(
                "SELECT result_id,ordinal,status FROM document_registry.index_generations WHERE generation_id=%s",
                (generation_id,),
            )
            rid, ordinal, status = cur.fetchone()
            if status != "building":
                if status == ("ready" if success else "failed"):
                    return
                raise ValueError("Поколение уже завершено")
            active = _published(cur, rev)
            stale = success and (_latest(cur, rev) != str(rid) or (active is not None and active[1] > ordinal))
            ready = success and not stale
            cur.execute(
                "UPDATE document_registry.index_generations SET status=%s WHERE generation_id=%s",
                ("ready" if ready else "failed", generation_id),
            )
            if ready:
                cur.execute(
                    "INSERT INTO document_registry.publications(generation_id,revision_id) VALUES (%s,%s)",
                    (generation_id, rev),
                )
        if stale:
            raise StaleGenerationError("Поколение индекса устарело")

    def published(self, revision_id: str) -> str | None:
        """Возвращает идентификатор активного поколения для чтения."""
        with self.db, self.db.cursor() as cur:
            current = _published(cur, revision_id)
            return current[0] if current else None
