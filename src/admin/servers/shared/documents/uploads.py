"""Принимает подписанные части загрузки и передаёт проверенный комплект в очередь PostgreSQL."""

from dataclasses import dataclass
from hashlib import sha256
import os
from tempfile import TemporaryFile
from typing import BinaryIO
from uuid import UUID, uuid4, uuid5

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg2.extensions import connection as Connection
from psycopg2.extras import DictCursor, DictRow

from src.admin.document_processing import Document
from src.admin.document_processing.contracts.upload import CHUNK_SIZE, Manifest, Receipt, Request

from src.admin.servers.shared.documents.registry import DocumentConflict
from src.admin.servers.shared.documents.store import DocumentStore


class UploadConflict(ValueError):
    """Сообщает о несовместимом повторе или нарушении порядка передачи."""


class UploadNotFound(ValueError):
    """Скрывает чужую загрузку наравне с отсутствующей."""


@dataclass(frozen=True)
class Claim:
    """Закрепляет за обработчиком ограниченное по времени право завершить задание."""

    receipt: Receipt
    token: str


@dataclass
class _Parts:
    db: Connection
    cipher: AESGCM

    def _open(self, encrypted: memoryview, context: str) -> bytes:
        """Сверяет привязку к загрузке до возврата содержимого."""
        data = bytes(encrypted)
        return self.cipher.decrypt(data[:12], data[12:], context.encode())

    def _manifest(self, row: DictRow) -> Manifest:
        """Восстанавливает исходные параметры без повторного доверия данным запроса."""
        aad = f"upload:{row['upload_id']}:{row['owner_hash']}"
        return Manifest.model_validate_json(self._open(row["encrypted_manifest"], aad))

    def _assemble(self, identifier: str, kind: str, output: BinaryIO, size: int, expected: str) -> None:
        """Собирает файл через серверный курсор, проверяя позиции, размер и контрольную сумму."""
        digest = sha256()
        with self.db.cursor(name="upload_parts") as parts:
            parts.itersize = 1
            parts.execute(
                """SELECT byte_offset,encrypted_data FROM document_registry.upload_chunks
                   WHERE upload_id=%s AND kind=%s ORDER BY byte_offset""",
                (identifier, kind),
            )
            for offset, encrypted in parts:
                if output.tell() != offset:
                    raise ValueError("Нарушена последовательность частей")
                data = self._open(encrypted, f"part:{identifier}:{kind}:{offset}")
                digest.update(data)
                if output.write(data) != len(data):
                    raise OSError("Неполная запись временного файла")
        if output.tell() != size or digest.hexdigest() != expected:
            raise ValueError("Размер или SHA-256 файла не совпадает с манифестом")
        output.seek(0)


def materialize(store: DocumentStore, revision_id: str, result_id: str) -> None:
    """Проверяет PDF и сохраняет результат клиента только под занятым местом."""
    db = store.registry.db
    parts = _Parts(db, store.registry.cipher)
    with TemporaryFile() as artifact:
        with db, db.cursor(cursor_factory=DictCursor) as cur:
            cur.execute(
                """SELECT upload_id,owner_hash,encrypted_manifest,document_id
                           FROM document_registry.uploads WHERE revision_id=%s AND pending_result=%s
                           AND status='running' AND slot IS NOT NULL""",
                (revision_id, result_id),
            )
            row = cur.fetchone()
            if not row:
                return
            identifier = str(row["upload_id"])
            manifest = parts._manifest(row)
            parts._assemble(identifier, "artifact", artifact, manifest.artifact_size, manifest.artifact_sha256)
        document = Document(
            document_id=str(row["document_id"]),
            filename=manifest.filename,
            actual_format=manifest.actual_format,
            original_sha256=manifest.original_sha256,
        )
        with store.original(revision_id) as original:
            store.validate(document, original, artifact, manifest.quality_report)
        artifact.seek(0)
        store.save(revision_id, artifact, result_id=result_id)
        with db, db.cursor() as cur:
            cur.execute(
                """UPDATE document_registry.uploads SET result_id=pending_result,pending_result=NULL
                           WHERE upload_id=%s AND pending_result=%s AND status='running'""",
                (identifier, result_id),
            )
            if cur.rowcount != 1:
                raise UploadConflict("Обработка прервана")
            cur.execute(
                """UPDATE document_registry.upload_chunks SET encrypted_data=NULL
                           WHERE upload_id=%s AND kind='artifact'""",
                (identifier,),
            )


class UploadQueue(_Parts):
    """Ведёт загрузку и аренду задания на выделенном соединении административной роли."""

    def __init__(self, connection: Connection, key: bytes, store: DocumentStore) -> None:
        """Отделяет транзакцию приёмки от повторяемых операций постоянного хранилища."""
        if connection is store.registry.db or len(key) != 32:
            raise ValueError("Нужны отдельное соединение приёмки и ключ AES-256")
        self.db = connection
        self.store = store
        self.cipher = AESGCM(key)

    def _seal(self, data: bytes, context: str) -> bytes:
        """Привязывает зашифрованный фрагмент к загрузке и его назначению."""
        nonce = os.urandom(12)
        return nonce + self.cipher.encrypt(nonce, data, context.encode())

    def _receipt(self, row: DictRow) -> Receipt:
        """Возвращает неизменяемые идентификаторы и подтверждённые смещения."""
        manifest = self._manifest(row)
        processed = manifest.processing_state == "PROCESSED"
        result_id = row["result_id"] or row["pending_result"]
        fallback = processed and (not manifest.compatible() if row["status"] == "uploading" else result_id is None)
        return Receipt(
            upload_id=str(row["upload_id"]),
            receipt_id=str(row["receipt_id"]),
            manifest_sha256=manifest.digest(),
            status=row["status"],
            original_offset=row["original_offset"],
            artifact_offset=row["artifact_offset"],
            route="metadata" if processed and not fallback else "extraction",
            reason="obsolete_pipeline" if fallback else None,
            document_id=str(row["document_id"]),
            revision_id=str(row["revision_id"]),
            result_id=str(result_id) if result_id else None,
        )

    def handle(self, owner: str, request: Request) -> Receipt:
        """Сериализует вызовы одной загрузки и подтверждает их после фиксации транзакции."""
        if not owner.strip():
            raise ValueError("Не указан владелец загрузки")
        identifier = str(UUID(request.upload_id))
        owner_hash = sha256(owner.encode()).hexdigest()
        with self.db, self.db.cursor(cursor_factory=DictCursor) as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 2))", (identifier,))
            cur.execute("SELECT * FROM document_registry.uploads WHERE upload_id=%s FOR UPDATE", (identifier,))
            row = cur.fetchone()
            if row is None and request.operation == "begin" and request.manifest is not None:
                manifest = request.manifest
                encrypted = self._seal(manifest.model_dump_json().encode(), f"upload:{identifier}:{owner_hash}")
                cur.execute(
                    """INSERT INTO document_registry.uploads
                       (upload_id,receipt_id,owner_hash,encrypted_manifest,document_id,revision_id)
                       VALUES (%s,%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING *""",
                    (
                        identifier,
                        str(uuid4()),
                        owner_hash,
                        encrypted,
                        manifest.document_id or str(uuid4()),
                        str(uuid4()),
                    ),
                )
                row = cur.fetchone()
                if not row:
                    raise UploadConflict("Этот идентификатор документа уже занят")
            if row is None or row["owner_hash"] != owner_hash:
                raise UploadNotFound("Загрузка не найдена")
            stored = self._manifest(row)
            if request.operation == "begin" and request.manifest != stored:
                raise UploadConflict("Параметры загрузки изменились")
            if request.operation == "chunk":
                self._append(cur, row, stored, request)
            elif request.operation == "finish" and row["status"] == "uploading":
                self._finish(cur, row, stored)
            cur.execute("SELECT * FROM document_registry.uploads WHERE upload_id=%s", (identifier,))
            return self._receipt(cur.fetchone())

    def _append(self, cur: DictCursor, row: DictRow, manifest: Manifest, request: Request) -> None:
        """Принимает только следующую часть либо её точный повтор, включая повтор после завершения."""
        identifier, kind, offset = str(row["upload_id"]), request.kind, request.offset
        data = request.chunk_bytes()
        size = manifest.original_size if kind == "original" else manifest.artifact_size
        if (
            size is None
            or offset is None
            or offset % CHUNK_SIZE
            or offset >= size
            or len(data) != min(CHUNK_SIZE, size - offset)
        ):
            raise ValueError("Размер или позиция части расходится с манифестом")
        digest = sha256(data).hexdigest()
        if offset < row[f"{kind}_offset"]:
            cur.execute(
                """SELECT sha256 FROM document_registry.upload_chunks
                   WHERE upload_id=%s AND kind=%s AND byte_offset=%s""",
                (identifier, kind, offset),
            )
            previous = cur.fetchone()
            if previous and previous[0] == digest:
                return
            raise UploadConflict("Содержимое повторной части изменилось")
        if row["status"] != "uploading" or offset != row[f"{kind}_offset"]:
            raise UploadConflict("Смещение расходится с квитанцией")
        encrypted = self._seal(data, f"part:{identifier}:{kind}:{offset}")
        cur.execute(
            """INSERT INTO document_registry.upload_chunks(upload_id,kind,byte_offset,sha256,encrypted_data)
               VALUES (%s,%s,%s,%s,%s)""",
            (identifier, kind, offset, digest, encrypted),
        )
        cur.execute(
            """UPDATE document_registry.uploads SET
               original_offset=original_offset+%s, artifact_offset=artifact_offset+%s WHERE upload_id=%s""",
            (len(data) if kind == "original" else 0, len(data) if kind == "artifact" else 0, identifier),
        )

    def _finish(self, cur: DictCursor, row: DictRow, manifest: Manifest) -> None:
        """Проверяет обе части и атомарно ставит задачу в очередь с очисткой временных данных."""
        identifier, revision = str(row["upload_id"]), str(row["revision_id"])
        if row["original_offset"] != manifest.original_size or row["artifact_offset"] != (manifest.artifact_size or 0):
            raise UploadConflict("Загрузка ещё не завершена")
        document = Document(
            document_id=str(row["document_id"]),
            filename=manifest.filename,
            actual_format=manifest.actual_format,
            original_sha256=manifest.original_sha256,
        )
        result_id = None
        with TemporaryFile() as original, TemporaryFile() as artifact:
            self._assemble(identifier, "original", original, manifest.original_size, manifest.original_sha256)
            if manifest.processing_state == "PROCESSED":
                self._assemble(identifier, "artifact", artifact, manifest.artifact_size, manifest.artifact_sha256)
                self.store.validate(document, original, artifact, manifest.quality_report, obsolete=True)
                original.seek(0)
            try:
                self.store.register(document, revision, original, new_document=True)
            except DocumentConflict as error:
                raise UploadConflict(str(error)) from error
            if manifest.processing_state == "PROCESSED" and manifest.compatible():
                result_id = str(uuid5(UUID(revision), "result"))
        cur.execute(
            """UPDATE document_registry.uploads SET status='queued', queued_at=clock_timestamp(), pending_result=%s
               WHERE upload_id=%s""",
            (result_id, identifier),
        )
        cur.execute(
            """UPDATE document_registry.upload_chunks SET encrypted_data=NULL
                    WHERE upload_id=%s AND (kind='original' OR %s)""",
            (identifier, result_id is None),
        )

    def claim(self, *, lease_seconds: int = 300) -> Claim | None:
        """Передаёт одну задачу обработчику, включая повтор после истечения аренды."""
        if not 1 <= lease_seconds <= 86400:
            raise ValueError("Срок аренды вне допустимого диапазона")
        token = str(uuid4())
        with self.db, self.db.cursor(cursor_factory=DictCursor) as cur:
            cur.execute(
                """WITH candidate AS (
                       SELECT upload_id FROM document_registry.uploads
                       WHERE slot IS NULL AND (status='queued' OR
                           (status='running' AND lease_until <= clock_timestamp()))
                       ORDER BY queued_at, upload_id LIMIT 1 FOR UPDATE SKIP LOCKED
                   )
                   UPDATE document_registry.uploads u SET status='running', lease_token=%s,
                       lease_until=clock_timestamp() + %s * interval '1 second'
                   FROM candidate WHERE u.upload_id=candidate.upload_id RETURNING u.*""",
                (token, lease_seconds),
            )
            row = cur.fetchone()
            return Claim(self._receipt(row), token) if row else None

    def complete(self, claim: Claim, *, success: bool) -> Receipt:
        """Фиксирует завершение только по действующей аренде конкретной задачи."""
        with self.db, self.db.cursor(cursor_factory=DictCursor) as cur:
            cur.execute(
                """UPDATE document_registry.uploads SET status=%s, lease_until=NULL, lease_token=NULL
                   WHERE upload_id=%s AND status='running' AND lease_token=%s AND lease_until>clock_timestamp()
                   RETURNING *""",
                ("completed" if success else "failed", claim.receipt.upload_id, claim.token),
            )
            row = cur.fetchone()
            if not row:
                raise UploadConflict("Аренда задания недействительна")
            return self._receipt(row)
