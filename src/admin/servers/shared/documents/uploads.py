"""Принимает подписанные части загрузки и передаёт проверенный комплект в очередь PostgreSQL."""

from dataclasses import dataclass
from datetime import datetime
from hashlib import sha256
import json
import os
from tempfile import TemporaryFile
from typing import Any, BinaryIO
from uuid import UUID, uuid4, uuid5

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from psycopg2.extensions import connection as Connection
from psycopg2.extras import DictCursor, DictRow

from src.admin.document_processing import Block, Document, read_artifact, write_artifact
from src.admin.document_processing.contracts.upload import CHUNK_SIZE, Manifest, Receipt, Request

from src.admin.servers.shared.documents.registry import DocumentConflict
from src.admin.servers.shared.documents.store import DocumentStore


class UploadConflict(ValueError):
    """Сообщает о несовместимом повторе или нарушении порядка передачи."""


class UploadNotFound(ValueError):
    """Скрывает чужую загрузку наравне с отсутствующей."""


class UploadUnauthorized(ValueError):
    """Сообщает об отсутствии обязательной пользовательской аутентификации."""


class UploadForbidden(ValueError):
    """Сообщает о недостаточных правах пользователя для операции загрузки."""


@dataclass(frozen=True)
class UploadActor:
    """Передаёт подтверждённый контекст аутентификации и прав RBAC."""

    username: str
    is_authenticated: bool = False
    can_write_documents: bool = False
    can_read_requests: bool = False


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


def _bind_artifact_document_id(artifact: BinaryIO, original: BinaryIO, document_id: str) -> None:
    """Переписывает document_id заголовка, сохраняя текст, SHA оригинала, имя, формат и отчёт.

    Сначала проверяет целостность исходного потока. Контрольные суммы JSONL пересчитывает
    после замены идентификатора. Текст блоков не меняет.
    """
    artifact.seek(0)
    original.seek(0)
    with TemporaryFile() as blocks:
        def keep(block: Block) -> None:
            """Сохраняет проверенный блок во временный поток для повторной записи."""
            blocks.write(block.model_dump_json().encode() + b"\n")

        header, result, _ = read_artifact(artifact, original, keep)
        if header.document_id == document_id:
            artifact.seek(0)
            original.seek(0)
            return
        rebound = header.model_copy(update={"document_id": document_id})

        def restored():
            """Читает сохранённые блоки в исходном порядке."""
            blocks.seek(0)
            for line in blocks:
                yield Block.model_validate_json(line)

        artifact.seek(0)
        artifact.truncate()
        original.seek(0)
        write_artifact(artifact, original, rebound, restored(), result)
    artifact.seek(0)
    original.seek(0)


def materialize(store: DocumentStore, revision_id: str, result_id: str) -> bool:
    """Проверяет PDF и сохраняет результат клиента только под занятым местом.

    Если заголовок JSONL содержит другой document_id, переписывает его на идентификатор
    редакции после проверки целостности исходного потока.

    Возвращает:
        False после сохранения результата, готового к индексации. Исторический статус
        needs_review этой функцией больше не выставляется.
    """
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
                return False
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
            _bind_artifact_document_id(artifact, original, document.document_id)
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
        return False


class UploadQueue(_Parts):
    """Ведёт загрузку и аренду задания на выделенном соединении административной роли."""

    def __init__(self, connection: Connection, key: bytes, store: DocumentStore) -> None:
        """Отделяет транзакцию приёмки от повторяемых операций постоянного хранилища."""
        if connection is store.registry.db or len(key) != 32:
            raise ValueError("Нужны отдельное соединение приёмки и ключ AES-256")
        self.db = connection
        self.store = store
        self.cipher = AESGCM(key)
        self.last_origins_created: bool = False
        self.last_uploaded_by: str | None = None

    def _seal(self, data: bytes, context: str) -> bytes:
        """Привязывает зашифрованный фрагмент к загрузке и его назначению."""
        nonce = os.urandom(12)
        return nonce + self.cipher.encrypt(nonce, data, context.encode())

    def _receipt(
        self,
        row: DictRow,
        origin_ids: tuple[str, ...] | None = None,
        *,
        status_override: str | None = None,
    ) -> Receipt:
        """Возвращает неизменяемые идентификаторы и подтверждённые смещения."""
        manifest = self._manifest(row)
        processed = manifest.processing_state == "PROCESSED"
        result_id = row["result_id"] or row["pending_result"]
        obsolete = processed and not manifest.compatible()
        effective_status = status_override or row["status"]
        if effective_status == "uploading":
            route = "metadata" if processed and not obsolete else "extraction"
        else:
            route = "metadata" if processed and result_id is not None else "extraction"
        return Receipt(
            upload_id=str(row["upload_id"]),
            receipt_id=str(row["receipt_id"]),
            manifest_sha256=manifest.digest(),
            status=effective_status,
            original_offset=row["original_offset"],
            artifact_offset=row["artifact_offset"],
            route=route,
            reason="obsolete_pipeline" if obsolete else None,
            document_id=str(row["document_id"]),
            revision_id=str(row["revision_id"]),
            result_id=str(result_id) if result_id else None,
            origin_ids=origin_ids,
        )

    def _origin_ids(self, cur: DictCursor, upload_id: str) -> tuple[str, ...] | None:
        """Читает идентификаторы сохранённых оснований для конкретной загрузки."""
        cur.execute(
            """SELECT origin_id FROM document_registry.document_origins
               WHERE upload_id=%s ORDER BY uploaded_at ASC, origin_id ASC""",
            (upload_id,),
        )
        rows = cur.fetchall()
        return tuple(str(item[0]) for item in rows) if rows else None

    def _load_approved_requests(
        self, cur: DictCursor, request_ids: tuple[int, ...]
    ) -> dict[str, dict[str, Any]]:
        """Проверяет существование и одобренный статус каждой заявки и снимает доверенный слепок."""
        cur.execute(
            """SELECT id, agent_name, document_name_ru, document_name_en,
                      justification_ru, justification_en, status, version,
                      approved_by, approved_at
               FROM public.agent_requests
               WHERE id = ANY(%s)
               ORDER BY id""",
            (list(request_ids),),
        )
        found = {int(item["id"]): item for item in cur.fetchall()}
        snapshots: dict[str, dict[str, Any]] = {}
        for req_id in request_ids:
            record = found.get(req_id)
            if record is None:
                raise UploadConflict(f"Заявка #{req_id} не найдена.")
            if record["status"] != "approved":
                raise UploadConflict(f"Заявка #{req_id} не одобрена (текущий статус: {record['status']}).")
            approved_at = record["approved_at"]
            snapshots[str(req_id)] = {
                "request_id": req_id,
                "agent_name": str(record["agent_name"]),
                "document_name_ru": str(record["document_name_ru"]),
                "document_name_en": str(record["document_name_en"]),
                "justification_ru": str(record["justification_ru"]),
                "justification_en": str(record["justification_en"]),
                "status": str(record["status"]),
                "version": int(record["version"] if record["version"] is not None else 1),
                "approved_by": record["approved_by"],
                "approved_at": approved_at.isoformat() if isinstance(approved_at, datetime) else approved_at,
            }
        return snapshots

    def _verify_request_snapshots(self, cur: DictCursor, row: DictRow) -> dict[str, dict[str, Any]]:
        """Сверяет текущие версии и статусы привязанных заявок со снимком на момент begin."""
        encrypted = row.get("request_snapshots")
        if encrypted is None:
            raise UploadConflict("Отсутствует снимок одобренных заявок для загрузки.")
        aad = f"snapshots:{row['upload_id']}:{row['owner_hash']}"
        snapshots = json.loads(self._open(encrypted, aad).decode("utf-8"))
        request_ids = sorted(int(key) for key in snapshots)
        cur.execute(
            """SELECT id, status, version, approved_by
               FROM public.agent_requests
               WHERE id = ANY(%s)
               ORDER BY id FOR SHARE""",
            (request_ids,),
        )
        current = {int(item["id"]): item for item in cur.fetchall()}
        for key, snap in snapshots.items():
            req_id = int(key)
            record = current.get(req_id)
            if record is None:
                raise UploadConflict(f"Заявка #{req_id} была удалена до завершения загрузки.")
            current_version = int(record["version"] if record["version"] is not None else 1)
            if (
                record["status"] != "approved"
                or current_version != int(snap["version"])
                or record["approved_by"] != snap["approved_by"]
            ):
                raise UploadConflict(f"Статус или версия заявки #{req_id} изменились.")
        return snapshots

    def _authorize_actor(
        self,
        actor: UploadActor | None,
        manifest: Manifest | None = None,
        *,
        stored_uploaded_by: str | None = None,
        is_finish: bool = False,
    ) -> None:
        """Проверяет обязательную пользовательскую аутентификацию и права RBAC для операций загрузки."""
        _ = stored_uploaded_by, is_finish
        if actor is None or not actor.is_authenticated:
            raise UploadUnauthorized("Для операции загрузки требуется авторизация пользователя")
        if not actor.can_write_documents:
            raise UploadForbidden("Недостаточно прав для загрузки документов")
        origin = manifest.origin if manifest is not None else None
        if origin is not None and origin.source_type == "agent_request":
            if not actor.can_read_requests:
                raise UploadForbidden("Недостаточно прав для привязки заявок агента")

    def _record_origins(
        self,
        cur: DictCursor,
        upload_id: str,
        revision_id: str,
        manifest: Manifest,
        uploaded_by: str,
        snapshots: dict[str, dict[str, Any]] | None,
    ) -> bool:
        """Сохраняет зашифрованные основания загрузки и возвращает True при создании новых записей."""
        origin = manifest.origin
        if origin is None:
            return False
        created = False
        if origin.source_type == "manual":
            origin_id = str(uuid5(UUID(upload_id), "origin:manual"))
            payload = {
                "justification_ru": None,
                "justification_en": None,
                "manual_reason": origin.reason,
                "manual_language": origin.reason_language,
                "operator_comment": origin.operator_comment,
                "document_name_ru": None,
                "document_name_en": None,
            }
            has_justification = bool(origin.reason)
            encrypted = self._seal(
                json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                f"origin:{origin_id}:{revision_id}:{upload_id}",
            )
            cur.execute(
                """INSERT INTO document_registry.document_origins
                   (origin_id, revision_id, upload_id, source_type, request_id, agent_name,
                    has_justification, encrypted_payload, uploaded_by,
                    request_version, request_status_snapshot, request_approved_by, request_approved_at)
                   VALUES (%s,%s,%s,'manual',NULL,NULL,%s,%s,%s,NULL,NULL,NULL,NULL)
                   ON CONFLICT (upload_id, source_type, request_id) DO NOTHING""",
                (origin_id, revision_id, upload_id, has_justification, encrypted, uploaded_by),
            )
            return cur.rowcount > 0

        assert snapshots is not None
        for req_id in origin.request_ids:
            snap = snapshots[str(req_id)]
            origin_id = str(uuid5(UUID(upload_id), f"origin:agent_request:{req_id}"))
            payload = {
                "justification_ru": snap["justification_ru"],
                "justification_en": snap["justification_en"],
                "manual_reason": None,
                "manual_language": None,
                "operator_comment": origin.operator_comment,
                "document_name_ru": snap["document_name_ru"],
                "document_name_en": snap["document_name_en"],
            }
            has_justification = bool(
                (snap["justification_ru"] or "").strip() or (snap["justification_en"] or "").strip()
            )
            encrypted = self._seal(
                json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                f"origin:{origin_id}:{revision_id}:{upload_id}",
            )
            approved_at = (
                datetime.fromisoformat(snap["approved_at"])
                if isinstance(snap.get("approved_at"), str)
                else snap.get("approved_at")
            )
            cur.execute(
                """INSERT INTO document_registry.document_origins
                   (origin_id, revision_id, upload_id, source_type, request_id, agent_name,
                    has_justification, encrypted_payload, uploaded_by,
                    request_version, request_status_snapshot, request_approved_by, request_approved_at)
                   VALUES (%s,%s,%s,'agent_request',%s,%s,%s,%s,%s,%s,%s,%s,%s)
                   ON CONFLICT (upload_id, source_type, request_id) DO NOTHING""",
                (
                    origin_id,
                    revision_id,
                    upload_id,
                    req_id,
                    snap["agent_name"],
                    has_justification,
                    encrypted,
                    uploaded_by,
                    snap["version"],
                    snap["status"],
                    snap["approved_by"],
                    approved_at,
                ),
            )
            if cur.rowcount > 0:
                created = True
        return created

    def _active_revision_status(self, cur: DictCursor, revision_id: str, upload_id: str) -> str | None:
        """Возвращает статус другой активной загрузки той же редакции, если она существует."""
        cur.execute(
            """SELECT status FROM document_registry.uploads
               WHERE revision_id=%s AND upload_id<>%s
                 AND status IN ('queued', 'running', 'needs_review')
               ORDER BY CASE status WHEN 'running' THEN 0 WHEN 'queued' THEN 1 ELSE 2 END
               LIMIT 1""",
            (revision_id, upload_id),
        )
        active = cur.fetchone()
        return str(active["status"]) if active is not None else None

    def handle(
        self,
        owner: str,
        request: Request,
        *,
        uploaded_by: str | None = None,
        actor: UploadActor | None = None,
    ) -> Receipt:
        """Сериализует вызовы одной загрузки и подтверждает их после фиксации транзакции."""
        if not owner.strip():
            raise ValueError("Не указан владелец загрузки")
        if request.operation in ("begin", "chunk", "finish"):
            self._authorize_actor(
                actor,
                request.manifest if request.operation == "begin" else None,
                is_finish=request.operation == "finish",
            )
        self.last_origins_created = False
        self.last_uploaded_by = None
        identifier = str(UUID(request.upload_id))
        owner_hash = sha256(owner.encode()).hexdigest()
        effective_user = (actor.username if actor is not None else (uploaded_by or owner)).strip()
        status_override: str | None = None
        with self.db, self.db.cursor(cursor_factory=DictCursor) as cur:
            cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 2))", (identifier,))
            cur.execute("SELECT * FROM document_registry.uploads WHERE upload_id=%s FOR UPDATE", (identifier,))
            row = cur.fetchone()
            if row is None and request.operation == "begin" and request.manifest is not None:
                manifest = request.manifest
                if manifest.document_id is not None:
                    cur.execute(
                        "SELECT 1 FROM document_registry.uploads WHERE document_id=%s LIMIT 1",
                        (str(UUID(manifest.document_id)),),
                    )
                    if cur.fetchone() is not None:
                        raise UploadConflict("Этот идентификатор документа уже занят")
                encrypted_snapshots = None
                if manifest.origin is not None and manifest.origin.source_type == "agent_request":
                    snapshots = self._load_approved_requests(cur, manifest.origin.request_ids)
                    encrypted_snapshots = self._seal(
                        json.dumps(snapshots, ensure_ascii=False).encode("utf-8"),
                        f"snapshots:{identifier}:{owner_hash}",
                    )
                encrypted = self._seal(manifest.model_dump_json().encode(), f"upload:{identifier}:{owner_hash}")
                cur.execute(
                    """INSERT INTO document_registry.uploads
                       (upload_id,receipt_id,owner_hash,encrypted_manifest,document_id,revision_id,
                        uploaded_by,request_snapshots)
                       VALUES (%s,%s,%s,%s,%s,%s,%s,%s) ON CONFLICT (upload_id) DO NOTHING RETURNING *""",
                    (
                        identifier,
                        str(uuid4()),
                        owner_hash,
                        encrypted,
                        manifest.document_id or str(uuid4()),
                        str(uuid4()),
                        effective_user,
                        encrypted_snapshots,
                    ),
                )
                row = cur.fetchone()
                if not row:
                    raise UploadConflict("Этот идентификатор документа уже занят")
            if row is None or row["owner_hash"] != owner_hash:
                raise UploadNotFound("Загрузка не найдена")
            stored = self._manifest(row)
            if request.operation in ("begin", "chunk", "finish"):
                self._authorize_actor(
                    actor,
                    stored,
                    stored_uploaded_by=row.get("uploaded_by"),
                    is_finish=request.operation == "finish",
                )
            if request.operation == "begin" and request.manifest != stored:
                raise UploadConflict("Параметры загрузки изменились")
            if request.operation == "chunk":
                self._append(cur, row, stored, request)
            elif request.operation == "finish":
                self.last_uploaded_by = (row.get("uploaded_by") or effective_user).strip()
                if row["status"] == "uploading":
                    self.last_origins_created, status_override = self._finish(
                        cur, row, stored, self.last_uploaded_by
                    )
            cur.execute("SELECT * FROM document_registry.uploads WHERE upload_id=%s", (identifier,))
            final_row = cur.fetchone()
            if (
                status_override is None
                and request.operation in ("finish", "status")
                and final_row["status"] == "cancelled"
                and final_row["result_id"] is None
            ):
                status_override = self._active_revision_status(cur, str(final_row["revision_id"]), identifier)
            return self._receipt(
                final_row,
                self._origin_ids(cur, identifier),
                status_override=status_override,
            )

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

    def _finish(self, cur: DictCursor, row: DictRow, manifest: Manifest, actor: str) -> tuple[bool, str | None]:
        """Проверяет обе части, дедуплицирует содержимое, пишет основания и ставит задачу в очередь."""
        identifier, revision = str(row["upload_id"]), str(row["revision_id"])
        row_doc = str(row["document_id"])
        if row["original_offset"] != manifest.original_size or row["artifact_offset"] != (manifest.artifact_size or 0):
            raise UploadConflict("Загрузка ещё не завершена")
        snapshots = None
        if manifest.origin is not None and manifest.origin.source_type == "agent_request":
            snapshots = self._verify_request_snapshots(cur, row)
        document = Document(
            document_id=row_doc,
            filename=manifest.filename,
            actual_format=manifest.actual_format,
            original_sha256=manifest.original_sha256,
        )
        uploaded_by = (row.get("uploaded_by") or actor).strip()
        cur.execute("SELECT pg_advisory_xact_lock(hashtextextended(%s, 3))", (manifest.original_sha256,))
        # Проверяем, не завершила ли именно эта загрузка store.register() до предыдущего сбоя коммита.
        cur.execute(
            """SELECT r.document_id, a.sha256
               FROM document_registry.revisions r
               JOIN document_registry.artifacts a USING (revision_id)
               WHERE r.revision_id=%s AND a.kind='original'""",
            (revision,),
        )
        own_reg = cur.fetchone()
        already_own = (
            own_reg is not None
            and str(own_reg["document_id"]) == row_doc
            and own_reg["sha256"] == manifest.original_sha256
        )
        if already_own:
            cur.execute(
                "SELECT 1 FROM document_registry.uploads WHERE document_id=%s AND upload_id<>%s LIMIT 1",
                (row_doc, identifier),
            )
            if cur.fetchone() is not None:
                already_own = False
        existing = None
        if not already_own:
            if manifest.document_id is not None:
                cur.execute(
                    "SELECT 1 FROM document_registry.documents WHERE document_id=%s LIMIT 1",
                    (str(UUID(manifest.document_id)),),
                )
                if cur.fetchone() is not None:
                    raise UploadConflict("Этот идентификатор документа уже занят")
            cur.execute(
                """SELECT r.document_id, r.revision_id
                   FROM document_registry.artifacts a
                   JOIN document_registry.revisions r USING (revision_id)
                   WHERE a.kind='original' AND a.sha256=%s
                   ORDER BY r.created_at ASC, r.revision_id ASC LIMIT 1""",
                (manifest.original_sha256,),
            )
            existing = cur.fetchone()
        result_id = None
        with TemporaryFile() as original, TemporaryFile() as artifact:
            self._assemble(identifier, "original", original, manifest.original_size, manifest.original_sha256)
            if manifest.processing_state == "PROCESSED":
                self._assemble(identifier, "artifact", artifact, manifest.artifact_size, manifest.artifact_sha256)
                self.store.validate(
                    document, original, artifact, manifest.quality_report, obsolete=True, allow_review=True
                )
                original.seek(0)
            if existing is not None:
                target_doc = str(existing["document_id"])
                target_rev = str(existing["revision_id"])
                cur.execute(
                    "SELECT 1 FROM document_registry.revisions WHERE revision_id=%s FOR UPDATE",
                    (target_rev,),
                )
                cur.execute(
                    """SELECT result_id FROM document_registry.processing_results
                       WHERE revision_id=%s AND successful ORDER BY ordinal DESC LIMIT 1""",
                    (target_rev,),
                )
                done_row = cur.fetchone()
                published_row = None
                if done_row is not None:
                    cur.execute(
                        """SELECT 1 FROM document_registry.publications p
                           JOIN document_registry.index_generations g USING (generation_id, revision_id)
                           WHERE p.revision_id=%s AND g.status='ready'
                           LIMIT 1""",
                        (target_rev,),
                    )
                    published_row = cur.fetchone()
                active_status: str | None = None
                if done_row is not None and published_row is not None:
                    cur.execute(
                        """UPDATE document_registry.uploads
                           SET document_id=%s, revision_id=%s, status='completed',
                               queued_at=clock_timestamp(), result_id=%s, pending_result=NULL
                           WHERE upload_id=%s""",
                        (target_doc, target_rev, str(done_row["result_id"]), identifier),
                    )
                    clear_all = True
                else:
                    active_status = self._active_revision_status(cur, target_rev, identifier)
                    if active_status is not None:
                        # Не помечает дубль как completed с result_id=NULL и не ставит
                        # повторную задачу в очередь, пока активная обработка ещё идёт.
                        cur.execute(
                            """UPDATE document_registry.uploads
                               SET document_id=%s, revision_id=%s, status='cancelled',
                                   queued_at=clock_timestamp(), result_id=NULL, pending_result=NULL
                               WHERE upload_id=%s""",
                            (target_doc, target_rev, identifier),
                        )
                        clear_all = True
                    elif done_row is not None:
                        # Успешный результат уже сохранён, но публикация отсутствует и активной
                        # задачи нет — доводит индексацию до публикации без повторного извлечения.
                        cur.execute(
                            """UPDATE document_registry.uploads
                               SET document_id=%s, revision_id=%s, status='queued',
                                   queued_at=clock_timestamp(), result_id=%s, pending_result=NULL
                               WHERE upload_id=%s""",
                            (target_doc, target_rev, str(done_row["result_id"]), identifier),
                        )
                        clear_all = True
                    else:
                        # Совместимый PROCESSED принимается и при другом document_id:
                        # materialize() переписывает заголовок на идентификатор существующей редакции.
                        if manifest.processing_state == "PROCESSED" and manifest.compatible():
                            result_id = str(uuid5(UUID(target_rev), "result"))
                        cur.execute(
                            """UPDATE document_registry.uploads
                               SET document_id=%s, revision_id=%s, status='queued',
                                   queued_at=clock_timestamp(), pending_result=%s
                               WHERE upload_id=%s""",
                            (target_doc, target_rev, result_id, identifier),
                        )
                        clear_all = result_id is None
                created = self._record_origins(cur, identifier, target_rev, manifest, uploaded_by, snapshots)
                cur.execute(
                    """UPDATE document_registry.upload_chunks SET encrypted_data=NULL
                       WHERE upload_id=%s AND (kind='original' OR %s)""",
                    (identifier, clear_all),
                )
                return created, active_status

            try:
                self.store.register(document, revision, original, new_document=not already_own)
            except DocumentConflict as error:
                raise UploadConflict(str(error)) from error
            if manifest.processing_state == "PROCESSED" and manifest.compatible():
                result_id = str(uuid5(UUID(revision), "result"))
        created = self._record_origins(cur, identifier, revision, manifest, uploaded_by, snapshots)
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
        return created, None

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
            return Claim(self._receipt(row, self._origin_ids(cur, str(row["upload_id"]))), token) if row else None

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
            return self._receipt(row, self._origin_ids(cur, str(row["upload_id"])))
