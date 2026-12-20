"""Передаёт проверяемый поток JSON Lines между обработчиком и потребителем документа."""

from collections.abc import Callable, Iterable
from hashlib import sha256
from tempfile import TemporaryFile
from typing import BinaryIO, TypeVar

from pydantic import BaseModel, ConfigDict

from ..contracts import Block, Checkpoint, Document, Result
from .validation import BlockSequence

_Record = TypeVar("_Record", bound=BaseModel)
_LINE_LIMIT = 16 * 1024 * 1024


class _Footer(BaseModel):
    """Завершает поток контрольной точкой и хешем префикса вместе с итоговыми статусами."""

    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)
    result: Result
    checkpoint: Checkpoint
    sha256: str


def _line(model: BaseModel) -> bytes:
    """Формирует одну запись в каноническом представлении версии 1."""
    data = model.model_dump_json().encode("utf-8") + b"\n"
    if len(data) > _LINE_LIMIT:
        raise ValueError("Одна запись документа превышает 16 МиБ.")
    return data


def _parse(model: type[_Record], data: bytes) -> _Record:
    """Проверяет тип и точное представление, исключая дубли полей и обрыв строки."""
    try:
        value = model.model_validate_json(data)
    except ValueError:
        raise ValueError(f"Некорректная запись {model.__name__}.") from None
    if _line(value) != data:
        raise ValueError("Нарушен формат строки документа.")
    return value


def _read(stream: BinaryIO) -> bytes:
    """Ограничивает размер входной строки и требует её завершения."""
    data = stream.readline(_LINE_LIMIT + 1)
    if len(data) > _LINE_LIMIT or not data.endswith(b"\n"):
        raise ValueError("Оборванная или слишком большая запись документа.")
    return data


def _write(stream: BinaryIO, data: bytes) -> None:
    """Отвергает неполную запись до подтверждения контрольной точки."""
    if stream.write(data) != len(data):
        raise OSError("Не удалось полностью записать строку документа.")


class _Prefix:
    """Сверяет оригинал и накапливает контрольную сумму заголовка и блоков."""

    def __init__(self, document: Document, original: BinaryIO) -> None:
        """Проверяет версию, метаданные и привязку заголовка к оригиналу."""
        self.header = _line(document)
        self.document = _parse(Document, self.header)
        self.sequence = BlockSequence(self.document, original)
        self.digest = sha256(self.header)

    def add(self, data: bytes) -> None:
        """Учитывает один проверенный блок в префиксе."""
        self.sequence.accept(_parse(Block, data))
        self.digest.update(data)

    def checkpoint(self) -> Checkpoint:
        """Возвращает номер следующего блока и хеш записанного префикса."""
        return Checkpoint(
            document_id=self.document.document_id,
            original_sha256=self.document.original_sha256,
            next_order=len(self.sequence.ids),
            prefix_sha256=self.digest.hexdigest(),
        )

    def footer(self, result: Result) -> _Footer:
        """Связывает итоговые статусы со всем префиксом документа."""
        digest = self.digest.copy()
        digest.update(_line(result))
        return _Footer(result=result, checkpoint=self.checkpoint(), sha256=digest.hexdigest())

    def resume(self, output: BinaryIO, checkpoint: Checkpoint) -> None:
        """Сверяет сохранённый префикс и удаляет только неподтверждённый хвост."""
        output.seek(0)
        if _read(output) != self.header:
            raise ValueError("Заголовок изменился с момента остановки.")
        for _ in range(checkpoint.next_order):
            self.add(_read(output))
        if self.checkpoint() != checkpoint:
            raise ValueError("Контрольная точка не соответствует сохранённым блокам.")
        output.truncate(output.tell())


def write_artifact(
    output: BinaryIO,
    original: BinaryIO,
    document: Document,
    blocks: Iterable[Block],
    result: Result,
    *,
    resume: Checkpoint | None = None,
    on_checkpoint: Callable[[Checkpoint], None] | None = None,
) -> Checkpoint:
    """Записывает результат в новый файл или продолжает с проверенной точки.

    Продолжает запись в режиме r+b с блока next_order. После flush
    обработчик может сохранить точку.
    Поток оригинала должен начинаться с первого байта. Файлы остаются открытыми.
    """
    prefix = _Prefix(document, original)
    result = _parse(Result, _line(result))
    if resume is None:
        if output.seekable() and output.seek(0, 2) != 0:
            raise ValueError("Для продолжения непустого файла нужна контрольная точка.")
        _write(output, prefix.header)
    else:
        prefix.resume(output, resume)
    for block in blocks:
        data = _line(block)
        prefix.add(data)
        _write(output, data)
        if on_checkpoint is not None:
            output.flush()
            on_checkpoint(prefix.checkpoint())
    footer = prefix.footer(result)
    _write(output, _line(footer))
    output.flush()
    return footer.checkpoint


def read_artifact(
    stream: BinaryIO, original: BinaryIO, consume: Callable[[Block], None]
) -> tuple[Document, Result, Checkpoint]:
    """Проверяет полный поток и затем передаёт блоки из временной копии потребителю.

    При повреждении файла или несовпадении SHA-256 оригинала вызывает ValueError
    до первого вызова consume. Временный файл закрывает при любом исходе.
    """
    prefix = _Prefix(_parse(Document, _read(stream)), original)
    with TemporaryFile() as snapshot:
        while True:
            data = _read(stream)
            if data.startswith(b'{"result":'):
                footer = _parse(_Footer, data)
                if footer != prefix.footer(footer.result) or stream.read(1):
                    raise ValueError("Контрольная сумма или окончание документа некорректны.")
                break
            prefix.add(data)
            _write(snapshot, data)
        snapshot.seek(0)
        for data in snapshot:
            consume(_parse(Block, data))
    return prefix.document, footer.result, footer.checkpoint
