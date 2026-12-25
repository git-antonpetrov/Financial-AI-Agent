"""Содержит общие примитивы потокового чтения и сборки блоков офисных документов."""

from collections.abc import Iterable, Iterator
from itertools import islice
from zipfile import ZipFile

from ..contracts import Block, BlockType, Cell, Table


MAX_ENTRY_BYTES = 256 << 20
MAX_ARCHIVE_BYTES = 512 << 20


class FormatLimit(ValueError):
    """Прерывает извлечение до раздувания повторяющихся структур."""


class _ArchiveBudget:
    """Учитывает суммарный объём фактически распакованных байт одного ZIP-архива."""

    def __init__(self, limit: int | None = None) -> None:
        self.limit = MAX_ARCHIVE_BYTES if limit is None else limit
        self.used = 0

    def consume(self, count: int) -> None:
        """Увеличивает счётчик распакованных байт и прерывает чтение при превышении лимита."""
        self.used += count
        if self.used > self.limit:
            raise FormatLimit("Превышен лимит распакованных данных ZIP-архива")


class _BoundedStream:
    """Ограничивает число фактически распакованных байт при потоковом чтении записи ZIP."""

    def __init__(
        self,
        stream,
        *,
        entry_limit: int | None = None,
        budget: _ArchiveBudget | None = None,
    ) -> None:
        self._stream = stream
        self._entry_limit = MAX_ENTRY_BYTES if entry_limit is None else entry_limit
        self._budget = budget
        self._read_bytes = 0

    def read(self, size: int | None = -1) -> bytes:
        """Читает порцию байт из потока с проверкой фактического лимита записи и архива."""
        if size == 0:
            return b""
        remaining = self._entry_limit - self._read_bytes
        if self._budget is not None:
            remaining = min(remaining, self._budget.limit - self._budget.used)
        if remaining < 0:
            raise FormatLimit("Превышен лимит распакованных данных ZIP-архива")
        # Читает не более remaining + 1 байт, чтобы обнаружить переполнение без буферизации всего потока.
        to_read = remaining + 1 if size is None or size < 0 or size > remaining else size
        chunk = self._stream.read(to_read)
        if not chunk:
            return chunk
        self._read_bytes += len(chunk)
        if self._read_bytes > self._entry_limit:
            raise FormatLimit("Превышен лимит распакованной записи ZIP")
        if self._budget is not None:
            self._budget.consume(len(chunk))
        return chunk

    def __enter__(self) -> "_BoundedStream":
        return self

    def __exit__(self, exc_type, exc, tb):
        return self._stream.__exit__(exc_type, exc, tb)

    def close(self) -> None:
        """Закрывает нижележащий поток записи архива."""
        self._stream.close()


def _open_bounded(
    archive: ZipFile,
    name: str,
    *,
    entry_limit: int | None = None,
    budget: _ArchiveBudget | None = None,
) -> _BoundedStream:
    """Открывает запись ZIP с контролем фактического числа распакованных байт."""
    return _BoundedStream(archive.open(name), entry_limit=entry_limit, budget=budget)


def _block(kind: BlockType, text: str, address: str, table: Table | None = None) -> Block:
    """Создаёт промежуточный блок документа до финальной нумерации."""
    return Block(block_id="part", reading_order=0, block_type=kind, raw_text=text, source_address=address, table=table)


def _grid(matrix: list[list[str]], address: str, start: int) -> Iterator[Block]:
    """Формирует табличный блок из накопленной матрицы строк."""
    width = max(map(len, matrix), default=0)
    if not width:
        return
    cells = tuple(Cell(row=i, column=j, text=text) for i, row in enumerate(matrix) for j, text in enumerate(row))
    table = Table(rows=len(matrix), columns=width, cells=cells)
    yield _block("table", "\n".join("\t".join(row) for row in matrix), f"{address}/row/{start}", table)


def rows(values: Iterable[Iterable[str]], address: str) -> Iterator[Block]:
    """Разделяет длинные таблицы по строкам, сохраняя позицию в исходном листе."""
    start = 1
    matrix: list[list[str]] = []
    length = 0
    for row in values:
        data = list(islice(row, 16385))
        if len(data) > 16384:
            raise FormatLimit("Слишком много столбцов")
        if matrix and (length > 262144 or len(matrix) >= 128):
            yield from _grid(matrix, address, start)
            start += len(matrix)
            matrix, length = [], 0
        matrix.append(data)
        length += sum(len(value) for value in data) + len(data) * 64
    yield from _grid(matrix, address, start)
