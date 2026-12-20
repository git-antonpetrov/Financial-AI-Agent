"""Проверяет привязку к оригиналу, порядок блоков, геометрию и ссылки в потоке."""

from hashlib import sha256
from typing import BinaryIO

from ..contracts import Block, Document


def source_sha256(original: BinaryIO) -> str:
    """Вычисляет SHA-256 от текущей позиции потока до конца без загрузки файла целиком."""
    digest = sha256()
    for chunk in iter(lambda: original.read(1024 * 1024), b""):
        digest.update(chunk)
    return digest.hexdigest()


class BlockSequence:
    """Хранит для межблочных проверок только идентификаторы и размеры страниц."""

    def __init__(self, document: Document, original: BinaryIO) -> None:
        """Сверяет исходный поток с заголовком до начала работы с блоками."""
        if source_sha256(original) != document.original_sha256:
            raise ValueError("SHA-256 оригинала не совпадает с заголовком.")
        self.pages = {page.number: page for page in document.pages}
        self.ids: set[str] = set()

    def accept(self, block: Block) -> None:
        """Принимает очередной блок после проверки номера, ссылок и границ страницы."""
        if block.reading_order != len(self.ids) or block.block_id in self.ids:
            raise ValueError("Нарушен порядок чтения или повторён ID блока.")
        if block.parent_id is not None and block.parent_id not in self.ids:
            raise ValueError("Родитель должен предшествовать блоку.")
        if self.pages or block.page_number is not None:
            if block.page_number is None or block.page_number not in self.pages:
                raise ValueError("Блок не соответствует реестру страниц.")
            if block.bounding_box is not None:
                self.pages[block.page_number].check_bounds(block.bounding_box)
        self.ids.add(block.block_id)
