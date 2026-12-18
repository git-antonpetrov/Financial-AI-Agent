"""Определяет последовательный журнал исправлений текста блока."""

from pydantic import Field

from .models import Label, Record


class Correction(Record):
    """Хранит предложение и позицию в символах до применения этой правки."""

    offset: int = Field(ge=0)
    original: str
    replacement: str
    method: Label
    accepted: bool

    def replay(self, text: str) -> str:
        """Сверяет указанный фрагмент и воспроизводит только принятую замену."""
        end = self.offset + len(self.original)
        if end > len(text) or text[self.offset : end] != self.original:
            raise ValueError("Журнал исправлений расходится с текстом")
        if not self.accepted:
            return text
        return text[: self.offset] + self.replacement + text[end:]
