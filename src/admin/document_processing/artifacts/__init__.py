"""Реализует хранение, проверку, упорядочение и представление артефактов обработки документов."""

from .jsonl import read_artifact, write_artifact
from .presentation import Presentation, present, value
from .reading_order import structure
from .validation import BlockSequence, source_sha256

__all__ = [
    "BlockSequence",
    "Presentation",
    "present",
    "read_artifact",
    "source_sha256",
    "structure",
    "value",
    "write_artifact",
]
