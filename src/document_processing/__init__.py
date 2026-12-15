"""Предоставляет единый формат обработки документов на рабочей станции и сервере."""

from .contracts import Block, Checkpoint, Document, Page, Result, Stage
from .pipeline import read_artifact, write_artifact
from .validation import source_sha256

__all__ = [
    "Block",
    "Checkpoint",
    "Document",
    "Page",
    "Result",
    "Stage",
    "read_artifact",
    "source_sha256",
    "write_artifact",
]
