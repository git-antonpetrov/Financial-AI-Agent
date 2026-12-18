"""Предоставляет единый формат обработки документов на рабочей станции и сервере."""

from .contracts import Block, Checkpoint, Document, Page, Result, Stage
from .formats import detect_format
from .pipeline import read_artifact, write_artifact
from .reader import extract_file
from .validation import source_sha256

__all__ = [
    "Block",
    "Checkpoint",
    "Document",
    "Page",
    "Result",
    "Stage",
    "detect_format",
    "extract_file",
    "read_artifact",
    "source_sha256",
    "write_artifact",
]
