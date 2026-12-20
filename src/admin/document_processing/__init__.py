"""Предоставляет единый формат обработки документов на рабочей станции и сервере."""

from .artifacts.jsonl import read_artifact, write_artifact
from .artifacts.validation import source_sha256
from .contracts import Block, Checkpoint, Document, Page, Result, Stage
from .pipeline.formats import detect_format
from .pipeline.runner import extract_file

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
