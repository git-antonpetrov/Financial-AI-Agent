"""Реэкспортирует публичные контракты конвейера обработки документов без тяжёлых зависимостей."""

from .document import Block, Checkpoint, Document, Result, Stage
from .layout import BlockType, BoundingBox, Cell, Table
from .primitives import Component, Digest, ExecutionProfile, Label, Method, Ratio, Record, Source
from .stages import MIN_CONFIDENCE, Correction, Page, Preparation, ProblemArea, Reading, Retry

__all__ = [
    "Block",
    "BlockType",
    "BoundingBox",
    "Cell",
    "Checkpoint",
    "Component",
    "Correction",
    "Digest",
    "Document",
    "ExecutionProfile",
    "Label",
    "Method",
    "MIN_CONFIDENCE",
    "Page",
    "Preparation",
    "ProblemArea",
    "Ratio",
    "Reading",
    "Record",
    "Result",
    "Retry",
    "Source",
    "Stage",
    "Table",
]
