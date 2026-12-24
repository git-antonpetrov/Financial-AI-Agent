"""Собирает итоговый текст страницы из PaddleOCR, DeepSeek-OCR-2 и Qwen."""

from .artifact import run_cascade
from .runner import apply

__all__ = ["apply", "run_cascade"]
