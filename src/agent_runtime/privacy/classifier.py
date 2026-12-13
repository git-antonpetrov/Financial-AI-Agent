"""Разрешает конфликты пересекающихся кандидатов и назначает политику обработки ПДн."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import replace
import ipaddress
import re

from .context import DetectionContext
from .models import DetectedSpan, EntityCategory, EntityHandling, TrustZone
from .normalizer import (
    canonicalize_digits,
    canonicalize_phone,
    canonicalize_text_key,
    normalize_preserving_spans,
)

_CATEGORY_PRIORITY: dict[EntityCategory, int] = {
    EntityCategory.AUTH_SECRET: 100,
    EntityCategory.AMBIGUOUS_NUMBER: 95,
    EntityCategory.CARD: 85,
    EntityCategory.WALLET: 85,
    EntityCategory.ACCOUNT: 85,
    EntityCategory.PASSPORT: 80,
    EntityCategory.SNILS: 80,
    EntityCategory.INN: 80,
    EntityCategory.OGRN: 80,
    EntityCategory.BIC: 80,
    EntityCategory.GOV_ID: 80,
    EntityCategory.PHONE: 75,
    EntityCategory.EMAIL: 75,
    EntityCategory.IP_ADDR: 75,
    EntityCategory.ADDRESS: 65,
    EntityCategory.ORG: 60,
    EntityCategory.PERSON: 55,
}

_NUMERIC_CONFLICT_CATEGORIES = frozenset(
    {
        EntityCategory.AMBIGUOUS_NUMBER,
        EntityCategory.CARD,
        EntityCategory.WALLET,
        EntityCategory.ACCOUNT,
        EntityCategory.PASSPORT,
        EntityCategory.SNILS,
        EntityCategory.INN,
        EntityCategory.OGRN,
        EntityCategory.BIC,
        EntityCategory.PHONE,
    }
)

_PAYMENT_NUMBER_CATEGORIES = frozenset(
    {
        EntityCategory.AMBIGUOUS_NUMBER,
        EntityCategory.CARD,
        EntityCategory.WALLET,
        EntityCategory.ACCOUNT,
    }
)

_WHITESPACE_DASH_RE = re.compile(r"[\s-]+")


class PrivacyClassifier:
    """Разрешает перекрытия обнаруженных фрагментов, задаёт политику и канонический ключ."""

    def classify_and_resolve(
        self,
        spans: Sequence[DetectedSpan],
        *,
        text: str,
        context: DetectionContext | None = None,
    ) -> list[DetectedSpan]:
        """Устраняет конфликты границ и назначает политику обработки для каждого фрагмента.

        Аргументы:
            spans: Сырой список кандидатов ``DetectedSpan`` от детектора.
            text: Исходный текст, по которому строились координаты фрагментов.
            context: Необязательный контекст с зоной доверия.

        Возвращает:
            Отсортированный список непересекающихся ``DetectedSpan`` с политикой и ключом.
        """
        if not spans:
            return []

        ctx = context if context is not None else DetectionContext()
        deduped = self._deduplicate_exact_bounds(spans)
        merged_numeric = self._merge_ambiguous_numeric_overlaps(deduped, text=text, field_path=ctx.field_path)
        resolved = self._resolve_remaining_overlaps(merged_numeric)

        final_spans: list[DetectedSpan] = []
        for span in resolved:
            handling = self._resolve_handling(span, ctx.trust_zone)
            canonical_key = self._resolve_canonical_key(span, handling)
            final_spans.append(
                replace(
                    span,
                    handling=handling,
                    canonical_key=canonical_key,
                )
            )
        final_spans.sort(key=lambda item: (item.start, item.end))
        return final_spans

    def _deduplicate_exact_bounds(self, spans: Sequence[DetectedSpan]) -> list[DetectedSpan]:
        """Оставляет наиболее приоритетного кандидата среди фрагментов с одинаковыми границами."""
        best_by_bounds: dict[tuple[int, int], DetectedSpan] = {}
        for span in spans:
            key = (span.start, span.end)
            existing = best_by_bounds.get(key)
            if existing is None:
                best_by_bounds[key] = span
                continue
            if self._rank_key(span) > self._rank_key(existing):
                best_by_bounds[key] = span
        return list(best_by_bounds.values())

    def _merge_ambiguous_numeric_overlaps(
        self,
        spans: list[DetectedSpan],
        *,
        text: str,
        field_path: str | None,
    ) -> list[DetectedSpan]:
        """Объединяет частично пересекающиеся числовые кандидаты в необратимый ``AMBIGUOUS_NUMBER``."""
        ordered = sorted(spans, key=lambda item: (item.start, -(item.end - item.start)))
        non_numeric: list[DetectedSpan] = []
        numeric: list[DetectedSpan] = []
        for span in ordered:
            if span.category in _NUMERIC_CONFLICT_CATEGORIES and not span.is_partial_mask:
                numeric.append(span)
            else:
                non_numeric.append(span)

        merged_numeric: list[DetectedSpan] = []
        idx = 0
        while idx < len(numeric):
            current = numeric[idx]
            group = [current]
            max_end = current.end
            j = idx + 1
            while j < len(numeric) and numeric[j].start < max_end:
                group.append(numeric[j])
                if numeric[j].end > max_end:
                    max_end = numeric[j].end
                j += 1

            if len(group) == 1:
                merged_numeric.append(current)
            else:
                has_ambiguous = any(item.category == EntityCategory.AMBIGUOUS_NUMBER for item in group)
                has_payment = any(item.category in _PAYMENT_NUMBER_CATEGORIES for item in group)
                distinct_bounds = {(item.start, item.end) for item in group}
                if (has_ambiguous or has_payment) and len(distinct_bounds) > 1:
                    start = min(item.start for item in group)
                    end = max(item.end for item in group)
                    raw_slice = text[start:end]
                    merged_numeric.append(
                        DetectedSpan(
                            start=start,
                            end=end,
                            raw_text=raw_slice,
                            normalized_text=raw_slice,
                            category=EntityCategory.AMBIGUOUS_NUMBER,
                            confidence=max(item.confidence for item in group),
                            rule_id="classifier.merged_ambiguous_number",
                            field_path=field_path or current.field_path,
                            handling=EntityHandling.IRREVERSIBLE_AMBIGUOUS,
                            canonical_key=None,
                            is_partial_mask=False,
                        )
                    )
                else:
                    merged_numeric.extend(group)
            idx = j

        return non_numeric + merged_numeric

    def _resolve_remaining_overlaps(self, spans: list[DetectedSpan]) -> list[DetectedSpan]:
        """Отбирает непересекающиеся фрагменты по приоритету категории, длине и уверенности."""
        ranked = sorted(spans, key=self._rank_key, reverse=True)
        accepted: list[DetectedSpan] = []
        for candidate in ranked:
            if any(candidate.start < kept.end and candidate.end > kept.start for kept in accepted):
                continue
            accepted.append(candidate)
        accepted.sort(key=lambda item: (item.start, item.end))
        return accepted

    def _rank_key(self, span: DetectedSpan) -> tuple[int, float, int, int]:
        """Формирует ключ ранжирования для разрешения перекрывающихся кандидатов."""
        priority = _CATEGORY_PRIORITY.get(span.category, 0)
        return (priority, span.confidence, span.end - span.start, -span.start)

    def _resolve_handling(self, span: DetectedSpan, trust_zone: TrustZone) -> EntityHandling:
        """Определяет политику обработки фрагмента по его категории, маске и зоне доверия."""
        if span.category == EntityCategory.AMBIGUOUS_NUMBER:
            return EntityHandling.IRREVERSIBLE_AMBIGUOUS
        if span.category == EntityCategory.AUTH_SECRET:
            if trust_zone == TrustZone.USER_INPUT:
                return EntityHandling.IRREVERSIBLE_REJECT
            return EntityHandling.IRREVERSIBLE_REDACT
        if span.is_partial_mask:
            return EntityHandling.IRREVERSIBLE_REDACT
        if trust_zone in (TrustZone.UNTRUSTED_RAG, TrustZone.MODEL_OUTPUT, TrustZone.LOG_ERROR):
            return EntityHandling.IRREVERSIBLE_REDACT
        return EntityHandling.PSEUDONYMIZE

    def _resolve_canonical_key(self, span: DetectedSpan, handling: EntityHandling) -> str | None:
        """Вычисляет детерминированный канонический ключ для обратимо псевдонимизируемых сущностей."""
        if handling != EntityHandling.PSEUDONYMIZE:
            return None
        if span.canonical_key is not None and span.canonical_key.strip():
            return span.canonical_key

        source = span.normalized_text or span.raw_text
        cat = span.category
        if cat in (
            EntityCategory.CARD,
            EntityCategory.WALLET,
            EntityCategory.PASSPORT,
            EntityCategory.SNILS,
            EntityCategory.INN,
            EntityCategory.OGRN,
        ):
            return canonicalize_digits(source)
        if cat == EntityCategory.BIC:
            digits = canonicalize_digits(source)
            if len(digits) == 9:
                return digits
            return normalize_preserving_spans(source).fold_latin.strip().upper()
        if cat == EntityCategory.ACCOUNT:
            folded = normalize_preserving_spans(source).fold_latin
            compact = _WHITESPACE_DASH_RE.sub("", folded).upper()
            if len(compact) >= 15 and compact[:2].isalpha() and compact[:2].isascii():
                return compact
            return canonicalize_digits(source)
        if cat == EntityCategory.PHONE:
            return canonicalize_phone(source)
        if cat == EntityCategory.EMAIL:
            return normalize_preserving_spans(source).fold_latin.strip().casefold()
        if cat == EntityCategory.IP_ADDR:
            try:
                return str(ipaddress.ip_address(source.strip()))
            except ValueError:
                return source.strip().casefold()
        return canonicalize_text_key(source)
