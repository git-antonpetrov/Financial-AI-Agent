"""Проверяет повторное ранжирование RRF-окна по подсловным признакам."""

from dataclasses import dataclass

from src.admin.servers.rag.engine.rerank import _features, _terms, rerank


@dataclass(frozen=True)
class _Hit:
    """Представляет текстовый фрагмент для проверки порядка ранжирования."""

    name: str
    text: str


def test_rerank_normalizes_yo_and_ye() -> None:
    """Считает буквы «ё» и «е» эквивалентными при сопоставлении запроса и фрагментов."""
    hits = [
        _Hit("other", "Общие сведения о банковской деятельности."),
        _Hit("match", "Порядок открытия расчетного счета для организации."),
    ]
    ranked = rerank("расчётный счёт", hits)
    assert [item.name for item in ranked] == ["match", "other"]


def test_rerank_ignores_stop_words_and_preserves_order_for_empty_terms() -> None:
    """Отбрасывает служебные слова и сохраняет порядок RRF при пустом наборе термов."""
    hits = [_Hit("first", "Первый фрагмент"), _Hit("second", "Второй фрагмент")]
    assert _terms("как для мне что ли в на и по") == []
    assert rerank("", hits) == hits
    assert rerank("!!! --- ...", hits) == hits
    assert rerank("как для мне что ли в на и по", hits) == hits


def test_rerank_keeps_decimal_numbers_intact() -> None:
    """Сохраняет десятичные номера целиком и не смешивает близкие числовые индексы."""
    assert _terms("Пункт 115.2 и статья 7.1.3") == ["пункт", "115.2", "статья", "7.1.3"]
    assert _features(["115.2", "счет"], width=3) == {"115.2", "сче", "чет"}

    hits = [
        _Hit("wrong_num", "Требования пункта 115.3 регламента."),
        _Hit("concat_num", "Требования пункта 1152 регламента."),
        _Hit("exact_num", "Требования пункта 115.2 регламента."),
    ]
    ranked = rerank("115.2", hits)
    assert [item.name for item in ranked] == ["exact_num", "wrong_num", "concat_num"]


def test_rerank_preserves_rrf_order_when_no_matches() -> None:
    """Сохраняет исходный порядок RRF, если ни один фрагмент не содержит признаков запроса."""
    hits = [
        _Hit("first", "Инвестиционный портфель клиента."),
        _Hit("second", "Правила внутреннего контроля."),
        _Hit("third", "График погашения кредита."),
    ]
    ranked = rerank("акциз фрахт", hits)
    assert [item.name for item in ranked] == ["first", "second", "third"]


def test_rerank_supports_exact_word_mode_when_width_is_zero() -> None:
    """При width=0 сопоставляет целые слова без разбиения на n-граммы."""
    hits = [
        _Hit("prefix", "Страхование вкладов."),
        _Hit("exact", "Страховка вкладов."),
    ]
    ranked = rerank("страховка", hits, width=0)
    assert [item.name for item in ranked] == ["exact", "prefix"]
