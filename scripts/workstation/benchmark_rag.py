"""Сравнивает порядок RRF с двумя компактными ранжировщиками на учебных парах."""

from math import ceil
from pathlib import Path
import sys
from time import perf_counter_ns
from typing import NamedTuple

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from src.admin.servers.rag.engine.rerank import rerank  # noqa: E402


class Sample(NamedTuple):
    """Описывает кандидата с заранее известной релевантностью."""

    text: str
    relevant: bool


CASES = [
    ("открытие вклада", "Для открытия вкладов нужен паспорт", "Для открытия счёта нужен паспорт"),
    ("перевести деньги", "Отправка средств получателю", "Получение выписки"),
    ("ставка налога", "Ставки налогов зависят от дохода", "Ставки кредитования"),
    ("досрочный возврат", "При досрочном возврате сумма меняется", "После возврата приходит уведомление"),
    ("проценты по кредиту", "Начисление процентов по кредитам", "Начисление процентов по вкладам"),
    ("комиссия брокера", "Размер комиссии брокеров", "Комиссии биржи"),
    ("отказ от страховки", "При отказе от страховок", "Отказ в выдаче карты"),
    ("обмен валюты", "Обмен иностранной валюты", "Выдача валюты"),
    ("лимиты переводов", "Лимит перевода зависит от банка", "Банк ограничил выдачу наличных"),
    ("пополнить кошелёк", "Пополнение кошелька", "Восстановление доступа"),
    ("закрытие карты", "Закрытие карты доступно в офисе", "Выпуск карты"),
    ("заблокировать пластик", "Приостановление операций по карте", "Выдача кредита"),
    ("статья 7 возврат", "Статья 7. Возврат платежа", "Статья 7.7. Возврат платежа"),
    ("пункт 3.1 тариф", "Пункт 3.1. Тариф банка", "Пункт 3. Тариф банка"),
    ("вклад на 90 дней", "Вклад на 90 дней", "Вклад на 180 дней"),
    ("перевод без комиссии", "Перевод без комиссии", "Комиссия за перевод"),
]


def evaluate(width: int | None) -> None:
    """Печатает точность первого места и p95 времени на окно из 20 документов."""
    times = []
    correct = 0
    for i, (query, answer, other) in enumerate(CASES):
        # Списки имитируют два уже отсортированных канала перед объединением.
        pair = [Sample(answer, True), Sample(other, False)]
        lexical = pair[::-1] if i % 2 == 0 else pair
        vector = pair if i % 3 else pair[::-1]
        scores = {h: 1 / (61 + lexical.index(h)) + 1 / (61 + vector.index(h)) for h in pair}
        hits = sorted(lexical, key=scores.get, reverse=True)
        hits.extend([Sample("Справка по обслуживанию. " * 55, False)] * 18)
        for _ in range(10):
            start = perf_counter_ns()
            result = hits if width is None else rerank(query, hits, width=width)
            times.append(perf_counter_ns() - start)
        correct += result[0].relevant
    p95 = sorted(times)[ceil(0.95 * len(times)) - 1]
    print(f"{width=} top1={correct}/{len(CASES)} p95_ms={p95 / 1e6:.3f}")


if __name__ == "__main__":
    for variant in (None, 0, 3):
        evaluate(variant)
