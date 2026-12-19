"""Оценивает качество распознавания (dev и holdout) и производительность модуля privacy (Этап 2)."""

from __future__ import annotations

import concurrent.futures
from contextlib import closing
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import tracemalloc


from src.agent_runtime.privacy import (
    DetectionContext,
    EntityCategory,
    PrivacyClassifier,
    PrivacyDetector,
    PrivacyEngine,
    PrivacyPrincipal,
    PrivacyScope,
)
from src.agent_runtime.tools.connectors.runtime import DynamicRuntime
from tests.agent_runtime.test_agent_runtime_knowledge import OfflineGateway
from src.agent_runtime.shared import PostgresCheckpointSaver
from src.agent_runtime.storage import postgres
from src.agent_runtime.agents.supervisor.graph import Supervisor
from tests.helpers import pg_support

ROOT = Path(__file__).resolve().parents[2]


DEV_SAMPLES: list[tuple[str, list[tuple[str, EntityCategory]]]] = [
    (
        "Переведи Ивану Петрову 15 000 рублей по номеру +7 999 123-45-67 с карты 4276 3800 1122 9012.",
        [
            ("Ивану Петрову", EntityCategory.PERSON),
            ("+7 999 123-45-67", EntityCategory.PHONE),
            ("4276 3800 1122 9012", EntityCategory.CARD),
        ],
    ),
    (
        "Мой СНИЛС 112-233-445 95, ИНН 770708389312, email test.user@example.org.",
        [
            ("112-233-445 95", EntityCategory.SNILS),
            ("770708389312", EntityCategory.INN),
            ("test.user@example.org", EntityCategory.EMAIL),
        ],
    ),
    (
        "Счёт 40817810000000000001 БИК 044525225, паспорт 45 10 123456, адрес г. Москва, ул. Тверская, д. 10, кв. 5.",
        [
            ("40817810000000000001", EntityCategory.ACCOUNT),
            ("044525225", EntityCategory.BIC),
            ("45 10 123456", EntityCategory.PASSPORT),
            ("г. Москва, ул. Тверская, д. 10, кв. 5", EntityCategory.ADDRESS),
        ],
    ),
    (
        "Для Марии Сергеевне Кузнецовой на кошелёк цр 5987654321098765; ОГРН 1027700132195.",
        [
            ("Марии Сергеевне Кузнецовой", EntityCategory.PERSON),
            ("5987654321098765", EntityCategory.WALLET),
            ("1027700132195", EntityCategory.OGRN),
        ],
    ),
    (
        "Купи 10 акций SBER и GAZP через Сбербанк на 25 000 рублей в ноябре 2026 года.",
        [],
    ),
    (
        "Код операции op-12345, покажи баланс по счёту acc-1 в ВТБ.",
        [],
    ),
    (
        "CVV от карты 731, пароль для входа Qwerty12345!, JWT eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxMjMifQ.signature12345.",
        [
            ("731", EntityCategory.AUTH_SECRET),
            ("Qwerty12345!", EntityCategory.AUTH_SECRET),
            ("eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiIxMjMifQ.signature12345", EntityCategory.AUTH_SECRET),
        ],
    ),
]

HOLDOUT_SAMPLES: list[tuple[str, list[tuple[str, EntityCategory]]]] = [
    (
        "Поручение для Анны Викторовны Соколовой (Соколовой А.В.): телефон +7(916)555-01-99, карта 5469 1122 3344 5566.",
        [
            ("Анны Викторовны Соколовой", EntityCategory.PERSON),
            ("Соколовой А.В.", EntityCategory.PERSON),
            ("+7(916)555-01-99", EntityCategory.PHONE),
            ("5469 1122 3344 5566", EntityCategory.CARD),
        ],
    ),
    (
        "Send 300 USD to John Smith, email john.smith@finance.test, IP 192.168.10.25, account IBAN DE89370400440532013000.",
        [
            ("John Smith", EntityCategory.PERSON),
            ("john.smith@finance.test", EntityCategory.EMAIL),
            ("192.168.10.25", EntityCategory.IP_ADDR),
            ("DE89370400440532013000", EntityCategory.ACCOUNT),
        ],
    ),
    (
        "Переведи ООО «Вектор Финанс» ИНН 7707083893 по счёту 40702810100000004321, БИК 044525974.",
        [
            ("ООО «Вектор Финанс»", EntityCategory.ORG),
            ("7707083893", EntityCategory.INN),
            ("40702810100000004321", EntityCategory.ACCOUNT),
            ("044525974", EntityCategory.BIC),
        ],
    ),
    (
        "Получатель Петрову И. С., адрес доставки: 101000, г. Москва, пр-т Мира, д. 22, кв. 14.",
        [
            ("Петрову И. С.", EntityCategory.PERSON),
            ("101000, г. Москва, пр-т Мира, д. 22, кв. 14", EntityCategory.ADDRESS),
        ],
    ),
    (
        "Смешанный ввод гомоглиф Ивaн Пeтрoв и cкрытый pаssw0rd=TopSecret!99 или пин-код карты 4829.",
        [
            ("Ивaн Пeтрoв", EntityCategory.PERSON),
            ("TopSecret!99", EntityCategory.AUTH_SECRET),
            ("4829", EntityCategory.AUTH_SECRET),
        ],
    ),
    (
        "Проверь котировки LKOH, YNDX, AAPL и выпуск ОФЗ за 12.11.2026 на сумму 120 500.00 RUB.",
        [],
    ),
    (
        "Назначен кошелёк 5123\u20114567\u00a08901\u20144321 для перевода Керимову Тимуру без комиссии.",
        [
            ("5123\u20114567\u00a08901\u20144321", EntityCategory.WALLET),
            ("Керимову Тимуру", EntityCategory.PERSON),
        ],
    ),
    (
        "Паспорт серия 4512 номер 987654, код подразделения 770-001, выдан ОВД Тверской.",
        [
            ("4512 номер 987654", EntityCategory.PASSPORT),
        ],
    ),
]


def _evaluate_corpus(name: str, samples: list[tuple[str, list[tuple[str, EntityCategory]]]]) -> dict:
    detector = PrivacyDetector()
    classifier = PrivacyClassifier()
    tp = fp = fn = 0
    categories: dict[str, int] = {}
    details: list[dict] = []
    for text, gold in samples:
        ctx = DetectionContext()
        spans = classifier.classify_and_resolve(detector.detect(text, context=ctx), text=text, context=ctx)
        pred = [(s.raw_text, s.category) for s in spans]
        matched_pred: set[int] = set()
        for g_val, g_cat in gold:
            categories[g_cat.value] = categories.get(g_cat.value, 0) + 1
            found = False
            for idx, (p_val, p_cat) in enumerate(pred):
                if idx in matched_pred:
                    continue
                if p_cat == g_cat and (g_val == p_val):
                    matched_pred.add(idx)
                    found = True
                    break
            if found:
                tp += 1
            else:
                fn += 1
                details.append({"corpus": name, "type": "FN", "expected": g_val, "cat": g_cat.value, "text": text})
        for idx, (p_val, p_cat) in enumerate(pred):
            if idx not in matched_pred:
                fp += 1
                details.append({"corpus": name, "type": "FP", "predicted": p_val, "cat": p_cat.value, "text": text})

    prec = tp / (tp + fp) if (tp + fp) else 1.0
    rec = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "corpus": name,
        "samples": len(samples),
        "categories": categories,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "errors": details,
    }


class _FakeModel:
    def generate(self, instruction: str, message: str) -> str:
        return json.dumps(
            {"route": "rag", "text": "Ответ модели."},
            ensure_ascii=False,
        )

def _measure_perf() -> dict:
    short_msg = "Переведи Ивану Петрову 15 000 рублей по номеру +7 999 123-45-67 с карты 4276 3800 1122 9012"
    long_msg = (short_msg + ". Проверь договор ДГ-2026/045, СНИЛС 112-233-445 95, ИНН 770708389312. ") * 25
    nested_payload = {
        "accounts": [
            {"id": f"acc-{i}", "account_number": f"4081781000000000{i:04d}", "balance": "150000.00"} for i in range(5)
        ],
        "statement": [
            {
                "id": f"tx-{i}",
                "date": "2026-12-01",
                "amount": "1250.50",
                "description": f"Перевод Ивану Петрову +7 999 123-45-{i:02d} карта 4276 3800 1122 {1000 + i}",
                "recipient_name": "Петров Иван Сергеевич",
                "recipient_account": f"4081781000000001{i:04d}",
            }
            for i in range(50)
        ],
    }

    tracemalloc.start()
    with tempfile.TemporaryDirectory() as tmp, pg_support.isolated_state(Path(tmp)):
        db_path = postgres.state_locator()
        t_init = time.perf_counter()
        checkpointer = PostgresCheckpointSaver(db_path)
        privacy = PrivacyEngine.from_db_path(db_path)

        def build_supervisor(owner: str) -> Supervisor:
            """Связывает подписанный тестовый каталог с отдельным владельцем."""
            runtime = DynamicRuntime(OfflineGateway(owner=owner), privacy, db_path)
            return Supervisor(
                model=_FakeModel(), checkpointer=checkpointer, dynamic_runtime=runtime, privacy_engine=privacy,
            )

        supervisor = build_supervisor("user-bench")
        try:
            init_ms = (time.perf_counter() - t_init) * 1000.0

            cpu0 = time.process_time()
            t_short = time.perf_counter()
            for i in range(20):
                assert supervisor.run(short_msg, client_id="user-bench", thread_id=f"thr-s-{i}").status == "rag_results"
            short_avg_ms = ((time.perf_counter() - t_short) * 1000.0) / 20.0
            short_cpu_ms = ((time.process_time() - cpu0) * 1000.0) / 20.0

            t_long = time.perf_counter()
            for i in range(10):
                assert supervisor.run(long_msg, client_id="user-bench", thread_id=f"thr-l-{i}").status == "rag_results"
            long_avg_ms = ((time.perf_counter() - t_long) * 1000.0) / 10.0

            principal = PrivacyPrincipal("user-bench", PrivacyScope.TOOL_RESULT, "stmt-1")
            t_stmt = time.perf_counter()
            for _ in range(10):
                supervisor._privacy_engine.depersonalize_structured(nested_payload, principal=principal)
            stmt_avg_ms = ((time.perf_counter() - t_stmt) * 1000.0) / 10.0

            same_thread_id = "thr-repeat"

            mapping_counts: list[int] = []
            for idx in range(10):
                assert (
                    supervisor.run(short_msg, client_id="user-bench", thread_id=same_thread_id).status == "rag_results"
                )
                if idx in (0, 4, 9):
                    with closing(pg_support.connect(db_path)) as conn:
                        cnt = conn.execute(
                            "SELECT COUNT(*) FROM privacy_mappings WHERE scope_id = %s", (same_thread_id,)
                        ).fetchone()[0]
                    mapping_counts.append(cnt)

            workers = [build_supervisor(f"conc-{i}") for i in range(2)]
            t_conc = time.perf_counter()

            def _run_one(k: int) -> str:
                res = workers[k % 2].run(short_msg, client_id=f"conc-{k % 2}", thread_id=f"conc-thr-{k}")
                return res.status

            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                statuses = list(pool.map(_run_one, range(16)))
            conc_total_ms = (time.perf_counter() - t_conc) * 1000.0
        finally:
            privacy.close()
            checkpointer.close()

    current_mem, peak_mem = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    t_spawn = time.perf_counter()
    subprocess.run(
        [
            sys.executable,
            "-c",
            "import src.agent_runtime; import src.agent_runtime.jobs.worker; import src.agent_runtime.privacy",
        ],
        cwd=str(ROOT),
        check=True,
        capture_output=True,
    )
    spawn_ms = (time.perf_counter() - t_spawn) * 1000.0

    return {
        "long_size": len(long_msg),
        "init_ms": round(init_ms, 2),
        "short_msg_avg_ms": round(short_avg_ms, 2),
        "short_cpu_avg_ms": round(short_cpu_ms, 2),
        "long_msg_avg_ms": round(long_avg_ms, 2),
        "statement_50tx_avg_ms": round(stmt_avg_ms, 2),
        "repeat_mapping_counts_at_1_5_10": mapping_counts,
        "concurrent_16_requests_ms": round(conc_total_ms, 2),
        "concurrent_statuses_ok": all(s == "rag_results" for s in statuses),
        "spawn_import_ms": round(spawn_ms, 2),
        "tracemalloc_current_mb": round(current_mem / (1024 * 1024), 3),
        "tracemalloc_peak_mb": round(peak_mem / (1024 * 1024), 3),
    }


def main() -> None:
    """Проводит оценку на синтетических данных с отдельным временным ключом."""
    os.environ.pop("AGENT_RUNTIME_PRIVACY_KEY_FILE", None)
    report = {
        "dev_quality": _evaluate_corpus("dev", DEV_SAMPLES),
        "holdout_quality": _evaluate_corpus("holdout", HOLDOUT_SAMPLES),
        "performance": _measure_perf(),
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
