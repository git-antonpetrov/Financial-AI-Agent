"""Запускает периодический расчёт смарт-контрактов цифрового рубля."""

import asyncio
import sys
from pathlib import Path

# Добавляет корень проекта в sys.path.
sys.path.append(str(Path(__file__).resolve().parents[4]))

from src.common.runtime_env import load_runtime_dotenv

load_runtime_dotenv()

from apscheduler.schedulers.asyncio import AsyncIOScheduler

from src.simulations.core.utils.console_logger import log_info
from src.simulations.workers.digital_eod.tasks import run_ruble_eod


async def main() -> None:
    """Запускает ежеминутный расчёт и удерживает воркер до остановки процесса."""
    log_info("Ruble EOD Worker", "Инициализация воркера смарт-контрактов...")

    scheduler = AsyncIOScheduler(timezone="Europe/Moscow")
    scheduler.add_job(
        run_ruble_eod,
        "cron",
        minute="*",
        timezone="Europe/Moscow",
        coalesce=True,
        max_instances=1,
    )

    scheduler.start()
    log_info("Ruble EOD Worker", "Воркер цифрового рубля запущен. Проверка контрактов каждую минуту.")

    await asyncio.Event().wait()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, SystemExit):
        log_info("Ruble EOD Worker", "Воркер остановлен.")
