import asyncio
import os
import random
from datetime import datetime, timedelta
from decimal import Decimal
from urllib.parse import urlparse

# pyrefly: ignore [missing-import]
import asyncpg
from src.common.runtime_env import load_runtime_dotenv

load_runtime_dotenv()

from src.simulations.db.invest.db.client import get_async_session_maker, init_db
from src.simulations.db.invest.db.models import (
    BrokerAccount,
    Deposit,
    InvestmentStrategy,
    SavingsAccount,
)

AsyncSessionLocal = get_async_session_maker()


def random_date_past_months(months=6):
    start_date = datetime.now() - timedelta(days=months * 30)
    end_date = datetime.now()
    delta = end_date - start_date
    random_days = random.randrange(delta.days)
    return start_date + timedelta(days=random_days)


def random_next_payment_date():
    start_date = datetime.now()
    end_date = start_date + timedelta(days=30)
    delta = end_date - start_date
    random_days = random.randrange(delta.days)
    return start_date + timedelta(days=random_days)


from src.simulations.core.utils.db_utils import validate_db_name


async def create_database_if_not_exists():
    url = os.getenv("INVEST_DATABASE_URL")
    if not url or not url.strip():
        raise ValueError(
            "Критическая ошибка конфигурации: переменная окружения INVEST_DATABASE_URL "
            "обязательна, но не задана. Использование значений по умолчанию запрещено."
        )
    url = url.strip()
    parsed = urlparse(url.replace("postgresql+asyncpg://", "postgresql://"))
    raw_db_name = parsed.path.lstrip("/")
    db_name = validate_db_name(raw_db_name)

    sys_url = url.replace(f"/{raw_db_name}", "/postgres")
    sys_url_asyncpg = sys_url.replace("postgresql+asyncpg://", "postgres://")

    from src.common.db.asyncpg_ssl import build_asyncpg_ssl

    ssl_arg = build_asyncpg_ssl(os.getenv("POSTGRES_SSLMODE", ""))
    conn_kwargs = {}
    if ssl_arg is not None:
        conn_kwargs["ssl"] = ssl_arg

    from src.simulations.core.utils.console_logger import log_info, log_warning

    try:
        log_info("Invest DB", f"Подключение к {sys_url_asyncpg} для создания БД {db_name}...")
        conn = await asyncpg.connect(sys_url_asyncpg, **conn_kwargs)
        await conn.execute(f'CREATE DATABASE "{db_name}"')
        await conn.close()
        log_info("Invest DB", f"База данных {db_name} успешно создана.")
    except asyncpg.exceptions.DuplicateDatabaseError:
        log_info("Invest DB", f"База данных {db_name} уже существует.")
    except Exception as e:
        log_warning("Invest DB", f"Ошибка при создании БД: {e}")


async def seed_data() -> None:
    """Заполняет свежую схему учебными продуктами без вымышленных квитанций и намерений."""
    from src.simulations.core.utils.console_logger import log_info
    log_info("Invest DB", "Создание таблиц базы данных инвестиций...")
    await init_db()

    async with AsyncSessionLocal() as session:
        log_info("Invest DB", "Создание инвестиционных стратегий...")
        strategies = []
        templates = [
            ("Ультра-консервативная", 8.0, "Low", "ОФЗ, Гособлигации"),
            (
                "Сбалансированный портфель",
                14.5,
                "Medium",
                "ОФЗ, Корпоративные облигации, Акции голубых фишек",
            ),
            ("Дивидендная зарплата", 16.0, "Medium", "Дивидендные акции РФ, Облигации"),
            ("Агрессивный рост", 25.0, "High", "Акции роста, IPO, Фьючерсы"),
            ("Технологический прорыв", 30.0, "High", "Акции IT сектора, Опционы"),
            ("Антикризисная", 12.0, "Low", "Золото, ОФЗ, Валютные активы"),
            ("Долговой рынок", 11.5, "Low", "ВДО, Корпоративные облигации"),
            ("Крипто-тренд", 80.0, "High", "Криптовалюта, Фьючерсы на биткоин"),
            ("Сырьевой цикл", 20.0, "Medium", "Нефть, Газ, Металлурги"),
            ("Финансовый сектор", 18.0, "Medium", "Акции банков и финтех-компаний"),
            ("Ритейл и потребление", 15.0, "Medium", "Акции ритейла, FMCG"),
            ("Инфраструктура", 13.0, "Low", "Транспорт, Энергетика"),
            ("Защитная гавань", 9.0, "Low", "Золото, Фонды денежного рынка"),
            ("Высокодоходные облигации", 22.0, "Medium", "Мусорные облигации (ВДО)"),
            ("Моментум-трейдинг", 40.0, "High", "Торговля по тренду, Шорт, Маржиналка"),
            ("Глобальный сдвиг", 28.0, "High", "Валютные пары, Фьючерсы на индексы"),
            ("Пассивный доход", 10.0, "Low", "ПИФы недвижимости, ОФЗ"),
            ("Венчур и стартапы", 60.0, "High", "Pre-IPO, Краудлендинг"),
            ("Эко-тренд (ESG)", 14.0, "Medium", "Зеленая энергетика"),
            ("Спекулятивная", 50.0, "High", "Интрадей трейдинг, Опционы"),
        ]

        for name, expected_yield, risk, instruments in templates:
            fee = random.uniform(5.0, 25.0)  # Комиссия от 5% до 25%
            strat = InvestmentStrategy(
                name=name,
                expected_yield=expected_yield,
                risk_level=risk,
                instruments=instruments,
                commission_fee=round(fee, 2),
            )
            strategies.append(strat)
            session.add(strat)

        await session.flush()

        client_ids = [
            "11111111-1111-1111-1111-111111111111",  # Иванов
            "22222222-2222-2222-2222-222222222222",  # Петров
            "33333333-3333-3333-3333-333333333333",  # Васильков
        ]

        print("Создаем счета клиентов...")
        for client_id in client_ids:
            # Накопительные счета
            for _ in range(random.randint(0, 2)):
                sa = SavingsAccount(
                    client_id=client_id,
                    account_number=str(random.randint(40817810000000000000, 40817810099999999999)),
                    balance=Decimal(str(round(random.uniform(5000, 500000), 2))),
                    interest_rate=Decimal(str(round(random.uniform(7.0, 15.0), 2))),
                    next_payment_date=random_next_payment_date(),
                    next_payment_amount=Decimal(str(round(random.uniform(50, 5000), 2))),
                    opened_at=random_date_past_months(12),
                    response_payload=None,
                )
                session.add(sa)

            # Вклады
            for _ in range(random.randint(0, 2)):
                dep = Deposit(
                    client_id=client_id,
                    account_number=str(random.randint(42301810000000000000, 42301810099999999999)),
                    balance=Decimal(str(round(random.uniform(50000, 2000000), 2))),
                    interest_rate=Decimal(str(round(random.uniform(12.0, 20.0), 2))),
                    term_months=random.choice([3, 6, 12, 36]),
                    next_payment_date=random_next_payment_date(),
                    next_payment_amount=Decimal(str(round(random.uniform(500, 20000), 2))),
                    opened_at=random_date_past_months(6),
                    response_payload=None,
                )
                session.add(dep)

            # Брокерские счета
            for _ in range(random.randint(1, 2)):
                strat = random.choice(strategies) if random.random() > 0.5 else None
                strat_id = strat.id if strat else None

                # Если подписан на стратегию, случайным образом генерирует доход
                income = Decimal(str(round(random.uniform(-5000, 20000), 2))) if strat_id else Decimal("0.00")
                next_comm = random_next_payment_date() if strat_id else None

                brk = BrokerAccount(
                    client_id=client_id,
                    account_number=str(random.randint(30601810000000000000, 30601810099999999999)),
                    balance=Decimal(str(round(random.uniform(1000, 100000), 2))),  # свободный кэш
                    monthly_income=income,
                    strategy_id=strat_id,
                    next_commission_date=next_comm,
                    opened_at=random_date_past_months(24),
                )
                session.add(brk)

        await session.commit()
        log_info("Invest DB", "База инвестиций успешно заполнена тестовыми данными!")


async def main():
    await create_database_if_not_exists()
    await seed_data()


if __name__ == "__main__":
    asyncio.run(main())
