"""Сериализует выполнение одного диалога между процессами."""
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from .postgres import PostgresError, open_postgres


@contextmanager
def lock_postgres_thread(db_path: Path, thread_id: str) -> Iterator[None]:
    """Удерживает блокировку диалога и синхронно освобождает её перед закрытием сессии."""
    with closing(open_postgres(db_path)) as db:
        db.execute("SELECT pg_advisory_lock(hashtextextended(current_schema() || ':thread:' || %s, 0))", (thread_id,))
        try:
            yield
        finally:
            try:
                db.execute(
                    "SELECT pg_advisory_unlock(hashtextextended(current_schema() || ':thread:' || %s, 0))",
                    (thread_id,),
                )
            except PostgresError:
                pass
