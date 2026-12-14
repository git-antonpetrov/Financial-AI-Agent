"""Сериализует выполнение одного диалога между процессами."""
from collections.abc import Iterator
from contextlib import closing, contextmanager
from pathlib import Path

from .postgres import open_postgres


@contextmanager
def lock_postgres_thread(db_path: Path, thread_id: str) -> Iterator[None]:
    """Удерживает блокировку диалога до закрытия отдельной сессии."""
    with closing(open_postgres(db_path)) as db:
        db.execute("SELECT pg_advisory_lock(hashtextextended(current_schema() || ':thread:' || %s, 0))", (thread_id,))
        yield
