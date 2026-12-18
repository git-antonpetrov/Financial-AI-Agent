"""Проверяет сохранность SQLite и HNSW после пересоздания изолированной ChromaDB."""

from contextlib import contextmanager
from http.client import HTTPConnection
import json
from pathlib import Path
import subprocess
import time
from typing import Iterator
from uuid import uuid4

import yaml

COMPOSE = Path(__file__).resolve().parents[1] / "docker-compose.yml"
COLLECTIONS = "/api/v2/tenants/default_tenant/databases/default_database/collections"
COUNT = 1100


def docker(*args: str) -> str:
    """Выполняет команду Docker и возвращает стандартный вывод."""
    return subprocess.check_output(["docker", *args], text=True).strip()


def request(port: int, path: str, payload: dict | None = None):
    """Обращается к случайному порту стенда на loopback без системных HTTP-прокси."""
    connection = HTTPConnection("127.0.0.1", port, timeout=20)
    try:
        body = json.dumps(payload) if payload is not None else None
        connection.request("POST" if body else "GET", path, body, {"Content-Type": "application/json"})
        response = connection.getresponse()
        data = response.read()
        if not 200 <= response.status < 300:
            raise RuntimeError(f"{path}: HTTP {response.status} {data[:300]!r}")
        return json.loads(data) if data else None
    finally:
        connection.close()


@contextmanager
def instance(image: str, volume: str, target: str) -> Iterator[tuple[str, int]]:
    """Создаёт новый контейнер с тестовым томом и удаляет только этот экземпляр."""
    container = docker("run", "-d", "-v", f"{volume}:{target}", "-p", "127.0.0.1::8000", image)
    try:
        port = int(docker("port", container, "8000/tcp").rsplit(":", 1)[1])
        for _ in range(60):
            try:
                request(port, "/api/v2/heartbeat")
                break
            except OSError:
                time.sleep(0.5)
        else:
            raise TimeoutError("ChromaDB не ответила на heartbeat")
        yield container, port
    finally:
        docker("rm", "-f", container)


def check_index(container: str, target: str) -> None:
    """Проверяет файлы сегмента на томе до остановки и до чтения восстановленной коллекции."""
    script = """
        test -s "$1/chroma.sqlite3" || exit 1
        for dir in "$1"/*/; do
            if test -s "$dir/header.bin" && test -s "$dir/data_level0.bin"; then exit 0; fi
        done
        exit 1
    """
    for _ in range(30):
        try:
            docker("exec", container, "sh", "-c", script, "check-index", target)
            return
        except subprocess.CalledProcessError:
            time.sleep(0.5)
    raise AssertionError("На томе отсутствуют SQLite или файлы HNSW")


def verify(port: int, collection: str) -> list[list[str]]:
    """Сверяет идентификатор, число векторов, полный набор ключей и ближайший результат."""
    if request(port, f"{COLLECTIONS}/persistence")["id"] != collection:
        raise AssertionError("Изменился идентификатор коллекции")
    path = f"{COLLECTIONS}/{collection}"
    if request(port, f"{path}/count") != COUNT:
        raise AssertionError("Изменилось число векторов")
    ids = request(port, f"{path}/get", {"limit": COUNT, "include": []})["ids"]
    if sorted(ids) != sorted(f"block-{i}" for i in range(COUNT)):
        raise AssertionError("Изменились идентификаторы блоков")
    query = {"query_embeddings": [[250.0, 1.0], [750.0, 1.0]], "n_results": 1, "include": []}
    matches = request(port, f"{path}/query", query)["ids"]
    if matches != [["block-250"], ["block-750"]]:
        raise AssertionError(f"Неожиданный результат поиска: {matches}")
    return matches


def main() -> None:
    """Проверяет образ и путь Compose на временном томе без доступа к рабочим данным."""
    service = yaml.safe_load(COMPOSE.read_text(encoding="utf-8"))["services"]["chromadb"]
    image = service["image"]
    (mount,) = service["volumes"]
    source, target = mount.split(":")
    if source != "chroma_data" or target != "/data":
        raise AssertionError("ChromaDB должна хранить базу в chroma_data:/data")
    volume = f"faa-chroma-smoke-{uuid4().hex}"
    docker("volume", "create", volume)
    try:
        with instance(image, volume, target) as (container, port):
            collection = request(port, COLLECTIONS, {"name": "persistence"})["id"]
            for offset in range(0, COUNT, 100):
                rows = range(offset, offset + 100)
                request(
                    port,
                    f"{COLLECTIONS}/{collection}/add",
                    {
                        "ids": [f"block-{i}" for i in rows],
                        "embeddings": [[float(i), 1.0] for i in rows],
                    },
                )
            expected = verify(port, collection)
            check_index(container, target)
        with instance(image, volume, target) as (container, port):
            check_index(container, target)
            if verify(port, collection) != expected:
                raise AssertionError("Изменился результат после пересоздания")
        print(f"{image} {target}: SQLite, HNSW, {COUNT} IDs, {expected} OK")
    finally:
        docker("volume", "rm", volume)


if __name__ == "__main__":
    main()
