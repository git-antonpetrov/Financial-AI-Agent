"""Обращается только к двум HTTPS-методам Tavily без публикации материалов в корпус."""

import json
import re
from urllib.parse import urlsplit

import httpx

from src.common.connector_wire import MAX_WIRE_BYTES, knowledge_schemas, validate_payload
from .rag_driver import limited_body


def _url(value: str) -> str:
    """Принимает публичную HTTPS-ссылку без учётных данных и нестандартного порта."""
    target = urlsplit(value)
    if (
        target.scheme != "https" or "\\" in value or re.search(r"[\s\x00-\x1f\x7f]", value)
        or not re.fullmatch(r"(?:[a-z0-9][a-z0-9-]{0,62}\.)+[a-z]{2,63}", target.netloc.lower())
        or target.netloc.lower().endswith((".local", ".internal", ".localhost"))
    ):
        raise ValueError("Недопустимая внешняя ссылка.")
    return value


class WebDriver:
    """Передаёт ключ только поставщику и отбрасывает поля, не относящиеся к источнику."""

    def __init__(self, key: str) -> None:
        self.key = key.strip()

    def execute(self, action: str, arguments: dict) -> dict:
        """Возвращает найденные цитаты или результат извлечения одной указанной страницы."""
        if not self.key:
            raise ValueError("Поставщик не настроен.")
        inputs, output = knowledge_schemas(action)
        validate_payload(inputs, arguments)
        if action == "web_extract":
            url = _url(arguments["url"])
            method, payload = "extract", {"urls": [url], "extract_depth": "basic"}
        elif action == "web_search":
            method, payload = "search", {"query": arguments["query"], "max_results": 5, "search_depth": "basic"}
        else:
            raise ValueError("Неизвестный метод.")
        with httpx.Client(timeout=8, follow_redirects=False, trust_env=False) as client:
            with client.stream(
                "POST", "https://api.tavily.com/" + method, json=payload,
                headers={"Authorization": "Bearer " + self.key, "Accept-Encoding": "identity"},
            ) as response:
                data = json.loads(limited_body(response, MAX_WIRE_BYTES, "application/json"))
        rows = data["results"]
        if not isinstance(rows, list) or len(rows) > (1 if method == "extract" else 5):
            raise ValueError("Неверная выдача.")
        partial = bool(data.get("failed_results"))
        hits = []
        for item in rows:
            source = _url(item["url"])
            if method == "extract" and source != url:
                raise ValueError("Страница не соответствует запросу.")
            snippet = item["content" if method == "search" else "raw_content"]
            if not snippet.strip():
                partial = True
                continue
            hits.append({"source_url": source, "snippet": snippet[:8192], "title": (item.get("title") or source)[:160]})
        result = {"hits": hits, "status": "partial" if partial else ("ok" if hits else "empty")}
        validate_payload(output, result)
        return result
