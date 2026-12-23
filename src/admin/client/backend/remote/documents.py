"""Управляет реестром документов."""

import re

import requests

from .session import RemoteAdminClient


def document_request(
    client: RemoteAdminClient,
    method: str,
    path: str,
    *,
    params: dict | None = None,
    json: dict | None = None,
    stream: bool = False,
    expected_generation: int | None = None,
) -> requests.Response:
    """Обращается к реестру в пределах текущей сессии, без переходов на другие адреса."""
    item = r"/api/documents/registry/[0-9a-fA-F-]{36}"
    limit = "/api/documents/processing-limit"
    allowed = {
        "GET": rf"{limit}|/api/documents/registry|{item}(?:/original|/status)?",
        "POST": rf"{item}/(?:reprocess|reindex|cancel|confirm-review)",
        "PUT": limit,
    }
    if method not in allowed or not re.fullmatch(allowed[method], path):
        raise ValueError("Неизвестная операция с документами")
    if expected_generation is not None:
        return client.request(
            method, path, params=params, json=json, stream=stream, expected_generation=expected_generation
        )
    return client.request(method, path, params=params, json=json, stream=stream)
