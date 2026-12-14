"""Задаёт канонические данные подписанного чтения корпуса RAG."""

import hashlib
import json

REPORT_PATH = "/api/v1/rag/runtime-report"
REQUEST_PATH = "/api/v1/rag/requests"
TOPICS = ("115-ФЗ", "152-ФЗ", "161-ФЗ", "353-ФЗ", "395-1", "39-ФЗ", "177-ФЗ", "259-ФЗ")
SUBGRAPHS = ("rag", "bank", "invest", "digital", "analytics")


_PROTOCOL = "rag-read-v1"


def request_payload(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> bytes:
    """Связывает метод, маршрут, время, nonce и точное тело запроса."""
    return "\n".join((_PROTOCOL, method, path, timestamp, nonce, hashlib.sha256(body).hexdigest())).encode("utf-8")


def response_receipt(nonce: str, request_bytes: bytes, status: int, body: bytes) -> dict[str, str | int]:
    """Связывает ответ с конкретным подписанным запросом и точным телом."""
    return {
        "protocol": _PROTOCOL,
        "nonce": nonce,
        "request_sha256": hashlib.sha256(request_bytes).hexdigest(),
        "status": status,
        "body_sha256": hashlib.sha256(body).hexdigest(),
    }


def receipt_payload(receipt: dict[str, str | int]) -> bytes:
    """Сериализует поля квитанции с теми же правилами, что и подпись сервера."""
    return json.dumps(receipt, sort_keys=True, ensure_ascii=False).encode("utf-8")
