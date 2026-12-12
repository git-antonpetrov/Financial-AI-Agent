"""Общая валидация DNS-доменов и разрешённых CORS-источников."""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Sequence
from collections.abc import Set as AbstractSet
from urllib.parse import urlsplit

DEFAULT_ADMIN_DOMAIN = "admin.fin-ai-agent.ru"
DEFAULT_ADMIN_LOCAL_DOMAIN = "admin.fin-ai-agent.local"
MAX_CN_LENGTH = 64
MAX_DNS_LENGTH = 253
TRUSTED_WEBVIEW_ORIGINS: frozenset[str] = frozenset(
    {
        "tauri://localhost",
        "https://tauri.localhost",
        "http://tauri.localhost",
        "asset://localhost",
    }
)

_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}$")
_DEFAULT_ORIGIN_PORTS = {"http": 80, "https": 443}
_IPV6_LOOPBACK = ipaddress.IPv6Address("::1")
_FORBIDDEN_DOMAIN_TOKENS: tuple[str, ...] = ("://", "/", "?", "#", "@", ":", "*")


def validate_dns_domain(
    value: str,
    *,
    env_name: str,
    max_length: int = MAX_DNS_LENGTH,
) -> str:
    """Проверяет DNS-имя домена по меткам RFC 1123 и ограничению длины.

    Аргументы:
        value: Проверяемое доменное имя без схемы, порта, пути и параметров.
        env_name: Имя переменной окружения для текста ошибки.
        max_length: Максимально допустимая длина домена в символах.

    Возвращает:
        Нормализованное в нижний регистр многометочное DNS-имя.

    Вызывает:
        ValueError: Значение пусто, содержит запрещённые символы, одну метку или нарушает RFC 1123.
    """
    normalized = value.strip().lower()
    if not normalized:
        raise ValueError(f"{env_name}: значение домена не должно быть пустым.")
    if not normalized.isascii() or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in normalized):
        raise ValueError(
            f"{env_name}: домен {normalized!r} должен содержать только печатные ASCII-символы без пробелов."
        )
    for token in _FORBIDDEN_DOMAIN_TOKENS:
        if token in normalized:
            raise ValueError(
                f"{env_name}: домен {normalized!r} не должен содержать {token!r} "
                "(укажите чистое DNS-имя без схемы, пути, порта, параметров и масок)."
            )
    if normalized.startswith(".") or normalized.endswith("."):
        raise ValueError(f"{env_name}: домен {normalized!r} не должен начинаться или заканчиваться точкой.")
    if ".." in normalized:
        raise ValueError(f"{env_name}: домен {normalized!r} содержит пустую метку ('..').")
    if len(normalized) > max_length:
        raise ValueError(
            f"{env_name}: длина домена ({len(normalized)}) превышает допустимый предел {max_length} символов."
        )
    labels = normalized.split(".")
    if len(labels) < 2:
        raise ValueError(f"{env_name}: домен {normalized!r} должен содержать минимум две DNS-метки.")
    for label in labels:
        if not _DNS_LABEL_RE.fullmatch(label):
            raise ValueError(
                f"{env_name}: метка {label!r} в домене {normalized!r} нарушает правила RFC 1123 "
                "(допустимы ASCII a-z, 0-9 и дефис внутри метки длиной 1..63)."
            )
    # Полностью числовая последняя метка соответствует IPv4 или недопустимому TLD.
    if labels[-1].isdigit():
        raise ValueError(f"{env_name}: верхняя метка домена {normalized!r} не может состоять только из цифр.")
    return normalized


def resolve_admin_domain(
    env_name: str,
    default: str,
    *,
    max_length: int,
    raw_value: str | None = None,
) -> str:
    """Читает и валидирует доменное имя административного контура.

    Аргументы:
        env_name: Имя переменной окружения.
        default: Значение по умолчанию при пустой или отсутствующей переменной.
        max_length: Максимально допустимая длина домена в символах.
        raw_value: Необязательное явное значение вместо чтения переменной окружения.

    Возвращает:
        Нормализованное в нижний регистр DNS-имя или ``default``.

    Вызывает:
        ValueError: Непустое значение не проходит проверку DNS-имени.
    """
    source = os.getenv(env_name, "") if raw_value is None else raw_value
    normalized = source.strip().lower()
    if not normalized:
        return default
    return validate_dns_domain(normalized, env_name=env_name, max_length=max_length)


def _parse_origin_port(port_str: str, scheme: str, raw_origin: str) -> str:
    """Проверяет TCP-порт и опускает порт по умолчанию при сериализации origin.

    Аргументы:
        port_str: Строковое представление порта без двоеточия.
        scheme: Нормализованная схема origin.
        raw_origin: Исходный origin для текста ошибки.

    Возвращает:
        Пустой суффикс для стандартного порта схемы или суффикс вида ``:8443``.

    Вызывает:
        ValueError: Порт пуст, содержит недопустимые символы или выходит за пределы 1..65535.
    """
    if not _PORT_RE.fullmatch(port_str):
        raise ValueError(f"Некорректный порт в CORS origin: {raw_origin!r}")
    port_num = int(port_str)
    if port_num > 65535:
        raise ValueError(f"Порт вне диапазона 1..65535 в CORS origin: {raw_origin!r}")
    return "" if port_num == _DEFAULT_ORIGIN_PORTS.get(scheme) else f":{port_num}"


def validate_cors_origin(
    raw_origin: str,
    *,
    trusted_webview_origins: AbstractSet[str] = TRUSTED_WEBVIEW_ORIGINS,
) -> str:
    """Проверяет и нормализует один origin для политики CORS.

    Аргументы:
        raw_origin: Исходная строка origin.
        trusted_webview_origins: Множество доверенных точных WebView-ориджинов.

    Возвращает:
        Канонизированный безопасный origin без пути, параметров и wildcard.

    Вызывает:
        ValueError: Origin пуст, содержит небезопасную схему, wildcard или недопустимый хост.
    """
    origin = raw_origin.strip()
    if not origin:
        raise ValueError("Пустой CORS origin недопустим.")
    if not origin.isascii() or any(ch.isspace() or ord(ch) < 32 or ord(ch) == 127 for ch in origin):
        raise ValueError(f"CORS origin содержит недопустимые или пробельные символы: {origin!r}")
    if "*" in origin:
        raise ValueError(f"Wildcard '*' запрещён в CORS origin: {origin!r}")
    if "@" in origin or "\\" in origin:
        raise ValueError(f"Недопустимые символы в CORS origin: {origin!r}")
    if "?" in origin or "#" in origin:
        raise ValueError(f"Параметры запроса и фрагмент запрещены в CORS origin: {origin!r}")

    parsed = urlsplit(origin)
    if parsed.username is not None or parsed.password is not None:
        raise ValueError(f"Учётные данные в CORS origin запрещены: {origin!r}")
    if parsed.path or parsed.query or parsed.fragment:
        raise ValueError(f"Путь, параметры и фрагмент запрещены в CORS origin: {origin!r}")

    scheme = parsed.scheme.lower()
    netloc = parsed.netloc
    if not scheme or not netloc:
        raise ValueError(f"Некорректный формат CORS origin: {origin!r}")

    if netloc.startswith("["):
        close_idx = netloc.find("]")
        if close_idx == -1:
            raise ValueError(f"Некорректный IPv6-адрес в CORS origin: {origin!r}")
        ip_text = netloc[1:close_idx]
        rest = netloc[close_idx + 1 :]
        try:
            ip_obj = ipaddress.IPv6Address(ip_text)
        except ValueError as exc:
            raise ValueError(f"Некорректный IPv6-адрес в CORS origin: {origin!r}") from exc
        if ip_obj.scope_id:
            raise ValueError(f"Zone ID в IPv6 CORS origin запрещён: {origin!r}")
        if ip_obj.ipv4_mapped is not None:
            raise ValueError(f"IPv4-mapped IPv6-адрес запрещён в CORS origin: {origin!r}")
        if ip_obj.is_unspecified:
            raise ValueError(f"Неуказанный IPv6-адрес запрещён в CORS origin: {origin!r}")
        port_suffix = ""
        if rest:
            if not rest.startswith(":"):
                raise ValueError(f"Некорректный суффикс порта в CORS origin: {origin!r}")
            port_suffix = _parse_origin_port(rest[1:], scheme, origin)
        if scheme == "http":
            if ip_obj != _IPV6_LOOPBACK:
                raise ValueError(f"Небезопасный HTTP CORS origin для не-loopback хоста: {origin!r}")
        elif scheme != "https":
            raise ValueError(f"Недопустимая схема в CORS origin: {origin!r}")
        return f"{scheme}://[{ip_obj}]{port_suffix}"

    if ":" in netloc:
        if netloc.count(":") > 1:
            raise ValueError(f"Некорректный хост или порт в CORS origin: {origin!r}")
        host, port_str = netloc.split(":", 1)
        port_suffix = _parse_origin_port(port_str, scheme, origin)
    else:
        host = netloc
        port_suffix = ""

    host_lower = host.lower()
    canonical = f"{scheme}://{host_lower}{port_suffix}"
    if canonical in trusted_webview_origins:
        return canonical

    if scheme == "http":
        if host_lower not in {"localhost", "127.0.0.1"}:
            raise ValueError(f"Небезопасный HTTP CORS origin для внешнего хоста: {origin!r}")
        return canonical

    if scheme == "https":
        if host_lower == "localhost":
            return canonical
        try:
            ip_v4 = ipaddress.IPv4Address(host_lower)
        except ValueError:
            ip_v4 = None
        if ip_v4 is not None:
            if ip_v4.is_unspecified:
                raise ValueError(f"Неуказанный IPv4-адрес запрещён в CORS origin: {origin!r}")
            return canonical
        validate_dns_domain(host_lower, env_name="CORS_ALLOWED_ORIGINS", max_length=MAX_DNS_LENGTH)
        return canonical

    raise ValueError(f"Недопустимая схема в CORS origin: {origin!r}")


def parse_cors_allowed_origins_env(
    raw_cors: str,
    *,
    trusted_webview_origins: AbstractSet[str] = TRUSTED_WEBVIEW_ORIGINS,
) -> list[str]:
    """Разбирает и валидирует список origin из переменной ``CORS_ALLOWED_ORIGINS``.

    Аргументы:
        raw_cors: Сырая строка со списком origin через запятую.
        trusted_webview_origins: Множество доверенных точных WebView-ориджинов.

    Возвращает:
        Уникальный список канонизированных origin с сохранением порядка.

    Вызывает:
        ValueError: Список содержит пустой элемент или небезопасный origin.
    """
    if not raw_cors.strip():
        return []
    items = [item.strip() for item in raw_cors.split(",")]
    if any(not item for item in items):
        raise ValueError("Переменная CORS_ALLOWED_ORIGINS содержит пустой элемент в списке через запятую.")
    origins: list[str] = []
    seen: set[str] = set()
    for item in items:
        canonical = validate_cors_origin(
            item,
            trusted_webview_origins=trusted_webview_origins,
        )
        if canonical not in seen:
            seen.add(canonical)
            origins.append(canonical)
    return origins


def build_service_cors_origins(
    *,
    webview_origins: Sequence[str],
    trusted_webview_origins: AbstractSet[str] = TRUSTED_WEBVIEW_ORIGINS,
) -> list[str]:
    """Формирует итоговый список разрешённых CORS origin сервиса.

    Всегда валидирует ``ADMIN_DOMAIN`` (до 64 символов) и ``ADMIN_LOCAL_DOMAIN``
    (до 253 символов), затем объединяет WebView-ориджины, ``https://``-ориджины
    доменов администратора и дополнительные записи из ``CORS_ALLOWED_ORIGINS`` с
    удалением дубликатов и сохранением порядка.

    Аргументы:
        webview_origins: Базовые разрешённые origin клиентского WebView.
        trusted_webview_origins: Множество доверенных точных WebView-ориджинов.

    Возвращает:
        Уникальный список разрешённых origin с сохранением порядка.

    Вызывает:
        ValueError: Обнаружен невалидный домен или небезопасный origin.
    """
    public_admin_domain = resolve_admin_domain(
        "ADMIN_DOMAIN",
        DEFAULT_ADMIN_DOMAIN,
        max_length=MAX_CN_LENGTH,
    )
    local_admin_domain = resolve_admin_domain(
        "ADMIN_LOCAL_DOMAIN",
        DEFAULT_ADMIN_LOCAL_DOMAIN,
        max_length=MAX_DNS_LENGTH,
    )
    extra_origins = parse_cors_allowed_origins_env(
        os.getenv("CORS_ALLOWED_ORIGINS", ""),
        trusted_webview_origins=trusted_webview_origins,
    )

    origins: list[str] = []
    seen: set[str] = set()
    for origin in (
        *webview_origins,
        f"https://{public_admin_domain}",
        f"https://{local_admin_domain}",
        *extra_origins,
    ):
        if origin not in seen:
            seen.add(origin)
            origins.append(origin)
    return origins
