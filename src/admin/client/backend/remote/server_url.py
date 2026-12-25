"""Проверяет адрес перед подключением к серверу."""

import ipaddress
import os
import socket
import urllib.parse



def validate_server_url(server_url: str) -> None:
    """
    Проверяет URL сервера на корректность формата и блокирует потенциальные SSRF-атаки.

    Разрешает только схему https, публичные домены и IP-адреса, а также
    локальные адреса разработки (localhost, 127.0.0.1, ::1). Отклоняет http и обращения к
    приватным подсетям, link-local, loopback (не localhost) и мультикаст адресам.
    """
    parsed_server = urllib.parse.urlsplit(server_url)
    if parsed_server.scheme != "https" or not parsed_server.netloc:
        raise ValueError("Invalid server_url format: only https is allowed")

    if (
        parsed_server.username is not None
        or parsed_server.password is not None
        or parsed_server.query
        or parsed_server.fragment
        or parsed_server.path not in ("", "/")
    ):
        raise ValueError("Invalid server_url format: credentials, path, query, and fragment are not allowed")

    _ = parsed_server.port
    hostname = parsed_server.hostname
    if not hostname:
        raise ValueError("Invalid server hostname")

    admin_local_domain = os.getenv("ADMIN_LOCAL_DOMAIN", "admin.fin-ai-agent.local").strip().lower()
    allowed_hostnames = {"localhost", "127.0.0.1", "::1"}
    if admin_local_domain:
        allowed_hostnames.add(admin_local_domain)

    # Разрешает локальную разработку и доверенный административный локальный домен
    if hostname.lower() in allowed_hostnames:
        return

    # Разрешенные корпоративные подсети (например, для внутренних VPS/on-premise серверов)
    enterprise_subnets_env = os.getenv("ENTERPRISE_SUBNETS", "")
    enterprise_networks = []
    if enterprise_subnets_env:
        for cidr in enterprise_subnets_env.split(","):
            cidr = cidr.strip()
            if cidr:
                try:
                    enterprise_networks.append(ipaddress.ip_network(cidr, strict=False))
                except ValueError:
                    pass

    try:
        addr_info = socket.getaddrinfo(hostname, None)
        for item in addr_info:
            ip_str = item[4][0]
            ip_obj = ipaddress.ip_address(ip_str)

            # Проверяет вхождение адреса в доверенные корпоративные подсети.
            if any(ip_obj in net for net in enterprise_networks):
                continue

            if (
                ip_obj.is_private
                or ip_obj.is_link_local
                or ip_obj.is_loopback
                or ip_obj.is_reserved
                or ip_obj.is_multicast
            ):
                raise ValueError(
                    f"SSRF protection: access to private or local network ({hostname}) is forbidden",
                )
    except socket.gaierror:
        raise ValueError(
            f"Invalid server_url: unable to resolve hostname {hostname}",
        )
