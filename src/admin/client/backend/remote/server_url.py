"""Проверяет адрес перед подключением к серверу."""

import ipaddress
import os
import socket
import urllib.parse

from fastapi import HTTPException


def validate_server_url(server_url: str) -> None:
    """
    Проверяет URL сервера на корректность формата и блокирует потенциальные SSRF-атаки.

    Разрешает стандартные схемы http/https, публичные домены и IP-адреса, а также
    локальные адреса разработки (localhost, 127.0.0.1, ::1). Отклоняет обращения к
    приватным подсетям, link-local, loopback (не localhost) и мультикаст адресам.
    """
    parsed_server = urllib.parse.urlparse(server_url)
    if parsed_server.scheme not in ["http", "https"] or not parsed_server.netloc:
        raise HTTPException(status_code=400, detail="Invalid server_url format")

    hostname = parsed_server.hostname
    if not hostname:
        raise HTTPException(status_code=400, detail="Invalid server hostname")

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
                raise HTTPException(
                    status_code=400,
                    detail=f"SSRF protection: access to private or local network ({hostname}) is forbidden",
                )
    except socket.gaierror:
        raise HTTPException(
            status_code=400,
            detail=f"Invalid server_url: unable to resolve hostname {hostname}",
        )
