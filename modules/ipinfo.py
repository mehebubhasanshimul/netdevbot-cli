"""IP geolocation lookup via ipwho.is — keyless, no API key needed.

Accepts an IP address or a domain (resolved first). Server-side call,
so it works from the bot as well as the CLI.
"""

from __future__ import annotations

import socket
from typing import Any

import httpx

from core.config import SETTINGS
from core.validate import extract_host, is_valid_domain, is_valid_ip


def ip_info(target: str) -> dict[str, Any]:
    """Look up geolocation + network info for an IP or domain."""
    host = extract_host(target)
    ip = host
    if is_valid_domain(host):
        try:
            ip = socket.gethostbyname(host)
        except socket.gaierror as exc:
            return {"target": target, "error": f"DNS resolution failed: {exc}"}
    if not is_valid_ip(ip):
        return {"target": target, "error": "Invalid IP address or domain."}
    try:
        with httpx.Client(
            timeout=SETTINGS.request_timeout, trust_env=False,
            proxy=SETTINGS.http_proxy,
        ) as client:
            response = client.get(
                f"https://ipwho.is/{ip}",
                headers={"User-Agent": "NetDevBot-CLI/1.0"},
            )
    except httpx.RequestError as exc:
        return {"target": target, "ip": ip, "error": f"Request failed: {exc}"}
    try:
        data = response.json()
    except ValueError:
        return {"target": target, "ip": ip,
                "error": f"Bad response from ipwho.is (HTTP {response.status_code})."}
    if not data.get("success", False):
        return {"target": target, "ip": ip,
                "error": data.get("message") or "Lookup failed."}
    connection = data.get("connection") or {}
    timezone = data.get("timezone") or {}
    flag = data.get("flag") or {}
    return {
        "target": target,
        "ip": data.get("ip", ip),
        "country": data.get("country"),
        "region": data.get("region"),
        "city": data.get("city"),
        "latitude": data.get("latitude"),
        "longitude": data.get("longitude"),
        "isp": connection.get("isp"),
        "org": connection.get("org"),
        "asn": connection.get("asn"),
        "timezone": timezone.get("id"),
        "flag": flag.get("emoji"),
        "error": None,
    }
