"""Authorized port / service availability checker.

Lightweight TCP connect() only — it never sends payloads, never
brute-forces, and never scans a range. One host, one port, with the
user's explicit acknowledgement that the target is authorized.

ETHICS: Only check hosts you own or have explicit written permission
to test. Unauthorized port scanning is illegal in many jurisdictions.
"""

from __future__ import annotations

import socket
from typing import Any

from core.config import SETTINGS
from core.validate import (
    is_private_target,
    is_valid_domain,
    is_valid_ip,
    is_valid_port,
    service_name,
)

AUTHORIZED_USE_NOTICE = (
    "Authorized diagnostics only: check only hosts you own or have "
    "explicit written permission to test."
)


def port_check(host: str, port: int) -> dict[str, Any]:
    """Attempt a single TCP connect to ``host:port``.

    Returns open/closed, the resolved IP, the well-known service name
    and the measured latency in milliseconds.
    """
    host = host.strip().lower()
    if not is_valid_port(port):
        return {"host": host, "port": port, "error": "Invalid port (1-65535)."}
    if not (is_valid_domain(host) or is_valid_ip(host)):
        return {"host": host, "port": port, "error": "Invalid host."}
    if is_private_target(host):
        return {
            "host": host,
            "port": port,
            "error": "Refused: private/loopback targets are out of scope.",
        }
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror as exc:
        return {"host": host, "port": port, "error": f"DNS resolution failed: {exc}"}

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(SETTINGS.request_timeout)
    try:
        import time

        start = time.monotonic()
        result = sock.connect_ex((ip, port))
        latency_ms = round((time.monotonic() - start) * 1000, 1)
    finally:
        sock.close()

    return {
        "host": host,
        "port": int(port),
        "ip": ip,
        "service": service_name(int(port)),
        "open": result == 0,
        "latency_ms": latency_ms,
        "notice": AUTHORIZED_USE_NOTICE,
        "error": None,
    }
