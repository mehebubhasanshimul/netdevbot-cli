"""TCP latency probe — ping over TCP connect (no ICMP needed).

Sends several TCP connects to ``host:port`` and reports min / avg /
max latency plus packet loss. Same authorized-use rules as the port
checker: only hosts you own or have permission to test.
"""

from __future__ import annotations

import socket
import time
from typing import Any

from core.config import SETTINGS
from core.validate import (
    extract_host,
    is_private_target,
    is_valid_domain,
    is_valid_ip,
    is_valid_port,
    service_name,
)

DEFAULT_ATTEMPTS = 4


def ping_check(host: str, port: int = 443, attempts: int = DEFAULT_ATTEMPTS) -> dict[str, Any]:
    """Probe ``host:port`` with ``attempts`` TCP connects.

    Returns sent/received counts, loss %, and min/avg/max latency in ms.
    """
    host = extract_host(host)
    if not is_valid_port(port):
        return {"host": host, "port": port, "error": "Invalid port (1-65535)."}
    if not (is_valid_domain(host) or is_valid_ip(host)):
        return {"host": host, "port": port, "error": "Invalid host."}
    if is_private_target(host):
        return {
            "host": host, "port": port,
            "error": "Refused: private/loopback targets are out of scope.",
        }
    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror as exc:
        return {"host": host, "port": port, "error": f"DNS resolution failed: {exc}"}

    attempts = max(1, min(attempts, 10))
    timeout = min(SETTINGS.request_timeout, 5.0)
    latencies: list[float] = []
    for _ in range(attempts):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            start = time.monotonic()
            if sock.connect_ex((ip, int(port))) == 0:
                latencies.append(round((time.monotonic() - start) * 1000, 1))
        except OSError:
            pass
        finally:
            sock.close()

    received = len(latencies)
    return {
        "host": host,
        "port": int(port),
        "ip": ip,
        "service": service_name(int(port)),
        "sent": attempts,
        "received": received,
        "loss_percent": round((attempts - received) / attempts * 100, 1),
        "min_ms": min(latencies) if latencies else None,
        "avg_ms": round(sum(latencies) / len(latencies), 1) if latencies else None,
        "max_ms": max(latencies) if latencies else None,
        "reachable": received > 0,
        "error": None if received else (
            f"No reply from {host}:{port} after {attempts} attempts "
            "(port closed or host unreachable)."
        ),
    }
