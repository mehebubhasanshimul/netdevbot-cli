"""SSL/TLS certificate expiry checker (stdlib ``ssl`` + ``socket``)."""

from __future__ import annotations

import socket
import ssl
from datetime import UTC, datetime
from typing import Any

from core.config import SETTINGS
from core.validate import is_valid_domain, normalize_domain


def _parse_cert_date(value: str) -> datetime:
    """Parse an OpenSSL-style date, e.g. 'Jan  1 00:00:00 2030 GMT'."""
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=UTC
    )


def ssl_check(domain: str, port: int = 443) -> dict[str, Any]:
    """Fetch the TLS certificate of ``domain`` and report its validity.

    Returns issuer, subject, validity window, days remaining and a
    status of ``valid`` / ``expiring_soon`` (<= 30 days) / ``expired``.
    """
    domain = normalize_domain(domain)
    if not is_valid_domain(domain):
        return {"domain": domain, "error": "Invalid domain name."}
    context = ssl.create_default_context()
    try:
        with socket.create_connection(
            (domain, port), timeout=SETTINGS.request_timeout
        ) as raw_sock, context.wrap_socket(raw_sock, server_hostname=domain) as sock:
            cert = sock.getpeercert()
    except ssl.SSLCertVerificationError as exc:
        return {"domain": domain, "error": f"Certificate verification failed: {exc}"}
    except (TimeoutError, OSError) as exc:
        return {"domain": domain, "error": f"Connection failed: {exc}"}

    def _name(entry: tuple) -> str:
        return ", ".join(f"{k}={v}" for k, v in (dict(part) for part in entry))

    not_before = _parse_cert_date(cert["notBefore"])
    not_after = _parse_cert_date(cert["notAfter"])
    now = datetime.now(UTC)
    days_left = (not_after - now).days
    if now > not_after:
        status = "expired"
    elif days_left <= 30:
        status = "expiring_soon"
    else:
        status = "valid"

    sans = []
    for key, value in cert.get("subjectAltName", []):
        if key == "DNS":
            sans.append(value)

    return {
        "domain": domain,
        "port": port,
        "issuer": _name(cert.get("issuer", ())),
        "subject": _name(cert.get("subject", ())),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": days_left,
        "san": sans,
        "status": status,
        "error": None,
    }
