"""DNS records + WHOIS lookups (defensive diagnostics only).

DNS uses ``dnspython``; WHOIS is implemented with the standard library
``socket`` module against port 43 — no extra WHOIS dependency is needed.
"""

from __future__ import annotations

import re
import socket
from typing import Any

import dns.exception
import dns.resolver

from core.config import SETTINGS
from core.validate import is_valid_domain, normalize_domain
from utils.logger import log

RECORD_TYPES = ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "SOA"]
WHOIS_TIMEOUT = 10.0
_IANA_WHOIS = "whois.iana.org"
_WHOIS_SERVER_RE = re.compile(r"^whois:\s*(\S+)", re.IGNORECASE | re.MULTILINE)


def _query_records(domain: str, rtype: str) -> list[str]:
    """Return the record values for one DNS type, or [] on failure."""
    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = SETTINGS.request_timeout
        answers = resolver.resolve(domain, rtype)
        return sorted(str(r) for r in answers)
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers, dns.exception.Timeout) as exc:
        log.debug("DNS %s %s failed: %s", rtype, domain, exc)
        return []
    except Exception as exc:  # noqa: BLE001 — defensive: never crash the CLI on DNS errors
        log.warning("DNS %s %s unexpected error: %s", rtype, domain, exc)
        return []


def dns_lookup(domain: str) -> dict[str, Any]:
    """Look up common DNS records for ``domain``.

    Returns ``{"domain": ..., "records": {...}, "error": ... | None}``.
    """
    domain = normalize_domain(domain)
    if not is_valid_domain(domain):
        return {"domain": domain, "records": {}, "error": "Invalid domain name."}
    records = {rtype: _query_records(domain, rtype) for rtype in RECORD_TYPES}
    return {"domain": domain, "records": records, "error": None}


def _whois_query(server: str, query: str) -> str:
    """Send one raw WHOIS query to ``server`` and return the response text."""
    with socket.create_connection((server, 43), timeout=WHOIS_TIMEOUT) as sock:
        sock.sendall((query + "\r\n").encode("utf-8", "ignore"))
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", "replace")


def whois_lookup(domain: str) -> dict[str, Any]:
    """WHOIS lookup via raw socket (port 43), following the IANA referral.

    Returns ``{"domain": ..., "registrar": ..., "created": ...,
    "expires": ..., "raw": ...}``. Fields are best-effort: WHOIS output
    formats differ between registrars.
    """
    domain = normalize_domain(domain)
    if not is_valid_domain(domain):
        return {"domain": domain, "error": "Invalid domain name."}
    try:
        raw = _whois_query(_IANA_WHOIS, domain)
        referral = _WHOIS_SERVER_RE.search(raw)
        if referral and referral.group(1).lower() != _IANA_WHOIS:
            raw = _whois_query(referral.group(1), domain)
    except (TimeoutError, OSError) as exc:
        return {"domain": domain, "error": f"WHOIS query failed: {exc}"}

    def field(*names: str) -> str | None:
        for name in names:
            match = re.search(
                rf"^{re.escape(name)}:\s*(.+)$", raw,
                re.IGNORECASE | re.MULTILINE,
            )
            if match:
                return match.group(1).strip()
        return None

    return {
        "domain": domain,
        "registrar": field("Registrar", "Sponsoring Registrar"),
        "created": field("Creation Date", "Created On", "Registered On"),
        "expires": field("Registry Expiry Date", "Expiration Date", "Expiry Date"),
        "name_servers": re.findall(
            r"^Name Server:\s*(.+)$", raw, re.IGNORECASE | re.MULTILINE
        ),
        "raw": raw,
        "error": None,
    }
