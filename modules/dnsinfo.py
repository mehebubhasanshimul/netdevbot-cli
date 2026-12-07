"""DNS records + WHOIS lookups (defensive diagnostics only).

DNS uses ``dnspython``; WHOIS is implemented with the standard library
``socket`` module against port 43 — no extra WHOIS dependency is needed.
"""

from __future__ import annotations

import re
import socket
from concurrent.futures import ThreadPoolExecutor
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
# Public resolvers used as a fallback when the system resolver fails —
# on Termux / mobile data the system resolver is often broken or blocked,
# which used to make every record silently come back empty.
_PUBLIC_NAMESERVERS = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]


def _make_resolver(public: bool) -> dns.resolver.Resolver:
    """Build a resolver: system config, or public nameservers as fallback."""
    resolver = dns.resolver.Resolver(configure=not public)
    if public:
        resolver.nameservers = list(_PUBLIC_NAMESERVERS)
    resolver.lifetime = min(SETTINGS.request_timeout, 5.0)
    return resolver


def _query_records(domain: str, rtype: str) -> tuple[list[str], str | None]:
    """Return (record values, error).

    ``error`` is None when the query worked — even when the domain simply
    has no records of that type. Tries system resolver (UDP), then public
    resolvers (UDP, then TCP) before giving up.
    """
    last_error: str | None = None
    attempts = [False, True]  # system resolver first, public fallback second
    for public in attempts:
        try:
            resolver = _make_resolver(public)
        except Exception as exc:  # noqa: BLE001 — e.g. missing resolv.conf
            last_error = str(exc) or exc.__class__.__name__
            continue
        for tcp in (False, True):
            try:
                answers = resolver.resolve(domain, rtype, tcp=tcp)
                return sorted(str(r) for r in answers), None
            except dns.resolver.NoAnswer:
                return [], None
            except dns.resolver.NXDOMAIN:
                return [], "NXDOMAIN"
            except (dns.exception.Timeout, dns.resolver.NoNameservers,
                    OSError) as exc:
                last_error = str(exc) or exc.__class__.__name__
                continue
            except Exception as exc:  # noqa: BLE001 — never crash on DNS
                last_error = str(exc) or exc.__class__.__name__
                continue
    return [], last_error


def dns_lookup(domain: str) -> dict[str, Any]:
    """Look up common DNS records for ``domain``.

    Record types are queried in parallel. Returns
    ``{"domain": ..., "records": {...}, "error": ... | None}`` — ``error``
    is set when every type failed (network/DNS blocked) or the domain
    does not exist, instead of silently returning empty records.
    """
    domain = normalize_domain(domain)
    if not is_valid_domain(domain):
        return {"domain": domain, "records": {}, "error": "Invalid domain name."}
    with ThreadPoolExecutor(max_workers=len(RECORD_TYPES)) as pool:
        results = dict(zip(
            RECORD_TYPES,
            pool.map(lambda rt: _query_records(domain, rt), RECORD_TYPES),
        ))
    records = {rtype: values for rtype, (values, _) in results.items()}
    errors = {rtype: err for rtype, (_, err) in results.items() if err}
    error: str | None = None
    if all(not v for v in records.values()) and errors:
        first = next(iter(errors.values()))
        if first == "NXDOMAIN":
            error = "Domain does not exist (NXDOMAIN)."
        else:
            error = (
                f"DNS lookup failed ({first}). Check the connection — "
                "on mobile data try Wi-Fi."
            )
    return {"domain": domain, "records": records, "error": error}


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
