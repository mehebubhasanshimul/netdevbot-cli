"""Input validation helpers.

Every public entry point (CLI flags, bot commands, interactive menu)
must validate its input through these helpers first. This keeps bad
input, SSRF-style tricks and accidental abuse out of the toolkit.
"""

from __future__ import annotations

import ipaddress
import re

DOMAIN_RE = re.compile(
    r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(\.[A-Za-z0-9-]{1,63}(?<!-))*"
    r"\.[A-Za-z]{2,63}$"
)
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,39}$")
MAX_URL_LEN = 2048
MAX_TARGET_LEN = 253
COMMON_PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 465: "SMTPS",
    587: "SMTP", 993: "IMAPS", 995: "POP3S", 3306: "MySQL",
    5432: "PostgreSQL", 6379: "Redis", 8080: "HTTP-Alt", 8443: "HTTPS-Alt",
}


def is_valid_domain(domain: str) -> bool:
    """Return True for a syntactically valid public domain name."""
    if not domain or len(domain) > MAX_TARGET_LEN:
        return False
    domain = domain.strip().lower()
    if domain.startswith(("http://", "https://")):
        return False
    if ".." in domain or domain.startswith(".") or domain.endswith("."):
        return False
    return bool(DOMAIN_RE.match(domain))


def normalize_domain(domain: str) -> str:
    """Lower-case, strip scheme / path / trailing dot, return the bare host."""
    domain = domain.strip().lower()
    for prefix in ("https://", "http://"):
        domain = domain.removeprefix(prefix)
    domain = domain.split("/")[0].split(":")[0].rstrip(".")
    return domain


def is_valid_url(url: str) -> bool:
    """Return True for an http(s) URL of sane length."""
    if not url or len(url) > MAX_URL_LEN:
        return False
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        return False
    host = url.split("://", 1)[1].split("/")[0].split(":")[0]
    return bool(host) and (is_valid_domain(host) or is_valid_ip(host))


def is_valid_ip(value: str) -> bool:
    """Return True for a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def is_valid_port(port: int | str) -> bool:
    """Return True for a TCP/UDP port number in range 1-65535."""
    try:
        p = int(port)
    except (TypeError, ValueError):
        return False
    return 1 <= p <= 65535


def is_valid_username(username: str) -> bool:
    """Return True for a username safe to use in a public-profile URL."""
    if not username or len(username) > 39:
        return False
    return bool(USERNAME_RE.match(username.strip()))


def is_private_target(host: str) -> bool:
    """Return True if the host resolves to a private/loopback/link-local IP.

    The toolkit is for public diagnostics only. Port checks against
    private infrastructure are refused.
    """
    host = host.strip()
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved
    except ValueError:
        return host.lower() in {"localhost", "0.0.0.0"}


def extract_host(text: str) -> str:
    """Bare host from a domain, a URL, ``host:port`` or ``host/path`` input.

    Strips scheme, ``www.``, path / query / fragment, port and trailing
    dots. ``http://baike.baidu.com`` -> ``baike.baidu.com``.
    """
    raw = (text or "").strip().lower()
    for prefix in ("https://", "http://"):
        if raw.startswith(prefix):
            raw = raw[len(prefix):]
            break
    raw = raw.split("/")[0].split("?")[0].split("#")[0]
    raw = raw.removeprefix("www.")
    if raw.startswith("["):  # IPv6 literal, maybe [::1]:port
        end = raw.find("]")
        if end != -1:
            return raw[1:end]
        return raw
    if raw.count(":") == 1:
        raw = raw.split(":")[0]
    return raw.rstrip(".")


def normalize_url_input(text: str) -> str | None:
    """Full http(s) URL from a URL or a bare domain; None if unusable.

    ``example.com`` -> ``https://example.com``; a full URL is kept as-is.
    """
    raw = (text or "").strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "https://" + raw
    if not is_valid_url(raw):
        return None
    return raw


def parse_host_port(text: str) -> tuple[str, int] | None:
    """Parse ``host port``, ``host:port``, a URL or a bare host.

    Default port: 443 for https / no scheme, 80 for http.
    Returns ``(host, port)`` or None when the input cannot be parsed.
    """
    raw = (text or "").strip()
    if not raw:
        return None
    parts = raw.split()
    if len(parts) > 2:
        return None
    low = raw.lower()
    scheme = (
        "https" if low.startswith("https://")
        else "http" if low.startswith("http://")
        else ""
    )
    if len(parts) == 2:
        host = extract_host(parts[0])
        if not is_valid_port(parts[1]):
            return None
        if not (is_valid_domain(host) or is_valid_ip(host)):
            return None
        return host, int(parts[1])

    token = parts[0]
    body = token
    for prefix in ("https://", "http://"):
        if body.lower().startswith(prefix):
            body = body[len(prefix):]
            break
    body = body.split("/")[0].split("?")[0].split("#")[0]
    port: int | None = None
    if body.startswith("["):  # [ipv6] or [ipv6]:port
        end = body.find("]")
        if end == -1:
            return None
        host = body[1:end]
        rest = body[end + 1:]
        if rest.startswith(":"):
            if not is_valid_port(rest[1:]):
                return None
            port = int(rest[1:])
    elif body.count(":") == 1:
        host, port_raw = body.split(":")
        if not is_valid_port(port_raw):
            return None
        port = int(port_raw)
    else:
        host = body
    host = extract_host(host)
    if not (is_valid_domain(host) or is_valid_ip(host)):
        return None
    if port is None:
        port = 80 if scheme == "http" else 443
    return host, port


def normalize_username_input(text: str) -> str:
    """Username from ``@name``, a profile URL or a bare name."""
    raw = (text or "").strip()
    low = raw.lower()
    for prefix in ("https://", "http://"):
        if low.startswith(prefix):
            raw = raw[len(prefix):]
            break
    if "/" in raw:
        segments = [p for p in raw.split("/") if p]
        raw = segments[-1] if segments else raw
    raw = raw.split("?")[0].split("#")[0].strip().lstrip("@")
    return raw


def service_name(port: int) -> str:
    """Best-known service label for a port number."""
    return COMMON_PORTS.get(port, "unknown")
