"""HTTP security-headers check (httpx).

Fetches a URL and grades the presence of the standard defensive
response headers. Read-only: a single GET, no payloads, no scanning.
"""

from __future__ import annotations

from typing import Any

import httpx

from core.config import SETTINGS
from core.validate import is_valid_url

SECURITY_HEADERS = {
    "strict-transport-security": "HSTS — forces HTTPS",
    "content-security-policy": "CSP — limits what the page may load",
    "x-content-type-options": "Blocks MIME sniffing (nosniff)",
    "x-frame-options": "Blocks clickjacking (DENY/SAMEORIGIN)",
    "referrer-policy": "Controls referrer leakage",
    "permissions-policy": "Restricts browser features (camera, mic, ...)",
    "cross-origin-opener-policy": "Isolates the browsing context",
    "cross-origin-resource-policy": "Controls cross-origin resource loading",
}


def headers_check(url: str) -> dict[str, Any]:
    """GET ``url`` once and score its security headers.

    Returns status code, server, a per-header present/missing map and a
    simple score (present headers / total headers).
    """
    url = url.strip()
    if not is_valid_url(url):
        return {"url": url, "error": "Invalid URL (must be http:// or https://)."}
    try:
        with httpx.Client(
            timeout=SETTINGS.request_timeout, follow_redirects=True,
            trust_env=False,  # ignore raw env (incl. malformed no_proxy entries)
            proxy=SETTINGS.http_proxy,
        ) as client:
            response = client.get(url, headers={"User-Agent": "NetDevBot-CLI/1.0"})
    except httpx.RequestError as exc:
        return {"url": url, "error": f"Request failed: {exc}"}

    lowered = {k.lower(): v for k, v in response.headers.items()}
    findings: dict[str, dict[str, Any]] = {}
    present = 0
    for header, description in SECURITY_HEADERS.items():
        ok = header in lowered
        present += int(ok)
        findings[header] = {
            "present": ok,
            "value": lowered.get(header),
            "description": description,
        }

    return {
        "url": str(response.url),
        "status_code": response.status_code,
        "server": lowered.get("server"),
        "content_type": lowered.get("content-type"),
        "score": f"{present}/{len(SECURITY_HEADERS)}",
        "score_percent": round(present / len(SECURITY_HEADERS) * 100),
        "headers": findings,
        "error": None,
    }
