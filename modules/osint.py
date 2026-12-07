"""Public OSINT data collector (defensive / research use only).

Username check: for each site in the bundled list (478 public profile
URL templates, derived from the MIT-licensed sherlock-project data —
see ``modules/osint_sites.py`` / ``osint_sites.json``), request the
public profile URL and decide existence from the HTTP status code plus
the site's own "not found" marker. No logins, no scraping behind
auth, no private data — public profile existence only. Checks run
concurrently (~20 at a time) with a short per-site timeout and an
overall cap, and results are cached briefly per username.

Domain metadata aggregator: combines DNS + WHOIS + SSL + headers into
one public-metadata document.
"""

from __future__ import annotations

import asyncio
import re
import time
from collections.abc import Awaitable, Callable
from typing import Any

import httpx

from core.config import SETTINGS
from core.validate import is_valid_username
from modules.dnsinfo import dns_lookup, whois_lookup
from modules.headers import headers_check
from modules.osint_sites import OSINT_SITES
from modules.sslcheck import ssl_check
from utils.logger import log

HEADERS = {"User-Agent": "Mozilla/5.0 (NetDevBot-CLI/1.0; public profile check)"}
MAX_CONCURRENCY = 20
PER_SITE_TIMEOUT = 6.0
OVERALL_TIMEOUT = 75.0
CACHE_TTL = 600.0  # seconds

# Back-compat shape: (site name, profile URL template, not-found marker).
# The marker is the first error message for "message" sites, else None.
USERNAME_SITES: list[tuple[str, str, str | None]] = [
    (site["name"], site["template"],
     site["error_value"][0]
     if site["error_type"] == "message" and site["error_value"] else None)
    for site in OSINT_SITES
]

# username -> (fetched_at_epoch, result dict). Short TTL, memory only.
_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}


def _empty_result(username: str, error: str) -> dict[str, Any]:
    """Result shape for a rejected run (e.g. invalid username)."""
    return {
        "username": username,
        "checked": 0,
        "found_count": 0,
        "unknown_count": 0,
        "skipped": 0,
        "timed_out": False,
        "found": [],
        "unknown": [],
        "results": [],
        "note": "Public profile existence only. No private data is collected.",
        "error": error,
    }


def _decide(site: dict[str, Any], url: str,
            response: httpx.Response | None,
            error: str | None) -> dict[str, Any]:
    """Decide found / not_found / unknown for one site's response."""
    base = {"site": site["name"], "url": url}
    if error is not None or response is None:
        return {**base, "status": "unknown", "detail": error or "no response"}
    if response.status_code == 404:
        return {**base, "status": "not_found", "detail": "HTTP 404"}
    if response.status_code in (403, 429):
        return {**base, "status": "unknown",
                "detail": f"blocked (HTTP {response.status_code})"}
    if response.status_code >= 400:
        return {**base, "status": "unknown",
                "detail": f"HTTP {response.status_code}"}
    error_type = site.get("error_type", "status_code")
    if error_type == "response_url":
        # The site redirects unknown profiles elsewhere; a changed final
        # URL means "does not exist" (Sherlock's response_url rule).
        final_url = str(response.url)
        if final_url != url:
            return {**base, "status": "not_found",
                    "detail": "redirected (profile URL changed)"}
        return {**base, "status": "found", "detail": "HTTP 200"}
    if error_type == "message":
        body = response.text.lower()
        markers = site.get("error_value") or site.get("error_msg") or []
        for marker in markers:
            if marker.lower() in body:
                return {**base, "status": "not_found",
                        "detail": "not-found marker in page"}
        return {**base, "status": "found", "detail": "HTTP 200"}
    # status_code: a 200 here means the profile exists.
    return {**base, "status": "found", "detail": "HTTP 200"}


async def _check_one(client: httpx.AsyncClient, semaphore: asyncio.Semaphore,
                     site: dict[str, Any], username: str) -> dict[str, Any] | None:
    """Check one site; None when the site's username pattern rejects it."""
    regex = site.get("regex")
    if regex:
        try:
            if not re.search(regex, username):
                return None
        except re.error:
            pass
    url = (site.get("template") or site.get("url") or "").format(u=username)
    async with semaphore:
        try:
            response = await client.get(
                url, headers={**HEADERS, **(site.get("headers") or {})},
                follow_redirects=True, timeout=PER_SITE_TIMEOUT,
            )
        except httpx.RequestError as exc:
            log.debug("%s check failed: %s", site["name"], exc)
            return _decide(site, url, None,
                           f"request error: {type(exc).__name__}")
        return _decide(site, url, response, None)


async def username_osint_async(
    username: str,
    *,
    transport: httpx.AsyncHTTPTransport | None = None,
    overall_timeout: float = OVERALL_TIMEOUT,
    on_progress: Callable[[int, int], Awaitable[None] | None] | None = None,
) -> dict[str, Any]:
    """Check public-profile existence of ``username`` across 400+ sites.

    Concurrent (max ~20 at a time), per-site timeout ~6s, overall cap
    ~75s — a run that hits the cap reports the sites it did finish.
    ``on_progress(done, total)`` is called as sites are resolved.
    """
    username = username.strip()
    if not is_valid_username(username):
        return _empty_result(username, "Invalid username.")
    # Cache per site-list identity as well as username: callers (tests)
    # may swap OSINT_SITES, and a stale result from another list would be
    # wrong. In production the list object never changes, so caching works.
    cache_key = (username, id(OSINT_SITES))
    cached = _CACHE.get(cache_key)
    if cached and time.monotonic() - cached[0] < CACHE_TTL:
        return cached[1]

    total = len(OSINT_SITES)
    semaphore = asyncio.Semaphore(MAX_CONCURRENCY)
    results: list[dict[str, Any]] = []
    skipped = 0
    timed_out = False
    done_count = 0
    # A caller-supplied transport (tests) must win over the proxy:
    # httpx routes http(s) URLs through proxy mounts otherwise, which
    # would bypass the mock transport entirely.
    client_kwargs: dict[str, Any] = {
        "timeout": SETTINGS.request_timeout,
        "trust_env": False,
        "limits": httpx.Limits(max_connections=40, max_keepalive_connections=20),
    }
    if transport is not None:
        client_kwargs["transport"] = transport
    else:
        client_kwargs["proxy"] = SETTINGS.http_proxy
    async with httpx.AsyncClient(**client_kwargs) as client:
        async def _tracked(site: dict[str, Any]) -> dict[str, Any] | None:
            nonlocal done_count
            outcome = await _check_one(client, semaphore, site, username)
            done_count += 1
            if on_progress is not None:
                maybe_coro = on_progress(done_count, total)
                if asyncio.iscoroutine(maybe_coro):
                    await maybe_coro
            return outcome

        tasks = [
            asyncio.ensure_future(_tracked(site))
            for site in OSINT_SITES
        ]
        try:
            done, pending = await asyncio.wait(
                tasks, timeout=overall_timeout,
                return_when=asyncio.ALL_COMPLETED,
            )
        except asyncio.CancelledError:
            for task in tasks:
                task.cancel()
            raise
        if pending:
            timed_out = True
            for task in pending:
                task.cancel()
        for task in done:
            outcome = task.result()
            if outcome is None:
                skipped += 1
            else:
                results.append(outcome)
    found = [r for r in results if r["status"] == "found"]
    unknown = [r for r in results if r["status"] == "unknown"]
    result = {
        "username": username,
        "checked": len(results),
        "found_count": len(found),
        "unknown_count": len(unknown),
        "skipped": skipped,
        "timed_out": timed_out,
        "found": found,
        "unknown": unknown,
        "results": results,
        "note": "Public profile existence only. No private data is collected.",
        "error": None,
    }
    _CACHE[cache_key] = (time.monotonic(), result)
    return result


def username_osint(
    username: str,
    *,
    transport: httpx.AsyncHTTPTransport | None = None,
    overall_timeout: float = OVERALL_TIMEOUT,
) -> dict[str, Any]:
    """Sync wrapper for :func:`username_osint_async` (CLI + bot threads)."""
    return asyncio.run(username_osint_async(
        username, transport=transport, overall_timeout=overall_timeout,
    ))


# Short alias for callers/tests using the short name; the checker
# itself iterates OSINT_SITES.
SITES: list[dict[str, Any]] = OSINT_SITES

# Alias kept for callers/tests that use the check_* name.
check_username_async = username_osint_async

MAX_OSINT_SHOWN = 20  # max found sites listed in a Telegram summary box


def osint_summary_lines(result: dict[str, Any]) -> list[str]:
    """Bengali summary lines for an OSINT result (found profiles only)."""
    found = result.get("found", [])
    results = result.get("results", [])
    not_found = sum(1 for r in results if r.get("status") == "not_found")
    unknown = sum(1 for r in results if r.get("status") == "unknown")
    lines = [
        f"✅ পাওয়া গেছে: {result.get('found_count', len(found))}টি",
        f"❌ পাওয়া যায়নি: {not_found}টি",
        f"❓ চেক করা যায়নি: {unknown}টি",
        f"মোট চেক: {result.get('checked', len(results))}টি সাইট",
        "",
    ]
    if found:
        shown = found[:MAX_OSINT_SHOWN]
        lines += [f"✅ {f['site']}: {f['url']}" for f in shown]
        if len(found) > MAX_OSINT_SHOWN:
            lines.append(f"…আরও {len(found) - MAX_OSINT_SHOWN}টি প্রোফাইল পাওয়া গেছে")
    else:
        lines.append("কোনো পাবলিক প্রোফাইল পাওয়া যায়নি।")
    lines += ["", "📦 পুরো রিপোর্ট: /export"]
    return lines


def domain_osint(domain: str) -> dict[str, Any]:
    """Aggregate public metadata about a domain: DNS + WHOIS + SSL + headers."""
    url = f"https://{domain.strip().lower()}"
    return {
        "domain": domain,
        "dns": dns_lookup(domain),
        "whois": whois_lookup(domain),
        "ssl": ssl_check(domain),
        "headers": headers_check(url),
        "error": None,
    }
