"""Public OSINT data collector (defensive / research use only).

Username check: for each site in the curated list, request the public
profile URL and decide existence from the HTTP status code plus an
optional "not found" marker in the page. No logins, no scraping behind
auth, no private data. Rate-limited and sequential by design.

Domain metadata aggregator: combines DNS + WHOIS + SSL + headers into
one public-metadata document.
"""

from __future__ import annotations

import time
from typing import Any

import httpx

from core.config import SETTINGS
from core.validate import is_valid_username
from modules.dnsinfo import dns_lookup, whois_lookup
from modules.headers import headers_check
from modules.sslcheck import ssl_check
from utils.logger import log

# (site name, profile URL template, not-found marker in body, if any)
# A 404 status means "not found" everywhere; the marker catches sites
# that return 200 with a "user does not exist" page instead.
USERNAME_SITES: list[tuple[str, str, str | None]] = [
    ("GitHub", "https://github.com/{u}", "This user does not exist"),
    ("GitLab", "https://gitlab.com/{u}", "This user doesn't exist"),
    ("Reddit", "https://www.reddit.com/user/{u}", "Sorry, nobody on Reddit goes by that name"),
    ("YouTube", "https://www.youtube.com/@{u}", "This channel does not exist"),
    ("TikTok", "https://www.tiktok.com/@{u}", "Couldn't find this account"),
    ("Instagram", "https://www.instagram.com/{u}", "Sorry, this page isn't available"),
    ("X (Twitter)", "https://x.com/{u}", "This account doesn't exist"),
    ("Twitch", "https://www.twitch.tv/{u}", "This channel does not exist"),
    ("Spotify", "https://open.spotify.com/user/{u}", "Page not found"),
    ("Steam", "https://steamcommunity.com/id/{u}", "The specified profile could not be found"),
    ("Pinterest", "https://www.pinterest.com/{u}/", "This account doesn't exist"),
    ("Medium", "https://medium.com/@{u}", "Page not found"),
    ("Telegram", "https://t.me/{u}", "If you have Telegram, you can contact"),
    ("LinkedIn", "https://www.linkedin.com/in/{u}", "Page not found"),
    ("Hacker News", "https://news.ycombinator.com/user?id={u}", "No such user"),
    ("Dribbble", "https://dribbble.com/{u}", "This user does not exist"),
    ("Behance", "https://www.behance.net/{u}", "We couldn't find what you were looking for"),
]

HEADERS = {"User-Agent": "Mozilla/5.0 (NetDevBot-CLI/1.0; public profile check)"}


def _site_status(client: httpx.Client, name: str, template: str,
                 marker: str | None, username: str) -> dict[str, Any]:
    """Check one site; return found / not_found / unknown."""
    url = template.format(u=username)
    try:
        response = client.get(url, headers=HEADERS, follow_redirects=True)
    except httpx.RequestError as exc:
        log.debug("%s check failed: %s", name, exc)
        return {"site": name, "url": url, "status": "unknown",
                "detail": f"request error: {type(exc).__name__}"}
    if response.status_code == 404:
        return {"site": name, "url": url, "status": "not_found",
                "detail": "HTTP 404"}
    if response.status_code >= 400:
        return {"site": name, "url": url, "status": "unknown",
                "detail": f"HTTP {response.status_code}"}
    if marker and marker.lower() in response.text.lower():
        return {"site": name, "url": url, "status": "not_found",
                "detail": "not-found marker in page"}
    if response.status_code == 200:
        return {"site": name, "url": url, "status": "found",
                "detail": "HTTP 200"}
    return {"site": name, "url": url, "status": "unknown",
            "detail": f"HTTP {response.status_code}"}


def username_osint(username: str, delay: float = 0.6) -> dict[str, Any]:
    """Check public-profile existence of ``username`` across ~17 sites.

    Sequential with a small delay between requests (polite, rate-safe).
    """
    username = username.strip()
    if not is_valid_username(username):
        return {"username": username, "error": "Invalid username."}
    results: list[dict[str, Any]] = []
    with httpx.Client(timeout=SETTINGS.request_timeout,
                        trust_env=False,
                        proxy=SETTINGS.http_proxy) as client:  # explicit proxy only
        for name, template, marker in USERNAME_SITES:
            results.append(_site_status(client, name, template, marker, username))
            time.sleep(delay)
    found = [r for r in results if r["status"] == "found"]
    return {
        "username": username,
        "checked": len(results),
        "found_count": len(found),
        "found": found,
        "results": results,
        "note": "Public profile existence only. No private data is collected.",
        "error": None,
    }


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
