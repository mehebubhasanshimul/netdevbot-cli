"""Clean web metadata / article scraper (httpx + BeautifulSoup4).

Extracts title, meta tags, headings, links and readable article text
from public pages. Respects the page as-is: one GET, no forms, no
login, no JavaScript execution. Save the result with the storage module.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urljoin

import httpx
from bs4 import BeautifulSoup

from core.config import SETTINGS
from core.validate import is_valid_url

MAX_LINKS = 200
MAX_TEXT_CHARS = 20000


def scrape_url(url: str) -> dict[str, Any]:
    """Scrape metadata and readable text from a public ``url``."""
    url = url.strip()
    if not is_valid_url(url):
        return {"url": url, "error": "Invalid URL (must be http:// or https://)."}
    try:
        with httpx.Client(
            timeout=SETTINGS.request_timeout, follow_redirects=True,
            trust_env=False,  # ignore raw env (incl. malformed no_proxy entries)
            proxy=SETTINGS.http_proxy,
        ) as client:
            response = client.get(
                url, headers={"User-Agent": "NetDevBot-CLI/1.0 (metadata scraper)"}
            )
            response.raise_for_status()
    except httpx.RequestError as exc:
        return {"url": url, "error": f"Request failed: {exc}"}
    except httpx.HTTPStatusError as exc:
        return {"url": url, "error": f"HTTP {exc.response.status_code}"}

    soup = BeautifulSoup(response.text, "html.parser")
    for tag in soup(["script", "style", "noscript", "svg"]):
        tag.decompose()

    title = soup.title.string.strip() if soup.title and soup.title.string else ""

    meta: dict[str, str] = {}
    for tag in soup.find_all("meta"):
        name = tag.get("name") or tag.get("property") or tag.get("itemprop")
        content = tag.get("content")
        if name and content:
            meta[name.strip()] = content.strip()

    headings = {
        level: [h.get_text(" ", strip=True) for h in soup.find_all(level)][:20]
        for level in ("h1", "h2", "h3")
    }

    links: list[dict[str, str]] = []
    seen: set[str] = set()
    for a in soup.find_all("a", href=True):
        href = urljoin(url, a["href"]).split("#")[0]
        if href in seen or not href.startswith(("http://", "https://")):
            continue
        seen.add(href)
        links.append({"text": a.get_text(" ", strip=True)[:80], "href": href})
        if len(links) >= MAX_LINKS:
            break

    article = soup.find("article") or soup.find("main") or soup.body
    text = ""
    if article is not None:
        paragraphs = [
            p.get_text(" ", strip=True)
            for p in article.find_all("p")
            if p.get_text(strip=True)
        ]
        text = "\n\n".join(paragraphs)
    text = re.sub(r"\n{3,}", "\n\n", text)[:MAX_TEXT_CHARS]

    return {
        "url": str(response.url),
        "status_code": response.status_code,
        "title": title,
        "description": meta.get("description", ""),
        "meta": meta,
        "headings": headings,
        "links": links,
        "link_count": len(links),
        "text": text,
        "word_count": len(text.split()),
        "error": None,
    }
