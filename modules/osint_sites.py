"""Bundled public-profile site list for the OSINT username checker.

478 public profile URL templates, derived from the MIT-licensed
sherlock-project site list (``sherlock_project/resources/data.json``),
stored in ``osint_sites.json`` next to this module so the checker
works offline. Each entry:

- ``name`` — site name
- ``template`` — profile URL with ``{u}`` for the username
- ``error_type`` — how absence is detected: ``status_code`` (404),
  ``message`` (a "not found" marker in the page) or ``response_url``
  (the site redirects unknown profiles elsewhere)
- ``error_value`` — marker strings (message), redirect target
  (response_url) or None (status_code)
- ``regex`` — optional username pattern the site requires
- ``headers`` — per-site request headers (reserved, currently empty)
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from utils.logger import log

_SITES_PATH = Path(__file__).resolve().parent / "osint_sites.json"


def _load() -> list[dict[str, Any]]:
    """Load and normalise the bundled site list."""
    try:
        data = json.loads(_SITES_PATH.read_text(encoding="utf-8"))
        sites: list[dict[str, Any]] = []
        for entry in data.get("sites", []):
            error_type = entry["error_type"]
            if error_type == "message":
                error_value: Any = tuple(entry.get("error_msg") or [])
            elif error_type == "response_url":
                error_value = entry.get("url_main") or ""
            else:
                error_value = None
            sites.append({
                "name": entry["name"],
                "template": entry["url"],
                "error_type": error_type,
                "error_value": error_value,
                "regex": entry.get("regex"),
                "headers": {},
            })
        if sites:
            return sites
    except (OSError, ValueError) as exc:
        log.warning("Could not load osint_sites.json: %s", exc)
    # Fallback: a small curated list, so the tool still works.
    return [
        {"name": "GitHub", "template": "https://github.com/{u}",
         "error_type": "message",
         "error_value": ("This user does not exist",),
         "regex": None, "headers": {}},
        {"name": "GitLab", "template": "https://gitlab.com/{u}",
         "error_type": "message",
         "error_value": ("This user doesn't exist",),
         "regex": None, "headers": {}},
        {"name": "Reddit", "template": "https://www.reddit.com/user/{u}",
         "error_type": "message",
         "error_value": ("Sorry, nobody on Reddit goes by that name",),
         "regex": None, "headers": {}},
        {"name": "X (Twitter)", "template": "https://x.com/{u}",
         "error_type": "message",
         "error_value": ("This account doesn't exist",),
         "regex": None, "headers": {}},
        {"name": "Telegram", "template": "https://t.me/{u}",
         "error_type": "message",
         "error_value": ("If you have Telegram, you can contact",),
         "regex": None, "headers": {}},
    ]


OSINT_SITES: list[dict[str, Any]] = _load()
