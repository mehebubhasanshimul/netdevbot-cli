"""Async uptime / website status monitor.

Polls a list of URLs every ``interval`` seconds and calls the
``on_change`` callback with an alert dict whenever a site's status
flips (up -> down, down -> up) or on the first failure. The callback
is wired by the caller — the Telegram runner sends the alert to chat,
the CLI prints it. No state is kept in memory beyond the last status.
"""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from typing import Any

import httpx

from core.config import SETTINGS
from utils.logger import log

AlertCallback = Callable[[dict[str, Any]], Awaitable[None]]


class UptimeMonitor:
    """Simple async uptime monitor with change-only alerts."""

    def __init__(self, urls: list[str], interval: int | None = None) -> None:
        self.urls = [u.strip() for u in urls if u.strip()]
        self.interval = interval or SETTINGS.monitor_interval
        self.last_status: dict[str, bool] = {}
        self._running = False

    async def check_once(self) -> dict[str, dict[str, Any]]:
        """One pass over all URLs; returns per-URL status dicts."""
        results: dict[str, dict[str, Any]] = {}
        async with httpx.AsyncClient(
            timeout=SETTINGS.request_timeout, follow_redirects=True,
            trust_env=False,  # ignore raw env (incl. malformed no_proxy entries)
            proxy=SETTINGS.http_proxy,
        ) as client:
            for url in self.urls:
                try:
                    response = await client.get(
                        url, headers={"User-Agent": "NetDevBot-CLI/1.0 (monitor)"}
                    )
                    up = response.status_code < 400
                    results[url] = {
                        "url": url, "up": up,
                        "status_code": response.status_code,
                        "error": None,
                    }
                except httpx.RequestError as exc:
                    results[url] = {
                        "url": url, "up": False, "status_code": None,
                        "error": f"{type(exc).__name__}: {exc}",
                    }
        return results

    async def run(self, on_change: AlertCallback) -> None:
        """Poll forever until cancelled; alert only on status changes."""
        self._running = True
        log.info("Uptime monitor started: %d URL(s), every %ds",
                 len(self.urls), self.interval)
        while self._running:
            try:
                results = await self.check_once()
                for url, result in results.items():
                    previous = self.last_status.get(url)
                    current = result["up"]
                    if previous is None:
                        self.last_status[url] = current
                        continue
                    if current != previous:
                        self.last_status[url] = current
                        await on_change({
                            "url": url,
                            "up": current,
                            "previous_up": previous,
                            "status_code": result["status_code"],
                            "error": result["error"],
                        })
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 — keep the loop alive on transient errors
                log.warning("Monitor pass failed: %s", exc)
            await asyncio.sleep(self.interval)

    def stop(self) -> None:
        """Signal the loop to stop after the current sleep."""
        self._running = False
