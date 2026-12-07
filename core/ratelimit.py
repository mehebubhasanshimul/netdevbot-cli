"""Tiny in-memory rate limiter (no external dependency).

Token-bucket style: at most ``max_calls`` within ``window_seconds``
per key (e.g. one Telegram user id, or one CLI invocation).
"""

from __future__ import annotations

import time
from collections import defaultdict


class RateLimiter:
    """Per-key sliding-window rate limiter."""

    def __init__(self, max_calls: int = 10, window_seconds: int = 60) -> None:
        self.max_calls = max_calls
        self.window_seconds = window_seconds
        self._calls: dict[str, list[float]] = defaultdict(list)

    def allow(self, key: str) -> bool:
        """Return True and record the call if the key is within budget."""
        now = time.monotonic()
        window_start = now - self.window_seconds
        recent = [t for t in self._calls[key] if t > window_start]
        if len(recent) >= self.max_calls:
            self._calls[key] = recent
            return False
        recent.append(now)
        self._calls[key] = recent
        return True

    def seconds_until_reset(self, key: str) -> int:
        """Seconds until the oldest call in the window expires."""
        now = time.monotonic()
        calls = self._calls.get(key, [])
        if not calls:
            return 0
        oldest = min(calls)
        return max(0, int(self.window_seconds - (now - oldest)))


# Shared limiter instances -------------------------------------------------
# Bot users: 10 commands per minute. CLI runs: generous, 60 per minute.
BOT_LIMITER = RateLimiter(max_calls=10, window_seconds=60)
CLI_LIMITER = RateLimiter(max_calls=60, window_seconds=60)
