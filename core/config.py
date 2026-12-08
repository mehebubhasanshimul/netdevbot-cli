"""Configuration for NetDevBot-CLI.

All secrets come from environment variables / a local ``.env`` file.
Nothing secret is ever hard-coded. Developed by MEHEBUB HASAN SHIMUL.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


@dataclass
class Settings:
    """Runtime settings, loaded once at startup."""

    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    monitor_interval: int = 300  # seconds between uptime checks
    monitor_urls: list[str] = field(default_factory=list)
    request_timeout: float = 15.0
    http_proxy: str | None = None  # explicit proxy (e.g. sandbox egress); None = direct
    max_concurrent_checks: int = 8
    db_path: Path = BASE_DIR / "exports" / "netdevbot.db"
    export_dir: Path = BASE_DIR / "exports"

    @classmethod
    def load(cls) -> Settings:
        interval_raw = os.getenv("MONITOR_INTERVAL", "300")
        try:
            interval = int(interval_raw)
        except ValueError:
            interval = 300
        interval = max(30, interval)  # never hammer targets

        urls_raw = os.getenv("MONITOR_URLS", "")
        urls = [u.strip() for u in urls_raw.split(",") if u.strip()]

        return cls(
            telegram_bot_token=os.getenv("TELEGRAM_BOT_TOKEN", "").strip(),
            telegram_chat_id=os.getenv("TELEGRAM_CHAT_ID", "").strip(),
            monitor_interval=interval,
            monitor_urls=urls,
            request_timeout=float(os.getenv("REQUEST_TIMEOUT", "15")),
            http_proxy=os.getenv("HTTPS_PROXY") or os.getenv("HTTP_PROXY") or None,
        )


SETTINGS = Settings.load()
VERSION = "1.1.1"
AUTHOR = "MEHEBUB HASAN SHIMUL"
PROJECT_NAME = "NetDevBot-CLI"
