"""Telegram bot entry point: starts the bot + background uptime monitor.

Run with ``python main.py --bot``. Requires TELEGRAM_BOT_TOKEN in .env.
The monitor loop runs concurrently and sends instant alerts to the
configured chat (TELEGRAM_CHAT_ID) when a watched site goes up/down.
"""

from __future__ import annotations

import asyncio
from typing import Any

from telegram.ext import (
    Application,
    CallbackQueryHandler,
    CommandHandler,
    MessageHandler,
    filters,
)

from bot.handlers import (
    MONITOR_URLS,
    check_cmd,
    export_cmd,
    decode_cmd,
    encode_cmd,
    hash_cmd,
    headers_cmd,
    help_cmd,
    ipinfo_cmd,
    monitor_cmd,
    on_button,
    on_text,
    osint_cmd,
    password_cmd,
    ping_cmd,
    port_cmd,
    scrape_cmd,
    ssl_cmd,
    start,
)
from core.config import SETTINGS
from modules.monitor import UptimeMonitor
from utils.health import start_health_server
from utils.logger import log


async def _alert_to_chat(app: Application, alert: dict[str, Any]) -> None:
    """Send a monitor alert to the configured chat id."""
    chat_id = SETTINGS.telegram_chat_id
    if not chat_id:
        log.warning("Monitor alert (no TELEGRAM_CHAT_ID set): %s", alert)
        return
    state = "🟢 BACK ONLINE" if alert["up"] else "🔴 DOWN"
    text = (
        f"{state} — {alert['url']}\n"
        f"Status code: {alert['status_code']}\n"
        f"{alert['error'] or ''}"
    ).strip()
    try:
        await app.bot.send_message(chat_id=chat_id, text=text)
    except Exception as exc:  # noqa: BLE001 — never kill the monitor loop on a send error
        log.warning("Failed to send monitor alert: %s", exc)


async def run_bot() -> None:
    """Build the application, register handlers, start polling + monitor."""
    token = SETTINGS.telegram_bot_token
    if not token:
        raise RuntimeError(
            "TELEGRAM_BOT_TOKEN is not set. Copy .env.example to .env "
            "and add your bot token first."
        )
    # Health endpoint (GET / and /health) so a hosted deploy can be pinged
    # by a 3rd-party cron job to stay awake on a free plan. Harmless locally.
    start_health_server()
    app = Application.builder().token(token).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(CommandHandler("help", help_cmd))
    app.add_handler(CommandHandler("check", check_cmd))
    app.add_handler(CommandHandler("ssl", ssl_cmd))
    app.add_handler(CommandHandler("headers", headers_cmd))
    app.add_handler(CommandHandler("port", port_cmd))
    app.add_handler(CommandHandler("ping", ping_cmd))
    app.add_handler(CommandHandler("ipinfo", ipinfo_cmd))
    app.add_handler(CommandHandler("scrape", scrape_cmd))
    app.add_handler(CommandHandler("osint", osint_cmd))
    app.add_handler(CommandHandler("password", password_cmd))
    app.add_handler(CommandHandler("hash", hash_cmd))
    app.add_handler(CommandHandler("encode", encode_cmd))
    app.add_handler(CommandHandler("decode", decode_cmd))
    app.add_handler(CommandHandler("export", export_cmd))
    app.add_handler(CommandHandler("monitor", monitor_cmd))
    # Button menu (no slash commands needed) + plain-text tool input.
    app.add_handler(CallbackQueryHandler(on_button))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, on_text))

    monitor = UptimeMonitor(MONITOR_URLS)

    async def _monitor_task() -> None:
        async def on_change(alert: dict[str, Any]) -> None:
            await _alert_to_chat(app, alert)

        await monitor.run(on_change)

    async with app:
        log.info("NetDevBot-CLI bot starting (developer: MEHEBUB HASAN SHIMUL)")
        await app.initialize()
        await app.start()
        monitor_task = asyncio.create_task(_monitor_task())
        try:
            await app.updater.start_polling()
            await asyncio.Event().wait()  # run until cancelled
        finally:
            monitor.stop()
            monitor_task.cancel()
            await app.updater.stop()
            await app.stop()
            await app.shutdown()
