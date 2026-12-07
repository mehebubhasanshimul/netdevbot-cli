"""Telegram bot command handlers (python-telegram-bot v20+, async).

Every diagnostic command runs the exact same module the CLI uses —
the bot is a remote front-end, not a second implementation. All
handlers are rate-limited per user and validate input first.

Presentation: every result is rendered in a professional monospace
"glass box" (``tg_box``) with the developer credit in the footer, and
/start plays a short animated boot sequence by editing one message.
"""

from __future__ import annotations

import asyncio
import textwrap

from telegram import Update
from telegram.ext import ContextTypes

from core.config import AUTHOR, PROJECT_NAME, SETTINGS, VERSION
from core.ratelimit import BOT_LIMITER
from core.validate import (
    is_valid_domain,
    is_valid_ip,
    is_valid_port,
    is_valid_url,
    is_valid_username,
    normalize_domain,
)
from modules.dnsinfo import dns_lookup, whois_lookup
from modules.headers import headers_check
from modules.osint import username_osint
from modules.portcheck import AUTHORIZED_USE_NOTICE, port_check
from modules.scraper import scrape_url
from modules.sslcheck import ssl_check
from modules.storage import export_all_json, generate_report, save_result
from utils.output import export_json, export_markdown, slugify, utc_now_iso

CREDIT_NAME = "MEHEBUB HASAN SHIMUL"
BOX_W = 38  # inner content width of the result box


def tg_box(title: str, lines: list[str], credit: bool = True) -> str:
    """Render ``lines`` in a professional monospace box with a credit footer.

    The whole box is one Markdown code fence, so it renders in a fixed-width
    font on every Telegram client. Long lines are wrapped to the box width.
    """
    body: list[str] = []
    for line in lines:
        if line == "":
            body.append("")
        else:
            body.extend(textwrap.wrap(line, width=BOX_W) or [""])
    top = "╔" + "═" * (BOX_W + 2) + "╗"
    sep = "╠" + "═" * (BOX_W + 2) + "╣"
    bottom = "╚" + "═" * (BOX_W + 2) + "╝"

    def row(text: str = "") -> str:
        return "║ " + text[:BOX_W].ljust(BOX_W) + " ║"

    out = ["```", top, row(title.center(BOX_W)), sep]
    out += [row(line) for line in body]
    if credit:
        out += [sep, row("👨‍💻 Developed by".center(BOX_W)),
                row(CREDIT_NAME.center(BOX_W))]
    out += [bottom, "```"]
    return "\n".join(out)


# Animated boot sequence for /start: one message, edited frame by frame.
WELCOME_FRAMES = [
    "⚡ *NETDEVBOT-CLI*\n\n▓░░░░░░░░░ 10%\n`Booting systems…`",
    "⚡ *NETDEVBOT-CLI*\n\n▓▓▓▓▓░░░░░ 50%\n`Loading modules…`",
    "⚡ *NETDEVBOT-CLI*\n\n▓▓▓▓▓▓▓▓▓░ 90%\n`Connecting to Telegram…`",
]


def welcome_box() -> str:
    """Final /start card: logo, features, commands, credit — in a box."""
    return tg_box(f"⚡ {PROJECT_NAME} v{VERSION}", [
        "CYBER TEAM HELP",
        "",
        "🛡️ Network diagnostics, OSINT &",
        "developer utilities — from Telegram.",
        "",
        "/check <domain> — DNS + WHOIS",
        "/ssl <domain> — SSL expiry",
        "/headers <url> — security headers",
        "/port <host> <port> — port check",
        "/scrape <url> — page metadata",
        "/osint <username> — profile check",
        "/export — export saved results",
        "/monitor add <url> — watch a site",
        "/monitor list — watched sites",
        "/monitor remove <url> — unwatch",
        "",
        "⚠️ Authorized & educational use",
        "only. Check only targets you own",
        "or have permission to test.",
    ])


MONITOR_URLS: list[str] = list(SETTINGS.monitor_urls)


def _rate_limited(update: Update) -> str | None:
    """Return an error message if the user is over the rate limit."""
    user_id = str(update.effective_user.id) if update.effective_user else "anon"
    if BOT_LIMITER.allow(user_id):
        return None
    wait = BOT_LIMITER.seconds_until_reset(user_id)
    return f"⏳ Too many requests. Please wait about {wait}s and try again."


async def _reply(update: Update, text: str) -> None:
    await update.message.reply_text(text, parse_mode="Markdown")


async def _run_blocking(func, *args):
    """Run a sync module function without blocking the bot loop."""
    return await asyncio.to_thread(func, *args)


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /start: animated boot sequence, then the welcome box."""
    msg = await update.message.reply_text(
        WELCOME_FRAMES[0], parse_mode="Markdown"
    )
    for frame in WELCOME_FRAMES[1:]:
        await asyncio.sleep(0.5)
        try:
            await msg.edit_text(frame, parse_mode="Markdown")
        except Exception:  # noqa: BLE001 — a failed edit must not kill /start
            break
    await asyncio.sleep(0.4)
    try:
        await msg.edit_text(welcome_box(), parse_mode="Markdown")
    except Exception:  # noqa: BLE001 — fall back to a fresh message
        await _reply(update, welcome_box())


async def check_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /check <domain>: DNS + WHOIS."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    if not context.args:
        await _reply(update, "Usage: `/check example.com`")
        return
    domain = normalize_domain(context.args[0])
    if not is_valid_domain(domain):
        await _reply(update, "❌ Invalid domain name.")
        return
    dns = await _run_blocking(dns_lookup, domain)
    whois = await _run_blocking(whois_lookup, domain)
    save_result("dns", domain, {"dns": dns, "whois": whois})
    lines = []
    for rtype, values in dns["records"].items():
        lines.append(f"{rtype}: " + (", ".join(values) if values else "—"))
    lines.append("")
    lines.append(f"Registrar: {whois.get('registrar') or '—'}")
    lines.append(f"Created: {whois.get('created') or '—'}")
    lines.append(f"Expires: {whois.get('expires') or '—'}")
    if dns.get("error"):
        lines.append("")
        lines.append(f"⚠️ {dns['error']}")
    if whois.get("error"):
        lines.append("")
        lines.append(f"⚠️ {whois['error']}")
    await _reply(update, tg_box(f"🔍 DNS + WHOIS — {domain}", lines))


async def ssl_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /ssl <domain>: certificate expiry."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    if not context.args:
        await _reply(update, "Usage: `/ssl example.com`")
        return
    domain = normalize_domain(context.args[0])
    if not is_valid_domain(domain):
        await _reply(update, "❌ Invalid domain name.")
        return
    result = await _run_blocking(ssl_check, domain)
    save_result("ssl", domain, result)
    if result.get("error"):
        await _reply(update, f"❌ {result['error']}")
        return
    emoji = {"valid": "✅", "expiring_soon": "⚠️", "expired": "⛔"}.get(
        result["status"], "❓"
    )
    await _reply(update, tg_box(f"{emoji} SSL — {domain}", [
        f"Status: {result['status']}",
        f"Issuer: {result['issuer']}",
        f"Valid until: {result['not_after']}",
        f"Days remaining: {result['days_remaining']}",
        f"SANs: {', '.join(result['san']) or '—'}",
    ]))


async def headers_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /headers <url>: security headers score."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    if not context.args:
        await _reply(update, "Usage: `/headers https://example.com`")
        return
    url = context.args[0]
    if not is_valid_url(url):
        await _reply(update, "❌ Invalid URL (must start with http:// or https://).")
        return
    result = await _run_blocking(headers_check, url)
    save_result("headers", url, result)
    if result.get("error"):
        await _reply(update, f"❌ {result['error']}")
        return
    lines = [
        f"Score: {result['score']} ({result['score_percent']}%)",
        "",
    ]
    for header, info in result["headers"].items():
        mark = "✅" if info["present"] else "❌"
        lines.append(f"{mark} {header}")
    await _reply(update, tg_box(f"🛡️ Security headers", lines))


async def port_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /port <host> <port>: authorized availability check."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    if len(context.args) != 2:
        await _reply(update, "Usage: `/port example.com 443`")
        return
    host, port_raw = context.args
    if not is_valid_port(port_raw):
        await _reply(update, "❌ Invalid port (1-65535).")
        return
    if not (is_valid_domain(host) or is_valid_ip(host)):
        await _reply(update, "❌ Invalid host.")
        return
    result = await _run_blocking(port_check, host, int(port_raw))
    save_result("port", f"{host}:{port_raw}", result)
    if result.get("error"):
        await _reply(update, f"❌ {result['error']}")
        return
    state = "🟢 OPEN" if result["open"] else "🔴 CLOSED"
    await _reply(update, tg_box(f"{state} {result['host']}:{result['port']}", [
        f"Service: {result['service']}",
        f"IP: {result['ip']}",
        f"Latency: {result['latency_ms']} ms",
        "",
        AUTHORIZED_USE_NOTICE,
    ]))


async def scrape_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /scrape <url>: metadata + article text, saved as files."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    if not context.args:
        await _reply(update, "Usage: `/scrape https://example.com`")
        return
    url = context.args[0]
    if not is_valid_url(url):
        await _reply(update, "❌ Invalid URL (must start with http:// or https://).")
        return
    result = await _run_blocking(scrape_url, url)
    if result.get("error"):
        await _reply(update, f"❌ {result['error']}")
        return
    save_result("scrape", url, result)
    slug = slugify(url.replace("https://", "").replace("http://", ""))
    json_path = export_json(
        result, SETTINGS.export_dir / f"scrape_{slug}.json"
    )
    md_path = export_markdown(
        f"Scrape — {url}",
        {
            "Meta": {"Title": result["title"], "Description": result["description"]},
            "Links": [f"{l['text']} — {l['href']}" for l in result["links"][:20]],
            "Text": result["text"][:3000],
        },
        SETTINGS.export_dir / f"scrape_{slug}.md",
    )
    await _reply(update, tg_box("📰 Scraped page", [
        f"Title: {result['title'] or '—'}",
        f"Links: {result['link_count']}  ·  Words: {result['word_count']}",
        "",
        f"Saved: {json_path.name}",
        f"and {md_path.name} in exports/",
    ]))


async def osint_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /osint <username>: public profile existence check."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    if not context.args:
        await _reply(update, "Usage: `/osint someusername`")
        return
    username = context.args[0]
    if not is_valid_username(username):
        await _reply(update, "❌ Invalid username (letters, digits, _ . - only).")
        return
    await _reply(update, f"🔎 Checking public profiles for `{username}`…")
    result = await _run_blocking(username_osint, username)
    save_result("osint", username, result)
    found = result["found"]
    lines = [f"Found on {result['found_count']} of {result['checked']} sites", ""]
    lines += [f"✅ {f['site']}: {f['url']}" for f in found] or ["No public profiles found."]
    await _reply(update, tg_box(f"🧑‍💻 OSINT — {username}", lines))


async def export_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /export: dump stored results as JSON + Markdown report."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    json_path = export_all_json()
    report_path = generate_report()
    await _reply(update, tg_box("📦 Export ready", [
        f"JSON: {json_path.name}",
        f"Report: {report_path.name}",
        "",
        f"Exported at {utc_now_iso()}",
    ]))


async def monitor_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /monitor add|list|remove <url>."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    if not context.args:
        await _reply(update, "Usage: `/monitor add <url>` · `/monitor list` · `/monitor remove <url>`")
        return
    action = context.args[0].lower()
    if action == "list":
        if not MONITOR_URLS:
            await _reply(update, "No sites are being monitored. Add one with `/monitor add <url>`.")
        else:
            lines = ["Monitored sites:", ""]
            lines += [f"• {u}" for u in MONITOR_URLS]
            await _reply(update, tg_box("📡 Monitor", lines))
        return
    if action == "add" and len(context.args) == 2:
        url = context.args[1]
        if not is_valid_url(url):
            await _reply(update, "❌ Invalid URL.")
            return
        if url in MONITOR_URLS:
            await _reply(update, f"`{url}` is already monitored.")
            return
        MONITOR_URLS.append(url)
        await _reply(update, tg_box("📡 Monitor", [
            f"Now monitoring {url}",
            f"Checks every {SETTINGS.monitor_interval}s.",
        ]))
        return
    if action == "remove" and len(context.args) == 2:
        url = context.args[1]
        if url in MONITOR_URLS:
            MONITOR_URLS.remove(url)
            await _reply(update, tg_box("📡 Monitor", [f"Stopped monitoring {url}."]))
        else:
            await _reply(update, f"`{url}` is not in the monitor list.")
        return
    await _reply(update, "Usage: `/monitor add <url>` · `/monitor list` · `/monitor remove <url>`")
