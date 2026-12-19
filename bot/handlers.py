"""Telegram bot command handlers (python-telegram-bot v20+, async).

Every diagnostic command runs the exact same module the CLI uses —
the bot is a remote front-end, not a second implementation. All
handlers are rate-limited per user and validate input first.

Presentation: every result is rendered in a professional monospace
"glass box" (``tg_box``) with the developer credit in the footer, and
/start plays a short animated boot sequence by editing one message.

No typing needed: /start shows an inline button menu. Tapping a tool
button asks for the target (just type the domain / URL / username —
no slash command), and the result comes back in a box with a
"Back to Menu" button. ``on_button`` / ``on_text`` implement that flow.

Input is lenient on purpose: a URL, a bare domain, ``host:port``,
``@username`` and similar everyday forms are all accepted — the bot
normalises them instead of answering with a bare "Usage:" line. A
wrong input gets a Bengali hint box and the bot waits for a retry
(no need to tap the button again).

This is a PUBLIC bot: anyone can use it, no channel join or share
gate anywhere.
"""

from __future__ import annotations

import asyncio
import re
import textwrap
from urllib.parse import quote

from telegram import InlineKeyboardButton, InlineKeyboardMarkup, Update
from telegram.ext import ContextTypes

from core.config import PROJECT_NAME, SETTINGS, VERSION
from core.ratelimit import BOT_LIMITER
from core.validate import (
    extract_host,
    is_valid_domain,
    is_valid_ip,
    is_valid_port,
    is_valid_username,
    normalize_url_input,
    normalize_username_input,
    parse_host_port,
)
from modules.dnsinfo import dns_lookup, whois_lookup
from modules.encodeutil import decode_text, encode_text
from modules.hashutil import hash_text
from modules.headers import headers_check
from modules.ipinfo import ip_info
from modules.osint import osint_summary_lines, username_osint_async
from modules.password import DEFAULT_LENGTH, MAX_LENGTH, MIN_LENGTH, generate_password
from modules.pingcheck import ping_check
from modules.portcheck import AUTHORIZED_USE_NOTICE, port_check
from modules.scraper import scrape_url
from modules.sslcheck import ssl_check
from modules.storage import export_all_json, generate_report, save_result
from utils.logger import log
from utils.output import export_json, export_markdown, slugify, utc_now_iso

CREDIT_NAME = "MEHEBUB HASAN SHIMUL"
BOX_W = 38  # inner content width of the result box
MAX_OSINT_SHOWN = 20  # found profiles listed in one Telegram message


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


def _hint_box(title: str, formats: list[str]) -> str:
    """Bengali hint box: what the bot expected, with accepted formats."""
    lines = ["❌ ইনপুট ঠিক নয় — এভাবে লিখো:", ""]
    lines += [f"• {fmt}" for fmt in formats]
    return tg_box(title, lines)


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
        "👇 নিচের বাটন চাপলেই চলবে —",
        "কমান্ড টাইপ করতে হবে না।",
        "",
        "🛡️ ডায়াগনস্টিকস",
        "🔍 Check · 🔒 SSL · 🛡️ Headers",
        "🔌 Port · 📶 Ping · 🌍 IP তথ্য",
        "🧰 ইউটিলিটি",
        "📰 Scrape · 🧑‍💻 OSINT · 🔐 পাসওয়ার্ড",
        "🔑 Hash · অফলাইন চেকসাম",
        "📦 Export · 📡 Monitor",
        "🤖 বট",
        "📣 শেয়ার · ❓ হেল্প",
        "",
        "/check <domain> — DNS + WHOIS",
        "/ssl <domain> — SSL expiry",
        "/headers <url> — security headers",
        "/port <host> <port> — port check",
        "/ping <host> <port> — latency",
        "/ipinfo <ip/domain> — IP location",
        "/scrape <url> — page metadata",
        "/osint <username> — 400+ sites",
        "/password [length] — strong password",
        "/hash <text> — MD5/SHA hash",
        "/encode <text> — Base64/URL encode",
        "/decode <text> — Base64/URL decode",
        "/export — export saved results",
        "/monitor — watch sites for downtime",
        "/help — how to use this bot",
        "",
        "⚠️ Authorized & educational use",
        "only. Check only targets you own",
        "or have permission to test.",
    ])


def help_card() -> str:
    """How-to-use card: the button flow, accepted input, tool list."""
    return tg_box("❓ হেল্প — কীভাবে ব্যবহার করবে", [
        "১. /start চাপো — বাটন মেনু আসবে",
        "২. টুলের বাটন চাপো",
        "৩. চাওয়া তথ্যটা লিখো — ডোমেইন,",
        "   URL, ইউজারনেম বা হোস্ট পোর্ট",
        "৪. রেজাল্ট বক্সে আসবে — ⬅️ চাপলে",
        "   আবার মেনুতে ফিরবে।",
        "",
        "✅ যেভাবেই লিখো চলবে:",
        "• লিংক: https://example.com",
        "• শুধু ডোমেইন: example.com",
        "• পোর্ট: example.com 443",
        "  বা example.com:443",
        "• ইউজারনেম: name / @name",
        "",
        "🔍 Check — DNS + WHOIS",
        "🔒 SSL — সার্টিফিকেটের মেয়াদ",
        "🛡️ Headers — সিকিউরিটি হেডার",
        "🔌 Port — পোর্ট খোলা কি না",
        "📶 Ping — ল্যাটেন্সি min/avg/max",
        "🌍 IP তথ্য — দেশ, শহর, ISP",
        "📰 Scrape — পেজের তথ্য",
        "🧑‍💻 OSINT — ৪০০+ সাইটে ইউজারনেম",
        "🔐 পাসওয়ার্ড — শক্তিশালী পাসওয়ার্ড",
        "🔑 Hash — টেক্সটের MD5/SHA চেকসাম",
        "📦 Export — রেজাল্ট ডাউনলোড",
        "📡 Monitor — সাইট ডাউন হলে অ্যালার্ট",
        "",
        "⚠️ শুধু নিজের বা অনুমতি পাওয়া",
        "টার্গেটই চেক করো।",
    ])


# ---------------------------------------------------------------------------
# Inline button menu (no slash commands needed), grouped by section
# ---------------------------------------------------------------------------

def main_menu_keyboard() -> InlineKeyboardMarkup:
    """Main menu: every tool as a tappable button, grouped by section."""
    return InlineKeyboardMarkup([
        # 🛡️ Diagnostics
        [InlineKeyboardButton("🔍 Check Domain", callback_data="menu:check"),
         InlineKeyboardButton("🔒 SSL Check", callback_data="menu:ssl")],
        [InlineKeyboardButton("🛡️ Headers", callback_data="menu:headers"),
         InlineKeyboardButton("🔌 Port Check", callback_data="menu:port")],
        [InlineKeyboardButton("📶 Ping", callback_data="menu:ping"),
         InlineKeyboardButton("🌍 IP তথ্য", callback_data="menu:ipinfo")],
        # 🧰 Utilities
        [InlineKeyboardButton("📰 Scrape Page", callback_data="menu:scrape"),
         InlineKeyboardButton("🧑‍💻 OSINT", callback_data="menu:osint")],
        [InlineKeyboardButton("🔐 পাসওয়ার্ড", callback_data="menu:password"),
         InlineKeyboardButton("🔑 Hash", callback_data="menu:hash")],
        [InlineKeyboardButton("🔤 Encode", callback_data="menu:encode"),
         InlineKeyboardButton("🔓 Decode", callback_data="menu:decode")],
        [InlineKeyboardButton("📦 Export", callback_data="menu:export"),
         InlineKeyboardButton("📡 Monitor", callback_data="menu:monitor")],
        [InlineKeyboardButton("❓ হেল্প", callback_data="menu:help")],
        # 🤖 Bot
        [InlineKeyboardButton("📣 বট শেয়ার করো", callback_data="menu:share")],
        [InlineKeyboardButton("👨‍💻 Developer", callback_data="menu:developer")],
    ])


def back_keyboard() -> InlineKeyboardMarkup:
    """Single 'Back to Menu' button, attached under every result."""
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("⬅️ Back to Menu", callback_data="menu:main")]
    ])


def monitor_menu_keyboard() -> InlineKeyboardMarkup:
    """Monitor submenu: list / add / remove / back."""
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("📡 List Sites", callback_data="monitor:list"),
         InlineKeyboardButton("➕ Add Site", callback_data="monitor:add")],
        [InlineKeyboardButton("➖ Remove Site", callback_data="monitor:remove")],
        [InlineKeyboardButton("⬅️ Back to Menu", callback_data="menu:main")],
    ])


def developer_keyboard() -> InlineKeyboardMarkup:
    """Developer card links + back button."""
    return InlineKeyboardMarkup([
        [InlineKeyboardButton("🌐 BD Automated Tools",
                              url="https://bd-automated-tools.vercel.app"),
         InlineKeyboardButton("💻 GitHub",
                              url="https://github.com/mehebubhasanshimul/netdevbot-cli")],
        [InlineKeyboardButton("👤 Portfolio",
                              url="https://mehebubhasanshimul-official-portfol.vercel.app"),
         InlineKeyboardButton("💬 WhatsApp",
                              url="https://wa.me/8801859877524")],
        [InlineKeyboardButton("⬅️ Back to Menu", callback_data="menu:main")],
    ])


def developer_card() -> str:
    """Developer / about card, in the same box style as results."""
    return tg_box("👨‍💻 Developer", [
        "MEHEBUB HASAN SHIMUL",
        "CYBER TEAM HELP",
        "",
        "🛍️ Shibnath Telecom — Chakmirpur,",
        "Daulatpur, Manikganj",
        "🛠️ 170+ automation tools, live bots",
        "& security projects.",
        "",
        "📩 WhatsApp: +880 1859-877524",
        "🌐 All live projects are linked",
        "in the buttons below.",
    ])


# Tool key -> prompt shown after tapping its button. The user then just
# types the target (domain / URL / username) — no slash command.
PROMPTS = {
    "check": "🔍 *Check Domain*\n\nডোমেইন বা লিংক লিখো (যেমন: `example.com`)",
    "ssl": "🔒 *SSL Check*\n\nডোমেইন বা লিংক লিখো (যেমন: `example.com`)",
    "headers": "🛡️ *Security Headers*\n\nURL লিখো (যেমন: `https://example.com`)",
    "port": "🔌 *Port Check*\n\nহোস্ট আর পোর্ট লিখো (যেমন: `example.com 443` / `example.com:443`)",
    "ping": "📶 *Ping*\n\nহোস্ট আর পোর্ট লিখো (যেমন: `example.com 443`)",
    "ipinfo": "🌍 *IP তথ্য*\n\nIP বা ডোমেইন লিখো (যেমন: `8.8.8.8` / `example.com`)",
    "scrape": "📰 *Scrape Page*\n\nURL লিখো (যেমন: `https://example.com`)",
    "osint": "🧑‍💻 *OSINT*\n\nইউজারনেম লিখো (যেমন: `someusername` / `@someusername`)",
    "password": "🔐 *পাসওয়ার্ড জেনারেটর*\n\nকত অক্ষর চাই? (যেমন: `16` — ৪ থেকে ৬৪)",
    "hash": "🔑 *Hash জেনারেটর*\n\nযে টেক্সটের হ্যাশ চাই সেটা লিখো (MD5/SHA-1/SHA-256/SHA-512 আসবে)",
    "encode": "🔤 *Encode*\n\nটেক্সট লিখো (Base64 + URL এনকোড আসবে)",
    "decode": "🔓 *Decode*\n\nBase64 বা URL-এনকোডেড টেক্সট লিখো",
    "monitor_add": "📡 *Monitor — Add Site*\n\nURL লিখো (যেমন: `https://example.com`)",
    "monitor_remove": "📡 *Monitor — Remove Site*\n\nURL লিখো (যেমন: `https://example.com`)",
}

MONITOR_URLS: list[str] = list(SETTINGS.monitor_urls)


def _rate_limited(update: Update) -> str | None:
    """Return an error message if the user is over the rate limit."""
    user_id = str(update.effective_user.id) if update.effective_user else "anon"
    if BOT_LIMITER.allow(user_id):
        return None
    wait = BOT_LIMITER.seconds_until_reset(user_id)
    return f"⏳ Too many requests. Please wait about {wait}s and try again."


async def _reply(update: Update, text: str,
                 markup: InlineKeyboardMarkup | None = None) -> None:
    await update.message.reply_text(
        text, parse_mode="Markdown", reply_markup=markup
    )


async def _run_blocking(func, *args):
    """Run a module function without blocking the bot loop.

    Accepts sync functions (run in a thread) as well as async ones
    (awaited directly) — tests use async fakes for the same hooks.
    """
    if asyncio.iscoroutinefunction(func):
        return await func(*args)
    result = await asyncio.to_thread(func, *args)
    if asyncio.iscoroutine(result):
        return await result
    return result


def normalize_button_input(tool: str, text: str) -> tuple[list[str] | None, list[str] | None]:
    """Normalise free-form button input into slash-command tokens.

    Accepts URLs, bare domains, ``host:port``, ``@username`` and similar
    everyday forms. Returns ``(tokens, None)`` on success, or
    ``(None, accepted-format examples)`` when the input cannot be parsed.
    """
    if tool in ("check", "ssl"):
        host = extract_host(text)
        if is_valid_domain(host) or is_valid_ip(host):
            return [host], None
        return None, ["example.com", "https://example.com", "sub.example.com"]
    if tool in ("headers", "scrape"):
        url = normalize_url_input(text)
        if url:
            return [url], None
        return None, ["https://example.com", "http://example.com", "example.com"]
    if tool in ("port", "ping"):
        parsed = parse_host_port(text)
        if parsed:
            host, port = parsed
            return [host, str(port)], None
        return None, ["example.com 443", "example.com:443", "https://example.com"]
    if tool == "osint":
        username = normalize_username_input(text)
        if is_valid_username(username):
            return [username], None
        return None, ["someusername", "@someusername"]
    if tool == "ipinfo":
        host = extract_host(text)
        if is_valid_domain(host) or is_valid_ip(host):
            return [host], None
        return None, ["8.8.8.8", "example.com", "1.1.1.1"]
    if tool == "password":
        match = re.search(r"\d+", text)
        if match and MIN_LENGTH <= int(match.group()) <= MAX_LENGTH:
            return [match.group()], None
        return None, ["16", "24", "32"]
    if tool in ("hash", "encode", "decode"):
        return [text], None
    if tool in ("monitor_add", "monitor_remove"):
        url = normalize_url_input(text)
        if url:
            return [url], None
        return None, ["https://example.com", "example.com"]
    return None, None


async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /start: animated boot sequence, then welcome box + menu."""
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
        await msg.edit_text(
            welcome_box(), parse_mode="Markdown",
            reply_markup=main_menu_keyboard(),
        )
    except Exception:  # noqa: BLE001 — fall back to a fresh message
        await _reply(update, welcome_box(), markup=main_menu_keyboard())


async def help_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /help: how-to-use card + main menu."""
    await _reply(update, help_card(), markup=main_menu_keyboard())


async def on_button(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle every inline-button tap (menu, monitor, developer, back)."""
    query = update.callback_query
    await query.answer()
    data = query.data or ""

    async def edit(text: str, markup: InlineKeyboardMarkup | None = None) -> None:
        await query.edit_message_text(
            text, parse_mode="Markdown", reply_markup=markup
        )

    if data == "menu:main":
        context.user_data.pop("awaiting", None)
        await edit(welcome_box(), main_menu_keyboard())
        return
    if data == "menu:developer":
        context.user_data.pop("awaiting", None)
        await edit(developer_card(), developer_keyboard())
        return
    if data == "menu:help":
        context.user_data.pop("awaiting", None)
        await edit(help_card(), back_keyboard())
        return
    if data == "menu:share":
        context.user_data.pop("awaiting", None)
        username = (context.bot.username or "").lstrip("@")
        if username:
            link = f"https://t.me/{username}"
            share_url = (
                "https://t.me/share/url?url=" + quote(link, safe="") +
                "&text=" + quote(
                    "NetDevBot-CLI — ফ্রি নেটওয়ার্ক টুলস বট (DNS, SSL, "
                    "OSINT, পাসওয়ার্ড আরো অনেক কিছু)", safe="")
            )
            markup = InlineKeyboardMarkup([
                [InlineKeyboardButton("📣 Telegram-এ শেয়ার করো", url=share_url)],
                [InlineKeyboardButton("⬅️ Back to Menu", callback_data="menu:main")],
            ])
            await edit(tg_box("📣 বট শেয়ার করো", [
                "বন্ধুদের সাথে বটটা শেয়ার করো:",
                "",
                link,
                "",
                "নিচের বাটন চাপলেই শেয়ার",
                "উইন্ডো খুলবে।",
            ]), markup)
        else:
            await edit(tg_box("📣 বট শেয়ার করো", [
                "বটের ইউজারনেম পাওয়া যায়নি।",
                "আবার চেষ্টা করো।",
            ]), back_keyboard())
        return
    if data == "menu:monitor":
        context.user_data.pop("awaiting", None)
        lines = ["📡 *Monitor*", ""]
        lines += [f"• {u}" for u in MONITOR_URLS] or ["No sites monitored yet."]
        await edit("\n".join(lines), monitor_menu_keyboard())
        return
    if data == "monitor:list":
        lines = ["📡 *Monitored sites:*", ""]
        lines += [f"• {u}" for u in MONITOR_URLS] or ["No sites monitored yet."]
        await edit("\n".join(lines), monitor_menu_keyboard())
        return
    if data in ("menu:export",):
        context.user_data.pop("awaiting", None)
        json_path = export_all_json()
        report_path = generate_report()
        await edit(tg_box("📦 Export ready", [
            f"JSON: {json_path.name}",
            f"Report: {report_path.name}",
            "",
            f"Exported at {utc_now_iso()}",
        ]), back_keyboard())
        return
    if data in ("monitor:add", "monitor:remove"):
        key = "monitor_add" if data == "monitor:add" else "monitor_remove"
        context.user_data["awaiting"] = key
        await edit(PROMPTS[key], back_keyboard())
        return
    if data.startswith("menu:"):
        tool = data.split(":", 1)[1]
        if tool in PROMPTS:
            context.user_data["awaiting"] = tool
            await edit(PROMPTS[tool], back_keyboard())
        return


async def on_text(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle plain text: the target for the tool chosen via button.

    The ``awaiting`` state is cleared only after the input parses —
    a wrong input keeps the prompt, so the user can simply retry.
    """
    tool = context.user_data.get("awaiting")
    if not tool:
        await _reply(
            update,
            "👇 কমান্ড টাইপ করতে হবে না — নিচের বাটন থেকে টুল বেছে নাও।",
            markup=main_menu_keyboard(),
        )
        return
    text = (update.message.text or "").strip()
    if not text:
        return

    # Monitor add/remove are instant local ops — no working animation.
    if tool in ("monitor_add", "monitor_remove"):
        url = normalize_url_input(text)
        if not url:
            await _reply(
                update,
                _hint_box("📡 Monitor", ["https://example.com", "example.com"]),
                markup=back_keyboard(),
            )
            return
        context.user_data.pop("awaiting", None)
        if tool == "monitor_add":
            if url in MONITOR_URLS:
                await _reply(update, f"`{url}` is already monitored.")
                return
            MONITOR_URLS.append(url)
            await _reply(update, tg_box("📡 Monitor", [
                f"Now monitoring {url}",
                f"Checks every {SETTINGS.monitor_interval}s.",
            ]), markup=back_keyboard())
        else:
            if url in MONITOR_URLS:
                MONITOR_URLS.remove(url)
                await _reply(update, tg_box(
                    "📡 Monitor", [f"Stopped monitoring {url}."]),
                    markup=back_keyboard())
            else:
                await _reply(update, f"`{url}` is not in the monitor list.")
        return

    # Diagnostic tools: short animated "working" message, then the result.
    handler = _TOOL_HANDLERS.get(tool)
    if handler is None:
        context.user_data.pop("awaiting", None)
        await _reply(update, "❌ Unknown tool. Pick one from the menu.",
                     markup=main_menu_keyboard())
        return
    tokens, formats = normalize_button_input(tool, text)
    if tokens is None:
        await _reply(
            update,
            _hint_box("❓ ইনপুট", formats or ["example.com"]),
            markup=back_keyboard(),
        )
        return
    context.user_data.pop("awaiting", None)
    working = await update.message.reply_text(
        "⚙️ *Working…*\n\n▓░░░░░░░░░ 10%", parse_mode="Markdown"
    )
    try:
        await asyncio.sleep(0.4)
        try:
            await working.edit_text(
                "⚙️ *Working…*\n\n▓▓▓▓▓▓░░░░ 60%", parse_mode="Markdown"
            )
        except Exception as exc:  # noqa: BLE001 — animation is best-effort
            log.debug("Working-animation edit failed: %s", exc)
        context.args = tokens
        await handler(update, context)
    finally:
        try:
            await working.delete()
        except Exception as exc:  # noqa: BLE001 — message may already be gone
            log.debug("Working-message delete failed: %s", exc)


async def check_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /check <domain>: DNS + WHOIS."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    if not context.args:
        await _reply(update, _hint_box(
            "🔍 Check Domain", ["example.com", "https://example.com"]),
            markup=back_keyboard())
        return
    domain = extract_host(context.args[0])
    if not (is_valid_domain(domain) or is_valid_ip(domain)):
        await _reply(update, _hint_box(
            "🔍 Check Domain", ["example.com", "https://example.com"]),
            markup=back_keyboard())
        return
    dns = await _run_blocking(dns_lookup, domain)
    whois = await _run_blocking(whois_lookup, domain)
    save_result("dns", domain, {"dns": dns, "whois": whois})
    lines = []
    for rtype, values in dns["records"].items():
        lines.append(
            f"{rtype}: " + (", ".join(values) if values else "কোনো রেকর্ড নেই"))
    lines.append("")
    lines.append(f"Registrar: {whois.get('registrar') or 'পাওয়া যায়নি'}")
    lines.append(f"Created: {whois.get('created') or 'পাওয়া যায়নি'}")
    lines.append(f"Expires: {whois.get('expires') or 'পাওয়া যায়নি'}")
    if dns.get("error"):
        lines.append("")
        lines.append(f"⚠️ DNS: {dns['error']}")
    if whois.get("error"):
        lines.append("")
        lines.append(f"⚠️ WHOIS: {whois['error']}")
    await _reply(update, tg_box(f"🔍 DNS + WHOIS — {domain}", lines),
                 markup=back_keyboard())


async def ssl_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /ssl <domain>: certificate expiry."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    if not context.args:
        await _reply(update, _hint_box(
            "🔒 SSL Check", ["example.com", "https://example.com"]),
            markup=back_keyboard())
        return
    domain = extract_host(context.args[0])
    if not (is_valid_domain(domain) or is_valid_ip(domain)):
        await _reply(update, _hint_box(
            "🔒 SSL Check", ["example.com", "https://example.com"]),
            markup=back_keyboard())
        return
    result = await _run_blocking(ssl_check, domain)
    save_result("ssl", domain, result)
    if result.get("error"):
        await _reply(update, tg_box(f"❌ SSL — {domain}", [
            result["error"],
            "",
            "কারণ হতে পারে: সাইট ডাউন, পোর্ট",
            "443 বন্ধ, বা সার্টিফিকেট নেই।",
        ]), markup=back_keyboard())
        return
    emoji = {"valid": "✅", "expiring_soon": "⚠️", "expired": "⛔"}.get(
        result["status"], "❓"
    )
    await _reply(update, tg_box(f"{emoji} SSL — {domain}", [
        f"Status: {result['status']}",
        f"Issuer: {result['issuer'] or 'পাওয়া যায়নি'}",
        f"Valid until: {result['not_after']}",
        f"Days remaining: {result['days_remaining']}",
        f"SANs: {', '.join(result['san']) or 'নেই'}",
    ]), markup=back_keyboard())


async def headers_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /headers <url>: security headers score."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    if not context.args:
        await _reply(update, _hint_box(
            "🛡️ Security Headers",
            ["https://example.com", "http://example.com", "example.com"]),
            markup=back_keyboard())
        return
    url = normalize_url_input(context.args[0])
    if not url:
        await _reply(update, _hint_box(
            "🛡️ Security Headers",
            ["https://example.com", "http://example.com", "example.com"]),
            markup=back_keyboard())
        return
    result = await _run_blocking(headers_check, url)
    save_result("headers", url, result)
    if result.get("error"):
        await _reply(update, tg_box("❌ Security headers", [
            f"URL: {url}",
            "",
            result["error"],
        ]), markup=back_keyboard())
        return
    lines = [
        f"URL: {result['url']}",
        f"স্ট্যাটাস: {result['status_code']}",
        f"সার্ভার: {result['server'] or 'পাওয়া যায়নি'}",
        f"স্কোর: {result['score']} ({result['score_percent']}%)",
        "",
    ]
    for header, info in result["headers"].items():
        mark = "✅" if info["present"] else "❌"
        lines.append(f"{mark} {header}")
    await _reply(update, tg_box("🛡️ Security headers", lines),
                 markup=back_keyboard())


def _parse_port_args(args: list[str]) -> tuple[str, int] | None:
    """Lenient host/port parsing for /port and /ping (slash + button)."""
    if not args:
        return None
    if len(args) == 1:
        return parse_host_port(args[0])
    if len(args) == 2:
        host = extract_host(args[0])
        if not is_valid_port(args[1]):
            return None
        if not (is_valid_domain(host) or is_valid_ip(host)):
            return None
        return host, int(args[1])
    return None


async def port_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /port <host> <port>: authorized availability check."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    parsed = _parse_port_args(context.args)
    if parsed is None:
        await _reply(update, _hint_box(
            "🔌 Port Check",
            ["example.com 443", "example.com:443", "https://example.com"]),
            markup=back_keyboard())
        return
    host, port = parsed
    result = await _run_blocking(port_check, host, port)
    save_result("port", f"{host}:{port}", result)
    if result.get("error"):
        await _reply(update, tg_box(f"❌ Port — {host}:{port}", [
            result["error"],
        ]), markup=back_keyboard())
        return
    state = "🟢 খোলা" if result["open"] else "🔴 বন্ধ"
    await _reply(update, tg_box(f"{state} — {result['host']}:{result['port']}", [
        f"Service: {result['service']}",
        f"IP: {result['ip']}",
        f"Latency: {result['latency_ms']} ms",
        "",
        AUTHORIZED_USE_NOTICE,
    ]), markup=back_keyboard())


async def ping_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /ping <host> <port>: TCP latency (min/avg/max + loss)."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    parsed = _parse_port_args(context.args)
    if parsed is None:
        await _reply(update, _hint_box(
            "📶 Ping",
            ["example.com 443", "example.com:443", "8.8.8.8 53"]),
            markup=back_keyboard())
        return
    host, port = parsed
    result = await _run_blocking(ping_check, host, port)
    save_result("ping", f"{host}:{port}", result)
    if result.get("error"):
        await _reply(update, tg_box(f"❌ Ping — {host}:{port}", [
            result["error"],
        ]), markup=back_keyboard())
        return
    state = "🟢 পৌঁছানো গেছে" if result["reachable"] else "🔴 পৌঁছানো যায়নি"
    await _reply(update, tg_box(f"{state} {result['host']}:{result['port']}", [
        f"Service: {result['service']}",
        f"IP: {result['ip']}",
        f"Sent: {result['sent']}  ·  Received: {result['received']}",
        f"Loss: {result['loss_percent']}%",
        f"Min: {result['min_ms']} ms",
        f"Avg: {result['avg_ms']} ms",
        f"Max: {result['max_ms']} ms",
        "",
        AUTHORIZED_USE_NOTICE,
    ]), markup=back_keyboard())


async def ipinfo_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /ipinfo <ip/domain>: geolocation + network info."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    if not context.args:
        await _reply(update, _hint_box(
            "🌍 IP তথ্য", ["8.8.8.8", "example.com", "1.1.1.1"]),
            markup=back_keyboard())
        return
    host = extract_host(context.args[0])
    if not (is_valid_domain(host) or is_valid_ip(host)):
        await _reply(update, _hint_box(
            "🌍 IP তথ্য", ["8.8.8.8", "example.com", "1.1.1.1"]),
            markup=back_keyboard())
        return
    result = await _run_blocking(ip_info, host)
    save_result("ipinfo", host, result)
    if result.get("error"):
        await _reply(update, tg_box(f"❌ IP তথ্য — {host}", [
            result["error"],
        ]), markup=back_keyboard())
        return
    flag = result.get("flag") or ""
    lines = [
        f"IP: {result['ip']}",
        f"Country: {flag} {result.get('country') or 'পাওয়া যায়নি'}",
        f"Region: {result.get('region') or 'পাওয়া যায়নি'}",
        f"City: {result.get('city') or 'পাওয়া যায়নি'}",
        f"ISP: {result.get('isp') or 'পাওয়া যায়নি'}",
        f"Org: {result.get('org') or 'পাওয়া যায়নি'}",
        f"ASN: {result.get('asn') or 'পাওয়া যায়নি'}",
        f"Timezone: {result.get('timezone') or 'পাওয়া যায়নি'}",
    ]
    lat, lon = result.get("latitude"), result.get("longitude")
    if lat is not None and lon is not None:
        lines.append(f"Location: {lat}, {lon}")
    await _reply(update, tg_box(f"🌍 IP তথ্য — {result['ip']}", lines),
                 markup=back_keyboard())


async def scrape_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /scrape <url>: metadata + article text, saved as files."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    if not context.args:
        await _reply(update, _hint_box(
            "📰 Scrape Page",
            ["https://example.com", "http://example.com", "example.com"]),
            markup=back_keyboard())
        return
    url = normalize_url_input(context.args[0])
    if not url:
        await _reply(update, _hint_box(
            "📰 Scrape Page",
            ["https://example.com", "http://example.com", "example.com"]),
            markup=back_keyboard())
        return
    result = await _run_blocking(scrape_url, url)
    if result.get("error"):
        await _reply(update, tg_box("❌ Scrape Page", [
            f"URL: {url}",
            "",
            result["error"],
        ]), markup=back_keyboard())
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
        f"Title: {result['title'] or 'পাওয়া যায়নি'}",
        f"Links: {result['link_count']}  ·  Words: {result['word_count']}",
        "",
        f"Saved: {json_path.name}",
        f"and {md_path.name} in exports/",
    ]), markup=back_keyboard())


async def osint_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /osint <username>: public profile existence check (400+ sites)."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    if not context.args:
        await _reply(update, _hint_box(
            "🧑‍💻 OSINT", ["someusername", "@someusername"]),
            markup=back_keyboard())
        return
    username = normalize_username_input(context.args[0])
    if not is_valid_username(username):
        await _reply(update, _hint_box(
            "🧑‍💻 OSINT", ["someusername", "@someusername"]),
            markup=back_keyboard())
        return
    progress_msg = await update.message.reply_text(
        f"🔎 Checking public profiles for `{username}`…",
        parse_mode="Markdown",
    )

    async def _progress(done: int, total: int) -> None:
        try:
            await progress_msg.edit_text(
                f"🔎 চেক করা হচ্ছে… {done}/{total} টি সাইট",
                parse_mode="Markdown",
            )
        except Exception as exc:  # noqa: BLE001 — progress edits are best-effort
            log.debug("OSINT progress edit failed: %s", exc)

    result = await username_osint_async(username, on_progress=_progress)
    save_result("osint", username, result)
    display = dict(result)
    display["found"] = result["found"][:MAX_OSINT_SHOWN]
    lines = osint_summary_lines(display)
    if len(result["found"]) > MAX_OSINT_SHOWN:
        lines.append(
            f"…আরও {len(result['found']) - MAX_OSINT_SHOWN} টি প্রোফাইল আছে")
    if result.get("skipped"):
        lines.append(f"ℹ️ {result['skipped']} টি সাইট এই ইউজারনেমের "
                     "ফরম্যাট সমর্থন করে না")
    if result.get("timed_out"):
        lines.append("⏱️ সময় শেষ — কিছু সাইট চেক করা হয়নি")
    await _reply(update, tg_box(f"🧑‍💻 OSINT — {username}", lines),
                 markup=back_keyboard())


async def password_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /password [length]: strong local password (offline)."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    length = DEFAULT_LENGTH
    if context.args:
        match = re.search(r"\d+", context.args[0])
        if not match or not MIN_LENGTH <= int(match.group()) <= MAX_LENGTH:
            await _reply(update, _hint_box(
                "🔐 পাসওয়ার্ড", ["16", "24", "32"]),
                markup=back_keyboard())
            return
        length = int(match.group())
    result = await _run_blocking(generate_password, length)
    if result.get("error"):
        await _reply(update, tg_box("❌ পাসওয়ার্ড", [result["error"]]),
                     markup=back_keyboard())
        return
    save_result("password", f"len-{length}", {"length": length})
    await _reply(update, tg_box("🔐 তোমার পাসওয়ার্ড", [
        result["password"],
        "",
        f"Length: {result['length']} অক্ষর",
        f"Entropy: {result['entropy_bits']} bits",
        "",
        "⚠️ কাউকে শেয়ার করো না —",
        "নিরাপদ জায়গায় সংরক্ষণ করো।",
    ]), markup=back_keyboard())


async def hash_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /hash <text>: offline MD5/SHA digests. Input is never stored."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    text = " ".join(context.args or []).strip()
    if not text:
        await _reply(update, _hint_box(
            "🔑 Hash", ["/hash hello", "/hash বাংলাদেশ"]),
            markup=back_keyboard())
        return
    result = await _run_blocking(hash_text, text)
    if result.get("error"):
        await _reply(update, tg_box("❌ Hash", [result["error"]]),
                     markup=back_keyboard())
        return
    save_result("hash", f"len-{result['length']}", {"length": result["length"]})
    lines = []
    for name, digest in result["digests"].items():
        lines += [f"{name.upper()}:", digest, ""]
    lines += ["ℹ️ MD5/SHA-1 শুধু চেকসাম",
              "মেলানোর জন্য — নিরাপত্তায়",
              "SHA-256 ব্যবহার করো।"]
    await _reply(update, tg_box("🔑 Hash (অফলাইন)", lines),
                 markup=back_keyboard())


async def encode_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /encode <text>: offline Base64 + URL encoding."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    text = " ".join(context.args or []).strip()
    if not text:
        await _reply(update, _hint_box(
            "🔤 Encode", ["/encode hello", "/encode বাংলাদেশ"]),
            markup=back_keyboard())
        return
    result = await _run_blocking(encode_text, text)
    if result.get("error"):
        await _reply(update, tg_box("❌ Encode", [result["error"]]),
                     markup=back_keyboard())
        return
    save_result("encode", f"len-{result['length']}", {"length": result["length"]})
    await _reply(update, tg_box("🔤 Encode (অফলাইন)", [
        "Base64:", result["base64"], "", "URL:", result["url"], "",
        "ℹ️ এনকোডিং মানে এনক্রিপশন নয় —",
        "যে কেউ ডিকোড করতে পারে।",
    ]), markup=back_keyboard())


async def decode_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /decode <text>: offline Base64 / URL decoding."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    text = " ".join(context.args or []).strip()
    if not text:
        await _reply(update, _hint_box(
            "🔓 Decode", ["/decode aGVsbG8="]),
            markup=back_keyboard())
        return
    result = await _run_blocking(decode_text, text)
    if result.get("error"):
        await _reply(update, tg_box("❌ Decode", [result["error"]]),
                     markup=back_keyboard())
        return
    save_result("decode", f"len-{result['length']}", {"length": result["length"]})
    lines = []
    if result["base64_decoded"] is not None:
        lines += ["Base64 →", result["base64_decoded"], ""]
    if result["url_decoded"] is not None:
        lines += ["URL →", result["url_decoded"]]
    await _reply(update, tg_box("🔓 Decode (অফলাইন)", lines),
                 markup=back_keyboard())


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
    ]), markup=back_keyboard())


async def monitor_cmd(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    """Handle /monitor add|list|remove <url>."""
    if (err := _rate_limited(update)) is not None:
        await _reply(update, err)
        return
    if not context.args:
        await _reply(update, _hint_box(
            "📡 Monitor",
            ["/monitor add https://example.com", "/monitor list",
             "/monitor remove https://example.com"]),
            markup=back_keyboard())
        return
    action = context.args[0].lower()
    if action == "list":
        if not MONITOR_URLS:
            await _reply(update, "No sites are being monitored. Add one with `/monitor add <url>`.")
        else:
            lines = ["Monitored sites:", ""]
            lines += [f"• {u}" for u in MONITOR_URLS]
            await _reply(update, tg_box("📡 Monitor", lines),
                         markup=back_keyboard())
        return
    if action == "add" and len(context.args) == 2:
        url = normalize_url_input(context.args[1])
        if not url:
            await _reply(update, _hint_box(
                "📡 Monitor", ["https://example.com", "example.com"]),
                markup=back_keyboard())
            return
        if url in MONITOR_URLS:
            await _reply(update, f"`{url}` is already monitored.")
            return
        MONITOR_URLS.append(url)
        await _reply(update, tg_box("📡 Monitor", [
            f"Now monitoring {url}",
            f"Checks every {SETTINGS.monitor_interval}s.",
        ]), markup=back_keyboard())
        return
    if action == "remove" and len(context.args) == 2:
        url = normalize_url_input(context.args[1]) or context.args[1]
        if url in MONITOR_URLS:
            MONITOR_URLS.remove(url)
            await _reply(update, tg_box("📡 Monitor", [f"Stopped monitoring {url}."]),
                         markup=back_keyboard())
        else:
            await _reply(update, f"`{url}` is not in the monitor list.")
        return
    await _reply(update, _hint_box(
        "📡 Monitor",
        ["/monitor add https://example.com", "/monitor list",
         "/monitor remove https://example.com"]),
        markup=back_keyboard())


# Tool key -> slash-command handler, used by the button flow in on_text.
_TOOL_HANDLERS = {
    "check": check_cmd,
    "ssl": ssl_cmd,
    "headers": headers_cmd,
    "port": port_cmd,
    "ping": ping_cmd,
    "ipinfo": ipinfo_cmd,
    "scrape": scrape_cmd,
    "osint": osint_cmd,
    "password": password_cmd,
    "hash": hash_cmd,
    "encode": encode_cmd,
    "decode": decode_cmd,
}
