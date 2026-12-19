#!/usr/bin/env python3
"""NetDevBot-CLI — entry point.

Dual mode:
    python main.py --cli                 Interactive Rich terminal menu
    python main.py --theme               Cyber Lab Matrix dashboard + system info
    python main.py --install-termux-theme
                                         Install Termux colours, prompt + extra keys
    python main.py --bot                 Telegram bot + uptime monitor
    python main.py --check example.com   One-shot diagnostics
    python main.py --ssl example.com
    python main.py --headers https://example.com
    python main.py --port example.com 443
    python main.py --ping example.com 443
    python main.py --ipinfo 8.8.8.8
    python main.py --password [length]
    python main.py --hash "some text"
    python main.py --encode "some text"   Base64 + URL encode (offline)
    python main.py --decode "aGVsbG8="    Base64 / URL decode (offline)
    python main.py --scrape https://example.com
    python main.py --osint someuser
    python main.py --export              Export stored results

Developed by MEHEBUB HASAN SHIMUL.
Authorized & educational use only.
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from rich.prompt import IntPrompt, Prompt
from rich.table import Table

from core.config import SETTINGS, VERSION
from core.validate import (
    is_valid_domain,
    is_valid_ip,
    is_valid_port,
    is_valid_username,
    normalize_domain,
    normalize_url_input,
    normalize_username_input,
)
from modules.encodeutil import decode_text, encode_text
from modules.hashutil import hash_text
from modules.headers import headers_check
from modules.ipinfo import ip_info
from modules.osint import domain_osint, username_osint
from modules.password import DEFAULT_LENGTH, generate_password
from modules.pingcheck import ping_check
from modules.portcheck import AUTHORIZED_USE_NOTICE, port_check
from modules.scraper import scrape_url
from modules.sslcheck import ssl_check
from modules.storage import export_all_json, generate_report, save_result
from utils.logger import log
from utils.output import (
    console,
    export_json,
    export_markdown,
    print_banner,
    print_kv_table,
    print_list_table,
    print_result_panel,
    slugify,
)

ETHICS_LINE = (
    "Authorized & educational use only — only check targets you own or "
    "have explicit written permission to test."
)


def _fail(message: str) -> int:
    console.print(f"[red]❌ {message}[/red]")
    return 1


# ---------------------------------------------------------------------------
# One-shot command implementations
# ---------------------------------------------------------------------------

def cmd_check(domain: str) -> int:
    """DNS + WHOIS + SSL + headers for one domain."""
    domain = normalize_domain(domain)
    if not is_valid_domain(domain):
        return _fail("Invalid domain name.")
    result = domain_osint(domain)
    save_result("dns", domain, result)
    dns = result["dns"]
    print_kv_table(
        f"DNS — {domain}",
        {k: (", ".join(v) if v else "—") for k, v in dns["records"].items()},
    )
    whois = result["whois"]
    print_kv_table("WHOIS", {
        "Registrar": whois.get("registrar"),
        "Created": whois.get("created"),
        "Expires": whois.get("expires"),
        "Name servers": ", ".join(whois.get("name_servers") or []),
    })
    ssl = result["ssl"]
    if ssl.get("error"):
        console.print(f"[yellow]SSL: {ssl['error']}[/yellow]")
    else:
        print_result_panel(
            "SSL certificate",
            f"Status: {ssl['status']}  ·  Expires: {ssl['not_after']}  "
            f"({ssl['days_remaining']} days left)",
            style="green" if ssl["status"] == "valid" else "yellow",
        )
    headers = result["headers"]
    if headers.get("error"):
        console.print(f"[yellow]Headers: {headers['error']}[/yellow]")
    else:
        console.print(
            f"[bold]Security headers score: {headers['score']} "
            f"({headers['score_percent']}%)[/bold]"
        )
    return 0


def cmd_ssl(domain: str) -> int:
    """SSL certificate expiry for one domain."""
    domain = normalize_domain(domain)
    if not is_valid_domain(domain):
        return _fail("Invalid domain name.")
    result = ssl_check(domain)
    save_result("ssl", domain, result)
    if result.get("error"):
        return _fail(str(result["error"]))
    print_kv_table(f"SSL — {domain}", {
        "Status": result["status"],
        "Issuer": result["issuer"],
        "Subject": result["subject"],
        "Valid from": result["not_before"],
        "Valid until": result["not_after"],
        "Days remaining": result["days_remaining"],
        "SANs": ", ".join(result["san"]),
    })
    return 0


def cmd_headers(url: str) -> int:
    """HTTP security-headers check for one URL."""
    url = normalize_url_input(url)
    if url is None:
        return _fail("Invalid URL (e.g. example.com or https://example.com).")
    result = headers_check(url)
    save_result("headers", url, result)
    if result.get("error"):
        return _fail(str(result["error"]))
    console.print(
        f"[bold]Security headers — {result['url']}  "
        f"Score: {result['score']} ({result['score_percent']}%)[/bold]"
    )
    print_list_table(
        "Headers",
        ["Header", "Present", "Value"],
        [
            [h, "✅" if info["present"] else "❌", info["value"] or "—"]
            for h, info in result["headers"].items()
        ],
    )
    return 0


def cmd_port(host: str, port: int) -> int:
    """Authorized single-port availability check."""
    if not is_valid_port(port):
        return _fail("Invalid port (1-65535).")
    if not (is_valid_domain(host) or is_valid_ip(host)):
        return _fail("Invalid host.")
    console.print(f"[yellow]⚠️  {AUTHORIZED_USE_NOTICE}[/yellow]")
    result = port_check(host, port)
    save_result("port", f"{host}:{port}", result)
    if result.get("error"):
        return _fail(str(result["error"]))
    state = "OPEN" if result["open"] else "CLOSED"
    colour = "green" if result["open"] else "red"
    print_result_panel(
        f"Port {result['host']}:{result['port']}",
        f"State: {state}  ·  Service: {result['service']}  ·  "
        f"IP: {result['ip']}  ·  Latency: {result['latency_ms']} ms",
        style=colour,
    )
    return 0


def cmd_scrape(url: str) -> int:
    """Scrape a public page and save JSON + Markdown exports."""
    url = normalize_url_input(url)
    if url is None:
        return _fail("Invalid URL (e.g. example.com or https://example.com).")
    result = scrape_url(url)
    if result.get("error"):
        return _fail(str(result["error"]))
    save_result("scrape", url, result)
    slug = slugify(url.replace("https://", "").replace("http://", ""))
    json_path = export_json(result, SETTINGS.export_dir / f"scrape_{slug}.json")
    md_path = export_markdown(
        f"Scrape — {url}",
        {
            "Meta": {"Title": result["title"], "Description": result["description"]},
            "Links": [f"{l['text']} — {l['href']}" for l in result["links"][:20]],
            "Text": result["text"][:3000],
        },
        SETTINGS.export_dir / f"scrape_{slug}.md",
    )
    print_kv_table(f"Scrape — {url}", {
        "Title": result["title"],
        "Description": result["description"][:120],
        "Links": result["link_count"],
        "Words": result["word_count"],
        "JSON": str(json_path),
        "Markdown": str(md_path),
    })
    return 0


def cmd_osint(username: str) -> int:
    """Public-profile existence check for a username (400+ sites)."""
    username = normalize_username_input(username)
    if not is_valid_username(username):
        return _fail("Invalid username (letters, digits, _ . - only).")
    console.print(f"[cyan]Checking public profiles for {username}…[/cyan]")
    result = username_osint(username)
    save_result("osint", username, result)
    found = result["found"]
    if found:
        print_list_table(
            f"OSINT — {username} ({result['found_count']}/{result['checked']} found)",
            ["Site", "Status", "URL"],
            [[r["site"], r["status"], r["url"]] for r in found],
        )
    else:
        console.print("[yellow]No public profiles found.[/yellow]")
    console.print(
        f"[dim]Checked {result['checked']} sites · "
        f"found {result['found_count']} · "
        f"unknown {result.get('unknown_count', 0)} · "
        f"skipped {result.get('skipped', 0)}"
        + (" · timed out (partial results)" if result.get("timed_out") else "")
        + "[/dim]"
    )
    return 0


def cmd_ping(host: str, port: int) -> int:
    """TCP latency probe: min/avg/max + packet loss."""
    from core.validate import parse_host_port

    parsed = parse_host_port(f"{host} {port}")
    if parsed is None:
        return _fail("Invalid host/port. Try: --ping example.com 443")
    host, port = parsed
    console.print(f"[yellow]⚠️  {AUTHORIZED_USE_NOTICE}[/yellow]")
    result = ping_check(host, port)
    save_result("ping", f"{host}:{port}", result)
    if result.get("error"):
        return _fail(str(result["error"]))
    state = "REACHABLE" if result["reachable"] else "UNREACHABLE"
    colour = "green" if result["reachable"] else "red"
    print_result_panel(
        f"Ping {result['host']}:{result['port']} — {state}",
        f"IP: {result['ip']}  ·  Service: {result['service']}\n"
        f"Sent: {result['sent']}  ·  Received: {result['received']}  ·  "
        f"Loss: {result['loss_percent']}%\n"
        f"Min: {result['min_ms']} ms  ·  Avg: {result['avg_ms']} ms  ·  "
        f"Max: {result['max_ms']} ms",
        style=colour,
    )
    return 0


def cmd_ipinfo(target: str) -> int:
    """IP geolocation + network info for an IP or domain."""
    result = ip_info(target)
    save_result("ipinfo", target, result)
    if result.get("error"):
        return _fail(str(result["error"]))
    print_kv_table(f"IP তথ্য — {result['ip']}", {
        "Country": f"{result.get('flag') or ''} {result.get('country') or '—'}".strip(),
        "Region": result.get("region") or "—",
        "City": result.get("city") or "—",
        "ISP": result.get("isp") or "—",
        "Org": result.get("org") or "—",
        "ASN": result.get("asn") or "—",
        "Timezone": result.get("timezone") or "—",
    })
    return 0


def cmd_password(length: int = DEFAULT_LENGTH) -> int:
    """Generate a strong local password (offline)."""
    result = generate_password(length)
    if result.get("error"):
        return _fail(str(result["error"]))
    print_result_panel(
        "🔐 Your password (offline, never sent anywhere)",
        f"{result['password']}\n"
        f"Length: {result['length']} chars  ·  "
        f"Entropy: {result['entropy_bits']} bits",
        style="green",
    )
    console.print("[yellow]⚠️  Don't share it — store it somewhere safe.[/yellow]")
    return 0


def cmd_hash(text: str) -> int:
    """MD5/SHA-1/SHA-256/SHA-512 digests of a text (offline)."""
    result = hash_text(text)
    if result.get("error"):
        return _fail(str(result["error"]))
    # Never store the input text itself — it may be a password.
    save_result("hash", f"len-{result['length']}", {"length": result["length"]})
    print_kv_table("🔑 Hash (offline)", {
        name.upper(): digest for name, digest in result["digests"].items()
    })
    console.print("[dim]MD5/SHA-1 শুধু চেকসাম মেলানোর জন্য — "
                  "নিরাপত্তার জন্য SHA-256 ব্যবহার করো।[/dim]")
    return 0


def cmd_encode(text: str) -> int:
    """Base64 + URL-percent encoding of a text (offline)."""
    result = encode_text(text)
    if result.get("error"):
        return _fail(str(result["error"]))
    save_result("encode", f"len-{result['length']}", {"length": result["length"]})
    print_kv_table("🔤 Encode (offline)", {
        "Base64": result["base64"], "URL": result["url"]})
    console.print("[dim]এনকোডিং মানে এনক্রিপশন নয় — যে কেউ ডিকোড করতে পারে।[/dim]")
    return 0


def cmd_decode(text: str) -> int:
    """Decode Base64 and/or URL-percent text (offline)."""
    result = decode_text(text)
    if result.get("error"):
        return _fail(str(result["error"]))
    save_result("decode", f"len-{result['length']}", {"length": result["length"]})
    rows = {}
    if result["base64_decoded"] is not None:
        rows["Base64 →"] = result["base64_decoded"]
    if result["url_decoded"] is not None:
        rows["URL →"] = result["url_decoded"]
    print_kv_table("🔤 Decode (offline)", rows)
    return 0


def cmd_export() -> int:
    """Export all stored results (JSON + Markdown report)."""
    json_path = export_all_json()
    report_path = generate_report()
    console.print(f"[green]✅ Exported:[/green] {json_path}")
    console.print(f"[green]✅ Report:[/green] {report_path}")
    return 0


def cmd_install_termux_theme() -> int:
    """Install the optional Cyber Lab colours, prompt and extra keys."""
    from utils.theme import install_termux_theme

    try:
        paths = install_termux_theme()
    except OSError as exc:
        return _fail(f"Could not install Termux theme: {exc}")
    console.print("[green]✅ Cyber Lab Termux theme installed.[/green]")
    for label, path in paths.items():
        console.print(f"[cyan]{label}:[/cyan] {path}")
    console.print(
        "[yellow]Run `termux-reload-settings`, then restart Termux. "
        "If bash is missing, run `pkg install bash` first.[/yellow]"
    )
    return 0


# ---------------------------------------------------------------------------
# Interactive Rich menu
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Interactive Rich menu — tools grouped by category
# ---------------------------------------------------------------------------

# (number, icon, label, description, kind, function)
# kind: "domain" | "url" | "username" | "port" | "bot" | None
MENU_GROUPS: list[tuple[str, list[tuple[str, str, str, str, str | None, object]]]] = [
    ("🛡️  Network & Security Diagnostics", [
        ("1", "🔍", "Check domain",
         "DNS records + WHOIS + SSL + security headers", "domain", cmd_check),
        ("2", "🔒", "SSL certificate expiry",
         "Issuer, validity window, days remaining", "domain", cmd_ssl),
        ("3", "🛡️", "HTTP security headers",
         "Score HSTS, CSP, X-Frame-Options and more", "url", cmd_headers),
        ("4", "🔌", "Authorized port check",
         "Single TCP connect — authorized hosts only", "port", None),
    ]),
    ("🧰  Developer Utilities & Scraper", [
        ("5", "📰", "Scrape a web page",
         "Title, meta tags, headings, links, article text", "url", cmd_scrape),
        ("6", "📦", "Export stored results",
         "JSON dump + Markdown report of saved checks", None, cmd_export),
    ]),
    ("🟢  Cyber Lab Theme", [
        ("7", "🟢", "Cyber Lab dashboard",
         "Matrix hooded banner + live system info", "theme", None),
        ("8", "🎨", "Install Termux theme",
         "Black/green colours, prompt + extra keys", "install-theme", None),
    ]),
    ("🤖  Telegram Bot & Monitor", [
        ("9", "🤖", "Start Telegram bot",
         "Bot listener + uptime monitor with alerts", "bot", None),
        ("0", "🚪", "Exit", "Quit NetDevBot-CLI", None, None),
    ]),
]

MENU_CHOICES = {
    item[0]: item
    for _, items in MENU_GROUPS
    for item in items
}


def _start_bot_from_menu() -> None:
    """Start the Telegram bot from the interactive menu."""
    if not SETTINGS.telegram_bot_token:
        console.print(
            "[red]❌ TELEGRAM_BOT_TOKEN is not set. Copy .env.example to .env "
            "and add your bot token first.[/red]"
        )
        return
    from bot.runner import run_bot

    console.print("[green]Starting Telegram bot + uptime monitor… "
                  "(Ctrl+C to stop)[/green]")
    try:
        asyncio.run(run_bot())
    except KeyboardInterrupt:
        console.print("\n[yellow]Bot stopped — back to the menu.[/yellow]")


def _render_menu() -> None:
    """Render the categorized tools table."""
    table = Table(
        title="[bold cyan]NetDevBot-CLI — Tools[/bold cyan]",
        title_justify="left",
        show_header=True,
        header_style="bold bright_green",
        border_style="dim",
        padding=(0, 1),
    )
    table.add_column("#", style="bold yellow", width=3, justify="center")
    table.add_column("", width=3, justify="center")
    table.add_column("Tool", style="bold white")
    table.add_column("What it does", style="dim white")
    for group_index, (group_name, items) in enumerate(MENU_GROUPS):
        if group_index:
            table.add_section()
        table.add_row("", "", f"[bold bright_cyan]{group_name}[/bold bright_cyan]", "")
        for number, icon, label, description, _kind, _func in items:
            table.add_row(number, icon, label, description)
    console.print(table)


def interactive_menu() -> int:
    """Loop the Rich interactive menu until the user exits."""
    print_banner(full=True)
    while True:
        _render_menu()
        try:
            choice = IntPrompt.ask(
                "Choose an option",
                choices=list(MENU_CHOICES.keys()),
                show_choices=False,
            )
        except (KeyboardInterrupt, EOFError):
            console.print("\n[yellow]Goodbye![/yellow]")
            return 0
        _number, _icon, label, _desc, kind, func = MENU_CHOICES[str(choice)]
        if label == "Exit":
            console.print("[yellow]Goodbye![/yellow]")
            return 0
        try:
            if kind == "domain":
                target = Prompt.ask("Domain (e.g. example.com)")
                func(target)  # type: ignore[misc]
            elif kind == "url":
                target = Prompt.ask("URL (e.g. https://example.com)")
                func(target)  # type: ignore[misc]
            elif kind == "username":
                target = Prompt.ask("Username")
                func(target)  # type: ignore[misc]
            elif kind == "port":
                host = Prompt.ask("Host")
                port = IntPrompt.ask("Port", default=443)
                cmd_port(host, port)
            elif kind == "theme":
                print_banner(full=True)
            elif kind == "install-theme":
                answer = Prompt.ask(
                    "Install Cyber Lab colours, prompt and extra keys?",
                    choices=["y", "n"],
                    default="n",
                )
                if answer == "y":
                    cmd_install_termux_theme()
                else:
                    console.print("[yellow]Theme install cancelled.[/yellow]")
            elif kind == "bot":
                _start_bot_from_menu()
            else:
                func()  # type: ignore[misc]
        except KeyboardInterrupt:
            console.print("\n[yellow]Cancelled.[/yellow]")
        except Exception as exc:  # noqa: BLE001 — keep the menu alive on any failure
            log.exception("Menu action failed: %s", exc)
            console.print(f"[red]Error: {exc}[/red]")


# ---------------------------------------------------------------------------
# Argument parsing + dispatch
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="netdevbot",
        description="NetDevBot-CLI — defensive network diagnostics, OSINT "
                    "and developer utilities. Developed by MEHEBUB HASAN SHIMUL.",
        epilog=ETHICS_LINE,
    )
    parser.add_argument("--version", action="version",
                        version=f"NetDevBot-CLI {VERSION}")
    parser.add_argument("--cli", action="store_true",
                        help="Interactive Rich terminal menu")
    parser.add_argument("--theme", "--sysinfo", action="store_true",
                        help="Show the Cyber Lab Matrix dashboard + system info")
    parser.add_argument("--install-termux-theme", action="store_true",
                        help="Install Termux colours, prompt and extra keys")
    parser.add_argument("--bot", action="store_true",
                        help="Run the Telegram bot + uptime monitor")
    parser.add_argument("--check", metavar="DOMAIN",
                        help="DNS + WHOIS + SSL + headers for a domain")
    parser.add_argument("--ssl", metavar="DOMAIN",
                        help="SSL certificate expiry for a domain")
    parser.add_argument("--headers", metavar="URL",
                        help="HTTP security-headers check for a URL")
    parser.add_argument("--port", nargs=2, metavar=("HOST", "PORT"),
                        help="Authorized port check: --port example.com 443")
    parser.add_argument("--ping", nargs=2, metavar=("HOST", "PORT"),
                        help="TCP latency probe: --ping example.com 443")
    parser.add_argument("--ipinfo", metavar="IP|DOMAIN",
                        help="IP geolocation + network info")
    parser.add_argument("--password", nargs="?", const=DEFAULT_LENGTH,
                        type=int, metavar="LENGTH",
                        help="Generate a strong password (default 16 chars)")
    parser.add_argument("--hash", metavar="TEXT",
                        help="MD5/SHA-1/SHA-256/SHA-512 hash of a text (offline)")
    parser.add_argument("--encode", metavar="TEXT",
                        help="Base64 + URL encode a text (offline)")
    parser.add_argument("--decode", metavar="TEXT",
                        help="Decode Base64 / URL-encoded text (offline)")
    parser.add_argument("--scrape", metavar="URL",
                        help="Scrape a public web page (metadata + text)")
    parser.add_argument("--osint", metavar="USERNAME",
                        help="Public-profile existence check for a username")
    parser.add_argument("--export", action="store_true",
                        help="Export stored results (JSON + Markdown report)")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.theme:
        print_banner(full=True)
        return 0
    if args.install_termux_theme:
        print_banner(full=True)
        return cmd_install_termux_theme()
    if args.bot:
        if not SETTINGS.telegram_bot_token:
            return _fail(
                "TELEGRAM_BOT_TOKEN is not set. Copy .env.example to .env "
                "and add your bot token first."
            )
        from bot.runner import run_bot

        print_banner()
        console.print("[green]Starting Telegram bot + uptime monitor…[/green]")
        try:
            asyncio.run(run_bot())
        except KeyboardInterrupt:
            console.print("\n[yellow]Bot stopped.[/yellow]")
        return 0
    if args.cli:
        return interactive_menu()
    if args.check:
        print_banner()
        return cmd_check(args.check)
    if args.ssl:
        print_banner()
        return cmd_ssl(args.ssl)
    if args.headers:
        print_banner()
        return cmd_headers(args.headers)
    if args.port:
        print_banner()
        host, port_raw = args.port
        try:
            port = int(port_raw)
        except ValueError:
            return _fail("Invalid port (1-65535).")
        return cmd_port(host, port)
    if args.ping:
        print_banner()
        host, port_raw = args.ping
        try:
            port = int(port_raw)
        except ValueError:
            return _fail("Invalid port (1-65535).")
        return cmd_ping(host, port)
    if args.ipinfo:
        print_banner()
        return cmd_ipinfo(args.ipinfo)
    if args.password is not None:
        print_banner()
        return cmd_password(args.password)
    if args.hash is not None:
        print_banner()
        return cmd_hash(args.hash)
    if args.encode is not None:
        print_banner()
        return cmd_encode(args.encode)
    if args.decode is not None:
        print_banner()
        return cmd_decode(args.decode)
    if args.scrape:
        print_banner()
        return cmd_scrape(args.scrape)
    if args.osint:
        print_banner()
        return cmd_osint(args.osint)
    if args.export:
        print_banner()
        return cmd_export()
    build_parser().print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
