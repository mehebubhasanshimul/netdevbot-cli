# NetDevBot-CLI 🛡️🤖

**A professional, lightweight, modular CLI & Telegram Bot toolkit for defensive network diagnostics, OSINT research and developer utilities — built to run smoothly in Termux (Android) and on any Linux machine.**

> 👨‍💻 **Developed by MEHEBUB HASAN SHIMUL**

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![Termux](https://img.shields.io/badge/Termux-Ready-brightgreen)

---

## ✨ What it does

### 1. Network, Defensive Security & OSINT Diagnostics
- **Domain / IP info** — DNS records (A, AAAA, MX, TXT, NS, CNAME, SOA) via `dnspython`, plus WHOIS via raw socket (port 43, no extra dependency).
- **HTTP security headers check** — grades HSTS, CSP, X-Frame-Options and more, with a score.
- **SSL certificate expiry checker** — issuer, validity window, days remaining, `valid / expiring_soon / expired` status.
- **Authorized port / service availability checker** — single lightweight TCP connect, with an authorized-use warning. No ranges, no payloads.
- **Public OSINT collector** — username public-profile existence check across **400+ sites** (bundled from the MIT-licensed sherlock-project site list) with concurrent checks, per-site timeout and an overall cap + domain metadata aggregator (DNS + WHOIS + SSL + headers in one document).
- **Ping probe** — TCP latency to a host:port (min/avg/max + packet loss, several attempts).
- **IP geolocation** — country, city, ISP, ASN and timezone via ipwho.is (keyless).
- **Password generator** — strong local passwords, fully offline (nothing leaves the device).
- **Encode / Decode** — Base64 + URL-percent encode/decode, fully offline (encoding is not encryption). CLI `--encode "text"` / `--decode "aGVsbG8="`, bot `/encode`, `/decode` or the 🔤/🔓 buttons. (v1.3.0)
- **Hash generator** — MD5 / SHA-1 / SHA-256 / SHA-512 digests of any text (incl. Bengali), fully offline; the input text is never stored. CLI `--hash "text"`, bot `/hash <text>` or the 🔑 Hash button. (v1.2.0)

### 2. Developer Utilities
- **Clean web metadata / article scraper** — `httpx` + `BeautifulSoup4`: title, meta tags, headings, links, readable article text. Exports to **JSON / CSV / Markdown**.
- **Local storage & reports** — SQLite + JSON storage, Markdown report generator. All data stays on your device.
- **Environment & config validator** — `.env` based config, input validation (domain / URL / IP / username / port) and per-user rate limiting.

### 3. Telegram Bot Controller & Alert System
- Run the **exact same modules remotely** via bot commands: `/check`, `/ssl`, `/headers`, `/port`, `/ping`, `/ipinfo`, `/scrape`, `/osint`, `/password`, `/export`, `/monitor`.
- **Button menu, no typing needed** — `/start` shows the tools grouped in sections (🛡️ Diagnostics / 🧰 Utilities / 🤖 Bot). Tap a tool, type the target however you like (a link, a bare domain, `host:port`, `@username`) — the bot normalises it. Plus 📣 Share and ❓ Help buttons.
- **Public bot** — anyone can use it; there is no channel-join or share gate.
- **Automated uptime monitor** — watches your websites and sends an instant Telegram alert when one goes down or comes back online.

### 4. Cyber Lab Matrix Termux Theme
- **Hooded Matrix dashboard** — black/green ASCII banner, `MEHEBUB@Termux:~$` prompt, live OS / Termux / kernel / uptime / shell / CPU / RAM / storage / network panel, ethical-hacking tagline and tools/modules status.
- **Optional Termux installer** — writes black/green colours, the Cyber Lab prompt and the `[ESC] [CTRL] [ALT] [HOME] [END] [PGUP] [PGDN]` extra-keys row, with backups and idempotent updates.

---

## 📁 Project structure

```
NetDevBot-CLI/
├── main.py                  # Entry point: --cli / --bot / one-shot flags
├── core/
│   ├── __init__.py
│   ├── config.py            # .env settings (no hardcoded secrets)
│   ├── validate.py          # domain / URL / IP / username / port validation
│   └── ratelimit.py         # per-user sliding-window rate limiter
├── modules/
│   ├── __init__.py
│   ├── dnsinfo.py           # DNS records + WHOIS (raw socket, port 43)
│   ├── sslcheck.py          # SSL/TLS certificate expiry
│   ├── headers.py           # HTTP security headers check
│   ├── portcheck.py         # authorized port availability checker
│   ├── pingcheck.py         # TCP latency probe (min/avg/max + loss)
│   ├── ipinfo.py            # IP geolocation via ipwho.is (keyless)
│   ├── password.py          # offline strong password generator
│   ├── hashutil.py          # offline MD5/SHA text hash generator
│   ├── osint.py             # username profile check (400+ sites) + domain aggregator
│   ├── osint_sites.json     # 478 public profile URL templates (sherlock-project, MIT)
│   ├── scraper.py           # web metadata / article scraper
│   ├── storage.py           # SQLite + JSON storage, report generator
│   └── monitor.py           # async uptime monitor
├── bot/
│   ├── __init__.py
│   ├── handlers.py          # /start /check /ssl /headers /port /ping /ipinfo /scrape /osint /password /export /monitor /help
│   └── runner.py            # bot startup + background monitor loop
├── utils/
│   ├── __init__.py
│   ├── output.py            # Rich UI, banner, JSON/CSV/Markdown export
│   ├── theme.py             # Cyber Lab Matrix dashboard + Termux theme installer
│   └── logger.py            # logging setup
├── tests/
│   └── test_validate.py     # pytest unit tests
├── exports/                 # generated JSON / Markdown / SQLite (git-ignored)
├── .env.example             # copy to .env and fill in your values
├── requirements.txt
├── .gitignore
├── LICENSE                  # MIT
└── .github/workflows/lint.yml
```

---

## 📲 Installation — Termux (Android)

```bash
pkg update
pkg install python git
git clone https://github.com/mehebubhasanshimul/NetDevBot-CLI.git
cd NetDevBot-CLI
pip install -r requirements.txt
cp .env.example .env
```

Then edit `.env` and add your Telegram bot token (get one from **@BotFather** on Telegram):

```bash
nano .env
# TELEGRAM_BOT_TOKEN=123456789:AAxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx
# TELEGRAM_CHAT_ID=123456789        # optional, for monitor alerts
```

### Installation — Linux / PC

```bash
git clone https://github.com/mehebubhasanshimul/NetDevBot-CLI.git
cd NetDevBot-CLI
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

---

## 🚀 Usage

### Interactive CLI menu (Rich UI)

A black/green Cyber Lab Matrix dashboard opens the app: hooded ASCII art,
`MEHEBUB@Termux:~$` prompt, live system information, and the tools shown in a
categorized Rich table — **Network & Security Diagnostics**, **Developer
Utilities & Scraper**, **Cyber Lab Theme**, and **Telegram Bot & Monitor** —
each with a number, icon and short description.

```bash
python main.py --cli
```

### Cyber Lab theme

Preview the dashboard, or install the matching Termux colours, prompt and
extra-keys row:

```bash
python main.py --theme
python main.py --install-termux-theme
termux-reload-settings
```

Then restart Termux. If you see a `.../usr/bin/bash: No such file or directory`
error, install bash first with `pkg install bash`.

### One-shot commands

```bash
python main.py --check example.com          # DNS + WHOIS + SSL + headers
python main.py --ssl example.com            # SSL certificate expiry
python main.py --headers https://example.com
python main.py --port example.com 443       # authorized port check
python main.py --scrape https://example.com   # metadata + article text
python main.py --osint someusername         # public profile check
python main.py --export                     # JSON dump + Markdown report
python main.py --help
```

### Telegram bot mode

```bash
python main.py --bot
```

**No typing needed:** `/start` shows an inline button menu — tap a tool,
then just type the domain / URL / username (no slash command). Every result
comes back in a professional box with the developer credit, plus a
"⬅️ Back to Menu" button. A 👨‍💻 Developer button shows the developer card
with links to the live projects. Slash commands still work too:

| Command | Description |
|---|---|
| `/start` | Animated welcome + button menu |
| `/check example.com` | DNS records + WHOIS |
| `/ssl example.com` | SSL certificate expiry |
| `/headers https://example.com` | Security headers score |
| `/port example.com 443` | Authorized port check |
| `/ping example.com 443` | TCP latency (min/avg/max + loss) |
| `/ipinfo 8.8.8.8` | IP geolocation + network info |
| `/scrape https://example.com` | Scrape page, save JSON + Markdown |
| `/osint someusername` | Public profile existence check (400+ sites) |
| `/password 16` | Strong password (offline, default 16 chars) |
| `/help` | How to use the bot |
| `/export` | Export stored results |
| `/monitor add https://example.com` | Watch a site for downtime |
| `/monitor list` | Show watched sites |
| `/monitor remove https://example.com` | Stop watching a site |

**Input is lenient:** type a full link, a bare domain, `host:port`,
`host port` or `@username` — the bot normalises it. A wrong input gets
a Bengali hint box showing the accepted formats, never just "Usage:".

---

## 🧪 Tests

```bash
pytest -v
python -m compileall -q .
```

---

## ⚠️ Ethical usage & disclaimer

**NetDevBot-CLI is a defensive diagnostics toolkit. Use it only on targets you own or have explicit written permission to test.**

- ❌ Do **not** scan, probe or test systems without authorization — unauthorized scanning is illegal in many jurisdictions.
- ❌ Do **not** use this tool for attacks, harassment, stalking, doxxing, credential theft or any harmful activity.
- ✅ Use it for **your own** websites, learning cybersecurity, bug-bounty programs **within their written scope**, and legitimate OSINT research on **public** data only.
- The author is not responsible for misuse of this software.

---

## 👨‍💻 Developer

**MEHEBUB HASAN SHIMUL** — Cyber Team Help (CTH), Bangladesh

- GitHub: https://github.com/mehebubhasanshimul
- Portfolio: https://mehebubhasanshimul-official-portfol.vercel.app

## 📄 License

MIT License — see [LICENSE](LICENSE).
