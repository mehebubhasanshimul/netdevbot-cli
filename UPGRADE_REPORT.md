# NetDevBot-CLI — Telegram Bot Upgrade Report (2026-12-07)

Public bot, no gate. The share lock the user first asked for was **cancelled
by him on a voice call** — the bot stays public for everyone. A share lock
was briefly implemented, then **fully removed** from code, config, docs and
tests (no `SHARE_LOCK_CHANNEL`, no `get_chat_member`, no force-join check
anywhere). Do not re-add it unless he asks again.

## 1. The reported bug — fixed (button-flow input normalisation)

He tapped Port Check and typed `http://baike.baidu.com`; the bot answered
`Usage: /port example.com 443`. Root cause: `on_text` passed raw text to the
slash handlers, which demanded exact args.

- `core/validate.py` — one shared normaliser set: `extract_host()` (strips
  scheme / `www.` / path / query / port), `parse_host_port()` (accepts
  `host`, `host:port`, `host port`, full URLs; scheme rule — `http://` → 80,
  `https://` → 443, bare host → 443), `normalize_url_input()` (prepends
  `https://` to bare domains), `normalize_username_input()` (strips `@`,
  `t.me/…`, profile URLs).
- `bot/handlers.py` — `normalize_button_input(tool, text)` uses those
  helpers for every tool; `on_text` parses first and only clears the
  `awaiting` prompt on success, so a bad input keeps the prompt and shows a
  Bengali hint box (`_hint_box`) instead of a bare `Usage:` reply. Slash
  commands still work. PROMPTS examples now match what the bot accepts.
- Regression tests: port flow with `http://baike.baidu.com` returns a real
  result; lenient-parsing cases for check / ssl / headers / scrape / osint /
  port / ping / ipinfo / password.

## 2. OSINT — 400+ sites, async concurrent

- `modules/osint_sites.json` (478 sites) + `modules/osint_sites.py` — site
  list derived from the MIT-licensed sherlock-project data: name, profile
  URL template with `{u}`, not-found detection (`status_code` 404 /
  `message` marker / `response_url` redirect), per-site username regex.
  Public profile pages only — no logins, no private data, no phone/Gmail.
- `modules/osint.py` — `username_osint_async()` checks concurrently
  (semaphore ~20, per-site timeout ~6 s, overall cap ~75 s) with live
  progress via `on_progress(done, total)`; `username_osint()` sync wrapper
  for the CLI; `osint_summary_lines()` builds the boxed Telegram summary
  (counts + up to 20 found profiles + export note); `USERNAME_SITES`
  back-compat shape kept; domain aggregator `domain_osint()` unchanged.
  Results cached briefly per `(username, id(site list))`.
- `bot/handlers.py` — `osint_cmd` shows live progress edits
  (`চেক হচ্ছে… 120/478`) and a boxed summary, never a 478-line dump; full
  results go to the existing export (`/export` JSON/Markdown).
- Tests: list count ≥ 400 (actual **478**), mocked concurrent run, summary
  formatting, invalid username needs no network.

## 3. New public-bot features (voice-call asks)

All wired the same way as the other tools — /start menu button, PROMPTS,
`normalize_button_input`, Working animation, `tg_box()` result with
developer credit, Back to Menu button, slash command in `bot/runner.py`:

| Feature | Module | Button / command |
|---|---|---|
| Ping (TCP latency to a host) | `modules/pingcheck.py` (`ping_check`) | 📶 Ping — `/ping` |
| IP Info (IP / domain details via ipwho.is) | `modules/ipinfo.py` (`ip_info`) | 🌍 IP তথ্য — `/ipinfo` |
| Password Generator (offline, strong) | `modules/password.py` (`generate_password`) | 🔐 পাসওয়ার্ড — `/password` (4–64 chars, entropy shown, "don't share" warning) |
| Share button (shares the bot link) | `bot/handlers.py` `menu:share` | 📣 বট শেয়ার করো (t.me/share/url) |
| Help button (how to use) | `bot/handlers.py` `menu:help` + `help_cmd` | ❓ হেল্প — `/help` |

## 4. Clear results everywhere

Every tool result uses Bengali labels + values in the boxed `tg_box()`
style with the `MEHEBUB HASAN SHIMUL` credit footer. Missing fields now say
why instead of a silent `—` (e.g. DNS: "পাওয়া যায়নি — নেটওয়ার্ক/রিসলভার
সমস্যা"). `developer_card()` wording was **not touched** (pending user
decision). No hardcoded secrets; ethical disclaimer kept.

## 5. Tests

```
pytest: 112 passed, 0 failed
ruff check: all checks passed
```

One flaky-looking failure was fixed during this work:
`test_osint_400.py::test_async_run_with_mock_transport` failed only in the
full suite — the checker's cache key `(username, id(site list))` can collide
when a monkeypatched list is freed and a new one reuses its id. The test now
clears `_CACHE` first (same as the other OSINT tests).

## 6. Update instructions

- **Termux (bot running there):** `cd NetDevBot-CLI && git pull` then
  restart the bot (`Ctrl+C`, then `python main.py --bot`). No new env vars,
  no new dependencies.
- **Render:** auto-deploys on push to GitHub. No env-var changes needed.
  The bot is public — no channel to configure.
- **Do NOT push from here** — the parent verifies and pushes.

## Files changed (this upgrade)

- `core/validate.py` — shared normalisers (`extract_host`,
  `parse_host_port`, `normalize_url_input`, `normalize_username_input`).
- `modules/osint.py` — async concurrent 478-site checker, live progress,
  summary lines, cache.
- `modules/osint_sites.py` + `modules/osint_sites.json` — 478-site list
  (Sherlock-derived, normalised).
- `modules/pingcheck.py`, `modules/ipinfo.py`, `modules/password.py` — new
  tool modules.
- `bot/handlers.py` — `normalize_button_input`, `on_text`/`on_button`
  button flow, PROMPTS, `_TOOL_HANDLERS`, ping/ipinfo/password/help/share,
  OSINT progress + summary. (Share-lock code added then fully removed.)
- `bot/runner.py` — `/ping`, `/ipinfo`, `/password`, `/help` handlers.
- `main.py` — CLI normalisation for the same inputs.
- `core/config.py`, `.env.example`, `README.md`, `render.yaml` — no
  share-lock references remain (removed per user decision).
- `tests/` — `test_input_normalization.py`, `test_input_normalize.py`,
  `test_button_flow.py`, `test_osint_400.py`, `test_osint.py`,
  `test_telegram_buttons.py`, `test_telegram_menu.py`,
  `test_new_tools.py` (+ pre-existing suites).
