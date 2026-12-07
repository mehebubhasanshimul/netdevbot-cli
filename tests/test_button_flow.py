"""Handler-level regression tests: button flow (public bot, no gate)."

The reported bug: tapping Port Check and typing ``http://baike.baidu.com``
answered ``Usage: /port example.com 443`` instead of a real result.
These tests drive ``on_text`` / ``on_button`` with fake Telegram
objects and assert real results (or clear Bengali errors), never a
bare "Usage:" reply in button mode.
"""

import asyncio
import itertools
from pathlib import Path
from types import SimpleNamespace

import bot.handlers as h


class FakeWorkingMessage:
    """Stand-in for a sent message (working animation / progress msg)."""

    def __init__(self):
        self.edits: list[str] = []
        self.deleted = False

    async def edit_text(self, text, parse_mode=None, reply_markup=None):
        self.edits.append(text)

    async def delete(self):
        self.deleted = True


class FakeMessage:
    def __init__(self, text):
        self.text = text
        self.replies: list[tuple[str, object]] = []
        self.working = FakeWorkingMessage()

    async def reply_text(self, text, parse_mode=None, reply_markup=None):
        self.replies.append((text, reply_markup))
        return self.working


class FakeQuery:
    def __init__(self, data):
        self.data = data
        self.answered = False
        self.edits: list[tuple[str, object]] = []

    async def answer(self):
        self.answered = True

    async def edit_message_text(self, text, parse_mode=None, reply_markup=None):
        self.edits.append((text, reply_markup))


class FakeBot:
    """Minimal bot stub (no membership API — the bot is public)."""


_USER_IDS = itertools.count(100000)


class FakeUpdate:
    def __init__(self, text=None, query=None, bot=None):
        self.message = FakeMessage(text) if text is not None else None
        self.effective_user = SimpleNamespace(id=next(_USER_IDS))
        self.callback_query = query


class FakeContext:
    def __init__(self, bot=None):
        self.user_data: dict = {}
        self.args: list[str] = []
        self.bot = bot if bot is not None else FakeBot()


def _all_texts(update):
    """Every text the bot sent or edited, joined for assertions."""
    texts = [t for t, _ in (update.message.replies if update.message else [])]
    if update.message is not None:
        texts += update.message.working.edits
    if update.callback_query is not None:
        texts += [t for t, _ in update.callback_query.edits]
    return "\n".join(texts)


# ---------------------------------------------------------------------------
# Button-flow regression: the screenshot bug and its siblings
# ---------------------------------------------------------------------------

def test_port_button_flow_url_input_gives_real_result(monkeypatch):
    """http://baike.baidu.com via the Port Check button -> real result."""
    async def fake_port_check(host, port):
        assert host == "baike.baidu.com" and port == 80
        return {"host": host, "port": port, "ip": "1.2.3.4",
                "service": "HTTP", "open": True, "latency_ms": 12.3,
                "error": None}

    monkeypatch.setattr(h, "port_check", fake_port_check)
    monkeypatch.setattr(h, "save_result", lambda *a, **k: 1)
    update = FakeUpdate(text="http://baike.baidu.com")
    ctx = FakeContext()
    ctx.user_data["awaiting"] = "port"
    asyncio.run(h.on_text(update, ctx))
    text = _all_texts(update)
    assert "Usage:" not in text
    assert "baike.baidu.com" in text
    assert "খোলা" in text
    assert "1.2.3.4" in text
    assert update.message.working.deleted


def test_port_button_flow_bare_host_defaults_443(monkeypatch):
    seen = {}

    async def fake_port_check(host, port):
        seen["host"], seen["port"] = host, port
        return {"host": host, "port": port, "ip": "93.184.216.34",
                "service": "HTTPS", "open": False, "latency_ms": 5.0,
                "error": None}

    monkeypatch.setattr(h, "port_check", fake_port_check)
    monkeypatch.setattr(h, "save_result", lambda *a, **k: 1)
    update = FakeUpdate(text="example.com")
    ctx = FakeContext()
    ctx.user_data["awaiting"] = "port"
    asyncio.run(h.on_text(update, ctx))
    assert seen == {"host": "example.com", "port": 443}
    assert "বন্ধ" in _all_texts(update)


def test_port_button_flow_bad_input_keeps_prompt(monkeypatch):
    update = FakeUpdate(text="garbage!!")
    ctx = FakeContext()
    ctx.user_data["awaiting"] = "port"
    asyncio.run(h.on_text(update, ctx))
    text = _all_texts(update)
    assert "Usage:" not in text
    assert "ঠিক নয়" in text
    assert ctx.user_data.get("awaiting") == "port"  # retry without re-tapping


def test_check_button_flow_url_input(monkeypatch):
    monkeypatch.setattr(h, "dns_lookup", lambda d: {
        "domain": d, "records": {"A": ["93.184.216.34"], "AAAA": [], "MX": [],
                                 "TXT": [], "NS": [], "CNAME": [], "SOA": []},
        "error": None})
    monkeypatch.setattr(h, "whois_lookup", lambda d: {
        "domain": d, "registrar": None, "created": None, "expires": None,
        "error": None})
    monkeypatch.setattr(h, "save_result", lambda *a, **k: 1)
    update = FakeUpdate(text="https://example.com/some/page")
    ctx = FakeContext()
    ctx.user_data["awaiting"] = "check"
    asyncio.run(h.on_text(update, ctx))
    text = _all_texts(update)
    assert "Invalid domain" not in text
    assert "example.com" in text
    assert "93.184.216.34" in text
    assert "কোনো রেকর্ড নেই" in text  # empty types say why, not "—"


def test_headers_button_flow_bare_domain(monkeypatch):
    monkeypatch.setattr(h, "headers_check", lambda u: {
        "url": u, "status_code": 200, "server": "nginx",
        "score": "3/8", "score_percent": 38,
        "headers": {k: {"present": True, "value": "x", "description": ""}
                    for k in ("strict-transport-security",
                              "content-security-policy",
                              "x-content-type-options")},
        "error": None})
    monkeypatch.setattr(h, "save_result", lambda *a, **k: 1)
    update = FakeUpdate(text="example.com")
    ctx = FakeContext()
    ctx.user_data["awaiting"] = "headers"
    asyncio.run(h.on_text(update, ctx))
    text = _all_texts(update)
    assert "URL ঠিক নয়" not in text
    assert "স্কোর" in text


def test_scrape_button_flow_bare_domain(monkeypatch):
    monkeypatch.setattr(h, "scrape_url", lambda u: {
        "url": u, "status_code": 200, "title": "Example Domain",
        "description": "An example site.", "links": [], "link_count": 0,
        "text": "hello world", "word_count": 2, "error": None})
    monkeypatch.setattr(h, "export_json", lambda *a, **k: Path("s.json"))
    monkeypatch.setattr(h, "export_markdown", lambda *a, **k: Path("s.md"))
    monkeypatch.setattr(h, "save_result", lambda *a, **k: 1)
    update = FakeUpdate(text="example.com")
    ctx = FakeContext()
    ctx.user_data["awaiting"] = "scrape"
    asyncio.run(h.on_text(update, ctx))
    text = _all_texts(update)
    assert "URL ঠিক নয়" not in text
    assert "Example Domain" in text


def test_osint_button_flow_at_username(monkeypatch):
    async def fake_osint(username, on_progress=None):
        assert username == "someuser"
        if on_progress is not None:
            await on_progress(476, 476)
        return {"username": username, "checked": 476, "found_count": 1,
                "found": [{"site": "GitHub",
                           "url": "https://github.com/someuser"}],
                "results": [{"site": "GitHub", "status": "found"}],
                "error": None}

    monkeypatch.setattr(h, "username_osint_async", fake_osint)
    monkeypatch.setattr(h, "save_result", lambda *a, **k: 1)
    update = FakeUpdate(text="@someuser")
    ctx = FakeContext()
    ctx.user_data["awaiting"] = "osint"
    asyncio.run(h.on_text(update, ctx))
    text = _all_texts(update)
    assert "Usage:" not in text
    assert "পাওয়া গেছে: 1টি" in text
    assert "GitHub" in text
