"""Tests for the Telegram button flow: input normalisation, share, help.

Fake Update/Context objects stand in for python-telegram-bot; no real
Telegram connection is used. Network-bound modules are monkeypatched.
"""

import asyncio

from bot import handlers
from bot.handlers import on_button, on_text


class _FakeWorking:
    async def edit_text(self, *args, **kwargs):
        return None

    async def delete(self):
        return None


class _FakeMessage:
    def __init__(self, text):
        self.text = text
        self.replies: list[str] = []

    async def reply_text(self, text, *args, **kwargs):
        self.replies.append(text)
        return _FakeWorking()


class _FakeUser:
    def __init__(self, user_id):
        self.id = user_id


class _FakeQuery:
    def __init__(self, data):
        self.data = data
        self.edits: list[tuple[str, object]] = []
        self.answered = False

    async def answer(self):
        self.answered = True

    async def edit_message_text(self, text, *args, **kwargs):
        self.edits.append((text, kwargs.get("reply_markup")))


class _FakeBot:
    def __init__(self, username="testbot"):
        self.username = username


class _FakeUpdate:
    def __init__(self, message=None, query=None, user_id=999001):
        self.message = message
        self.callback_query = query
        self.effective_user = _FakeUser(user_id)


class _FakeContext:
    def __init__(self, bot=None, user_data=None):
        self.bot = bot or _FakeBot()
        self.user_data = user_data if user_data is not None else {}
        self.args = []


def _run(coro):
    return asyncio.run(coro)


# ---------------------------------------------------------------------------
# on_text: the reported bug — a URL typed after tapping Port Check
# ---------------------------------------------------------------------------

def test_on_text_port_accepts_full_url(monkeypatch):
    seen = {}

    def fake_port_check(host, port):
        seen["host"] = host
        seen["port"] = port
        return {"host": host, "port": port, "ip": "1.2.3.4",
                "service": "HTTPS", "open": True, "latency_ms": 12.5,
                "error": None}

    monkeypatch.setattr(handlers, "port_check", fake_port_check)
    message = _FakeMessage("http://baike.baidu.com")
    update = _FakeUpdate(message=message, user_id=999101)
    context = _FakeContext(user_data={"awaiting": "port"})
    _run(on_text(update, context))
    assert seen == {"host": "baike.baidu.com", "port": 80}
    assert any("খোলা" in text for text in message.replies)
    assert not any("Usage:" in text for text in message.replies)


def test_on_text_port_accepts_host_colon_port(monkeypatch):
    seen = {}

    def fake_port_check(host, port):
        seen["host"] = host
        seen["port"] = port
        return {"host": host, "port": port, "ip": "1.2.3.4",
                "service": "SSH", "open": False, "latency_ms": 0,
                "error": None}

    monkeypatch.setattr(handlers, "port_check", fake_port_check)
    message = _FakeMessage("example.com:22")
    update = _FakeUpdate(message=message, user_id=999102)
    context = _FakeContext(user_data={"awaiting": "port"})
    _run(on_text(update, context))
    assert seen == {"host": "example.com", "port": 22}
    assert any("বন্ধ" in text for text in message.replies)


def test_on_text_garbage_gets_bengali_hint_not_usage(monkeypatch):
    def exploding_port_check(host, port):
        raise AssertionError("handler must not run on garbage input")

    monkeypatch.setattr(handlers, "port_check", exploding_port_check)
    message = _FakeMessage("!!! ???")
    update = _FakeUpdate(message=message, user_id=999103)
    context = _FakeContext(user_data={"awaiting": "port"})
    _run(on_text(update, context))
    assert any("ঠিক নয়" in text for text in message.replies)
    assert not any("Usage:" in text for text in message.replies)


def test_on_text_osint_accepts_at_username(monkeypatch):
    seen = {}

    async def fake_osint(username, on_progress=None):
        seen["username"] = username
        return {"username": username, "checked": 1, "found_count": 0,
                "unknown_count": 0, "skipped": 0, "timed_out": False,
                "found": [], "unknown": [], "results": [], "error": None}

    monkeypatch.setattr(handlers, "username_osint_async", fake_osint)
    monkeypatch.setattr(handlers, "save_result", lambda *a, **k: 1)
    message = _FakeMessage("@someuser")
    update = _FakeUpdate(message=message, user_id=999104)
    context = _FakeContext(user_data={"awaiting": "osint"})
    _run(on_text(update, context))
    assert seen == {"username": "someuser"}


# ---------------------------------------------------------------------------
# on_button: share + help
# ---------------------------------------------------------------------------

def test_share_button_shows_bot_link():
    query = _FakeQuery("menu:share")
    update = _FakeUpdate(query=query)
    context = _FakeContext(bot=_FakeBot(username="netdevbot"))
    _run(on_button(update, context))
    assert query.answered
    assert query.edits
    text, markup = query.edits[0]
    assert "https://t.me/netdevbot" in text
    urls = [b.url for row in markup.inline_keyboard for b in row if b.url]
    assert any("t.me/share/url" in u for u in urls)


def test_help_button_shows_howto():
    query = _FakeQuery("menu:help")
    update = _FakeUpdate(query=query)
    context = _FakeContext()
    _run(on_button(update, context))
    assert query.edits
    text, _markup = query.edits[0]
    assert "হেল্প" in text
    assert "OSINT" in text
