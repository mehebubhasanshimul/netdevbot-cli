"""Unit tests for the 400+ site OSINT checker (mocked HTTP)."""

import asyncio

import httpx

import modules.osint as osint_mod
from modules.osint import username_osint, username_osint_async
from modules.osint_sites import OSINT_SITES

FAKE_SITES = [
    {"name": "StatusSite", "template": "https://status.example/{u}",
     "error_type": "status_code", "error_value": None,
     "regex": None, "headers": {}},
    {"name": "MessageSite", "template": "https://message.example/{u}",
     "error_type": "message", "error_value": ("This user does not exist",),
     "regex": None, "headers": {}},
    {"name": "RedirectSite", "template": "https://redirect.example/{u}",
     "error_type": "response_url",
     "error_value": "https://redirect.example/home",
     "regex": None, "headers": {}},
    {"name": "RegexSite", "template": "https://regex.example/{u}",
     "error_type": "status_code", "error_value": None,
     "regex": "^[a-z]{3,}$", "headers": {}},
]


def _handler(request: httpx.Request) -> httpx.Response:
    url = str(request.url)
    if "status.example" in url:
        if url.endswith("/alice"):
            return httpx.Response(200, text="profile page", request=request)
        return httpx.Response(404, text="nope", request=request)
    if "message.example" in url:
        if url.endswith("/alice"):
            return httpx.Response(200, text="hello alice", request=request)
        return httpx.Response(
            200, text="This user does not exist", request=request)
    if "redirect.example" in url:
        if url.endswith("/alice"):
            return httpx.Response(200, text="profile", request=request)
        return httpx.Response(
            302, headers={"location": "https://redirect.example/home"},
            request=request)
    if "regex.example" in url:
        return httpx.Response(200, text="profile", request=request)
    return httpx.Response(404, text="?", request=request)


def _transport() -> httpx.MockTransport:
    return httpx.MockTransport(_handler)


def test_bundled_site_list_has_400_plus():
    assert len(OSINT_SITES) >= 400


def test_checker_finds_and_misses(monkeypatch):
    monkeypatch.setattr(osint_mod, "OSINT_SITES", FAKE_SITES)
    osint_mod._CACHE.clear()
    result = username_osint("alice", transport=_transport())
    assert result["error"] is None
    assert result["found_count"] == 4  # all four fake sites
    assert result["checked"] == 4
    assert {f["site"] for f in result["found"]} == {
        "StatusSite", "MessageSite", "RedirectSite", "RegexSite",
    }


def test_checker_reports_not_found_and_skipped(monkeypatch):
    monkeypatch.setattr(osint_mod, "OSINT_SITES", FAKE_SITES)
    osint_mod._CACHE.clear()
    # "ab1" fails RegexSite's ^[a-z]{3,}$ pattern -> skipped
    result = username_osint("ab1", transport=_transport())
    assert result["found_count"] == 0
    assert result["skipped"] == 1
    assert result["checked"] == 3


def test_checker_caches(monkeypatch):
    monkeypatch.setattr(osint_mod, "OSINT_SITES", FAKE_SITES)
    osint_mod._CACHE.clear()
    calls = {"n": 0}

    def counting(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return _handler(request)

    transport = httpx.MockTransport(counting)
    username_osint("alice", transport=transport)
    first = calls["n"]
    assert first == 4
    username_osint("alice", transport=transport)
    assert calls["n"] == first  # second call served from cache


def test_checker_invalid_username():
    result = username_osint("not a username!!")
    assert result["error"]
    assert result["checked"] == 0


def test_async_checker_directly(monkeypatch):
    monkeypatch.setattr(osint_mod, "OSINT_SITES", FAKE_SITES)
    osint_mod._CACHE.clear()
    result = asyncio.run(
        username_osint_async("alice", transport=_transport()))
    assert result["found_count"] == 4
