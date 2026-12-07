"""Tests for the 476-site OSINT expansion (Sherlock site list, async)."""

import httpx

import modules.osint as osint_mod
from modules.osint import (
    USERNAME_SITES,
    osint_summary_lines,
    username_osint,
    username_osint_async,
)
from modules.osint_sites import OSINT_SITES


def test_site_count_at_least_400():
    assert len(OSINT_SITES) >= 400


def test_sites_well_formed():
    names = [s["name"] for s in OSINT_SITES]
    assert len(set(names)) == len(names), "duplicate site names"
    for site in OSINT_SITES:
        assert "{u}" in site["template"], site["name"]
        assert site["error_type"] in {"status_code", "message", "response_url"}
        if site["error_type"] == "message":
            assert site["error_value"], site["name"]
        if site["error_type"] == "response_url":
            assert isinstance(site["error_value"], str)
            assert site["error_value"].startswith("http"), site["name"]


def test_username_sites_back_compat_shape():
    assert len(USERNAME_SITES) == len(OSINT_SITES)
    for name, template, marker in USERNAME_SITES:
        assert name and "{u}" in template
        assert marker is None or isinstance(marker, str)


def _fake_sites():
    return [
        {"name": "FoundSite", "template": "https://found.example/{u}",
         "error_type": "status_code", "error_value": None,
         "regex": None, "headers": {}},
        {"name": "MissingSite", "template": "https://missing.example/{u}",
         "error_type": "status_code", "error_value": None,
         "regex": None, "headers": {}},
        {"name": "MarkerSite", "template": "https://marker.example/{u}",
         "error_type": "message", "error_value": ("no such user",),
         "regex": None, "headers": {}},
        {"name": "RedirectSite", "template": "https://redir.example/{u}",
         "error_type": "response_url",
         "error_value": "https://redir.example/error",
         "regex": None, "headers": {}},
        {"name": "RegexSite", "template": "https://regex.example/{u}",
         "error_type": "status_code", "error_value": None,
         "regex": "^[a-z]{3}$", "headers": {}},
    ]


def _mock_handler(request: httpx.Request) -> httpx.Response:
    url = str(request.url)
    if "found.example" in url:
        return httpx.Response(200, text="<html>profile page</html>",
                              request=request)
    if "missing.example" in url:
        return httpx.Response(404, request=request)
    if "marker.example" in url:
        return httpx.Response(200, text="Sorry — no such user here",
                              request=request)
    if url == "https://redir.example/alice":
        return httpx.Response(302, headers={"Location": "/error"},
                              request=request)
    if url == "https://redir.example/error":
        return httpx.Response(200, text="error page", request=request)
    return httpx.Response(500, request=request)


def test_async_run_with_mock_transport(monkeypatch):
    import asyncio

    monkeypatch.setattr("modules.osint.OSINT_SITES", _fake_sites())
    # The checker caches per (username, id(site list)); another test's
    # "alice" entry can share the id if its list object was freed, so
    # clear the cache for a deterministic run.
    osint_mod._CACHE.clear()
    progress: list[tuple[int, int]] = []

    async def _on_progress(done: int, total: int) -> None:
        progress.append((done, total))

    result = asyncio.run(username_osint_async(
        "alice", on_progress=_on_progress,
        transport=httpx.MockTransport(_mock_handler),
    ))
    assert result["error"] is None
    assert result["checked"] == 4  # RegexSite skipped: "alice" is 5 chars
    assert result["found_count"] == 1
    assert result["found"][0]["site"] == "FoundSite"
    by_site = {r["site"]: r["status"] for r in result["results"]}
    assert by_site == {
        "FoundSite": "found",
        "MissingSite": "not_found",
        "MarkerSite": "not_found",
        "RedirectSite": "not_found",
    }
    assert progress and progress[-1] == (5, 5)


def test_async_run_invalid_username_needs_no_network():
    import asyncio

    result = asyncio.run(username_osint_async("bad user!"))
    assert result["error"]
    assert result["checked"] == 0


def test_sync_wrapper_invalid_username_needs_no_network():
    result = username_osint("bad user!")
    assert result["error"]


def test_summary_lines_counts_and_found_only():
    result = {
        "username": "alice", "checked": 4, "found_count": 1,
        "found": [{"site": "FoundSite",
                   "url": "https://found.example/alice"}],
        "results": [
            {"site": "FoundSite", "status": "found"},
            {"site": "MissingSite", "status": "not_found"},
            {"site": "MarkerSite", "status": "not_found"},
            {"site": "RedirectSite", "status": "unknown"},
        ],
    }
    text = "\n".join(osint_summary_lines(result))
    assert "✅ পাওয়া গেছে: 1টি" in text
    assert "❌ পাওয়া যায়নি: 2টি" in text
    assert "❓ চেক করা যায়নি: 1টি" in text
    assert "মোট চেক: 4টি সাইট" in text
    assert "FoundSite" in text
    assert "MissingSite" not in text
    assert "MarkerSite" not in text
    assert "/export" in text


def test_summary_lines_no_profiles_found():
    result = {"username": "nobody", "checked": 3, "found_count": 0,
              "found": [],
              "results": [{"site": "A", "status": "not_found"},
                          {"site": "B", "status": "not_found"},
                          {"site": "C", "status": "unknown"}]}
    text = "\n".join(osint_summary_lines(result))
    assert "কোনো পাবলিক প্রোফাইল পাওয়া যায়নি" in text
    assert "✅ পাওয়া গেছে: 0টি" in text
