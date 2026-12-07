"""Unit tests for the lenient input normalisers (button-flow bug fix).

The reported bug: tapping Port Check and typing ``http://baike.baidu.com``
answered ``Usage: /port example.com 443`` instead of a result. Every
tool must accept the shapes users actually type.
"""

import pytest

from bot.handlers import normalize_button_input
from core.validate import (
    normalize_url_input,
    normalize_username_input,
    parse_host_port,
)


@pytest.mark.parametrize("raw,expected", [
    ("example.com 443", ("example.com", 443)),
    ("example.com:443", ("example.com", 443)),
    ("http://baike.baidu.com", ("baike.baidu.com", 80)),
    ("https://example.com", ("example.com", 443)),
    ("http://example.com:8443/path?q=1", ("example.com", 8443)),
    ("example.com", ("example.com", 443)),
    ("8.8.8.8 53", ("8.8.8.8", 53)),
    ("[2001:db8::1]:443", ("2001:db8::1", 443)),
    ("2001:db8::1", ("2001:db8::1", 443)),
    ("EXAMPLE.COM 443", ("example.com", 443)),
])
def test_parse_host_port_ok(raw, expected):
    assert parse_host_port(raw) == expected


@pytest.mark.parametrize("raw", [
    "",
    "bad host",
    "example.com abc",
    "example.com 0",
    "example.com 70000",
    "example.com 443 80",
    "http://",
    "://example.com",
])
def test_parse_host_port_bad(raw):
    assert parse_host_port(raw) is None


@pytest.mark.parametrize("raw,expected", [
    ("example.com", "https://example.com"),
    ("example.com/path", "https://example.com/path"),
    ("https://example.com/x", "https://example.com/x"),
    ("http://x.com", "http://x.com"),
])
def test_normalize_url_input_ok(raw, expected):
    assert normalize_url_input(raw) == expected


@pytest.mark.parametrize("raw", ["", "not a url", "ftp://x.com", "http://"])
def test_normalize_url_input_bad(raw):
    assert normalize_url_input(raw) is None


@pytest.mark.parametrize("raw,expected", [
    ("@user", "user"),
    ("user", "user"),
    ("  user  ", "user"),
    ("@user/", "user"),
    ("https://github.com/foo", "foo"),
    ("https://x.com/@bob", "bob"),
])
def test_normalize_username_input(raw, expected):
    assert normalize_username_input(raw) == expected


@pytest.mark.parametrize("tool,raw,expected_args", [
    ("port", "http://baike.baidu.com", ["baike.baidu.com", "80"]),
    ("port", "example.com", ["example.com", "443"]),
    ("port", "example.com 443", ["example.com", "443"]),
    ("port", "example.com:8443", ["example.com", "8443"]),
    ("check", "https://example.com", ["example.com"]),
    ("check", "example.com", ["example.com"]),
    ("ssl", "https://example.com/path", ["example.com"]),
    ("headers", "example.com", ["https://example.com"]),
    ("scrape", "example.com/page", ["https://example.com/page"]),
    ("osint", "@someuser", ["someuser"]),
    ("osint", "someuser", ["someuser"]),
    ("monitor_add", "example.com", ["https://example.com"]),
])
def test_normalize_button_input_ok(tool, raw, expected_args):
    args, err = normalize_button_input(tool, raw)
    assert err is None, err
    assert args == expected_args


@pytest.mark.parametrize("tool,raw", [
    ("port", "garbage!!"),
    ("port", "example.com abc"),
    ("check", "not a domain!!"),
    ("headers", "not a url"),
    ("osint", "bad user"),
    ("osint", "@"),
])
def test_normalize_button_input_errors_are_clear_not_usage(tool, raw):
    args, err = normalize_button_input(tool, raw)
    assert args is None
    assert err
    assert "Usage:" not in err
