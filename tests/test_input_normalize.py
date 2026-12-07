"""Unit tests for the lenient input normalisation helpers."""

from core.validate import (
    extract_host,
    normalize_url_input,
    normalize_username_input,
    parse_host_port,
)


def test_extract_host_strips_scheme_www_path_and_port():
    assert extract_host("http://baike.baidu.com") == "baike.baidu.com"
    assert extract_host("https://www.example.com/path?q=1") == "example.com"
    assert extract_host("example.com:443") == "example.com"
    assert extract_host("EXAMPLE.COM.") == "example.com"
    assert extract_host("sub.example.com") == "sub.example.com"
    assert extract_host("8.8.8.8") == "8.8.8.8"


def test_normalize_url_input_adds_scheme():
    assert normalize_url_input("example.com") == "https://example.com"
    assert normalize_url_input("http://example.com/x") == "http://example.com/x"
    assert normalize_url_input("https://example.com") == "https://example.com"
    assert normalize_url_input("not a url") is None
    assert normalize_url_input("") is None
    assert normalize_url_input("ftp://example.com") is None


def test_parse_host_port_all_forms():
    # "host port"
    assert parse_host_port("example.com 443") == ("example.com", 443)
    # "host:port"
    assert parse_host_port("example.com:8080") == ("example.com", 8080)
    # full URL, no port -> http default 80, https default 443
    assert parse_host_port("http://baike.baidu.com") == ("baike.baidu.com", 80)
    assert parse_host_port("https://example.com:8443/x") == ("example.com", 8443)
    # http URL -> 80
    assert parse_host_port("http://example.com") == ("example.com", 80)
    # bare host -> 443
    assert parse_host_port("example.com") == ("example.com", 443)
    assert parse_host_port("8.8.8.8 53") == ("8.8.8.8", 53)


def test_parse_host_port_rejects_garbage():
    assert parse_host_port("") is None
    assert parse_host_port("not a host!!") is None
    assert parse_host_port("example.com 99999") is None
    assert parse_host_port("example.com abc") is None
    assert parse_host_port("example.com 443 extra") is None
    assert parse_host_port("example.com:0") is None


def test_normalize_username_input():
    assert normalize_username_input("someuser") == "someuser"
    assert normalize_username_input("@someuser") == "someuser"
    assert normalize_username_input("https://t.me/someuser") == "someuser"
    assert normalize_username_input("https://github.com/someuser") == "someuser"
    assert normalize_username_input("t.me/someuser") == "someuser"
    assert normalize_username_input("https://www.tiktok.com/@someuser") == "someuser"
