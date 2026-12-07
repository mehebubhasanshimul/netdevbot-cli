"""Unit tests for core.validate — run with `pytest`."""

from core.validate import (
    is_private_target,
    is_valid_domain,
    is_valid_ip,
    is_valid_port,
    is_valid_url,
    is_valid_username,
    normalize_domain,
    service_name,
)


def test_valid_domains():
    assert is_valid_domain("example.com")
    assert is_valid_domain("sub.domain.co.uk")
    assert is_valid_domain("bd-automated-tools.vercel.app")


def test_invalid_domains():
    assert not is_valid_domain("")
    assert not is_valid_domain("http://example.com")
    assert not is_valid_domain("exa mple.com")
    assert not is_valid_domain("example")
    assert not is_valid_domain("-bad.com")
    assert not is_valid_domain("a" * 300)


def test_normalize_domain():
    assert normalize_domain("HTTPS://Example.COM/path") == "example.com"
    assert normalize_domain("example.com.") == "example.com"
    assert normalize_domain("example.com:443") == "example.com"


def test_valid_urls():
    assert is_valid_url("https://example.com/page?q=1")
    assert is_valid_url("http://192.168.0.1/status")
    assert not is_valid_url("ftp://example.com")
    assert not is_valid_url("example.com")
    assert not is_valid_url("")


def test_ip_validation():
    assert is_valid_ip("8.8.8.8")
    assert is_valid_ip("2001:4860:4860::8888")
    assert not is_valid_ip("999.999.999.999")
    assert not is_valid_ip("example.com")


def test_port_validation():
    assert is_valid_port(80)
    assert is_valid_port("443")
    assert is_valid_port(65535)
    assert not is_valid_port(0)
    assert not is_valid_port(65536)
    assert not is_valid_port("abc")


def test_username_validation():
    assert is_valid_username("mehebubhasanshimul")
    assert is_valid_username("user_name-1.2")
    assert not is_valid_username("user name")
    assert not is_valid_username("user@name")
    assert not is_valid_username("x" * 40)


def test_private_targets():
    assert is_private_target("127.0.0.1")
    assert is_private_target("192.168.1.10")
    assert is_private_target("localhost")
    assert not is_private_target("8.8.8.8")
    assert not is_private_target("example.com")


def test_service_name():
    assert service_name(443) == "HTTPS"
    assert service_name(22) == "SSH"
    assert service_name(9999) == "unknown"
