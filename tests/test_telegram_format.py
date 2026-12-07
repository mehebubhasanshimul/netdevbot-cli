"""Tests for the Telegram box design and DNS error surfacing."""

from bot.handlers import CREDIT_NAME, tg_box, welcome_box
from modules.dnsinfo import dns_lookup


def test_box_is_fenced_code_block_with_credit():
    box = tg_box("🔍 TEST", ["A: 1.2.3.4"])
    assert box.startswith("```")
    assert box.rstrip().endswith("```")
    assert "╔" in box and "╝" in box
    assert CREDIT_NAME in box
    assert "Developed by" in box


def test_box_wraps_long_lines_within_width():
    box = tg_box("T", ["x" * 120, "short"])
    for line in box.splitlines():
        assert len(line) <= 44, line


def test_box_without_credit_omits_footer():
    assert CREDIT_NAME not in tg_box("T", ["hi"], credit=False)


def test_welcome_box_has_commands_and_credit():
    box = welcome_box()
    for cmd in ("/check", "/ssl", "/headers", "/port", "/scrape", "/osint",
                "/export", "/monitor"):
        assert cmd in box, cmd
    assert CREDIT_NAME in box


def test_dns_lookup_invalid_domain_reports_error():
    result = dns_lookup("not a domain!!")
    assert result["error"]
    assert result["records"] == {}
