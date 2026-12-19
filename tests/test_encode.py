"""Unit tests for modules.encodeutil — run with `pytest`."""

from modules.encodeutil import MAX_TEXT_LENGTH, decode_text, encode_text


def test_encode_known():
    result = encode_text("hello")
    assert result["error"] is None
    assert result["base64"] == "aGVsbG8="
    assert result["url"] == "hello"
    assert encode_text("a b&c")["url"] == "a%20b%26c"


def test_roundtrip_bengali():
    encoded = encode_text("বাংলাদেশ")
    assert encoded["error"] is None
    decoded = decode_text(encoded["base64"])
    assert decoded["error"] is None
    assert decoded["base64_decoded"] == "বাংলাদেশ"
    assert decode_text(encoded["url"])["url_decoded"] == "বাংলাদেশ"


def test_decode_invalid_and_limits():
    assert decode_text("!!!not-base64!!!")["error"]
    assert encode_text("")["error"]
    assert decode_text("")["error"]
    assert encode_text("x" * (MAX_TEXT_LENGTH + 1))["error"]
