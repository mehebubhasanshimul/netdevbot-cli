"""Unit tests for modules.hashutil — run with `pytest`."""

import hashlib

from modules.hashutil import MAX_TEXT_LENGTH, hash_text


def test_known_digests():
    result = hash_text("hello")
    assert result["error"] is None
    assert result["digests"]["md5"] == "5d41402abc4b2a76b9719d911017c592"
    assert result["digests"]["sha1"] == (
        "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d")
    assert result["digests"]["sha256"] == (
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824")
    assert result["digests"]["sha512"] == hashlib.sha512(b"hello").hexdigest()


def test_bengali_utf8():
    result = hash_text("বাংলাদেশ")
    assert result["error"] is None
    assert result["digests"]["sha256"] == hashlib.sha256(
        "বাংলাদেশ".encode()).hexdigest()
    assert result["bytes"] > result["length"]


def test_empty_and_too_long():
    assert hash_text("")["error"]
    assert hash_text("x" * (MAX_TEXT_LENGTH + 1))["error"]
    assert hash_text("x" * MAX_TEXT_LENGTH)["error"] is None
