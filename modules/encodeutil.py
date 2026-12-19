"""Local Base64 / URL encode-decode — fully offline (stdlib only).

Encoding is NOT encryption: anyone can decode Base64 or URL-escaped
text, so never treat encoded output as secret. Nothing leaves the
device, and callers must not store the input text.
"""

from __future__ import annotations

import base64
import binascii
from typing import Any
from urllib.parse import quote, unquote

MAX_TEXT_LENGTH = 10_000


def _check(text: str) -> str | None:
    if not isinstance(text, str) or not text:
        return "Text must not be empty."
    if len(text) > MAX_TEXT_LENGTH:
        return f"Text is too long (max {MAX_TEXT_LENGTH} chars)."
    return None


def encode_text(text: str) -> dict[str, Any]:
    """Return Base64 and URL-percent encodings of ``text`` (UTF-8)."""
    if (err := _check(text)) is not None:
        return {"error": err}
    data = text.encode("utf-8")
    return {
        "length": len(text),
        "base64": base64.b64encode(data).decode("ascii"),
        "url": quote(text, safe=""),
        "error": None,
    }


def decode_text(text: str) -> dict[str, Any]:
    """Decode Base64 and/or URL-percent text; report what worked."""
    if (err := _check(text)) is not None:
        return {"error": err}
    stripped = text.strip()
    base64_decoded = None
    try:
        padded = stripped + "=" * (-len(stripped) % 4)
        raw = base64.b64decode(padded, validate=True)
        base64_decoded = raw.decode("utf-8")
    except (binascii.Error, ValueError, UnicodeDecodeError):
        base64_decoded = None
    url_decoded = unquote(stripped)
    if base64_decoded is None and url_decoded == stripped:
        return {"error": "Not valid Base64 or URL-encoded text."}
    return {
        "length": len(text),
        "base64_decoded": base64_decoded,
        "url_decoded": url_decoded if url_decoded != stripped else None,
        "error": None,
    }
