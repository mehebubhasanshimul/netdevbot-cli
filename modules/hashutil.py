"""Local text hash generator — fully offline (``hashlib``).

Computes MD5 / SHA-1 / SHA-256 / SHA-512 digests of a piece of text so
the user can verify a file checksum someone shared, compare two texts,
or check what a stored hash was made from. Nothing leaves the device,
and callers must not store the input text (it may be a password).

MD5 and SHA-1 are included only for checksum compatibility — they are
broken for security use; SHA-256 is the recommended default.
"""

from __future__ import annotations

import hashlib
from typing import Any

MAX_TEXT_LENGTH = 10_000
ALGORITHMS = ("md5", "sha1", "sha256", "sha512")


def hash_text(text: str) -> dict[str, Any]:
    """Return hex digests of ``text`` (UTF-8) for every algorithm."""
    if not isinstance(text, str) or not text:
        return {"error": "Text must not be empty."}
    if len(text) > MAX_TEXT_LENGTH:
        return {"error": f"Text is too long (max {MAX_TEXT_LENGTH} chars)."}
    data = text.encode("utf-8")
    return {
        "length": len(text),
        "bytes": len(data),
        "digests": {name: hashlib.new(name, data).hexdigest()
                    for name in ALGORITHMS},
        "error": None,
    }
