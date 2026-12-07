"""Local strong password generator — fully offline (``secrets`` module).

Guarantees at least one lowercase, one uppercase and one digit, plus
a symbol when symbols are enabled. Reports the entropy in bits so the
user can see how strong the password is. Nothing leaves the device.
"""

from __future__ import annotations

import math
import secrets
import string
from typing import Any

MIN_LENGTH = 4
MAX_LENGTH = 64
DEFAULT_LENGTH = 16
# Backtick excluded: it would break the Telegram monospace code fence.
_SYMBOLS = "".join(c for c in string.punctuation if c != "`")
_AMBIGUOUS = "l1IO0"


def generate_password(length: int = DEFAULT_LENGTH, *, symbols: bool = True,
                      exclude_ambiguous: bool = False) -> dict[str, Any]:
    """Generate one strong password; returns password + entropy bits."""
    if not isinstance(length, int) or not MIN_LENGTH <= length <= MAX_LENGTH:
        return {"error": f"Length must be {MIN_LENGTH}-{MAX_LENGTH}."}
    alphabet = string.ascii_letters + string.digits
    if symbols:
        alphabet += _SYMBOLS
    if exclude_ambiguous:
        alphabet = "".join(c for c in alphabet if c not in _AMBIGUOUS)
    required = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
    ]
    if symbols:
        required.append(secrets.choice(_SYMBOLS))
    rng = secrets.SystemRandom()
    chars = required + [secrets.choice(alphabet)
                        for _ in range(length - len(required))]
    rng.shuffle(chars)
    password = "".join(chars)
    entropy = round(length * math.log2(len(set(alphabet))), 1)
    return {
        "password": password,
        "length": length,
        "symbols": symbols,
        "entropy_bits": entropy,
        "error": None,
    }
