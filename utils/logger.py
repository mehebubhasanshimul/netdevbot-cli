"""Logging setup for NetDevBot-CLI.

Console logging only — no log files are created, so nothing sensitive
(hosts you checked, tokens, chat ids) is ever written to disk by logging.
"""

from __future__ import annotations

import logging

from rich.logging import RichHandler


def get_logger(name: str = "netdevbot") -> logging.Logger:
    """Return a configured logger (Rich-formatted, INFO by default)."""
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    handler = RichHandler(rich_tracebacks=True, show_time=False)
    handler.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(handler)
    logger.propagate = False
    return logger


log = get_logger()
