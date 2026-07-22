"""Structured logger for Intellink.

Uses the standard ``logging`` module and, when a Rich console is available,
routes records through Rich for coloured terminal output.
"""

from __future__ import annotations

import logging
import sys
from typing import Optional

from rich.logging import RichHandler

from core.config import LOG_FILE, LOG_LEVEL

_LOGGERS: dict[str, logging.Logger] = {}


def get_logger(name: str = "intellink") -> logging.Logger:
    """Return (and cache) a named logger.

    Parameters
    ----------
    name:
        Logger name – use ``__name__`` at the call-site.
    """
    if name in _LOGGERS:
        return _LOGGERS[name]

    logger = logging.getLogger(name)
    logger.setLevel(getattr(logging, LOG_LEVEL.upper(), logging.INFO))

    if not logger.handlers:
        # Rich handler for stderr
        rich_handler = RichHandler(
            show_path=False,
            rich_tracebacks=True,
            markup=True,
        )
        rich_handler.setFormatter(logging.Formatter("%(message)s", datefmt="[%X]"))
        logger.addHandler(rich_handler)

        # Optional file handler
        if LOG_FILE:
            file_handler = logging.FileHandler(LOG_FILE)
            file_handler.setFormatter(
                logging.Formatter(
                    "%(asctime)s %(levelname)-8s %(name)s: %(message)s",
                    datefmt="%Y-%m-%dT%H:%M:%S",
                )
            )
            logger.addHandler(file_handler)

    _LOGGERS[name] = logger
    return logger
