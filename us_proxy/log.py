"""Logging setup for the ``us-proxy`` CLI.

Standard library only.  :func:`setup_logging` configures the ``us_proxy``
package logger once per process: a level resolved from ``--log-level`` or
``-v``/``-q``, plain text or JSON lines (``--log-format json``), and ANSI
colour when writing to a terminal.  Colour honours the ``NO_COLOR`` convention
(https://no-color.org) and ``--no-color``; ``FORCE_COLOR`` turns it back on for
pipes.  Modules log through ``logging.getLogger(__name__)`` as usual.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from typing import Any, Dict, Mapping, Optional, TextIO

__all__ = [
    "LOGGER_NAME",
    "LEVELS",
    "FORMATS",
    "DEFAULT_LEVEL",
    "resolve_level",
    "color_enabled",
    "colorize",
    "JsonFormatter",
    "TextFormatter",
    "setup_logging",
]

LOGGER_NAME = "us_proxy"
LEVELS = ("debug", "info", "warning", "error", "critical")
FORMATS = ("text", "json")
DEFAULT_LEVEL = "warning"

# Marks the handler installed by setup_logging so repeated calls replace it.
_HANDLER_FLAG = "_us_proxy_handler"

_ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "blue": "\033[34m",
    "magenta": "\033[35m",
    "cyan": "\033[36m",
}

_LEVEL_COLORS = {
    logging.DEBUG: "dim",
    logging.INFO: "cyan",
    logging.WARNING: "yellow",
    logging.ERROR: "red",
    logging.CRITICAL: "magenta",
}


def resolve_level(
    level: Optional[str] = None, verbose: int = 0, quiet: int = 0
) -> int:
    """Turn ``--log-level``/``-v``/``-q`` into a :mod:`logging` level number.

    An explicit ``level`` name wins.  Otherwise each ``-v`` steps down from
    WARNING (INFO, then DEBUG) and each ``-q`` steps up (ERROR, CRITICAL).
    """
    if level:
        name = str(level).strip().lower()
        if name not in LEVELS:
            raise ValueError(
                f"unknown log level {level!r} (choose from {', '.join(LEVELS)})"
            )
        return getattr(logging, name.upper())
    steps = int(quiet or 0) - int(verbose or 0)
    value = logging.WARNING + 10 * steps
    return max(logging.DEBUG, min(logging.CRITICAL, value))


def color_enabled(
    stream: Optional[TextIO] = None,
    no_color: bool = False,
    environ: Optional[Mapping[str, str]] = None,
) -> bool:
    """True when ANSI colour should be written to ``stream``.

    ``--no-color`` and a non-empty ``NO_COLOR`` always disable colour; a
    non-empty ``FORCE_COLOR`` enables it even when ``stream`` is not a TTY.
    """
    env = os.environ if environ is None else environ
    if no_color or env.get("NO_COLOR"):
        return False
    if env.get("FORCE_COLOR"):
        return True
    if env.get("TERM") == "dumb":
        return False
    target = sys.stderr if stream is None else stream
    isatty = getattr(target, "isatty", None)
    try:
        return bool(isatty and isatty())
    except (OSError, ValueError):
        return False


def colorize(text: str, color: str, enabled: bool = True) -> str:
    """Wrap ``text`` in the named ANSI colour when ``enabled``."""
    code = _ANSI.get(color)
    if not enabled or not code:
        return text
    return f"{code}{text}{_ANSI['reset']}"


class TextFormatter(logging.Formatter):
    """``LEVEL logger: message`` lines, with the level coloured on a TTY."""

    def __init__(self, color: bool = False) -> None:
        super().__init__()
        self.color = color

    def format(self, record: logging.LogRecord) -> str:
        level = record.levelname.lower()
        if self.color:
            level = colorize(level, _LEVEL_COLORS.get(record.levelno, "reset"))
        name = record.name
        if name.startswith(LOGGER_NAME + "."):
            name = name[len(LOGGER_NAME) + 1 :]
        line = f"{level}: {name}: {record.getMessage()}"
        if record.exc_info:
            line = f"{line}\n{self.formatException(record.exc_info)}"
        return line


class JsonFormatter(logging.Formatter):
    """One JSON object per line, easy to feed to ``jq`` or a log shipper."""

    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(record.created))
            + f".{int(record.msecs):03d}Z",
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": record.getMessage(),
        }
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        extra = getattr(record, "data", None)
        if isinstance(extra, dict):
            # Extra fields never overwrite the core keys above.
            for key, value in extra.items():
                payload.setdefault(str(key), value)
        return json.dumps(payload, sort_keys=False, default=str)


def setup_logging(
    level: Any = DEFAULT_LEVEL,
    fmt: str = "text",
    *,
    color: Optional[bool] = None,
    stream: Optional[TextIO] = None,
) -> logging.Logger:
    """Configure and return the ``us_proxy`` logger.

    ``level`` is a level name or number.  ``color=None`` auto-detects with
    :func:`color_enabled`.  Calling this again replaces the previous handler,
    so tests and long-lived processes can reconfigure freely.
    """
    if level is None:
        level = DEFAULT_LEVEL
    if isinstance(level, str):
        level = resolve_level(level)
    if fmt not in FORMATS:
        raise ValueError(f"unknown log format {fmt!r} (choose from {', '.join(FORMATS)})")
    target = sys.stderr if stream is None else stream
    if color is None:
        color = color_enabled(target)

    logger = logging.getLogger(LOGGER_NAME)
    for handler in list(logger.handlers):
        if getattr(handler, _HANDLER_FLAG, False):
            logger.removeHandler(handler)
    handler = logging.StreamHandler(target)
    setattr(handler, _HANDLER_FLAG, True)
    handler.setFormatter(JsonFormatter() if fmt == "json" else TextFormatter(color))
    logger.addHandler(handler)
    logger.setLevel(int(level))
    # Keep records out of the root logger so nothing is printed twice.
    logger.propagate = False
    return logger
