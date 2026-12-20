"""Exactly one JSON object on stdout for the commands the macOS app decodes.

``vpn ... --json`` and ``doctor --json`` are read by the menu bar app with a
strict ``JSONDecoder``: an empty stdout (a traceback went to stderr), a stray
progress line, or two objects all decode as "The data couldn't be read
because it isn't in the correct format", which says nothing to the user.

:func:`single_object` runs a command with ``sys.stdout`` pointed at stderr,
so anything printed by accident lands with the warnings, while
:func:`emit` writes the one answer to the real stdout.  The CLI adds the
fallback answer for paths that never reached :func:`emit` (an exception,
Ctrl-C, the app's SIGTERM at its time budget).
"""

from __future__ import annotations

import contextlib
import json
import sys
from typing import Any, Dict, Iterator, Optional, TextIO

__all__ = ["Channel", "emit", "single_object", "active"]


class Channel:
    """The real stdout of a guarded command and what was written to it."""

    def __init__(self, stream: TextIO) -> None:
        self.stream = stream
        self.payload: Optional[Dict[str, Any]] = None

    @property
    def emitted(self) -> bool:
        return self.payload is not None


_active: Optional[Channel] = None


def active() -> Optional[Channel]:
    """The channel of the guarded command running now, if any."""
    return _active


def emit(payload: Dict[str, Any], *, indent: Optional[int] = None, sort_keys: bool = False) -> None:
    """Print ``payload`` as the command's JSON answer.

    Outside :func:`single_object` this is a plain ``print``.  Inside it the
    first payload goes to the real stdout and later ones to stderr, so a
    command can never produce two objects for the app to choke on.
    """
    text = json.dumps(payload, indent=indent, sort_keys=sort_keys)
    channel = _active
    if channel is None:
        print(text)
        sys.stdout.flush()
        return
    if channel.emitted:
        print(f"(extra JSON answer suppressed) {text}", file=sys.stderr)
        return
    channel.payload = payload if isinstance(payload, dict) else {"value": payload}
    try:
        channel.stream.write(text + "\n")
        channel.stream.flush()
    except (OSError, ValueError):
        pass  # the reader went away (the app gave up); nothing else to do


@contextlib.contextmanager
def single_object() -> Iterator[Channel]:
    """Route stray stdout to stderr while a JSON command runs."""
    global _active
    previous = _active
    channel = Channel(sys.stdout)
    _active = channel
    try:
        with contextlib.redirect_stdout(sys.stderr):
            yield channel
    finally:
        _active = previous
