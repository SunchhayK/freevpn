"""CLI extension commands.

Every module in this package that defines ``register(subparsers)`` is loaded
by :func:`us_proxy.cli.build_parser`, in module-name order. A module adds its
own top-level subcommand(s) and sets ``func`` on each leaf parser, exactly like
the built-in commands in :mod:`us_proxy.cli`. Keeping each feature in its own
module lets new commands land without editing ``cli.py``.
"""

from __future__ import annotations

import argparse
import importlib
import pkgutil
from typing import List

__all__ = ["register_all", "extension_modules"]


def extension_modules() -> List[str]:
    """Return the sorted module names in this package (``_``-prefixed skipped)."""
    return sorted(
        info.name
        for info in pkgutil.iter_modules(__path__)
        if not info.name.startswith("_")
    )


def register_all(subparsers: "argparse._SubParsersAction") -> None:
    for name in extension_modules():
        module = importlib.import_module(f"{__name__}.{name}")
        register = getattr(module, "register", None)
        if callable(register):
            register(subparsers)
