"""macOS resolver management for a tunnel whose DNS resolves inside the tunnel.

Standard library only. Every function swallows failure and returns a safe
default — ``[]``, ``False`` or ``None`` — because a resolver helper that raises
must never propagate into the tunnel's start/stop path.

The calls are bounded on purpose: :func:`resolves` shells out to
``dscacheutil`` with an explicit timeout instead of calling
``socket.getaddrinfo``, which has no timeout and previously hung the host.
"""

from __future__ import annotations

import ipaddress
import subprocess
from typing import List, Optional, Sequence

__all__ = [
    "NETWORKSETUP",
    "DIG",
    "DSCACHEUTIL",
    "get_resolvers",
    "set_resolvers",
    "flush",
    "probe",
    "resolves",
]

NETWORKSETUP = "/usr/sbin/networksetup"
DIG = "/usr/bin/dig"
DSCACHEUTIL = "/usr/bin/dscacheutil"

# Written by macOS when a service has no explicit resolvers of its own.
_UNSET_SENTINELS = ("aren't any", "aren\u2019t any", "error")

FLUSH_SCRIPT = (
    "/usr/bin/dscacheutil -flushcache 2>/dev/null; "
    "/usr/bin/killall -HUP mDNSResponder 2>/dev/null; "
    "exit 0"
)


def _stdout(completed: object) -> str:
    return getattr(completed, "stdout", "") or ""


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def get_resolvers(
    service: str, *, runner=subprocess.run, timeout: float = 5.0
) -> List[str]:
    """Return the explicit resolvers of ``service``; ``[]`` when unset.

    Both address families are kept: the restore path has to reproduce whatever
    the user had configured before the tunnel took over.
    """
    argv = [NETWORKSETUP, "-getdnsservers", service]
    try:
        completed = runner(
            argv, capture_output=True, text=True, check=False, timeout=timeout
        )
    except Exception:  # OSError, subprocess.SubprocessError, anything else
        return []

    output = _stdout(completed)
    lowered = output.lower()
    if any(sentinel in lowered for sentinel in _UNSET_SENTINELS):
        return []

    servers: List[str] = []
    for line in output.splitlines():
        text = line.strip()
        if text and _is_ip(text):
            servers.append(text)
    return servers


def set_resolvers(
    service: str,
    servers: Sequence[str],
    *,
    runner=subprocess.run,
    timeout: float = 10.0,
) -> bool:
    """Point ``service`` at ``servers``; ``True`` only on a clean exit.

    An empty ``servers`` becomes the single literal argument ``Empty``, which
    is how macOS clears a service back to its DHCP-provided resolvers. Passing
    nothing at all, or an empty string, is not equivalent.
    """
    requested = [str(server) for server in servers]
    argv = [NETWORKSETUP, "-setdnsservers", service, *(requested or ["Empty"])]
    try:
        completed = runner(
            argv, capture_output=True, text=True, check=False, timeout=timeout
        )
    except Exception:  # OSError, subprocess.SubprocessError, anything else
        return False
    return getattr(completed, "returncode", 1) == 0


def flush(*, runner=subprocess.run, timeout: float = 10.0) -> bool:
    """Drop the DNS cache and tell ``mDNSResponder`` to reload its config."""
    try:
        runner(
            ["/bin/sh", "-c", FLUSH_SCRIPT],
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except Exception:  # OSError, subprocess.SubprocessError, anything else
        return False
    return True


def probe(
    server: str,
    name: str = "example.com",
    *,
    runner=subprocess.run,
    timeout: float = 6.0,
) -> Optional[bool]:
    """Ask one resolver directly, returning the three-valued verdict.

    ``None`` means "cannot probe" (no ``dig``, or the call timed out) and is
    not a verdict; ``False`` means the resolver ran and did not answer.
    """
    argv = [DIG, "+time=3", "+tries=1", "+short", f"@{server}", name]
    try:
        completed = runner(
            argv, capture_output=True, text=True, check=False, timeout=timeout
        )
    except Exception:  # missing dig, timeout, anything else: no verdict
        return None

    for line in _stdout(completed).splitlines():
        text = line.strip()
        if text and _is_ip(text):
            return True
    return False


def resolves(
    name: str = "example.com", *, runner=subprocess.run, timeout: float = 8.0
) -> bool:
    """Confirm the host now resolves ``name`` through the configured resolver.

    This is the post-configuration confirmation, so it is bounded: no
    ``socket.getaddrinfo``, which cannot be given a timeout. ``dscacheutil -a``
    takes its key and value as two separate arguments; joining them into
    ``name=<name>`` makes it print usage and exit non-zero.
    """
    argv = [DSCACHEUTIL, "-q", "host", "-a", "name", name]
    try:
        completed = runner(
            argv, capture_output=True, text=True, check=False, timeout=timeout
        )
    except Exception:  # OSError, subprocess.SubprocessError, anything else
        return False

    if getattr(completed, "returncode", 1) != 0:
        return False

    for line in _stdout(completed).splitlines():
        key, separator, value = line.partition(":")
        if not separator or key.strip().lower() != "ip_address":
            continue
        if _is_ip(value.strip()):
            return True
    return False
