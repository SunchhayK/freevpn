"""A system-wide US tunnel built from free VPNGate OpenVPN profiles.

OpenVPN needs root to create the ``tun`` device, and a stock macOS box has no
password-less escalation, so the privileged steps are handed to an injectable
``runner`` seam (the same idea as :mod:`us_proxy.system_proxy`'s ``executor``).
The default runner shells out to ``osascript``'s administrator prompt; tests
inject a fake that records the commands it was given.

Only the tunnel is privileged.  Writing the merged profile and the credential
file, waiting for the daemon and verifying the egress all happen in the user
context, so a transparent or prompt-free path exists for ``status``.
"""

from __future__ import annotations

import concurrent.futures
import contextlib
import ipaddress
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import types
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple

from . import firewall
from . import geo
from . import latency
from . import ovpn_sanitize
from . import privileged_helper
from . import session_log
from . import system_dns
from . import system_proxy
from . import vpn_providers
from . import vpngate

try:  # pragma: no cover - the POSIX branch is the only one that runs here
    import pwd
except ImportError:  # pragma: no cover - non-POSIX
    pwd = None  # type: ignore[assignment]

try:  # pragma: no cover - the POSIX branch is the only one that runs here
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX
    fcntl = None  # type: ignore[assignment]


__all__ = [
    "DEFAULT_STATE_DIR",
    "PROFILE_NAME",
    "CREDENTIALS_NAME",
    "PID_FILE_NAME",
    "LOG_FILE_NAME",
    "MANAGEMENT_SOCKET_NAME",
    "STATE_FILE_NAME",
    "OPENVPN_CANDIDATES",
    "PROXY_ENVIRONMENT_VARIABLES",
    "VPNGATE_USERNAME",
    "VPNGATE_PASSWORD",
    "EGRESS_US",
    "EGRESS_NOT_US",
    "EGRESS_UNKNOWN",
    "EGRESS_DOWN",
    "START_TIMEOUT",
    "STOP_TIMEOUT",
    "POLL_INTERVAL",
    "LAUNCHD_LABEL",
    "TUNNEL_DNS_SERVERS",
    "ANCHOR_FILE_NAME",
    "SPEEDTEST_URL",
    "KILLSWITCH_ARMED_DOWN",
    "KILLSWITCH_UNKNOWN",
    "ROLLBACK_INCOMPLETE",
    "STOP_REQUEST_FILE_NAME",
    "ERROR_START_CANCELLED",
    "VpnBackendError",
    "VpnStartCancelled",
    "VpnBackend",
    "extract_inline_block",
    "sanitize_ovpn_config",
    "osascript_runner",
    "default_egress_probe",
    "LIVE_PROBE_MAX_WAIT",
    "direct_connection",
    "openvpn_path",
    "require_openvpn",
]

# -- state layout -----------------------------------------------------------

DEFAULT_STATE_DIR = Path.home() / ".us-proxy" / "openvpn"
PROFILE_NAME = "profile.ovpn"
CREDENTIALS_NAME = "creds"
PID_FILE_NAME = "openvpn.pid"
LOG_FILE_NAME = "openvpn.log"
MANAGEMENT_SOCKET_NAME = "manage.sock"
STATE_FILE_NAME = "vpn.state"
LOCK_FILE_NAME = "vpn.lock"
#: Touched by a user ``vpn stop`` before it waits for the lifecycle lock, so a
#: start (or rotate) holding that lock gives up at its next check instead of
#: making the stop wait out relay probing and the egress verdict.
STOP_REQUEST_FILE_NAME = "stop.requested"
#: A stop request stamped further than this in the future is stale (clock skew).
STOP_REQUEST_FUTURE_SLACK = 5.0
#: The ``pf`` anchor ruleset written before :func:`firewall.install_commands`
#: copies it to ``/etc/pf.anchors/com.usproxy``.
ANCHOR_FILE_NAME = "pf.anchor"

# VPNGate publishes a single shared account for every public relay.
VPNGATE_USERNAME = "vpn"
VPNGATE_PASSWORD = "vpn"

#: Usual OpenVPN locations: ``/opt/homebrew/sbin`` is off ``PATH`` under
#: ``osascript``, so an absolute path has to be produced before privilege.
OPENVPN_CANDIDATES = (
    "/opt/homebrew/sbin/openvpn",
    "/usr/local/sbin/openvpn",
    "/opt/homebrew/bin/openvpn",
    "/usr/local/bin/openvpn",
    "/usr/sbin/openvpn",
)

OSASCRIPT = "/usr/bin/osascript"
CHOWN = "/usr/sbin/chown"
CHMOD = "/bin/chmod"
KILL = "/bin/kill"

#: Proxy variables that must not influence an egress verdict.
PROXY_ENVIRONMENT_VARIABLES = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "FTP_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "ftp_proxy",
    "NO_PROXY",
    "no_proxy",
)

EGRESS_US = "US"
EGRESS_NOT_US = "NOT_US"
EGRESS_UNKNOWN = "UNKNOWN"
EGRESS_DOWN = "DOWN"

START_TIMEOUT = 45.0
STOP_TIMEOUT = 20.0
POLL_INTERVAL = 1.0
#: How often a stop re-checks the pid it is waiting on.
EXIT_POLL_INTERVAL = 0.1
#: A socket SIGTERM that has not ended OpenVPN by then is escalated to the
#: launchd removal and a kill instead of waiting out the whole stop timeout.
GRACEFUL_EXIT_TIMEOUT = 3.0
#: Window in which a launchd respawn after a socket stop is looked for.
RESPAWN_CHECK_TIMEOUT = 1.5
RESPAWN_POLL_INTERVAL = 0.15
LAUNCHCTL = "/bin/launchctl"
NETWORKSETUP = "/usr/sbin/networksetup"
#: Printed by the privileged batch's resolver step once it succeeded.
DNS_RESTORED_MARKER = "us-proxy-dns-restored"
#: How long a helper-mode stop gives the management socket: the helper is
#: right behind it and kills the verified pid either way.
HELPER_SOCKET_STOP_TIMEOUT = 1.0
HELPER_STOP_STATUS_TIMEOUT = 0.4
#: Seconds a ``privileged_helper.is_ready`` answer is reused (one ``sudo -n``
#: run per check otherwise, several per stop).
HELPER_READY_TTL = 10.0
#: A cancelled start whose OpenVPN has not written its pid yet waits this
#: long for it, so the stop that runs next can find the process.
CANCEL_PID_GRACE = 2.0
#: Relay/exit city lookups never wait longer than this (cached for days after).
LOCATION_LOOKUP_TIMEOUT = 2.5
#: A verified exit's city is looked up for at most this long; the connect
#: has already succeeded, so a slow lookup leaves the city blank instead.
EXIT_LOCATION_TIMEOUT = 0.6
#: ``vpn_providers.resolve_configs_parallel``'s error for a relay whose
#: lazy fetch came back empty (reported as "no OpenVPN config" here).
_EMPTY_PROFILE_ERROR = "empty OpenVPN profile"
#: Wall-clock cap on the latency probe in front of a live start or rotate.
#: Relays still unanswered by then rank as unmeasured, not dead.
LIVE_PROBE_MAX_WAIT = 1.8
#: Live starts poll the pid file and the routing table this often at most.
LIVE_LAUNCH_POLL_INTERVAL = 0.15
#: Live starts retry the egress check this often at most.
LIVE_EGRESS_POLL_INTERVAL = 0.25
#: Budget for the first egress probe of a live start (the HTTPS race).
LIVE_EGRESS_PROBE_TIMEOUT = 3.0
#: How long a fresh live start waits for the ``utun`` default route before
#: the first egress probe, so the probe does not leave through the host's
#: own interface while OpenVPN is still installing routes.
TUNNEL_ROUTE_WAIT = 8.0
#: Auto mode with several provider batches gives each batch at most this
#: long, so one dead provider cannot spend the whole start timeout.
PER_BATCH_TIMEOUT = 18.0
SOCKET_STOP_TIMEOUT = 5.0

#: launchd job that supervises OpenVPN for us (see ``_launch_commands``).
LAUNCHD_LABEL = "com.usproxy.vpn"
#: The resolvers used *inside* the tunnel, probed in the order listed.
#: Public anycast is deliberate: it needs no relay-side resolver to forward for
#: us and is reachable over the tunnel. While the kill switch is loaded
#: everything outside the tunnel is blocked, and ``vpn stop`` removes it.
TUNNEL_DNS_SERVERS = ("1.1.1.1", "9.9.9.9")
#: ``vpn.state`` keys that describe the kill switch and in-tunnel resolver
#: (the public subset of ``_PROTECTION_KEYS``).
LEAK_PROTECTION_KEYS = ("firewall", "dns", "tunnel_if", "service", "dns_previous")
#: ``error_code`` of a start refused because another country's tunnel is up.
ERROR_OTHER_TUNNEL_RUNNING = "other_tunnel_running"
ERROR_START_CANCELLED = "start_cancelled"
ERROR_LOCK_BUSY = "busy"
ERROR_OPENVPN_NOT_FOUND = "openvpn_not_found"
START_CANCELLED = "connect cancelled: a stop was requested"

DEFAULT_REMOTE_PORT = 1194
DEFAULT_REMOTE_PROTO = "udp"
SUPPORTED_PROTOS = ("tcp", "udp")
MANAGEMENT_STOP_COMMAND = b"signal SIGTERM\nquit\n"
MANAGEMENT_STATE_COMMAND = b"state\nquit\n"
MANAGEMENT_STATUS_COMMAND = b"status\nquit\n"
#: ``status`` and the stop pipelined on one connection: OpenVPN's management
#: interface serves one client at a time, so a separate counters query right
#: before the stop could hold the socket and make the SIGTERM connect fail.
MANAGEMENT_STATUS_STOP_COMMAND = b"status\nsignal SIGTERM\nquit\n"
#: Upper bound on waiting for the ``status`` answer that rides along a stop.
MANAGEMENT_STOP_STATUS_TIMEOUT = 1.0
#: How long ``start``/``stop``/``rotate`` wait for another us-proxy process
#: (``vpn watch``, the menu bar app) to finish its own lifecycle step.
LIFECYCLE_LOCK_TIMEOUT = 180.0
SPEEDTEST_URL = "https://speed.cloudflare.com/__down?bytes=1000000"

PrivilegedRunner = Callable[[Sequence[Sequence[str]]], Any]
GeoLookup = Callable[..., geo.GeoInfo]

#: A relay's ``ip``/``hostname`` metadata is written into the profile, so it
#: must be an IP literal or a plain DNS name: anything else (a newline, a
#: space, a quote) could smuggle a directive past the sanitizer.  DNS allows
#: 253 characters, but OpenVPN refuses config lines over 256 bytes and the
#: sanitizer drops lines over 240, so a host that long would only ever yield
#: a profile without its ``remote``; real relay names are far shorter.
_MAX_ENDPOINT_HOST = 120
_HOSTNAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})")
#: The leak-protection keys ``start`` records and a teardown removes.
_PROTECTION_KEYS = (
    "firewall",
    "firewall_cleanup_pending",
    "dns",
    "tunnel_if",
    "service",
    "dns_previous",
    "boot_id",
)
#: ``status``/``vpn.state`` warning while the kill switch outlives its tunnel.
KILLSWITCH_ARMED_DOWN = (
    "kill switch armed, tunnel down: the host stays blocked until the tunnel"
    " is back or 'us-proxy vpn stop' removes the rules"
)
#: ``vpn.state`` warning when a rollback's stop prompt was cancelled: OpenVPN
#: is still running, and nothing about its protection is verified.
ROLLBACK_INCOMPLETE = (
    "the tunnel could not be stopped (its administrator prompt was cancelled"
    " or failed) and is still running without a verified kill switch;"
    " run 'us-proxy vpn stop'"
)
#: ``status`` warning when a cancelled cleanup left the anchor's state unknown.
KILLSWITCH_UNKNOWN = (
    "kill switch state unknown (its removal was cancelled or failed);"
    " run 'us-proxy vpn stop' to remove the rules"
)


class VpnBackendError(RuntimeError):
    """Raised when the tunnel cannot be built, started, stopped or trusted."""


class VpnStartCancelled(VpnBackendError):
    """A ``vpn stop`` asked a start (or rotate) in progress to give up."""


class VpnLockBusy(VpnBackendError):
    """Another us-proxy command held the lifecycle lock past the wait."""


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def openvpn_path() -> Optional[str]:
    """Absolute path to ``openvpn``, falling back to the usual Homebrew spots."""
    found = vpngate.openvpn_path()
    if found and os.path.isabs(found):
        return found
    for candidate in OPENVPN_CANDIDATES:
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    return None


def require_openvpn() -> str:
    """Return the absolute ``openvpn`` path or raise an actionable error."""
    path = openvpn_path()
    if not path:
        raise vpngate.OpenVpnNotFoundError(
            "OpenVPN binary not found. Install it with 'brew install openvpn'."
        )
    return path


def _shell_join(argv: Sequence[str]) -> str:
    return " ".join(shlex.quote(str(part)) for part in argv)


def _last_line_as_int(text: str) -> Optional[int]:
    """Parse the last non-empty line of ``text`` as an int, or ``None``.

    The kill-switch install ends with ``pfctl -a com.usproxy -s rules | wc -l``,
    so its last line is the rule count.  Anything else -- empty output, a
    warning, a shifted line -- is ``None`` rather than ``0``: only a real ``0``
    is proof that the anchor did not load.
    """
    for line in reversed((text or "").splitlines()):
        stripped = line.strip()
        if stripped:
            try:
                return int(stripped)
            except ValueError:
                return None
    return None


def _applescript_string(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


def osascript_runner(
    commands: Sequence[Sequence[str]], timeout: Optional[float] = None
) -> Any:
    """Run ``commands`` (one admin prompt) as root through ``osascript``."""
    script = " && ".join(_shell_join(argv) for argv in commands)
    source = (
        f'do shell script "{_applescript_string(script)}" '
        "with administrator privileges"
    )
    return subprocess.run(
        [OSASCRIPT, "-e", source],
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


@contextlib.contextmanager
def direct_connection() -> Iterator[None]:
    """Make ``urllib`` ignore every proxy for the duration of the block.

    Both the environment (``HTTP_PROXY`` …) and the platform proxy settings are
    dropped, so a lookup performed inside the block always leaves the host
    directly — through the tunnel this process is running on, never through a
    local proxy that a previous run left enabled.
    """
    saved = {
        name: os.environ[name]
        for name in PROXY_ENVIRONMENT_VARIABLES
        if name in os.environ
    }
    for name in saved:
        os.environ.pop(name, None)
    original = urllib.request.getproxies
    urllib.request.getproxies = lambda: {}  # type: ignore[assignment]
    try:
        yield
    finally:
        urllib.request.getproxies = original  # type: ignore[assignment]
        os.environ.update(saved)


def _current_user() -> str:
    """Name of the invoking user (``id -un`` without spawning a process)."""
    if pwd is not None:
        try:
            return pwd.getpwuid(os.getuid()).pw_name
        except (KeyError, OSError):
            pass
    return os.environ.get("USER") or os.environ.get("LOGNAME") or ""


def _pid_alive(pid: int) -> bool:
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # The process exists but belongs to another user (root, for OpenVPN).
        return True
    except OSError:
        return False
    return True


def _process_comm(pid: int) -> str:
    """Command name of ``pid`` ('' when it cannot be read or is gone)."""
    try:
        completed = subprocess.run(
            ["ps", "-o", "comm=", "-p", str(int(pid))],
            capture_output=True,
            text=True,
            check=False,
        )
    except (OSError, ValueError):
        return ""
    return (completed.stdout or "").strip()


#: How much later than ``openvpn.pid`` was written its process may have
#: started and still be the one that wrote it.  OpenVPN starts first and
#: writes the file after; ``ps`` reports whole seconds, so honest pids land
#: within a second.  A pid reused after a reboot started at least a boot later.
PID_START_SLACK = 5.0

_ETIME_RE = re.compile(r"(?:(?:(\d+)-)?(\d+):)?(\d+):(\d+)")


def _process_started_at(pid: int) -> Optional[float]:
    """Wall-clock time ``pid`` started, or ``None`` when it cannot be told.

    macOS only.  XNU stamps ``p_start`` with the wall clock at fork and never
    moves it, and ``ps`` reports ``etime`` as now minus that stamp, so
    ``now - etime`` is the stamp itself: a clock step after the process
    started shifts both terms alike.  (Linux ``ps`` derives ``etime`` from
    the uptime, which a clock step does not move, so the result would shift
    by the step there.)
    """
    if sys.platform != "darwin":
        return None
    try:
        completed = subprocess.run(
            ["ps", "-o", "etime=", "-p", str(int(pid))],
            capture_output=True,
            text=True,
            check=False,
            timeout=3.0,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    now = time.time()
    match = _ETIME_RE.fullmatch((getattr(completed, "stdout", "") or "").strip())
    if completed.returncode != 0 or match is None:
        return None
    days, hours, minutes, seconds = (int(part or 0) for part in match.groups())
    return now - (((days * 24 + hours) * 60 + minutes) * 60 + seconds)


# OpenVPN profile sanitisation is shared with the root helper and the Linux
# gateway; see ``ovpn_sanitize`` for the single implementation.
REQUIRED_INLINE_BLOCKS = ovpn_sanitize.REQUIRED_INLINE_BLOCKS
OPTIONAL_INLINE_BLOCKS = ovpn_sanitize.OPTIONAL_INLINE_BLOCKS
ALL_INLINE_BLOCKS = ovpn_sanitize.ALL_INLINE_BLOCKS
DANGEROUS_OVPN_DIRECTIVES = ovpn_sanitize.DANGEROUS_OVPN_DIRECTIVES
extract_inline_block = ovpn_sanitize.extract_inline_block
sanitize_ovpn_config = ovpn_sanitize.sanitize_ovpn_config
harden_ovpn_lines = ovpn_sanitize.harden_ovpn_lines
HARDENING_DIRECTIVES = ovpn_sanitize.HARDENING_DIRECTIVES

#: Valid provider-level directives preserved when building non-VPNGate profiles.
PRESERVED_PROVIDER_DIRECTIVES = frozenset(
    {
        "key-direction",
        "cipher",
        "data-ciphers",
        "data-ciphers-fallback",
        "auth",
        "remote-cert-tls",
        "verify-x509-name",
        "tls-cipher",
        "tls-version-min",
        "auth-nocache",
        "tun-mtu",
        "mssfix",
        "compress",
        "comp-lzo",
        "float",
        "persist-key",
        "rcvbuf",
        "sndbuf",
    }
)


def _server_config(server: Any, *, resolve: bool = False) -> str:
    """Return raw OpenVPN config for either ``VpnGateServer`` or ``VpnServer``."""
    if hasattr(server, "config_ovpn"):
        cfg = server.config_ovpn or ""
        if not cfg and resolve and hasattr(server, "resolve_config"):
            cfg = server.resolve_config() or ""
        return cfg
    return getattr(server, "config", "") or ""


def _server_requires_auth(server: Any) -> bool:
    """Whether ``server`` uses ``auth-user-pass`` (False for cert-only providers)."""
    if hasattr(server, "username"):
        return bool(str(server.username or "").strip())
    return True


def _server_provider_id(server: Any) -> str:
    return str(getattr(server, "provider", "") or "vpngate").strip().lower()


def _server_provider_name(server: Any) -> str:
    return str(getattr(server, "provider_name", "") or "VPNGate").strip()


def _server_ping_ms(server: Any) -> Optional[int]:
    if hasattr(server, "ping_ms"):
        val = getattr(server, "ping_ms")
        return int(val) if val is not None else None
    if hasattr(server, "ping"):
        val = getattr(server, "ping")
        return int(val) if val is not None else None
    return None


def _server_location(server: Any, *, network: bool = False) -> Tuple[str, str]:
    """``(city, region)`` of a relay: provider metadata, then the location cache.

    Only a :class:`vpn_providers.VpnServer` can be enriched; a legacy VPNGate
    row reports what it carries (no city).
    """
    if isinstance(server, vpn_providers.VpnServer):
        if not server.city or not server.region:
            with contextlib.suppress(Exception):
                vpn_providers.enrich_locations(
                    [server], network=network, timeout=LOCATION_LOOKUP_TIMEOUT, max_lookups=1
                )
        return server.city, server.region
    return str(getattr(server, "city", "") or ""), str(getattr(server, "region", "") or "")


def default_egress_probe() -> geo.GeoInfo:
    """The live egress check: the first of several HTTPS sources to answer.

    :func:`geo.fast_egress_probe` races Cloudflare's IP-literal trace
    endpoints against ``ipinfo.io``, so one stalled source does not hold up
    the verdict.  Bounded by :data:`LIVE_EGRESS_PROBE_TIMEOUT`.
    """
    return geo.fast_egress_probe(timeout=LIVE_EGRESS_PROBE_TIMEOUT)


def location_fields(data: Dict[str, Any]) -> Dict[str, str]:
    """Formatted ``location``/``server_location`` keys for a state or status dict.

    ``location`` is the verified exit's ``"City, Region"`` when known, else the
    relay's; ``location_source`` says which (``egress``/``server``/``""``).
    """
    running = bool(data.get("running"))
    egress_location = (
        geo.format_location(data.get("city"), data.get("region")) if running else ""
    )
    server_location = geo.format_location(data.get("server_city"), data.get("server_region"))
    if egress_location:
        location, source = egress_location, "egress"
    elif server_location:
        location, source = server_location, "server"
    else:
        location, source = "", ""
    return {
        "server_location": server_location,
        "location": location,
        "location_source": source,
    }


def _server_label(server: Any) -> str:
    """Short label for one candidate: its IP, else its hostname, else ``?``.

    Provider metadata is untrusted, so the label is reduced to the characters
    an address or DNS name can carry before it reaches stderr or ``vpn.state``.
    """
    raw = (getattr(server, "ip", "") or getattr(server, "hostname", "") or "?").strip()
    return re.sub(r"[^A-Za-z0-9.:_-]", "?", raw)[:64] or "?"


def _boot_id() -> str:
    """The host's boot time as ``sysctl kern.boottime`` reports it ('' if unknown).

    Recorded next to the kill switch so a state file that survives a reboot
    is not read as a kill switch that is still loaded: ``pf`` is not enabled
    at boot and the anchor is gone, whatever ``vpn.state`` says.
    """
    try:
        completed = subprocess.run(
            ["/usr/sbin/sysctl", "-n", "kern.boottime"],
            capture_output=True,
            text=True,
            check=False,
            timeout=3.0,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    match = re.search(r"sec\s*=\s*(\d+)", getattr(completed, "stdout", "") or "")
    return match.group(1) if match else ""


def _valid_endpoint_host(value: str) -> bool:
    """True when ``value`` is an IP literal or a plain DNS name."""
    text = str(value or "")
    if len(text) > _MAX_ENDPOINT_HOST:
        return False
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        pass
    return _HOSTNAME_RE.fullmatch(text) is not None


def _select_usable_servers(
    servers: Sequence[Any],
    *,
    resolve_lazy: bool = True,
) -> tuple[List[Any], List[str]]:
    """Split ``servers`` into usable ones and a ``label: reason`` per reject.

    A candidate is usable only when its decoded config is non-empty and carries
    all of ``<ca>``, ``<cert>`` and ``<key>``.  The VPNGate CSV occasionally
    hands back a row whose base64 blob decodes to nothing (or to a partial
    profile), and one such row must not cost the whole start.
    """
    usable: List[Any] = []
    skipped: List[str] = []
    for server in servers:
        if server is None:
            continue
        try:
            config = _server_config(server, resolve=resolve_lazy)
        except Exception as exc:
            skipped.append(f"{_server_label(server)}: {exc}")
            continue
        if not config.strip():
            skipped.append(f"{_server_label(server)}: no OpenVPN config")
            continue
        missing = next(
            (
                tag
                for tag in REQUIRED_INLINE_BLOCKS
                if not extract_inline_block(config, tag)
            ),
            None,
        )
        if missing:
            skipped.append(f"{_server_label(server)}: no <{missing}> block")
            continue
        usable.append(server)
    return usable, skipped


#: OpenVPN control-channel hard-reset header byte, client -> server, V2.
_P_CONTROL_HARD_RESET_CLIENT_V2 = b"\x38"


def probe_endpoint(ip: str, port: int, proto: str, timeout: float = 2.0) -> bool:
    """Return ``True`` when ``ip:port`` answers on ``proto``; never raises.

    A TCP candidate is probed with a plain connect: VPNGate publishes rows whose
    remote is simply not listening on the advertised protocol, and stopping at
    the first of those wastes a whole start.  A UDP candidate has no handshake
    to complete, so a single OpenVPN ``P_CONTROL_HARD_RESET_CLIENT_V2`` datagram
    is sent (14 bytes: a one-byte header, an 8-byte session id and a 5-byte
    packet id) and any reply — even an error — proves the port is live.
    """
    kind = (proto or "").lower()
    if kind == "tcp":
        try:
            with socket.create_connection((ip, int(port)), timeout=timeout):
                return True
        except (OSError, ValueError):
            return False

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        sock.sendto(
            _P_CONTROL_HARD_RESET_CLIENT_V2 + os.urandom(8) + b"\x00\x00\x00\x00\x00",
            (ip, int(port)),
        )
        data, _ = sock.recvfrom(2048)
        return bool(data)
    except (OSError, ValueError):
        return False
    finally:
        sock.close()


#: OpenVPN log line naming the relay a connection was initiated against.
_PEER_INITIATED_PATTERN = re.compile(
    r"Peer Connection Initiated with \[AF_INET\](\d+\.\d+\.\d+\.\d+):(\d+)"
)


def _connected_remote(text: str) -> str:
    """Remote of the LAST ``CONNECTED,SUCCESS`` state line in ``text`` ('' if none).

    The management interface answers ``state`` with CSV history, e.g.
    ``>STATE:1699999999,CONNECTED,SUCCESS,10.211.1.150,47.185.19.135,1194``.
    A relay that already failed over leaves earlier ``CONNECTED,SUCCESS``
    lines in that history, so only the last one names the peer in use; the
    remote field may already carry its port, and the port column is optional.
    """
    remote = ""
    for line in text.splitlines():
        fields = [field.strip() for field in line.split(",")]
        for index, field in enumerate(fields):
            if field != "CONNECTED" or fields[index + 1 : index + 2] != ["SUCCESS"]:
                continue
            tail = fields[index + 2 :]
            address = tail[1] if len(tail) > 1 else ""
            if not address:
                break
            port = tail[2] if len(tail) > 2 else ""
            if port.isdigit() and ":" not in address:
                address = f"{address}:{port}"
            remote = address
            break
    return remote


#: OpenVPN client states (management ``state`` answer, second CSV field).
_OPENVPN_STATES = frozenset(
    {
        "CONNECTING", "WAIT", "AUTH", "GET_CONFIG", "ASSIGN_IP", "ADD_ROUTES",
        "CONNECTED", "RECONNECTING", "EXITING", "RESOLVE", "TCP_CONNECT",
        "AUTH_PENDING",
    }
)


def _tunnel_state(text: str) -> str:
    """The current OpenVPN state from a management ``state`` answer ('' if none).

    The answer is a history; the last state line is the current one, e.g.
    ``1797497381,RECONNECTING,connection-reset,,,,,``.  After a sleep or a
    relay reset OpenVPN stays alive in ``RECONNECTING``/``WAIT`` while no
    traffic flows, which a live pid alone cannot tell.
    """
    current = ""
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith(">STATE:"):
            line = line[len(">STATE:"):]
        fields = [field.strip() for field in line.split(",")]
        if len(fields) >= 2 and fields[0].isdigit() and fields[1] in _OPENVPN_STATES:
            current = fields[1]
    return current


def _management_bytes(text: str) -> Tuple[int, int]:
    """``(bytes_in, bytes_out)`` from a management ``status`` answer, or ``(0, 0)``.

    ``TUN/TAP write bytes`` is what OpenVPN delivered to the host (in) and
    ``TUN/TAP read bytes`` what the host sent into the tunnel (out).  The
    wire-level ``TCP/UDP`` counters, which include encapsulation overhead,
    are the fallback when an older OpenVPN omits the TUN/TAP rows.
    """
    values: Dict[str, int] = {}
    for line in (text or "").splitlines():
        label, _, raw = line.strip().rpartition(",")
        try:
            values[label.strip()] = max(0, int(raw.strip()))
        except ValueError:
            continue
    bytes_in = values.get("TUN/TAP write bytes", values.get("TCP/UDP read bytes", 0))
    bytes_out = values.get("TUN/TAP read bytes", values.get("TCP/UDP write bytes", 0))
    return (bytes_in, bytes_out)


def _scoring_outcome(
    provider: str,
    server: str,
    *,
    success: bool,
    connect_ms: Optional[float] = None,
    rtt_ms: Optional[float] = None,
    reason: Optional[str] = None,
) -> None:
    """Feed one connect outcome to :mod:`us_proxy.scoring` when it exists.

    The module is optional: an older tree, a missing ``record_outcome`` or a
    signature that rejects the keyword arguments degrades to a narrower call
    or to nothing.  A scoring failure must never break a connect.
    """
    try:
        from . import scoring  # type: ignore[attr-defined]
    except ImportError:
        return
    record = getattr(scoring, "record_outcome", None)
    if not callable(record):
        return
    try:
        record(
            provider,
            server,
            success=bool(success),
            connect_ms=connect_ms,
            rtt_ms=rtt_ms,
            reason=reason,
        )
    except TypeError:
        with contextlib.suppress(Exception):
            record(provider, server, success=bool(success))
    except Exception:
        pass


# ---------------------------------------------------------------------------
# backend
# ---------------------------------------------------------------------------


def _quote_openvpn_arg(value: str | Path) -> str:
    """Quote an OpenVPN config argument only when whitespace/quotes/backslashes require it."""
    text = str(value)
    if any(ch.isspace() for ch in text) or '"' in text or "\\" in text:
        escaped = text.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return text


class VpnBackend:
    """Start, stop and inspect a system-wide OpenVPN tunnel."""

    def __init__(
        self,
        state_dir: Optional[str | Path] = None,
        runner: Optional[PrivilegedRunner] = None,
        geo_lookup: Optional[GeoLookup] = None,
        openvpn: Optional[str] = None,
        country: str = "US",
        killswitch: bool = True,
        egress_probe: Optional[Callable[[], geo.GeoInfo]] = None,
        provider: Optional[str] = None,
        use_helper: Optional[bool] = None,
        prober: Optional[Callable[..., Any]] = None,
        outcome_recorder: Optional[Callable[..., Any]] = None,
    ) -> None:
        self.state_dir = (
            Path(state_dir).expanduser() if state_dir else DEFAULT_STATE_DIR
        )
        self._runner = runner or osascript_runner
        self._geo_lookup = geo_lookup or geo.get_geo
        #: DNS-free egress check tried before the geolocation providers.  An
        #: injected ``geo_lookup`` (every test) keeps it off, so nothing here
        #: ever opens a socket on its own.
        self._egress_probe = (
            egress_probe
            if egress_probe is not None
            else (default_egress_probe if geo_lookup is None else None)
        )
        self._openvpn = openvpn
        self.country = geo.normalize_country(country)
        raw_provider = provider.strip().lower() if isinstance(provider, str) and provider.strip() else None
        if raw_provider == "auto":
            raw_provider = "all"
        if raw_provider is not None and raw_provider != "all":
            vpn_providers.get_provider(raw_provider)
        self.provider: Optional[str] = raw_provider
        self._use_helper = use_helper
        #: Injected latency prober.  Live probing otherwise only runs for the
        #: real runner with the real ``list_servers`` so tests stay offline.
        self._prober = prober
        #: Install the ``pf`` default-deny anchor once the tunnel is up.  DNS
        #: still resolves inside the tunnel when this is off; only the kill
        #: switch is skipped.
        self.killswitch = bool(killswitch)
        #: Filled in by :meth:`build_profile`: the candidates it merged, and one
        #: ``label: reason`` per unusable candidate it had to skip.
        self.usable_candidates: List[Any] = []
        self.skipped_candidates: List[str] = []
        self._last_requires_auth: bool = True
        #: Connect outcomes go to :mod:`us_proxy.scoring` on the live seam
        #: only; an injected fake runner (every test) records nothing unless
        #: the test passes its own recorder.
        self._outcome_recorder = outcome_recorder
        #: Re-entrancy depth of :meth:`_lifecycle_lock` (``start`` may call
        #: ``stop``, ``rotate`` calls both) and the open lock file.
        self._lock_depth = 0
        self._lock_handle: Any = None
        #: In-process guard: the depth counter above is only meaningful for
        #: the thread holding the lock, and ``flock`` does not exclude two
        #: threads of one process, so a second thread (the web UI serving two
        #: requests) waits here instead of slipping past as "re-entrant".
        self._thread_lock = threading.RLock()
        #: Thread that holds :meth:`_lifecycle_lock`, so a stop can tell a
        #: re-entrant call (a switch, a rotate) from someone else's request.
        self._lock_owner: Optional[int] = None
        #: Wall-clock time the running start/rotate was requested; a stop
        #: request newer than this cancels it (``None`` outside one).
        self._cancel_since: Optional[float] = None
        self._helper_ready: Optional[Tuple[float, bool]] = None
        #: ``kern.boottime`` seconds, read once (0.0 when unknown).
        self._boot_time: Optional[float] = None

    # -- cross-process lifecycle lock ------------------------------------------

    @property
    def lock_file(self) -> Path:
        return self.state_dir / LOCK_FILE_NAME

    @contextlib.contextmanager
    def _lifecycle_lock(self, timeout: float = LIFECYCLE_LOCK_TIMEOUT) -> Iterator[None]:
        """Serialize ``start``/``stop``/``rotate`` across processes.

        ``vpn watch`` reconnecting while the menu bar app runs ``vpn start``
        would otherwise launch two jobs under one launchd label, capture the
        in-tunnel resolver as the "previous" one, and leave DNS pointing at it
        after the stop.  The lock is advisory (``flock`` on ``vpn.lock``) and
        re-entrant within one backend.  A lock file that cannot be created
        never blocks a stop: the step runs unlocked rather than not at all.
        """
        busy_message = (
            "another us-proxy vpn command (vpn watch or the menu bar"
            " app) is still starting or stopping the tunnel; try again"
            " in a moment"
        )
        if not self._thread_lock.acquire(timeout=max(0.0, timeout)):
            raise VpnLockBusy(busy_message)
        try:
            if self._lock_depth:
                self._lock_depth += 1
                try:
                    yield
                finally:
                    self._lock_depth -= 1
                return
            self._lock_owner = threading.get_ident()
            try:
                with self._file_lock(timeout, busy_message):
                    yield
            finally:
                self._lock_owner = None
        finally:
            self._thread_lock.release()

    @contextlib.contextmanager
    def _file_lock(self, timeout: float, busy_message: str) -> Iterator[None]:
        """The cross-process half of :meth:`_lifecycle_lock` (``flock``)."""
        handle = None
        if fcntl is not None:
            try:
                self.ensure_state_dir()
                handle = open(self.lock_file, "a+")
            except (OSError, VpnBackendError):
                handle = None
        if handle is not None:
            deadline = time.monotonic() + max(0.0, timeout)
            while True:
                try:
                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        handle.close()
                        raise VpnLockBusy(busy_message)
                    time.sleep(0.2)
                except OSError:
                    break  # flock unsupported on this filesystem: run unlocked
        self._lock_depth = 1
        self._lock_handle = handle
        try:
            yield
        finally:
            self._lock_depth = 0
            self._lock_handle = None
            if handle is not None:
                with contextlib.suppress(OSError):
                    fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
                handle.close()

    # -- cooperative cancel of a start ------------------------------------------

    @property
    def stop_request_file(self) -> Path:
        return self.state_dir / STOP_REQUEST_FILE_NAME

    def _request_stop(self) -> Optional[str]:
        """Ask a start that holds the lock to give up; returns the token written."""
        token = f"{time.time():.6f} {os.getpid()} {threading.get_ident()}"
        try:
            self.ensure_state_dir()
            session_log.atomic_write_json(self.stop_request_file, {"token": token, "at": time.time()})
        except (OSError, VpnBackendError, TypeError, ValueError):
            return None
        return token

    def _clear_stop_request(self, token: Optional[str]) -> None:
        """Remove the marker this stop wrote (a newer one belongs to another stop)."""
        if token is None:
            return
        try:
            data = json.loads(self.stop_request_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return
        if isinstance(data, dict) and data.get("token") == token:
            with contextlib.suppress(OSError):
                self.stop_request_file.unlink()

    def _stop_requested(self) -> bool:
        """True when a stop was asked for after the running start/rotate began."""
        since = self._cancel_since
        if since is None:
            return False
        try:
            data = json.loads(self.stop_request_file.read_text(encoding="utf-8"))
            raw_at = data.get("at") if isinstance(data, dict) else 0.0
            if raw_at is None:
                return False
            at = float(raw_at)
        except (OSError, ValueError, TypeError):
            return False
        if at > time.time() + STOP_REQUEST_FUTURE_SLACK:
            # Written while the clock ran ahead (a reboot before NTP synced,
            # a manual change) and left behind by a stop that was killed:
            # without this every start until the clock catches up would be
            # cancelled the moment it began.
            return False
        return at >= since

    @contextlib.contextmanager
    def _cancel_scope(self, since: float) -> Iterator[None]:
        """Make stop requests newer than ``since`` cancel the work inside.

        Only the outermost start/rotate sets it, so a rotate's inner start
        honours a stop that arrived while the rotate was still stopping.
        """
        if self._cancel_since is not None:
            yield
            return
        self._cancel_since = since
        try:
            yield
        finally:
            self._cancel_since = None

    # -- connect outcomes and session history ---------------------------------

    def _record_outcome(
        self,
        provider: str,
        server: str,
        *,
        success: bool,
        connect_ms: Optional[float] = None,
        rtt_ms: Optional[float] = None,
        reason: Optional[str] = None,
    ) -> None:
        """Report one relay outcome to the injected recorder or :mod:`scoring`."""
        recorder = self._outcome_recorder
        if recorder is None:
            if self._runner is not osascript_runner:
                return
            recorder = _scoring_outcome
        if not server:
            return
        try:
            recorder(
                str(provider or ""),
                str(server),
                success=bool(success),
                connect_ms=connect_ms,
                rtt_ms=rtt_ms,
                reason=reason,
            )
        except Exception:
            pass

    @property
    def sessions(self) -> session_log.SessionLog:
        return session_log.SessionLog(self.state_dir)

    def _open_session(self, result: Dict[str, Any]) -> None:
        """Start a history entry for a verified tunnel; stamps ``result``."""
        try:
            entry = self.sessions.open(
                country=str(result.get("target_country") or self.country or "US"),
                provider=str(result.get("provider") or ""),
                provider_name=str(result.get("provider_name") or ""),
                server=str(result.get("server") or ""),
                hostname=str(result.get("hostname") or ""),
                server_id=str(result.get("server_id") or ""),
                city=str(result.get("city") or result.get("server_city") or ""),
                region=str(
                    (result.get("region") if result.get("city") else result.get("server_region"))
                    or ""
                ),
                pid=result.get("pid"),
                started_at=result.get("connected_at") or None,
            )
        except Exception:
            return
        result["session_id"] = entry["id"]
        result["session_started_at"] = entry["started_at"]

    def _close_session(
        self,
        reason: str,
        counters: Optional[Tuple[int, int]] = None,
        detail: str = "",
    ) -> None:
        """Close the open history entry, if any (never raises)."""
        bytes_in, bytes_out = counters if counters else (None, None)
        with contextlib.suppress(Exception):
            self.sessions.close(
                reason,
                bytes_in=bytes_in or None,
                bytes_out=bytes_out or None,
                detail=detail,
            )

    def _interface_session_bytes(self, state: Dict[str, Any]) -> Tuple[int, int]:
        """``netstat -ib`` counters of the tunnel interface, or ``(0, 0)``."""
        tunnel_if = str(state.get("tunnel_if") or "") or (
            self._tunnel_interface() if self._runner is osascript_runner else ""
        )
        return self._interface_bytes(tunnel_if) if tunnel_if else (0, 0)

    def _session_bytes(self, state: Dict[str, Any]) -> Tuple[int, int]:
        """Best available ``(bytes_in, bytes_out)`` for the running tunnel.

        ``netstat -ib`` interface counters first (live seam only), then the
        OpenVPN management socket's ``status`` counters.  ``(0, 0)`` when
        neither answers; it is only meaningful while the tunnel is still up.
        A stop must not use this: see :meth:`_stop_via_socket`.
        """
        counters = self._interface_session_bytes(state)
        if counters == (0, 0):
            counters = _management_bytes(
                self._management_query(MANAGEMENT_STATUS_COMMAND)
            )
        return counters

    def _helper_active(self) -> bool:
        """True when the one-time root helper is enabled and ready on macOS."""
        if self._runner is not osascript_runner or sys.platform != "darwin":
            return False
        if self._use_helper is not None:
            return bool(self._use_helper)
        if getattr(self._runner, "__name__", "") != "osascript_runner":
            return False
        cached = self._helper_ready
        now = time.monotonic()
        if cached is not None and now - cached[0] < HELPER_READY_TTL:
            return cached[1]
        ready = privileged_helper.is_ready()
        self._helper_ready = (now, ready)
        return ready

    # -- paths ------------------------------------------------------------

    @property
    def profile_file(self) -> Path:
        return self.state_dir / PROFILE_NAME

    @property
    def credentials_file(self) -> Path:
        return self.state_dir / CREDENTIALS_NAME

    @property
    def pid_file(self) -> Path:
        return self.state_dir / PID_FILE_NAME

    @property
    def log_file(self) -> Path:
        return self.state_dir / LOG_FILE_NAME

    @property
    def socket_file(self) -> Path:
        return self.state_dir / MANAGEMENT_SOCKET_NAME

    @property
    def state_file(self) -> Path:
        return self.state_dir / STATE_FILE_NAME

    @property
    def anchor_file(self) -> Path:
        """Local copy of the ``pf`` ruleset that the install step copies to root."""
        return self.state_dir / ANCHOR_FILE_NAME

    @property
    def binary(self) -> Optional[str]:
        """Absolute ``openvpn`` path, honouring an explicit override."""
        if self._openvpn:
            return (
                self._openvpn
                if os.path.isabs(self._openvpn)
                else shutil.which(self._openvpn)
            )
        return openvpn_path()

    def ensure_state_dir(self) -> Path:
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise VpnBackendError(
                f"Could not create the OpenVPN state directory {self.state_dir}: {exc}"
            ) from exc
        return self.state_dir

    # -- persisted state ---------------------------------------------------

    def read_state(self) -> Dict[str, Any]:
        try:
            text = self.state_file.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            # Bytes that are not UTF-8 (disk damage, a foreign write) read
            # as no state, like any other damaged file, instead of a
            # traceback where ``vpn status --json`` should answer.
            return {}
        try:
            data = json.loads(text)
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    def _state_unreadable(self) -> bool:
        """True when vpn.state exists but is not a JSON object (a torn write)."""
        try:
            text = self.state_file.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            return True
        except OSError:
            return False
        try:
            data = json.loads(text)
        except ValueError:
            return True
        return not isinstance(data, dict)

    def write_state(self, state: Dict[str, Any]) -> None:
        """Best-effort record of the last start/stop; never fatal.

        Written to a temp file and renamed over ``vpn.state``: a plain
        truncate-and-write let a concurrent reader (``vpn status`` from the
        menu bar app, a second ``vpn stop``) see an empty file, which reads as
        "no kill switch" and skipped the anchor removal.  A failed write now
        leaves the previous state intact instead of a truncated one.
        """
        try:
            self.ensure_state_dir()
            session_log.atomic_write_json(self.state_file, state)
        except (OSError, VpnBackendError, TypeError, ValueError):
            pass

    def read_pid(self) -> Optional[int]:
        try:
            text = self.pid_file.read_text(encoding="utf-8").strip()
        except (OSError, UnicodeDecodeError):
            return None
        try:
            pid = int(text.split()[0])
        except (IndexError, ValueError):
            return None
        if pid <= 0 or self._pid_file_is_stale(pid):
            return None
        return pid

    def _pid_file_is_stale(self, pid: int) -> bool:
        """True when ``openvpn.pid`` names a process that did not write it.

        A pid file that survived a reboot names whatever the new boot handed
        that number to.  Treating it as ours made ``vpn stop`` refuse ("does
        not look like OpenVPN") until the file was deleted by hand, or, with
        an unreadable command name, trusted a stranger's pid.

        A live process that started after the file was written is not its
        writer.  That compares two stamps taken when OpenVPN started, so a
        later clock step cannot change the verdict.  ``kern.boottime`` alone
        could: XNU moves it with every ``settimeofday`` step, so a forward
        step made a live tunnel's pid file look older than the boot and the
        backend lost sight of its own tunnel.  The boot time is consulted
        only when the start time cannot be read (a dead pid, no ``ps``), and
        an unknown boot time too (not macOS, sysctl failed) skips the check.
        """
        try:
            mtime = self.pid_file.stat().st_mtime
        except OSError:
            return False
        started = _process_started_at(pid) if _pid_alive(pid) else None
        if started is not None:
            return started > mtime + PID_START_SLACK
        if self._boot_time is None:
            try:
                self._boot_time = float(_boot_id() or 0.0)
            except ValueError:
                self._boot_time = 0.0
        if not self._boot_time:
            return False
        return mtime < self._boot_time

    def running_pid(self) -> Optional[int]:
        """PID of the tunnel we started, or ``None``.

        A pid file whose process was replaced by something else is reported as
        not running: the tunnel is only ours while the command name says so.
        An unreadable command name is trusted, because the pid comes from a pid
        file this backend wrote.
        """
        pid = self.read_pid()
        if not pid or not _pid_alive(pid):
            return None
        comm = _process_comm(pid)
        if comm and "openvpn" not in comm.lower():
            return None
        return pid

    # -- credentials --------------------------------------------------------

    def write_credentials(
        self,
        path: Optional[str | Path] = None,
        username: str = VPNGATE_USERNAME,
        password: str = VPNGATE_PASSWORD,
    ) -> Path:
        """Write the OpenVPN login as ``path`` with mode 0600."""
        target = Path(path) if path else self.credentials_file
        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            descriptor = os.open(
                str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600
            )
            try:
                os.write(descriptor, f"{username}\n{password}\n".encode())
            finally:
                os.close(descriptor)
            os.chmod(str(target), 0o600)
        except OSError as exc:
            raise VpnBackendError(f"Could not write {target}: {exc}") from exc
        return target

    # -- profile -----------------------------------------------------------

    def server_endpoint(self, server: Any) -> Dict[str, Any]:
        """``{ip, port, proto, hostname}`` for one server, from its config or metadata."""
        config = _server_config(server, resolve=False)
        host = ""
        port: Optional[int] = None
        proto = ""
        for raw in config.splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            parts = line.split()
            if parts[0] == "remote" and len(parts) >= 2 and not host:
                host = parts[1]
                if len(parts) >= 3:
                    try:
                        port = int(parts[2])
                    except ValueError:
                        port = None
                if len(parts) >= 4:
                    proto = parts[3].lower()
            elif parts[0] == "proto" and len(parts) >= 2 and not proto:
                proto = parts[1].lower()

        ip = (getattr(server, "ip", "") or "").strip() or host
        if not ip:
            raise VpnBackendError(
                f"Server {_server_label(server)} has neither an IP nor a remote line."
            )
        # Both fields land in the profile (``remote`` and a comment), so they
        # must be an address or a DNS name and nothing more: a newline inside
        # provider JSON would otherwise add directives after sanitisation.
        if not _valid_endpoint_host(ip):
            raise VpnBackendError(
                f"Server {_server_label(server)} has an invalid IP/host in its metadata."
            )
        hostname = str(getattr(server, "hostname", "") or "")
        if hostname and not _valid_endpoint_host(hostname):
            raise VpnBackendError(
                f"Server {_server_label(server)} has an invalid hostname in its metadata."
            )
        if proto and not proto.startswith(SUPPORTED_PROTOS):
            proto = ""
        srv_port = getattr(server, "port", None)
        srv_proto = str(getattr(server, "proto", "") or "").lower()
        if port is None and isinstance(srv_port, int) and srv_port > 0:
            port = srv_port
        if not proto and srv_proto in SUPPORTED_PROTOS:
            proto = srv_proto
        return {
            "ip": ip,
            "port": port or DEFAULT_REMOTE_PORT,
            "proto": proto or DEFAULT_REMOTE_PROTO,
            "hostname": hostname,
        }

    @staticmethod
    def _preserved_directives(sanitized_config: str) -> List[str]:
        """Extract unique safe provider directives from ``sanitized_config``."""
        directives: List[str] = []
        seen_keys: set[str] = set()
        in_inline = False
        for raw in sanitized_config.splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            if line.startswith("<") and not line.startswith("</"):
                in_inline = True
                continue
            if line.startswith("</"):
                in_inline = False
                continue
            if in_inline:
                continue
            parts = line.split()
            key = parts[0].lower()
            if key in PRESERVED_PROVIDER_DIRECTIVES and key not in seen_keys:
                seen_keys.add(key)
                directives.append(line)
        return directives

    @staticmethod
    def _prefetch_configs(chosen: Sequence[Any]) -> Dict[int, Any]:
        """Fetch the lazy profiles :meth:`build_profile` is about to need, at once.

        Only the leading candidate's provider can be merged (and a relay that
        is not ``mergeable`` merges with nothing), so those are the relays
        whose profiles are fetched: the leading one, plus every mergeable
        relay of its provider when it is mergeable itself.  A profile already
        in memory needs no fetch.  Keyed by ``id(server)``; a relay missing
        from the map is resolved by the merge loop as before.
        """
        if not chosen:
            return {}
        lead = chosen[0]
        lead_provider = _server_provider_id(lead)
        lead_mergeable = bool(getattr(lead, "mergeable", True))

        def _lazy(server: Any) -> bool:
            return (
                hasattr(server, "config_ovpn")
                and not getattr(server, "config_ovpn", "")
                and callable(getattr(server, "resolve_config", None))
            )

        wanted = [lead] if _lazy(lead) else []
        if lead_mergeable:
            wanted.extend(
                server
                for server in chosen[1:]
                if _lazy(server)
                and _server_provider_id(server) == lead_provider
                and bool(getattr(server, "mergeable", True))
            )
        if not wanted:
            return {}
        if len(wanted) == 1:
            # One fetch needs no thread pool; the merge loop resolves it.
            return {}
        return {
            id(outcome.server): outcome
            for outcome in vpn_providers.resolve_configs_parallel(wanted)
        }

    def build_profile(
        self,
        servers: Sequence[Any],
        path: str | Path,
        *,
        allow_cert_filter: bool = False,
    ) -> Path:
        """Merge the USABLE of ``servers`` into ONE profile at ``path``.

        A candidate whose config is empty or lacks ``<ca>``/``<cert>``/``<key>``
        is skipped rather than fatal: the flaky VPNGate CSV does occasionally
        hand back such a row, and one bad row must not abort the start.  The
        skipped labels land in :attr:`skipped_candidates` and the merged ones in
        :attr:`usable_candidates`.

        Multiple remotes are merged only when all chosen servers share the same
        provider (and ``mergeable=True``) and carry identical inline ``<ca>``,
        ``<cert>``, ``<key>`` (and ``<tls-auth>``/``<tls-crypt>``/``<tls-crypt-v2>``
        when present).  When ``allow_cert_filter`` is True (or mixed providers
        are passed), only the matching-cert subset of the primary provider is kept.
        """
        chosen = [server for server in servers if server is not None]
        if not chosen:
            raise VpnBackendError(
                f"At least one {self.country} server is needed to build a profile."
            )

        usable_primary: Any = None
        primary_provider = ""
        primary_mergeable = True
        blocks: Dict[str, str] = {}
        primary_cfg = ""
        merged_usable: List[Any] = []
        endpoints: List[Dict[str, Any]] = []
        skipped: List[str] = []

        prefetched = self._prefetch_configs(chosen)
        for server in chosen:
            if usable_primary is not None:
                if not primary_mergeable:
                    break
                srv_provider = _server_provider_id(server)
                srv_mergeable = bool(getattr(server, "mergeable", True))
                if srv_provider != primary_provider or not srv_mergeable:
                    # Skip non-primary providers before resolving lazy configs.
                    continue

            outcome = prefetched.get(id(server))
            if outcome is not None and outcome.error is not None:
                if outcome.error == _EMPTY_PROFILE_ERROR:
                    skipped.append(f"{_server_label(server)}: no OpenVPN config")
                else:
                    skipped.append(f"{_server_label(server)}: {outcome.error}")
                continue
            try:
                raw_cfg = (
                    outcome.config
                    if outcome is not None
                    else _server_config(server, resolve=True)
                )
            except Exception as exc:
                skipped.append(f"{_server_label(server)}: {exc}")
                continue
            if not raw_cfg.strip():
                skipped.append(f"{_server_label(server)}: no OpenVPN config")
                continue
            missing = next(
                (
                    tag
                    for tag in REQUIRED_INLINE_BLOCKS
                    if not extract_inline_block(raw_cfg, tag)
                ),
                None,
            )
            if missing:
                skipped.append(f"{_server_label(server)}: no <{missing}> block")
                continue

            sanitized = sanitize_ovpn_config(raw_cfg)
            # The endpoint is what gets written: a relay whose metadata is
            # not an address or DNS name is skipped, never written.
            try:
                endpoint = self.server_endpoint(server)
            except VpnBackendError as exc:
                skipped.append(f"{_server_label(server)}: {exc}")
                continue
            if usable_primary is None:
                usable_primary = server
                primary_provider = _server_provider_id(server)
                primary_mergeable = bool(getattr(server, "mergeable", True))
                primary_cfg = sanitized
                for tag in ALL_INLINE_BLOCKS:
                    blocks[tag] = extract_inline_block(sanitized, tag)
                merged_usable.append(server)
                endpoints.append(endpoint)
                continue

            mismatch: Optional[str] = None
            for tag in ALL_INLINE_BLOCKS:
                block = extract_inline_block(sanitized, tag)
                if blocks[tag] != block:
                    mismatch = tag
                    break
            if mismatch is not None:
                if allow_cert_filter:
                    continue
                raise VpnBackendError(
                    f"Server {_server_label(server)} has a different <{mismatch}> "
                    f"block than {_server_label(usable_primary)}; profiles with "
                    "mismatched certificates cannot share one config."
                )
            merged_usable.append(server)
            endpoints.append(endpoint)

        if usable_primary is None:
            self.usable_candidates = []
            self.skipped_candidates = skipped
            raise VpnBackendError(
                f"None of the {len(chosen)} candidate server(s) could be merged: "
                + "; ".join(skipped)
                + "."
            )

        primary = usable_primary
        self.usable_candidates = merged_usable
        self.skipped_candidates = skipped
        requires_auth = _server_requires_auth(primary)
        self._last_requires_auth = requires_auth

        target = Path(path)
        lines: List[str] = [
            f"# us-proxy {_server_provider_name(primary)} tunnel profile — generated by 'us-proxy vpn start'.",
            f"# {len(merged_usable)} {self.country} remote(s); OpenVPN fails over between them in order.",
        ]
        for endpoint in endpoints:
            lines.append(
                f"#   remote {endpoint['ip']}:{endpoint['port']} {endpoint['proto']}"
                + (f"  ({endpoint['hostname'][:64]})" if endpoint["hostname"] else "")
            )
        lines.append("")
        for tag in ALL_INLINE_BLOCKS:
            if blocks.get(tag):
                lines.append(blocks[tag])
                lines.append("")
        for endpoint in endpoints:
            lines.append(
                f"remote {endpoint['ip']} {endpoint['port']} {endpoint['proto']}"
            )

        is_vpngate_style = requires_auth and primary_provider in (
            "vpngate",
            "vpngate-mirror",
        )
        if is_vpngate_style:
            lines.extend(
                [
                    "client",
                    "dev tun",
                    "tun-mtu 1400",
                    "mssfix 1400",
                    "nobind",
                    "persist-tun",
                    "resolv-retry infinite",
                    "ping 10",
                    "ping-restart 60",
                    "data-ciphers AES-128-CBC",
                    "data-ciphers-fallback AES-128-CBC",
                    "auth SHA1",
                    "cipher AES-128-CBC",
                ]
            )
        else:
            lines.extend(["client", "dev tun", "nobind"])
            preserved = self._preserved_directives(primary_cfg)
            if not any(d.split()[0].lower() == "persist-key" for d in preserved):
                lines.append("persist-key")
            lines.extend(
                [
                    "persist-tun",
                    "resolv-retry infinite",
                    "ping 10",
                    "ping-restart 60",
                ]
            )
            lines.extend(preserved)

        # What the relay may push: no routes (a pushed LAN route would steer
        # printer/NAS traffic into the tunnel, which the kill switch passes),
        # no resolvers (the kill switch would blackhole them), no IPv6 set-up,
        # no ``setenv``.  The default route is ours (``redirect-gateway def1``
        # gives the ``0/1`` half the kill switch keys on).  The root helper
        # re-asserts the same lines, so editing the file cannot drop them.
        lines = harden_ovpn_lines(lines)
        lines.extend(
            [
                "dns-updown disable",
                # Keep trying the next remote on AUTH_FAILED/stall instead of
                # exiting the daemon after the first refusing relay.
                "auth-retry nointeract",
                # A dead relay fails over to the next remote after 5 s.
                "connect-timeout 5",
                # One try per relay: AUTH_FAILED must not be retried forever
                # while the later remotes sit unused.
                "connect-retry-max 1",
                f"management {_quote_openvpn_arg(self.socket_file)} unix",
                "verb 3",
            ]
        )
        if requires_auth:
            lines.append(
                f"auth-user-pass {_quote_openvpn_arg(self.credentials_file)}"
            )
        lines.append("")

        try:
            target.parent.mkdir(parents=True, exist_ok=True)
            # The profile embeds the client <key>: owner-only like the creds file.
            descriptor = os.open(str(target), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            try:
                os.write(descriptor, "\n".join(lines).encode("utf-8"))
            finally:
                os.close(descriptor)
            os.chmod(str(target), 0o600)
        except OSError as exc:
            raise VpnBackendError(f"Could not write {target}: {exc}") from exc
        return target

    # -- servers -----------------------------------------------------------

    def list_servers(
        self,
        limit: Optional[int] = None,
        timeout: float = 15.0,
        fetcher: Optional[Callable[[str, float], str]] = None,
        country: Optional[str] = None,
    ) -> List[Any]:
        """Candidate exits for the effective country and provider."""
        target = geo.normalize_country(country) if country is not None else self.country
        if self.provider is not None and fetcher is None:
            prov_filter = None if self.provider == "all" else self.provider
            servers, errors = vpn_providers.fetch_all_servers(
                country=target,
                provider=prov_filter,
                limit=limit,
                timeout=timeout,
            )
            if not servers and errors and prov_filter is not None:
                raise VpnBackendError(errors[prov_filter])
            return servers
        if target == "US":
            return vpngate.get_us_servers(limit=limit, timeout=timeout, fetcher=fetcher)
        return vpngate.get_servers(
            country=target, limit=limit, timeout=timeout, fetcher=fetcher
        )

    def _endpoint_is_reachable(self, server: vpngate.VpnGateServer) -> bool:
        """Whether ``server``'s advertised endpoint answers a probe.

        A server whose config cannot yield an endpoint is kept: the merge step
        reports it as unusable with a reason, and the probe must not mask that.
        """
        try:
            endpoint = self.server_endpoint(server)
        except VpnBackendError:
            return True
        return probe_endpoint(
            endpoint["ip"], int(endpoint["port"]), endpoint["proto"], timeout=2.0
        )

    # -- privileged seam ---------------------------------------------------

    def _run_privileged(
        self, commands: Sequence[Sequence[str]], description: str = ""
    ) -> str:
        try:
            completed = self._runner(commands)
        except OSError as exc:
            raise VpnBackendError(
                f"Could not run the privileged command ({exc})."
            ) from exc
        code = getattr(completed, "returncode", 0)
        if code != 0:
            detail = (
                getattr(completed, "stderr", "") or getattr(completed, "stdout", "") or ""
            ).strip()
            message = "Administrator command failed"
            if description:
                message += f" while {description}"
            if detail:
                message += f": {detail}"
            raise VpnBackendError(message)
        return getattr(completed, "stdout", "") or ""

    def _ownership_command(self) -> List[str]:
        """Shell step that hands the root-owned pid/log/socket back to this user.

        OpenVPN binds the management socket with ``umask(0)``, so it comes up
        world-connectable; after the chown it is made owner-only so no other
        local account can signal or query the root OpenVPN process.
        """
        user = shlex.quote(_current_user() or "root")
        pid_file = shlex.quote(str(self.pid_file))
        log_file = shlex.quote(str(self.log_file))
        socket_file = shlex.quote(str(self.socket_file))
        # Up to 5 s, polled every 0.1 s, so the prompt returns as soon as
        # OpenVPN has written all three.
        script = (
            "i=0; while [ $i -lt 50 ]; do "
            f"[ -e {pid_file} ] && [ -e {log_file} ] && [ -e {socket_file} ] "
            "&& break; sleep 0.1; i=$((i+1)); done; "
            f"{CHOWN} {user} {pid_file} {log_file} {socket_file} 2>/dev/null; "
            f"{CHMOD} 600 {socket_file} 2>/dev/null; exit 0"
        )
        return ["/bin/sh", "-c", script]

    def _kill_command(self, pid: int) -> List[str]:
        """SIGTERM, up to 1.5 s for the exit (polled), then SIGKILL."""
        pid = int(pid)
        script = (
            f"{KILL} -TERM {pid} 2>/dev/null; i=0; "
            f"while [ $i -lt 30 ] && {KILL} -0 {pid} 2>/dev/null; "
            "do sleep 0.05; i=$((i+1)); done; "
            f"{KILL} -0 {pid} 2>/dev/null && {KILL} -9 {pid} 2>/dev/null; "
            "exit 0"
        )
        return ["/bin/sh", "-c", script]

    def _dns_restore_args(self, state: Dict[str, Any]) -> Optional[Tuple[str, List[str]]]:
        """``(service, previous resolvers)`` a teardown must restore, or ``None``.

        ``None`` too when a saved resolver is not an IP address: that state
        is left to :meth:`_restore_resolvers`, which never runs as root.
        """
        service = state.get("service")
        if not service or not state.get("dns"):
            return None
        servers: List[str] = []
        for raw in state.get("dns_previous") or []:
            try:
                servers.append(str(ipaddress.ip_address(str(raw).strip())))
            except ValueError:
                return None
        return str(service), servers

    def _dns_restore_commands(self, state: Dict[str, Any]) -> List[List[str]]:
        """Privileged step that puts the saved resolvers back (``[]`` when none).

        It rides in the stop's own administrator batch, after the kill switch
        came off, so a disconnect needs no second prompt and no unprivileged
        ``networksetup`` call that can stall.  It never fails the batch: a
        restore that did not print :data:`DNS_RESTORED_MARKER` is retried by
        :meth:`_restore_resolvers`.
        """
        if self._runner is not osascript_runner:
            return []
        restore = self._dns_restore_args(state)
        if restore is None:
            return []
        service, servers = restore
        argv = [NETWORKSETUP, "-setdnsservers", service, *(servers or ["Empty"])]
        script = (
            f"{_shell_join(argv)} >/dev/null 2>&1 && echo {DNS_RESTORED_MARKER}; exit 0"
        )
        return [["/bin/sh", "-c", script]]

    def _helper_stop(
        self,
        pid: Optional[int],
        state: Dict[str, Any],
        *,
        remove_firewall: bool,
        restore_dns: bool,
    ) -> bool:
        """One helper run: stop ``pid``, drop the kill switch, restore DNS, flush.

        Returns True when the resolvers were restored in that same run.  An
        installed helper older than the ``--dns-service`` option gets the
        plain stop instead (its caller then restores DNS on its own), so a
        stop never depends on the helper having been reinstalled.
        """
        restore = self._dns_restore_args(state) if restore_dns else None
        if restore is not None and privileged_helper.supports_stop_dns():
            service, servers = restore
            try:
                out = privileged_helper.run_stop(
                    self.state_dir,
                    _current_user(),
                    pid=pid,
                    remove_firewall=remove_firewall,
                    dns_service=service,
                    dns_servers=servers,
                )
            except privileged_helper.PrivilegedHelperError as exc:
                if not privileged_helper.unsupported_option(exc):
                    raise VpnBackendError(str(exc)) from exc
            else:
                return privileged_helper.STOP_DNS_RESTORED in (out or "").split()
        try:
            privileged_helper.run_stop(
                self.state_dir,
                _current_user(),
                pid=pid,
                remove_firewall=remove_firewall,
            )
        except privileged_helper.PrivilegedHelperError as exc:
            raise VpnBackendError(str(exc)) from exc
        return False

    def _launchd_job_loaded(self, timeout: float = 1.0) -> Optional[bool]:
        """Whether the ``launchctl submit`` job that respawns OpenVPN is loaded.

        ``launchctl print`` reads the system domain without root.  ``False``
        only when every domain answered "no such service" (exit 113); a
        failure or a timeout is ``None``, unknown, and callers treat it as
        possibly loaded.
        """
        targets = [f"system/{LAUNCHD_LABEL}"]
        with contextlib.suppress(Exception):
            targets.append(f"gui/{os.getuid()}/{LAUNCHD_LABEL}")
        unknown = False
        for target in targets:
            try:
                completed = subprocess.run(
                    [LAUNCHCTL, "print", target],
                    capture_output=True,
                    text=True,
                    check=False,
                    timeout=timeout,
                )
            except (subprocess.SubprocessError, OSError):
                unknown = True
                continue
            code = getattr(completed, "returncode", 1)
            if code == 0:
                return True
            if code != 113:
                unknown = True
        return None if unknown else False

    def _flush_dns_command(self) -> List[str]:
        """Shell step that drops the resolver cache after the routes changed."""
        return [
            "/bin/sh",
            "-c",
            "/usr/bin/dscacheutil -flushcache 2>/dev/null; "
            "/usr/bin/killall -HUP mDNSResponder 2>/dev/null; exit 0",
        ]

    def _tunnel_interface(self, timeout: float = 3.0) -> str:
        """Name of the ``utunN`` device carrying the default route ('' if none).

        ``netstat -rn`` lists the default route as ``0/1`` (OpenVPN splits it
        into two halves), so the last field of that row is the interface now
        holding everything.  A missing, failed or surprising ``netstat``
        degrades to ``''``: the caller reports that rather than guessing a
        device and writing rules for the wrong one.
        """
        try:
            completed = subprocess.run(
                ["/usr/sbin/netstat", "-rn", "-f", "inet"],
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout,
            )
        except (subprocess.SubprocessError, OSError):
            return ""
        for line in (getattr(completed, "stdout", "") or "").splitlines():
            fields = line.split()
            if len(fields) < 2 or fields[0] != "0/1":
                continue
            device = fields[-1]
            if re.fullmatch(r"utun[0-9]+", device):
                return device
        return ""

    def _interface_bytes(self, tunnel_if: str, timeout: float = 2.0) -> Tuple[int, int]:
        """Return ``(bytes_in, bytes_out)`` for ``tunnel_if`` on macOS, or ``(0, 0)``."""
        if (
            not tunnel_if
            or self._runner is not osascript_runner
            or sys.platform != "darwin"
        ):
            return (0, 0)
        try:
            completed = subprocess.run(
                ["/usr/sbin/netstat", "-ibn", "-I", tunnel_if],
                capture_output=True,
                text=True,
                check=False,
                timeout=timeout,
            )
        except (subprocess.SubprocessError, OSError):
            return (0, 0)
        for line in (getattr(completed, "stdout", "") or "").splitlines():
            fields = line.split()
            if len(fields) < 10:
                continue
            if fields[0] != tunnel_if or "<Link#" not in fields[2]:
                continue
            try:
                ibytes = int(fields[-5])
                obytes = int(fields[-2])
                return (max(0, ibytes), max(0, obytes))
            except (ValueError, IndexError):
                continue
        return (0, 0)

    def _leak_teardown_commands(self, state: Dict[str, Any]) -> List[List[str]]:
        """Privileged steps that remove the kill switch (``[]`` when it was never armed).

        A recorded ``firewall: True`` (verified loaded) or
        ``firewall_cleanup_pending: True`` (a removal was cancelled, so the
        anchor may still be loaded) means there is something to take off; a
        plain ``vpn stop`` of a tunnel started before the kill switch existed
        stays prompt-free.  A state file that cannot be parsed is treated as
        armed: a torn write may have lost the ``firewall`` key while the anchor
        is still loaded, and one extra prompt is far cheaper than a blocked
        host.
        """
        if (
            not state.get("firewall")
            and not state.get("firewall_cleanup_pending")
            and not self._state_unreadable()
        ):
            return []
        return firewall.remove_commands(str(self.state_dir))

    def _keep_firewall(self, state: Dict[str, Any]) -> bool:
        """Whether a reconnect's stop must leave the kill switch loaded.

        An automated reconnect (``rotate``, a switch, ``vpn watch``) that tore
        the anchor down before the replacement tunnel was dialed left the host
        open for the whole gap, and for good when the dial failed.  While the
        kill switch is wanted and recorded, the stop keeps it; the next start
        refreshes it for the new relays.  Only a user ``vpn stop`` (or a start
        with ``--no-killswitch``) removes it.
        """
        return self.killswitch and bool(
            state.get("firewall") or state.get("firewall_cleanup_pending")
        )

    def _keep_verified_firewall(self, result: Dict[str, Any]) -> bool:
        """Whether a rollback after a failed protection step must keep the anchor.

        Only a kill switch :meth:`_apply_leak_protection` left *verified* loaded
        (``firewall: True``: a kept anchor the failure came before re-installing)
        is kept.  A flushed anchor (``False``) has nothing to keep, and a
        ``firewall_cleanup_pending`` this attempt just recorded (its own removal
        prompt was cancelled) is retried in the rollback's stop batch, the same
        prompt that ends OpenVPN, rather than left for a manual ``vpn stop``.
        """
        return self.killswitch and result.get("firewall") is True

    def _kept_protection(self, archived: Dict[str, Any]) -> Dict[str, Any]:
        """Leak-protection keys left armed across a stop (``{}`` when none).

        A tunnel that is down while ``firewall``/``firewall_cleanup_pending``
        is recorded (a reconnect's stop, or a crash) has an anchor loaded and
        the resolvers still pointing in-tunnel.  The next start carries these
        keys into its own result so the anchor is refreshed rather than
        re-captured, and the resolvers the original start saved stay the ones
        a later teardown restores.
        """
        if archived.get("running"):
            return {}
        if not (archived.get("firewall") or archived.get("firewall_cleanup_pending")):
            return {}
        kept = {
            key: archived[key] for key in _PROTECTION_KEYS if archived.get(key) is not None
        }
        servers = [
            entry for entry in archived.get("servers") or [] if isinstance(entry, dict)
        ]
        if servers:
            kept["servers"] = servers
        return kept

    def _drop_protection_keys(self) -> None:
        """Forget every leak-protection key after a teardown that ran."""
        state = self.read_state()
        for key in _PROTECTION_KEYS:
            state.pop(key, None)
        if state.get("warning") == KILLSWITCH_ARMED_DOWN:
            state.pop("warning", None)
        self.write_state(state)

    def _restore_resolvers(self, state: Dict[str, Any]) -> bool:
        """Put the service back on its previous resolvers (live seam only).

        The same ``self._runner is osascript_runner`` seam as
        :meth:`_apply_leak_protection`: an injected fake runner must never reach
        ``networksetup``.  A state without a service or without an in-tunnel
        resolver configured nothing, so there is nothing to restore either.
        Never raises: a failed restore is reported on stderr and on the return
        value, because some callers (a rollback already reporting its own
        reason) have nowhere to put a second error.
        """
        if self._runner is not osascript_runner:
            return True
        service = state.get("service")
        if not service or not state.get("dns"):
            return True
        previous = state.get("dns_previous") or []
        if self._helper_active():
            restored = privileged_helper.run_dns_set(str(service), previous)
        else:
            restored = system_dns.set_resolvers(str(service), previous)
            system_dns.flush()
        if not restored:
            print(
                "Warning: could not restore the previous DNS resolvers on"
                f" {service}; set them in System Settings.",
                file=sys.stderr,
            )
        return bool(restored)

    def _teardown_leak_protection(
        self, state: Dict[str, Any], *, keep_firewall: bool = False
    ) -> None:
        """Remove the kill switch in one privileged batch, then put the resolvers back.

        The rules always come off before the resolvers are repointed: a restore
        that ran first would hand traffic to a resolver the anchor still blocks.
        A ``VpnBackendError`` from the batch is deliberately not swallowed -- a
        cancelled administrator prompt has to leave ``vpn.state`` marked as
        armed so a second ``vpn stop`` retries instead of pretending the rules
        are gone.  With ``keep_firewall`` nothing runs: the anchor and the
        in-tunnel resolvers stay for the replacement tunnel.
        """
        if keep_firewall:
            return
        commands = self._leak_teardown_commands(state)
        if commands:
            if self._helper_active():
                try:
                    privileged_helper.run_killswitch_remove(
                        self.state_dir, _current_user()
                    )
                except privileged_helper.PrivilegedHelperError as exc:
                    raise VpnBackendError(str(exc)) from exc
            else:
                # The resolver restore rides in the same prompt, after the
                # rules came off and before the flush.
                dns_step = self._dns_restore_commands(state)
                out = self._run_privileged(
                    [*commands, *dns_step, self._flush_dns_command()],
                    "removing the kill switch",
                )
                if dns_step and DNS_RESTORED_MARKER in (out or ""):
                    return
        self._restore_resolvers(state)

    def _relay_ips(self, result: Dict[str, Any]) -> List[str]:
        """Every relay IPv4 address the kill switch has to keep reachable.

        The profile's candidates come first, in order, then the peer actually
        carrying traffic (which may be a relay the profile never listed, e.g.
        after a failover the management socket reported).  Any hostname remote
        is resolved to IPv4 literals via ``socket.getaddrinfo`` (offline-safe
        on failure) so ``pfctl`` never rejects a hostname.  Duplicates are
        dropped.
        """
        ips: List[str] = []

        def _add_host(raw: str) -> None:
            host = str(raw or "").strip()
            if not host:
                return
            try:
                addr = ipaddress.ip_address(host)
                if addr.version == 4 and str(addr) not in ips:
                    ips.append(str(addr))
                return
            except ValueError:
                pass
            try:
                infos = socket.getaddrinfo(host, None, socket.AF_INET)
            except OSError:
                return
            for info in infos:
                sockaddr = info[4] if len(info) >= 5 else ()
                resolved = str(sockaddr[0]).strip() if sockaddr else ""
                if resolved and resolved not in ips:
                    ips.append(resolved)

        for entry in result.get("servers") or []:
            if not isinstance(entry, dict):
                continue
            _add_host(str(entry.get("ip") or "") or str(entry.get("hostname") or ""))
        remote = self.current_remote()
        if remote:
            _add_host(remote.partition(":")[0])
        return ips

    def _apply_leak_protection(self, result: Dict[str, Any]) -> None:
        """Resolve inside the tunnel and close every path that is not it.

        Two independent steps, both recorded in ``result`` so ``vpn status``
        and the next teardown can see what is in force:

        * point the active network service at the first
          :data:`TUNNEL_DNS_SERVERS` entry whose change takes effect and which
          then answers *through the tunnel*, keeping the previous resolvers for
          the restore, and
        * install the ``pf`` default-deny anchor, which permits only loopback,
          the tunnel, DHCP, local subnets and the relays.

        Only the live seam runs this.  An injected fake runner (every test)
        returns straight away, exactly like :meth:`_respawned_pid`, so no test
        issues a privileged batch or touches ``networksetup``.

        A failure never leaves half of it applied by accident: the previous
        resolvers are put back and an already-installed anchor is removed before
        the error reaches the caller, which then rolls the tunnel back.  When
        that cleanup prompt is cancelled the anchor may stay loaded, so the
        state records ``firewall_cleanup_pending`` (never a verified
        ``firewall: True``): the next ``vpn stop`` retries the removal and
        ``status`` reports the kill switch as unknown rather than on.

        When ``result`` arrives with the kill switch already armed (a reconnect
        kept it across the stop, or an already-running protected tunnel), a
        failure before the anchor is re-installed leaves it armed and the
        resolvers in-tunnel: the host stays closed instead of being opened by
        the failure.  Once the install itself has run, the old rules are gone
        with it, so a failure there is cleaned up like a fresh attempt's.
        """
        if self._runner is not osascript_runner:
            return

        helper_active = self._helper_active()
        previous = result.get("dns_previous")
        service = ""
        tunnel_if = ""
        firewall_attempted = False
        kept_armed = self.killswitch and bool(
            result.get("firewall") or result.get("firewall_cleanup_pending")
        )
        try:
            try:
                service = system_proxy.get_active_service()
            except system_proxy.SystemProxyError as exc:
                raise VpnBackendError(
                    f"Could not find the active network service: {exc}"
                ) from exc
            # The first capture is the one the teardown has to restore, so a
            # second pass over an already-protected tunnel keeps it instead of
            # recording our own in-tunnel resolver as the original.
            if previous is None:
                previous = system_dns.get_resolvers(service)
                result["dns_previous"] = previous
            result["service"] = service

            # ``probe`` is three-valued: True answered, False did not, None
            # could not ask (no dig, or a timeout).  The last is not a verdict,
            # so the first such candidate is merely the fallback; the ones that
            # answered go first.  The candidates are asked at once (each
            # ``dig`` may wait seconds), and the verdicts keep the listed order.
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=len(TUNNEL_DNS_SERVERS), thread_name_prefix="us-proxy-dns-probe"
            ) as pool:
                verdicts = list(
                    zip(TUNNEL_DNS_SERVERS, pool.map(system_dns.probe, TUNNEL_DNS_SERVERS))
                )
            ordered = [c for c, verdict in verdicts if verdict is True]
            unanswered = [c for c, verdict in verdicts if verdict is None]
            if unanswered:
                ordered.append(unanswered[0])

            chosen = ""
            applied_any = False
            for candidate in ordered:
                # ``networksetup -setdnsservers`` needs administrator rights in
                # some configurations, and the kill-switch rules keep the LAN
                # reachable, so ``resolves()`` still succeeds against the *old*
                # resolver.  Only a set that actually succeeded may be verified
                # and recorded, or the state would claim protection it lacks.
                dns_ok = (
                    privileged_helper.run_dns_set(service, [candidate])
                    if helper_active
                    else system_dns.set_resolvers(service, [candidate])
                )
                if not dns_ok:
                    continue
                applied_any = True
                if not helper_active:
                    system_dns.flush()
                if system_dns.resolves():
                    chosen = candidate
                    break
            if not chosen:
                raise VpnBackendError(
                    f"could not point {service} at an in-tunnel resolver;"
                    " no in-tunnel resolver answered"
                    if not applied_any
                    else "no in-tunnel resolver answered"
                )
            result["dns"] = chosen

            if not self.killswitch:
                if result.get("firewall") or result.get("firewall_cleanup_pending"):
                    # ``--no-killswitch`` against a tunnel whose anchor is
                    # loaded (an already-running protected tunnel): off means
                    # off, so it comes off now rather than being recorded as
                    # off while it keeps blocking.
                    try:
                        self._remove_anchor()
                    except VpnBackendError:
                        result["firewall_cleanup_pending"] = True
                        self.write_state(result)
                        raise
                    result.pop("firewall_cleanup_pending", None)
                    result.pop("boot_id", None)
                result["firewall"] = False
                self.write_state(result)
                return

            tunnel_if = self._tunnel_interface()
            if not tunnel_if:
                raise VpnBackendError("tunnel interface not found")
            relays = self._relay_ips(result)
            try:
                anchor = firewall.anchor_rules(tunnel_if, relays)
            except ValueError as exc:
                raise VpnBackendError(
                    f"Could not build the kill-switch rules: {exc}"
                ) from exc
            try:
                self.ensure_state_dir()
                self.anchor_file.write_text(anchor, encoding="utf-8")
            except (OSError, VpnBackendError) as exc:
                raise VpnBackendError(
                    f"Could not write {self.anchor_file}: {exc}"
                ) from exc

            if helper_active:
                try:
                    out = privileged_helper.run_killswitch_install(
                        self.state_dir, _current_user(), tunnel_if, relays
                    )
                except privileged_helper.PrivilegedHelperError as exc:
                    raise VpnBackendError(str(exc)) from exc
            else:
                out = self._run_privileged(
                    firewall.install_commands(str(self.anchor_file), str(self.state_dir)),
                    "installing the kill switch",
                )
            # Only now may something be loaded: a cancelled install prompt (or
            # a helper that refused its arguments) ran nothing, so it must not
            # trigger a removal prompt or be recorded as an anchor to clean up.
            firewall_attempted = True
            # ``install_commands`` ends with a rule count.  A parseable ``0``
            # means the anchor did not load -- a bad tunnel device, a relay that
            # is not an IPv4 literal, or a rule ``pfctl`` rejects lands exactly
            # here -- but empty stdout is not a verdict, because the injected
            # runner returns none.  ``pfctl -f`` diagnostics now arrive on
            # stdout, so they are quoted back to the user instead of being lost.
            count = _last_line_as_int(out)
            if count == 0:
                lines = [line.strip() for line in (out or "").splitlines()[:-1]]
                detail = " ".join(line for line in lines if line)[:400]
                message = "the kill switch loaded no rules; the tunnel is unprotected"
                raise VpnBackendError(f"{message} ({detail})" if detail else message)
            result["firewall"] = True
            result.pop("firewall_cleanup_pending", None)
            result["tunnel_if"] = tunnel_if
            boot_id = _boot_id()
            if boot_id:
                result["boot_id"] = boot_id
        except Exception:
            if kept_armed and not firewall_attempted:
                # The kill switch the user had armed stays loaded and the
                # resolvers stay in-tunnel: a reconnect that fails before its
                # own install leaves the host closed, and ``status`` says so.
                # An install that ran replaced that anchor, so a failure after
                # it falls through: the flush below leaves nothing armed and
                # the state must not claim otherwise.
                raise
            for key in ("dns", "firewall", "tunnel_if"):
                result.pop(key, None)
            if firewall_attempted:
                try:
                    if helper_active:
                        privileged_helper.run_killswitch_remove(
                            self.state_dir, _current_user()
                        )
                    else:
                        self._run_privileged(
                            firewall.remove_commands(str(self.state_dir)),
                            "removing the kill switch",
                        )
                except (VpnBackendError, privileged_helper.PrivilegedHelperError):
                    # The cleanup prompt was cancelled or the removal failed, so
                    # the anchor may still be loaded.  Record that instead of
                    # forgetting it -- as a pending cleanup, not as a verified
                    # kill switch: the next `vpn stop` retries the removal and
                    # `status` reports it as unknown.  The original error
                    # re-raises below; this one rides along as its context.
                    result["firewall_cleanup_pending"] = True
                    result["tunnel_if"] = tunnel_if
                    self.write_state(result)
                else:
                    # The removal flushed the whole anchor, a dead tunnel's
                    # leftover rules (or an earlier cancelled removal) included,
                    # so nothing is armed or pending now.  Saying so keeps the
                    # rollback from recording that leftover as still in force.
                    result["firewall"] = False
                    result.pop("firewall_cleanup_pending", None)
                    result.pop("boot_id", None)
            # The rules always come off before the resolvers are repointed: a
            # restore that ran first would hand traffic to a resolver the
            # anchor still blocks.
            if service:
                if helper_active:
                    privileged_helper.run_dns_set(service, previous or [])
                else:
                    system_dns.set_resolvers(service, previous or [])
                    system_dns.flush()
            raise
        self.write_state(result)

    def _kept_anchor_rules(
        self, kept: Dict[str, Any], endpoints: Sequence[Dict[str, Any]]
    ) -> Tuple[str, List[str], str]:
        """``(tunnel_if, relays, rules)`` to widen a kept anchor for the new relays.

        The anchor a reconnect kept passes only the OLD relays, so the new
        OpenVPN could not reach its remote.  Before the dial it is re-rendered
        for the union of old and new relay addresses on the kept interface;
        :meth:`_apply_leak_protection` narrows it to the live relay once the
        tunnel is verified.  ``rules`` is ``''`` when nothing can be rendered
        (no kept interface, no usable relay), and the dial then goes ahead
        unchanged: a blocked dial fails closed, never open.
        """
        tunnel_if = str(kept.get("tunnel_if") or "")
        relays = self._relay_ips(
            {"servers": [*(kept.get("servers") or []), *endpoints]}
        )
        if not tunnel_if or not relays:
            return tunnel_if, relays, ""
        try:
            return tunnel_if, relays, firewall.anchor_rules(tunnel_if, relays)
        except ValueError:
            return tunnel_if, relays, ""

    def _remove_anchor(self) -> None:
        """Take the kill switch off (one privileged step), resolvers untouched."""
        if self._helper_active():
            try:
                privileged_helper.run_killswitch_remove(self.state_dir, _current_user())
            except privileged_helper.PrivilegedHelperError as exc:
                raise VpnBackendError(str(exc)) from exc
            return
        self._run_privileged(
            [*firewall.remove_commands(str(self.state_dir)), self._flush_dns_command()],
            "removing the kill switch",
        )

    def _refresh_kept_anchor(self, tunnel_if: str, relays: Sequence[str]) -> None:
        """Reload the kept anchor for ``tunnel_if``/``relays`` (one privileged step)."""
        rules = firewall.anchor_rules(tunnel_if, relays)
        self.ensure_state_dir()
        self.anchor_file.write_text(rules, encoding="utf-8")
        if self._helper_active():
            try:
                privileged_helper.run_killswitch_install(
                    self.state_dir, _current_user(), tunnel_if, relays
                )
            except privileged_helper.PrivilegedHelperError as exc:
                raise VpnBackendError(str(exc)) from exc
            return
        self._run_privileged(
            firewall.install_commands(str(self.anchor_file), str(self.state_dir)),
            "refreshing the kill switch",
        )

    def _wait_for_tunnel_interface(self, timeout: float, poll_interval: float) -> str:
        """The ``utunN`` holding the default route, polled for up to ``timeout``."""
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            device = self._tunnel_interface()
            if device:
                return device
            remaining = deadline - time.monotonic()
            if remaining <= 0 or self._stop_requested():
                return ""
            time.sleep(min(poll_interval, remaining))

    def _launch_commands(
        self, binary: str, requires_auth: bool = True
    ) -> List[List[str]]:
        """Clear the old job, then hand OpenVPN to launchd.

        ``openvpn --daemon`` double-forks, yet the tunnel still dies seconds
        after ``us-proxy`` exits: ``osascript``'s ``do shell script`` runs in a
        transient launchd coalition that macOS tears down with the prompt.  A
        ``launchctl submit`` job outlives it, and launchd supervises the
        foreground OpenVPN process for us, so ``--daemon`` is not needed.
        """
        # launchd usually drops the old job before ``remove`` returns; wait
        # only while it is still listed, at most 0.4 s, before re-submitting.
        remove = [
            "/bin/sh",
            "-c",
            f"/bin/launchctl remove {LAUNCHD_LABEL} 2>/dev/null; i=0; "
            f"while [ $i -lt 4 ] && /bin/launchctl list {LAUNCHD_LABEL} >/dev/null 2>&1; "
            "do sleep 0.1; i=$((i+1)); done; exit 0",
        ]
        submit = [
            "/bin/launchctl",
            "submit",
            "-l",
            LAUNCHD_LABEL,
            "-o",
            "/dev/null",
            "-e",
            "/dev/null",
            "--",
            binary,
            "--config",
            str(self.profile_file),
            # Defence in depth: even if a dangerous directive slipped past the
            # sanitizer, root OpenVPN must never run scripts or plugins.
            # OpenVPN applies options in order and the last one wins, so this
            # has to come AFTER --config or a smuggled ``script-security 2``
            # inside the profile would override it.
            "--script-security",
            "1",
        ]
        if requires_auth:
            submit.extend(["--auth-user-pass", str(self.credentials_file)])
        submit.extend(
            [
                "--writepid",
                str(self.pid_file),
                "--log-append",
                str(self.log_file),
            ]
        )
        if requires_auth:
            submit.extend(["--data-ciphers-fallback", "AES-128-CBC"])
        return [remove, submit]

    # -- egress ------------------------------------------------------------

    def _lookup_geo(self) -> geo.GeoInfo:
        with direct_connection():
            return self._geo_lookup(use_cache=False)

    def _verify_egress(
        self,
        timeout: float = 0.0,
        poll_interval: float = POLL_INTERVAL,
        target_country: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Three outcomes: US, NOT_US, or UNKNOWN when the lookup itself failed."""
        target = (
            geo.normalize_country(target_country)
            if target_country is not None
            else self.country
        )
        deadline = time.monotonic() + max(0.0, timeout)
        last: Dict[str, Any] = {"egress": EGRESS_UNKNOWN, "error": "no lookup attempted"}
        while True:
            try:
                if self._egress_probe is None:
                    info = self._lookup_geo()
                else:
                    try:
                        with direct_connection():
                            info = self._egress_probe()
                    except Exception:
                        # The IP-literal trace endpoint is the cheapest answer,
                        # but a relay may not carry it; the providers still can.
                        info = self._lookup_geo()
            except Exception as exc:  # geo.GeoLookupError, or a caller's own failure
                last = {
                    "egress": EGRESS_UNKNOWN,
                    "error": f"egress lookup failed: {exc}",
                }
            else:
                matched = info.country_code.upper() == target
                city, region = info.city, info.region
                if matched and not city and info.ip:
                    # The trace endpoint names only the country; the location
                    # cache (or one lookup capped well under a second, since
                    # the exit is already verified) names the exit's city.
                    loc = None
                    with contextlib.suppress(Exception):
                        loc = geo.ip_location(info.ip, timeout=EXIT_LOCATION_TIMEOUT)
                    if loc is not None and (
                        not loc.country_code
                        or loc.country_code.upper() == info.country_code.upper()
                    ):
                        city, region = loc.city, region or loc.region
                last = {
                    "egress": EGRESS_US if matched else EGRESS_NOT_US,
                    "ip": info.ip,
                    "country": info.country,
                    "country_code": info.country_code,
                    "city": city,
                    "region": region,
                }
                if target != "US":
                    last["target_country"] = target
                if matched:
                    return last
            remaining = deadline - time.monotonic()
            if remaining <= 0 or self._stop_requested():
                return last
            time.sleep(min(poll_interval, remaining))

    # -- waits -------------------------------------------------------------

    def _wait_for_pid(
        self, timeout: float, poll_interval: float, *, cancellable: bool = True
    ) -> Optional[int]:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            pid = self.read_pid()
            if pid and _pid_alive(pid):
                return pid
            remaining = deadline - time.monotonic()
            if remaining <= 0 or (cancellable and self._stop_requested()):
                return None
            time.sleep(min(poll_interval, remaining))

    def _wait_for_exit(
        self, pid: Optional[int], timeout: float, poll_interval: float = EXIT_POLL_INTERVAL
    ) -> bool:
        if not pid:
            return True
        deadline = time.monotonic() + max(0.0, timeout)
        while time.monotonic() < deadline:
            if not _pid_alive(pid):
                return True
            time.sleep(min(poll_interval, max(0.0, deadline - time.monotonic())))
        return not _pid_alive(pid)

    # -- lifecycle ---------------------------------------------------------

    def start(
        self,
        servers: Optional[Sequence[Any]] = None,
        index: int = 0,
        count: int = 8,
        timeout: float = START_TIMEOUT,
        poll_interval: float = POLL_INTERVAL,
        server_id: Optional[str] = None,
        switch: bool = False,
        _rotation: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Build one profile from ``count`` servers at ``index`` and start it.

        ``timeout`` bounds the wait for the daemon pid and then the wait for a
        target-country verdict.  The returned dict is also written to ``vpn.state``.

        On the live path candidates are latency-probed and ranked lowest RTT
        first.  In Auto mode (``provider="all"``) attempts are grouped into
        per-provider batches; with the passwordless helper a failed batch is
        rolled back and the next provider is tried without another prompt.
        ``_rotation`` (internal, from :meth:`rotate`) carries the providers and
        relays already visited so Auto rotation moves across providers.

        A user ``vpn stop`` issued meanwhile cancels it (see :meth:`stop`):
        before OpenVPN is launched that raises :class:`VpnStartCancelled`;
        after, the result carries ``cancelled`` and the stop, which runs
        next, takes the tunnel down.
        """
        since = time.time()
        with self._lifecycle_lock(), self._cancel_scope(since):
            return self._start_locked(
                servers=servers,
                index=index,
                count=count,
                timeout=timeout,
                poll_interval=poll_interval,
                server_id=server_id,
                switch=switch,
                _rotation=_rotation,
            )

    def _start_locked(
        self,
        servers: Optional[Sequence[Any]] = None,
        index: int = 0,
        count: int = 8,
        timeout: float = START_TIMEOUT,
        poll_interval: float = POLL_INTERVAL,
        server_id: Optional[str] = None,
        switch: bool = False,
        _rotation: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        index = max(0, int(index))
        count = max(1, int(count))
        binary = self.binary
        if not binary:
            raise vpngate.OpenVpnNotFoundError(
                "OpenVPN binary not found. Install it with 'brew install openvpn'."
            )
        if self._stop_requested():
            # Asked to stop while this start waited for the lock: nothing has
            # been touched yet, and the stop runs right after.
            raise VpnStartCancelled(START_CANCELLED)

        running = self.running_pid()
        if running:
            if switch:
                # The kill switch stays loaded across the switch; the new
                # start widens it for the new relays before dialing.
                self.stop(
                    reason="switched", keep_firewall=self._keep_firewall(self.read_state())
                )
            else:
                archived = self.read_state()
                # A non-US start records its target; without one the tunnel was
                # asked for the default country, which is US.
                running_target = (
                    geo.normalize_country(archived.get("target_country") or "US") or "US"
                )
                if running_target != self.country:
                    # Asking for a second country is not a failed start: the tunnel
                    # that is up is doing exactly what it was asked to do, so it is
                    # left running, not rolled back, and its relay is not demoted.
                    # Verifying it against the new target would do both.
                    state = self.status(check_egress=False)
                    state["started"] = False
                    state["already_running"] = True
                    state["warning"] = (
                        f"a tunnel to {running_target} is already running; "
                        f"run './us-proxy vpn stop' before starting {self.country}"
                    )
                    # The request was not honoured, so this is an error too,
                    # with a code a client can branch on without the wording.
                    state["error"] = state["warning"]
                    state["error_code"] = ERROR_OTHER_TUNNEL_RUNNING
                    return state
                # A leftover tunnel can be stuck restarting against a relay that
                # never authenticates, and then the host still exits through its
                # own IP.  Verify before reporting it as ours, or the short-circuit
                # hides exactly the tunnel it was meant to detect.
                egress_timeout = max(0.0, min(timeout, 20.0))
                state = self.status(check_egress=True, timeout=egress_timeout)
                state["started"] = False
                state["already_running"] = True
                if self._stop_requested():
                    # The verdict was cut short, so it says nothing about the
                    # relay; the stop that asked for this takes the tunnel down.
                    return self._mark_cancelled(state)
                if state.get("egress") != EGRESS_US:
                    return self._rollback(state, self._egress_reason(state))
                # A tunnel started before this upgrade has no in-tunnel resolver and
                # no kill switch, so a matching verdict is where they get applied.
                # ``status`` builds a fresh dict, so the resolvers captured by the
                # original start are carried over rather than captured again.
                if "dns_previous" not in state and "dns_previous" in archived:
                    state["dns_previous"] = archived["dns_previous"]
                try:
                    self._apply_leak_protection(state)
                except VpnBackendError as exc:
                    # The relay's tunnel came up and its exit was already verified,
                    # so a local step failing says nothing about the relay.  An
                    # armed kill switch stays armed: see ``_keep_verified_firewall``.
                    return self._rollback(
                        state,
                        str(exc),
                        demote=False,
                        keep_firewall=self._keep_verified_firewall(state),
                    )
                # A tunnel started before session history existed (or whose
                # history file was cleared) gets an entry now.
                current = self.sessions.current()
                if current is None:
                    if archived.get("connected_at") and not state.get("connected_at"):
                        state["connected_at"] = archived["connected_at"]
                    self._open_session(state)
                    if state.get("session_id"):
                        merged = self.read_state()
                        merged.update(
                            {
                                "session_id": state["session_id"],
                                "session_started_at": state["session_started_at"],
                            }
                        )
                        self.write_state(merged)
                else:
                    state["session_id"] = current.get("id")
                    state["session_started_at"] = current.get("started_at")
                return state

        archived = self.read_state()
        lost_previous = None
        if archived.get("running") and self.running_pid() is None:
            # The dead tunnel left the service on our in-tunnel resolver; the
            # resolvers it saved are what a later stop must restore, whether
            # or not a kill switch rides along (see the carry-over below).
            lost_previous = archived.get("dns_previous")
            # OpenVPN died without a stop being recorded (crash, power loss):
            # record the loss first, so an anchor it left loaded is carried
            # into this attempt as kept (widened, then narrowed) instead of
            # being ignored because the state still says "running".  The keys
            # are kept whenever an anchor is recorded, whatever the kill-switch
            # setting: with ``--no-killswitch`` the block below takes it off.
            self._record_stop(
                "lost",
                keep_protection=bool(archived.get("firewall") or archived.get("firewall_cleanup_pending")),
            )
            archived = self.read_state()
        if not self.killswitch:
            # ``--no-killswitch`` after a reconnect or crash that left the
            # anchor loaded: the user asked for it off, so it comes off now,
            # before a tunnel it would block is dialed.
            if self._kept_protection(archived):
                self._teardown_leak_protection(archived)
                self._drop_protection_keys()

        probes: Dict[Tuple[str, int, str], latency.ProbeResult] = {}
        latency_path = False
        rotation_providers: List[str] = []
        rotation_relays: List[str] = []
        batches: List[List[Any]] = []
        if servers is not None:
            candidates = list(servers)
            if server_id is not None:
                matched = [
                    s for s in candidates if getattr(s, "id", None) == server_id
                ]
                if not matched:
                    raise VpnBackendError(
                        f"Server {server_id!r} not found for {self.country}."
                    )
                chosen = matched
            else:
                chosen = candidates[index : index + count]
        elif server_id is not None:
            if self.provider is not None:
                pool = self.list_servers(None)
            else:
                prov_filter = None
                pool, _ = vpn_providers.fetch_all_servers(
                    country=self.country, provider=prov_filter
                )
            matched = [s for s in pool if getattr(s, "id", None) == server_id]
            if not matched:
                raise VpnBackendError(
                    f"Server {server_id!r} not found for {self.country}."
                )
            chosen = matched
        else:
            # The reachability probe opens real sockets, so it only runs for the
            # live runner with the real ``list_servers``: a fake runner or a
            # patched/replaced ``list_servers`` keeps every test offline.
            live_path = self._runner is osascript_runner and isinstance(
                self.list_servers, types.MethodType
            )
            latency_path = live_path or self._prober is not None
            auto = self.provider == "all"
            bad_ips = set(self.read_state().get("bad_servers") or [])
            if latency_path:
                # Auto mode asks for a wide window so every provider has
                # candidates; a pinned provider still drops a few dead relays.
                window = max(index + count, 32) if auto else max(index + count, 12)
                candidates = list(self.list_servers(window))
                rotation = _rotation or {}
                if rotation:
                    rotation_providers, rotation_relays = latency.rotation_exclusions(
                        candidates,
                        visited_providers=(rotation.get("providers") or []) if auto else [],
                        visited_relays=rotation.get("relays") or [],
                        bad_servers=bad_ips,
                    )
                probes = self._probe_candidates(
                    candidates, bad_ips | set(rotation_relays), live=live_path
                )
                ranked = latency.rank_servers_by_latency(
                    candidates,
                    probes=probes,
                    bad_servers=bad_ips,
                    provider_explicit=self.provider not in (None, "all"),
                    deprioritize_relays=rotation_relays,
                    deprioritize_providers=rotation_providers,
                )
                # Relays that failed the probe never lead while live ones remain.
                alive = [
                    s
                    for s in ranked
                    if latency.effective_latency(s, probes.get(latency.server_probe_key(s)))[0] != 3
                ]
                if alive:
                    ranked = alive
                if auto:
                    if not rotation and index:
                        ranked = ranked[index:]
                    providers_seen = {_server_provider_id(s) for s in ranked}
                    batches = [
                        batch[:count]
                        for batch in latency.build_provider_batches(
                            ranked,
                            max_attempts=max(4, len(providers_seen)),
                            stride=count,
                        )
                    ]
                    chosen = batches[0] if batches else []
                else:
                    if _rotation is not None:
                        chosen = ranked[:count]
                    else:
                        chosen = ranked[index : index + count]
            else:
                candidates = self.list_servers(index + count)
                if bad_ips:
                    candidates = [s for s in candidates if s.ip not in bad_ips] + [
                        s for s in candidates if s.ip in bad_ips
                    ]
                chosen = candidates[index : index + count]

        if not chosen:
            raise VpnBackendError(
                f"No {self.country} server at index {index} "
                f"(found 0 candidate(s))."
            )
        if not batches:
            batches = [chosen]

        extra: Dict[str, Any] = {
            "requested_provider": "" if self.provider in (None, "all") else self.provider,
            "auto_provider": self.provider in (None, "all"),
        }
        if latency_path and self.provider is not None:
            extra["rotation_relays"] = list(rotation_relays)
        if self.provider == "all":
            extra["rotation_providers"] = list(rotation_providers)
        # A tunnel that died without ``stop()`` left the service on our
        # in-tunnel resolver, so capturing again would record that as the
        # original.  Carry the first capture over, as the already-running
        # branch does, so the next stop restores the user's own resolvers.
        leftover_previous = self.read_state().get("dns_previous")
        if leftover_previous is None:
            leftover_previous = lost_previous
        if leftover_previous is not None:
            extra["dns_previous"] = leftover_previous

        # Only the passwordless helper may walk several provider batches; an
        # interactive admin prompt per attempt would be unbearable.
        attempts = batches if len(batches) > 1 and self._helper_active() else batches[:1]
        # Several batches share the start: each gets a capped slice, so a
        # provider whose relays all stall cannot use up the whole timeout
        # before the next provider is even tried.
        batch_timeout = (
            min(PER_BATCH_TIMEOUT, float(timeout)) if len(attempts) > 1 else timeout
        )
        result: Dict[str, Any] = {}
        for attempt_no, batch in enumerate(attempts):
            last = attempt_no == len(attempts) - 1
            if self._stop_requested():
                if result:
                    return self._mark_cancelled(result)
                raise VpnStartCancelled(START_CANCELLED)
            try:
                result = self._launch_and_verify(
                    batch, binary, index, batch_timeout, poll_interval, probes, extra
                )
            except VpnStartCancelled:
                raise
            except VpnBackendError:
                if last:
                    raise
                continue
            if result.get("cancelled"):
                return result
            relay_failed = not result.get("running") and result.get("egress") != EGRESS_US
            if last or not relay_failed:
                return result
            if self.running_pid():
                self.stop(
                    reason="rollback", keep_firewall=self._keep_firewall(self.read_state())
                )
        return result

    def _probe_candidates(
        self, candidates: Sequence[Any], skip: Iterable[str], *, live: bool
    ) -> Dict[Tuple[str, int, str], latency.ProbeResult]:
        """Latency-probe ``candidates`` for ranking.

        Each CLI call is a fresh process, so on the live seam the shared
        cache is seeded from disk first (relays the previous call measured
        are not probed again), the probe is capped at
        :data:`LIVE_PROBE_MAX_WAIT` and ends early on a stop request, and
        the fresh results are written back.  An injected prober (every
        test) gets none of that: no disk, no shared cache.
        """
        if not live:
            return latency.probe_servers(
                candidates,
                max_per_provider=latency.DEFAULT_MAX_PER_PROVIDER,
                timeout=latency.DEFAULT_PROBE_TIMEOUT,
                bad_servers=skip,
                prober=self._prober,
            )
        latency.load_disk_cache()
        with self._stop_event() as cancel:
            probes = latency.probe_servers(
                candidates,
                max_per_provider=latency.DEFAULT_MAX_PER_PROVIDER,
                timeout=latency.DEFAULT_PROBE_TIMEOUT,
                bad_servers=skip,
                cache=latency.DEFAULT_CACHE,
                prober=self._prober,
                max_wait=LIVE_PROBE_MAX_WAIT,
                cancel_event=cancel,
            )
        latency.save_disk_cache()
        return probes

    @contextlib.contextmanager
    def _stop_event(self, interval: float = 0.1) -> Iterator[threading.Event]:
        """An event set once :meth:`_stop_requested` turns true (polled)."""
        event = threading.Event()
        done = threading.Event()

        def _watch() -> None:
            while not done.wait(interval):
                if self._stop_requested():
                    event.set()
                    return

        watcher = threading.Thread(target=_watch, name="us-proxy-stop-watch", daemon=True)
        watcher.start()
        try:
            yield event
        finally:
            done.set()
            watcher.join(1.0)

    def _launch_and_verify(
        self,
        chosen: Sequence[Any],
        binary: str,
        index: int,
        timeout: float,
        poll_interval: float,
        probes: Dict[Tuple[str, int, str], latency.ProbeResult],
        extra: Dict[str, Any],
    ) -> Dict[str, Any]:
        """Build a profile from ``chosen``, start OpenVPN, and verify the exit.

        A kill switch a reconnect kept across its stop is widened for the new
        relays in the launch batch (live seam only), and the leak-protection
        keys it recorded ride into this attempt's result so the anchor is
        refreshed rather than re-captured and a failure leaves it armed.
        """
        self.ensure_state_dir()
        kept = self._kept_protection(self.read_state()) if self.killswitch else {}
        self.build_profile(chosen, self.profile_file, allow_cert_filter=True)
        usable = self.usable_candidates
        skipped = self.skipped_candidates
        primary = usable[0]
        requires_auth = _server_requires_auth(primary)
        if requires_auth:
            username = str(getattr(primary, "username", "") or VPNGATE_USERNAME)
            password = str(getattr(primary, "password", "") or VPNGATE_PASSWORD)
            self.write_credentials(username=username, password=password)

        warning = ""
        if skipped:
            noun = "server" if len(skipped) == 1 else "servers"
            warning = f"Skipped {len(skipped)} unusable {noun} ({'; '.join(skipped)})"
            print(warning, file=sys.stderr)

        if self._stop_requested():
            raise VpnStartCancelled(START_CANCELLED)

        # A pid file left by an earlier tunnel (a crash, a cancelled stop, a
        # rolled-back batch) must not be mistaken for the new daemon: launchd
        # returns before OpenVPN writes its own, and a recycled pid is alive,
        # so ``_wait_for_pid`` would report the stale one as started.
        self._forget_pid()
        endpoints = [self.server_endpoint(server) for server in usable]
        # The kept keys ride into the result whatever the runner (so the fake
        # seams record the state a live start does); rendering rules, reading
        # the management socket and polling the routing table stay live-only.
        kept_if, kept_relays, kept_rules = (
            self._kept_anchor_rules(kept, endpoints)
            if kept and self._runner is osascript_runner
            else ("", [], "")
        )
        launched_at = time.monotonic()
        if self._helper_active():
            if kept_rules:
                self._refresh_kept_anchor(kept_if, kept_relays)
            try:
                privileged_helper.run_start(
                    self.state_dir,
                    _current_user(),
                    requires_auth=requires_auth,
                )
            except privileged_helper.PrivilegedHelperError as exc:
                raise VpnBackendError(str(exc)) from exc
        else:
            prelude: List[List[str]] = []
            if kept_rules:
                # Same administrator prompt as the launch: the widened anchor
                # loads first, then OpenVPN is handed to launchd.
                self.anchor_file.write_text(kept_rules, encoding="utf-8")
                prelude = firewall.install_commands(
                    str(self.anchor_file), str(self.state_dir)
                )
            self._run_privileged(
                [
                    *prelude,
                    *self._launch_commands(binary, requires_auth=requires_auth),
                    self._ownership_command(),
                    self._flush_dns_command(),
                ],
                "starting OpenVPN",
            )
        # Cache only: an HTTP lookup here would hold up the pid wait.  On the
        # live seam a miss is looked up in the background while the tunnel
        # comes up, and used if it has answered by the time the start ends.
        live = self._runner is osascript_runner
        server_city, server_region = _server_location(primary, network=False)
        location_warmer: Optional[threading.Thread] = None
        if live and not (server_city and server_region):
            location_warmer = threading.Thread(
                target=_server_location,
                args=(primary,),
                kwargs={"network": True},
                name="us-proxy-relay-city",
                daemon=True,
            )
            location_warmer.start()
        launch_poll = min(poll_interval, LIVE_LAUNCH_POLL_INTERVAL) if live else poll_interval
        egress_poll = min(poll_interval, LIVE_EGRESS_POLL_INTERVAL) if live else poll_interval
        probe = probes.get(latency.server_probe_key(primary)) if probes else None
        measured_rtt: Optional[int] = (
            int(probe.latency_ms)
            if probe is not None and probe.reachable is True and probe.latency_ms
            else None
        )
        result: Dict[str, Any] = {
            "started": False,
            "running": False,
            "pid": None,
            "index": index,
            "count": len(usable),
            "servers": endpoints,
            "server": endpoints[0]["ip"] if endpoints else "",
            "hostname": endpoints[0]["hostname"] if endpoints else "",
            "provider": _server_provider_id(primary),
            "provider_name": _server_provider_name(primary),
            "server_id": str(getattr(primary, "id", "") or ""),
            "server_city": server_city,
            "server_region": server_region,
            "ping_ms": measured_rtt or _server_ping_ms(primary),
            "measured_ping_ms": measured_rtt,
            "speed_mbps": getattr(primary, "speed_mbps", None),
            "connected_at": None,
            "profile": str(self.profile_file),
            "credentials": str(self.credentials_file) if requires_auth else "",
            "pid_file": str(self.pid_file),
            "log_file": str(self.log_file),
            "egress": EGRESS_UNKNOWN,
            **extra,
            **{key: kept[key] for key in _PROTECTION_KEYS if key in kept},
        }
        if skipped:
            result["skipped"] = list(skipped)
            result["warning"] = warning
        if self.country != "US":
            result["target_country"] = self.country

        deadline = time.monotonic() + max(0.0, timeout)
        pid = self._wait_for_pid(timeout, launch_poll)
        if self._stop_requested():
            return self._cancelled_attempt(result, pid, poll_interval)
        if pid is None:
            result["error"] = (
                f"OpenVPN did not report a pid within {timeout:g}s; "
                f"see {self.log_file}"
            )
            if kept:
                result["warning"] = KILLSWITCH_ARMED_DOWN
            self.write_state(result)
            return result

        result.update(
            {
                "started": True,
                "running": True,
                "pid": pid,
                "connected_at": time.time(),
            }
        )
        if kept_rules:
            # The kept anchor passes the OLD utun.  macOS usually hands the
            # new tunnel the same number, but not always; a different one
            # would be blocked, so the anchor follows it before the egress
            # check (one more prompt without the helper, only in that case).
            device = self._wait_for_tunnel_interface(
                max(0.0, deadline - time.monotonic()), launch_poll
            )
            if self._stop_requested():
                return self._cancelled_attempt(result, pid, poll_interval)
            if device and device != kept_if:
                try:
                    self._refresh_kept_anchor(device, kept_relays)
                except VpnBackendError as exc:
                    return self._rollback(
                        result, str(exc), demote=False, keep_firewall=True
                    )
                result["tunnel_if"] = device
        elif live:
            # Until OpenVPN installs the ``0/1`` route the first egress probe
            # would leave through the host's own interface (a wrong verdict
            # to retry) or stall on half-built routes.  A brief wait for the
            # route lets that first probe go through the tunnel.  No route
            # in time is not fatal: the egress check below decides.
            self._wait_for_tunnel_interface(
                min(TUNNEL_ROUTE_WAIT, max(0.0, deadline - time.monotonic())),
                launch_poll,
            )
            if self._stop_requested():
                return self._cancelled_attempt(result, pid, poll_interval)
        result.update(
            self._verify_egress(max(0.0, deadline - time.monotonic()), egress_poll)
        )
        if self._stop_requested():
            return self._cancelled_attempt(result, pid, poll_interval)
        if result.get("egress") == EGRESS_US:
            self._record_outcome(
                str(result.get("provider") or ""),
                str(result.get("server_id") or result.get("server") or ""),
                success=True,
                connect_ms=round((time.monotonic() - launched_at) * 1000.0, 1),
                rtt_ms=measured_rtt,
            )

        # Remember a relay that connected but did not give the target exit, so
        # the next start demotes it behind the clean candidates (the top-scored
        # VPNGate row is otherwise retried first every single time).
        bad_list = list(self.read_state().get("bad_servers") or [])
        if result.get("egress") != EGRESS_US and endpoints:
            return self._rollback(
                result, self._egress_reason(result), keep_firewall=self._keep_firewall(result)
            )
        if result.get("egress") == EGRESS_US and bad_list:
            result["bad_servers"] = bad_list

        # DNS resolves inside the tunnel and the kill switch closes everything
        # else.  A tunnel that cannot get either is not trusted, so it is torn
        # down here rather than reported as running.
        if result.get("egress") == EGRESS_US:
            try:
                self._apply_leak_protection(result)
            except VpnBackendError as exc:
                # The relay's tunnel came up and its exit was already verified,
                # so a local step failing says nothing about the relay.
                # ``result`` says what is in force now: a kept anchor the
                # failure left loaded, or nothing worth keeping.
                return self._rollback(
                    result, str(exc), demote=False, keep_firewall=self._keep_verified_firewall(result)
                )
            self._adopt_relay_location(result, primary, location_warmer)
            self._open_session(result)

        self._adopt_relay_location(result, primary, location_warmer)
        result.update(location_fields(result))
        self.write_state(result)
        return result

    @staticmethod
    def _adopt_relay_location(
        result: Dict[str, Any], primary: Any, warmer: Optional[threading.Thread]
    ) -> None:
        """Fill a blank relay city from the background lookup, once it answered."""
        if warmer is None or warmer.is_alive():
            return
        city = str(getattr(primary, "city", "") or "")
        region = str(getattr(primary, "region", "") or "")
        if city and not result.get("server_city"):
            result["server_city"] = city
        if region and not result.get("server_region"):
            result["server_region"] = region

    def _mark_cancelled(self, result: Dict[str, Any]) -> Dict[str, Any]:
        result["cancelled"] = True
        result["error"] = START_CANCELLED
        result["error_code"] = ERROR_START_CANCELLED
        return result

    def _cancelled_attempt(
        self, result: Dict[str, Any], pid: Optional[int], poll_interval: float
    ) -> Dict[str, Any]:
        """Record a launched attempt a stop cancelled, and hand it to that stop.

        Nothing is rolled back or demoted here: the cancel says nothing about
        the relay, and the stop waiting on the lock runs next with the pid
        and the protection keys this state records.  A pid OpenVPN has not
        written yet gets a short grace so that stop can find the process.
        """
        if pid is None:
            pid = self._wait_for_pid(
                CANCEL_PID_GRACE, max(0.05, min(poll_interval, 0.2)), cancellable=False
            )
        alive = bool(pid and _pid_alive(pid))
        result.update({"started": False, "running": alive, "pid": pid if alive else None})
        self._mark_cancelled(result)
        self.write_state(result)
        return result

    def _egress_reason(self, result: Dict[str, Any]) -> str:
        """One line naming the observed exit, for a rollback message.

        A relay that stalls in the TLS handshake never carries a packet, so the
        probe sees the host's own address; saying only "egress is not US" then
        reads like a geolocation problem instead of a dead relay.
        """
        egress = result.get("egress")
        if egress == EGRESS_UNKNOWN:
            return f"egress unknown: {result.get('error') or 'the lookup failed'}"
        ip = str(result.get("ip") or "")
        country = str(result.get("country_code") or result.get("country") or "")
        seen = ", ".join(part for part in (ip, country) if part)
        if not seen:
            return f"rollback: egress is not {self.country}"
        if ip and country:
            return f"egress was {ip} ({country}), not {self.country}"
        return f"egress was {seen}, not {self.country}"

    def _rollback(
        self,
        result: Dict[str, Any],
        reason: str,
        *,
        demote: bool = True,
        keep_firewall: bool = False,
    ) -> Dict[str, Any]:
        """Tear down a tunnel whose egress is not the target country.

        The primary server is demoted in ``bad_servers`` so the next start does
        not retry it first, and the live path removes the launchd job *and* the
        kill switch before ``vpn.state`` records the tunnel as down: a
        rolled-back tunnel must never leave an anchor loaded, or resolvers
        pointing at a tunnel that is gone.

        ``demote`` is false when the failure was ours, not the relay's: a
        verified tunnel whose kill-switch or resolver step failed is a working
        relay, and blacklisting it there removes it from the pool for good.

        ``keep_firewall`` is the reconnect case (see :meth:`_keep_firewall`):
        the user had the kill switch armed before this attempt, so the anchor
        and the in-tunnel resolvers stay in force and in ``vpn.state``, and the
        result carries :data:`KILLSWITCH_ARMED_DOWN`.  The host stays closed
        until a tunnel is back or ``vpn stop`` removes the rules.
        """
        endpoints = [
            entry for entry in result.get("servers") or [] if isinstance(entry, dict)
        ]
        primary = str(
            result.get("server")
            or (endpoints[0].get("ip") if endpoints else "")
            or ""
        )
        archived = self.read_state()
        if demote:
            bad_list = list(archived.get("bad_servers") or [])
            if primary and primary not in bad_list:
                bad_list.append(primary)
            result["bad_servers"] = bad_list
            self._record_outcome(
                str(result.get("provider") or archived.get("provider") or ""),
                str(result.get("server_id") or archived.get("server_id") or primary),
                success=False,
                reason=reason,
            )
        elif "bad_servers" not in result and archived.get("bad_servers") is not None:
            result["bad_servers"] = list(archived["bad_servers"])
        # What this attempt armed lives in ``result``; an already-running tunnel
        # recorded it in ``vpn.state`` before the rollback, so the persisted
        # keys fill the gaps.  Copied into a local dict: ``result`` is not
        # touched until the teardown has actually run.
        teardown_state: Dict[str, Any] = dict(result)
        for key in ("dns_previous", "service", "firewall", "dns", "tunnel_if"):
            if teardown_state.get(key) is None and archived.get(key) is not None:
                teardown_state[key] = archived[key]
        # A tunnel whose exit is not the target country has already taken over
        # the default route, so say so rather than report a running tunnel that
        # hijacks everything.  The management socket alone is not enough: the
        # launchd job would respawn OpenVPN, which reinstalls its routes while
        # ``vpn.state`` says down, so the live path removes the job too, and the
        # teardown rides along in the same batch.
        pid = result.get("pid") or self.read_pid()
        # Only a tunnel that already had a verified session (the already-
        # running path) has an open entry; a fresh attempt never opened one,
        # and an older open entry is closed as "lost" by the next start.
        had_session = bool(result.get("already_running"))
        counters = self._session_bytes(teardown_state) if (pid and had_session) else (0, 0)
        try:
            if self._runner is osascript_runner and pid:
                dns_restored = self._stop_with_launchd(
                    pid, SOCKET_STOP_TIMEOUT, teardown_state, keep_firewall=keep_firewall
                )
                if not keep_firewall and not dns_restored:
                    self._restore_resolvers(teardown_state)
            else:
                self._teardown_leak_protection(teardown_state, keep_firewall=keep_firewall)
        except VpnBackendError:
            # The stop prompt was cancelled (or the batch failed): OpenVPN is
            # still running and nothing about its protection is verified.
            # Write exactly that, instead of leaving the pre-rollback state
            # (which may still claim a verified kill switch) on disk.
            alive = bool(pid and _pid_alive(pid))
            result.update(
                {
                    "started": False,
                    "running": alive,
                    "pid": pid if alive else None,
                    "error": reason,
                    "warning": ROLLBACK_INCOMPLETE,
                }
            )
            if teardown_state.get("firewall") or teardown_state.get("firewall_cleanup_pending"):
                # The batch that would have removed the anchor did not run,
                # so it is still loaded (or may be): keep what the teardown
                # needs and mark the cleanup pending, so the next ``vpn stop``
                # removes it instead of finding ``firewall: False``.
                result["firewall_cleanup_pending"] = True
                for key in _PROTECTION_KEYS:
                    if result.get(key) is None and teardown_state.get(key) is not None:
                        result[key] = teardown_state[key]
                result["firewall"] = bool(teardown_state.get("firewall")) and keep_firewall
            else:
                result["firewall"] = False
            self.write_state(result)
            raise
        if had_session:
            self._close_session("rollback", counters, detail=reason)
        for key in ("session_id", "session_started_at"):
            result.pop(key, None)
        result.update(
            {
                "running": False,
                "started": False,
                "pid": None,
                "error": reason,
                "stop_reason": "rollback",
                "stopped_at": time.time(),
            }
        )
        if keep_firewall:
            # The anchor and the in-tunnel resolvers are still in force, so
            # the state keeps saying so; ``status`` repeats the warning.
            for key in _PROTECTION_KEYS:
                if teardown_state.get(key) is not None:
                    result[key] = teardown_state[key]
            result["warning"] = KILLSWITCH_ARMED_DOWN
        else:
            # A rolled-back tunnel reports no protection: the keys above
            # describe what the failed attempt had, not what is in force now.
            for key in _PROTECTION_KEYS:
                result.pop(key, None)
        self.write_state(result)
        return result

    def stop(
        self,
        timeout: float = STOP_TIMEOUT,
        *,
        reason: str = "stopped",
        keep_firewall: bool = False,
    ) -> bool:
        """Stop the tunnel: the management socket first, then the pid kill.

        Every return path takes the kill switch off first and repoints the
        resolvers last, so an armed anchor can never outlive its tunnel and cut
        the host off: nothing is recorded as down until the teardown succeeded,
        which leaves a failed one armed for the next ``vpn stop`` to retry.

        ``keep_firewall`` is the reconnect case (``rotate``, a switch, ``vpn
        watch``): the anchor and the in-tunnel resolvers stay in force and in
        ``vpn.state`` so the host is never open between the old tunnel and the
        new one; the following start refreshes them.  Only a user ``vpn stop``
        leaves it unset.

        ``reason`` ends the open history session ("stopped", "rotated",
        "switched", "watch-reconnect", ...); a tunnel that was already gone
        ends it as "lost" instead.

        A user stop ("stopped") that has to wait for another command's lock
        first leaves a request (:data:`STOP_REQUEST_FILE_NAME`) that makes a
        start or rotate in progress give up at its next check, so cancelling
        a slow connect takes about a second instead of the whole connect.
        """
        token = None
        if reason == "stopped" and self._lock_owner != threading.get_ident():
            token = self._request_stop()
        try:
            with self._lifecycle_lock():
                return self._stop_locked(timeout, reason=reason, keep_firewall=keep_firewall)
        finally:
            self._clear_stop_request(token)

    def _stop_locked(
        self,
        timeout: float = STOP_TIMEOUT,
        *,
        reason: str = "stopped",
        keep_firewall: bool = False,
    ) -> bool:
        state = self.read_state()
        pid = self.read_pid()
        # Interface counters vanish with the utun device, so they are sampled
        # while the tunnel is still up; a dead tunnel has nothing to sample.
        # The management counters are NOT queried here: a second connection
        # ahead of the stop's own can be refused (one client at a time), which
        # sent a socket-stoppable tunnel down the privileged path.  They ride
        # along the stop's connection instead.
        alive = bool(pid and _pid_alive(pid))
        counters = self._interface_session_bytes(state) if alive else (0, 0)
        want_status = alive and counters == (0, 0)
        status_timeout = min(MANAGEMENT_STOP_STATUS_TIMEOUT, max(0.1, timeout))
        if self._helper_active():
            status_out: List[str] = []
            # The helper kills the verified pid right after this, so a wedged
            # socket only gets a short budget instead of stalling the stop.
            socket_stopped = self._stop_via_socket(
                HELPER_SOCKET_STOP_TIMEOUT,
                status_timeout=(
                    min(HELPER_STOP_STATUS_TIMEOUT, status_timeout) if want_status else None
                ),
                status_out=status_out,
            )
            if want_status:
                counters = _management_bytes("".join(status_out))
            if socket_stopped or (pid and _pid_alive(pid)):
                if not socket_stopped and self.running_pid() is None:
                    error = VpnBackendError(
                        f"Refusing to kill pid {pid}: it does not look like OpenVPN. "
                        f"Delete {self.pid_file} if the tunnel is already gone."
                    )
                    self._teardown_leak_protection(state, keep_firewall=keep_firewall)
                    raise error
                # One helper run stops OpenVPN, removes the kill switch and
                # puts the resolvers back, with a single DNS flush.
                dns_restored = self._helper_stop(
                    pid,
                    state,
                    remove_firewall=(
                        not keep_firewall and bool(self._leak_teardown_commands(state))
                    ),
                    restore_dns=not keep_firewall,
                )
                self._wait_for_exit(pid, timeout)
                if not keep_firewall and not dns_restored:
                    self._restore_resolvers(state)
                self._forget_pid()
                self._record_stop(reason, counters, keep_protection=keep_firewall)
                return True
            self._teardown_leak_protection(state, keep_firewall=keep_firewall)
            self._record_stop("lost", keep_protection=keep_firewall)
            return False

        live = self._runner is osascript_runner
        teardown = [] if keep_firewall else self._leak_teardown_commands(state)
        if live and pid and alive and self.running_pid() is not None and (
            teardown or self._launchd_job_loaded() is not False
        ):
            # An armed kill switch needs an administrator prompt anyway, and a
            # launchd job would respawn OpenVPN after a socket SIGTERM, so the
            # socket stop would only add a wait before that same prompt.  One
            # batch removes the job, kills OpenVPN, takes the rules off,
            # restores the resolvers and flushes DNS.  manage.sock is not
            # touched at all here, not even for counters: the interface
            # sample above is the only byte count this path records.
            self._finish_with_launchd(pid, timeout, state, keep_firewall=keep_firewall)
            self._record_stop(reason, counters, keep_protection=keep_firewall)
            return True

        status_out = []
        socket_stopped = self._stop_via_socket(
            SOCKET_STOP_TIMEOUT,
            status_timeout=status_timeout if want_status else None,
            status_out=status_out,
        )
        if want_status:
            counters = _management_bytes("".join(status_out))
        if socket_stopped:
            exited = self._wait_for_exit(pid, min(GRACEFUL_EXIT_TIMEOUT, max(0.0, timeout)))
            # OpenVPN runs under a launchd job, so the management socket's
            # SIGTERM can be followed by launchd respawning the same config and
            # holding the pid file again.  Only then is the privileged batch
            # needed; a tunnel that is really gone stays untouched.  A pid
            # that ignored the SIGTERM is escalated to the same batch.
            target = self._respawned_pid(timeout) if exited else None
            if target is None and not exited and live and pid and self.running_pid() == pid:
                target = pid
            if target is not None:
                self._finish_with_launchd(target, timeout, state, keep_firewall=keep_firewall)
            else:
                self._teardown_leak_protection(state, keep_firewall=keep_firewall)
                self._forget_pid()
            self._record_stop(reason, counters, keep_protection=keep_firewall)
            return True

        if not pid or not _pid_alive(pid):
            self._teardown_leak_protection(state, keep_firewall=keep_firewall)
            self._record_stop("lost", keep_protection=keep_firewall)
            return False

        if self.running_pid() is None:
            error = VpnBackendError(
                f"Refusing to kill pid {pid}: it does not look like OpenVPN. "
                f"Delete {self.pid_file} if the tunnel is already gone."
            )
            # The socket is gone, but the anchor may still be loaded: take it
            # off before refusing, or a stale pid file costs the host its whole
            # internet.  If this teardown fails its error propagates instead,
            # leaving the state armed for the next attempt.
            self._teardown_leak_protection(state, keep_firewall=keep_firewall)
            raise error

        self._finish_with_launchd(pid, timeout, state, keep_firewall=keep_firewall)
        self._record_stop(reason, counters, keep_protection=keep_firewall)
        return True

    def _finish_with_launchd(
        self,
        pid: int,
        timeout: float,
        state: Dict[str, Any],
        *,
        keep_firewall: bool = False,
    ) -> None:
        """:meth:`_stop_with_launchd`, then forget the pid and settle the resolvers."""
        dns_restored = self._stop_with_launchd(pid, timeout, state, keep_firewall=keep_firewall)
        self._forget_pid()
        if not keep_firewall and not dns_restored:
            self._restore_resolvers(state)

    def _stop_with_launchd(
        self,
        pid: int,
        timeout: float,
        state: Optional[Dict[str, Any]] = None,
        *,
        keep_firewall: bool = False,
    ) -> bool:
        """Remove the launchd job, kill ``pid``, drop the kill switch, restore DNS, flush.

        The leak teardown and the resolver restore join this batch so a stop
        stays one administrator prompt, ordered after the kill so the tunnel
        is already gone when the anchor comes off, and the rules are off
        before the resolvers move.  ``_wait_for_exit`` then runs outside it:
        the wait happens only once the privileged batch has returned.  With
        ``keep_firewall`` both steps are left out of the batch.

        Returns True when the resolvers were restored here; otherwise the
        caller still owes :meth:`_restore_resolvers`.
        """
        state = state or {}
        teardown = [] if keep_firewall else self._leak_teardown_commands(state)
        if self._helper_active():
            dns_restored = self._helper_stop(
                pid, state, remove_firewall=bool(teardown), restore_dns=not keep_firewall
            )
            self._wait_for_exit(pid, timeout)
            return dns_restored
        dns_step = [] if keep_firewall else self._dns_restore_commands(state)
        out = self._run_privileged(
            [
                [
                    "/bin/sh",
                    "-c",
                    f"/bin/launchctl remove {LAUNCHD_LABEL} 2>/dev/null; exit 0",
                ],
                self._kill_command(pid),
                *teardown,
                *dns_step,
                self._flush_dns_command(),
            ],
            "stopping OpenVPN",
        )
        self._wait_for_exit(pid, timeout)
        return bool(dns_step) and DNS_RESTORED_MARKER in (out or "")

    def _respawned_pid(
        self, timeout: float, poll_interval: float = RESPAWN_POLL_INTERVAL
    ) -> Optional[int]:
        """Pid still holding the tunnel after a socket stop, or ``None``.

        launchd can bring the job back shortly after the socket SIGTERM, so
        the check polls a short window instead of trusting one sample, and
        only while the job is (or may be) loaded: with no job there is
        nothing that could respawn.  An injected fake runner is the offline
        seam: it never reaches launchd, so the socket path must stay free of
        privileged calls and of any wait.
        """
        if self._runner is not osascript_runner:
            return None
        if self._launchd_job_loaded() is False:
            return self.running_pid()
        deadline = time.monotonic() + min(RESPAWN_CHECK_TIMEOUT, max(0.5, timeout))
        while True:
            pid = self.running_pid()
            if pid is not None:
                return pid
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            time.sleep(min(poll_interval, remaining))

    def _forget_pid(self) -> None:
        """Drop the pid file so a stale pid cannot short-circuit the next start."""
        with contextlib.suppress(OSError):
            self.pid_file.unlink()

    def _stop_via_socket(
        self,
        timeout: float = SOCKET_STOP_TIMEOUT,
        *,
        status_timeout: Optional[float] = None,
        status_out: Optional[List[str]] = None,
    ) -> bool:
        """Send the management stop; True once the command was written.

        With ``status_timeout`` the ``status`` command is pipelined ahead of
        the SIGTERM on the same connection (OpenVPN answers commands in
        order), and whatever arrives within that budget is returned so the
        session can record its byte counters.  The stop counts as sent once
        the command is written; an unanswered ``status`` only costs counters.
        The answer is appended to ``status_out`` when one is given.
        """
        path = self.socket_file
        try:
            if not path.is_socket():
                return False
        except OSError:
            return False
        command = (
            MANAGEMENT_STATUS_STOP_COMMAND
            if status_timeout is not None
            else MANAGEMENT_STOP_COMMAND
        )
        chunks: List[bytes] = []
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(max(0.1, timeout))
                sock.connect(str(path))
                sock.sendall(command)
                if status_timeout is not None:
                    deadline = time.monotonic() + max(0.0, status_timeout)
                    total = 0
                    while total < 65536:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            break
                        sock.settimeout(remaining)
                        try:
                            chunk = sock.recv(65536 - total)
                        except OSError:
                            break
                        if not chunk:
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                        if b"\nEND" in b"".join(chunks):
                            break
        except OSError:
            return False
        if status_out is not None and chunks:
            status_out.append(b"".join(chunks).decode("utf-8", "replace"))
        return True

    def _management_state(self, timeout: float = 1.0) -> str:
        """Whatever the management socket answers ``state`` with ('' if it cannot).

        The socket is the authoritative source while a tunnel runs, but it may
        be absent, stale or unresponsive, so this never raises: a caller falls
        back to the log instead.
        """
        return self._management_query(MANAGEMENT_STATE_COMMAND, timeout)

    def _management_query(self, command: bytes, timeout: float = 1.0) -> str:
        """Send one management ``command`` and return the answer ('' on any failure)."""
        path = self.socket_file
        try:
            if not path.is_socket():
                return ""
        except OSError:
            return ""
        chunks: List[bytes] = []
        total = 0
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(max(0.1, timeout))
                sock.connect(str(path))
                sock.sendall(command)
                while total < 65536:
                    try:
                        chunk = sock.recv(65536 - total)
                    except OSError:  # includes socket.timeout: keep what arrived
                        break
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
        except OSError:
            return ""
        return b"".join(chunks).decode("utf-8", "replace")

    def _log_peer(self, tail_bytes: int = 65536) -> str:
        """Peer committed by the log tail, or '' (the fallback for :meth:`current_remote`)."""
        try:
            with open(self.log_file, "rb") as handle:
                handle.seek(0, os.SEEK_END)
                size = handle.tell()
                handle.seek(max(0, size - tail_bytes))
                data = handle.read()
        except OSError:
            return ""
        lines = data.decode("utf-8", "replace").splitlines()
        if size > tail_bytes and lines:
            lines.pop(0)  # a truncated first line cannot be trusted
        committed = ""
        pending = ""
        for line in lines:
            peer = _PEER_INITIATED_PATTERN.search(line)
            if peer:
                pending = f"{peer.group(1)}:{peer.group(2)}"
                continue
            if "Initialization Sequence Completed" in line:
                if pending:
                    committed = pending
                continue
            if (
                "SIGUSR1" in line
                or "SIGTERM" in line
                or "AUTH_FAILED" in line
                or "process exiting" in line
            ):
                committed = ""
                pending = ""
        return committed

    def current_remote(self, timeout: float = 1.0, *, answer: Optional[str] = None) -> str:
        """``ip:port`` of the relay actually carrying traffic, or ''.

        The profile lists every candidate remote and OpenVPN fails over between
        them, so its first ``remote`` line says nothing about the peer in use.
        The management socket knows; when it is gone or unresponsive the log's
        last completed ``Peer Connection Initiated with`` is used instead, with
        any later restart or failure clearing it.
        """
        text = self._management_state(timeout) if answer is None else answer
        remote = _connected_remote(text)
        if remote:
            return remote
        return self._log_peer()

    def _record_stop(
        self,
        reason: str = "stopped",
        counters: Optional[Tuple[int, int]] = None,
        *,
        keep_protection: bool = False,
    ) -> None:
        """Record the tunnel as down and drop every leak-protection key.

        A stopped tunnel has no anchor and no in-tunnel resolver, so leaving
        those keys behind would let ``vpn status`` report a kill switch that is
        not loaded and a resolver that is no longer configured.  ``stop_reason``
        and ``stopped_at`` let ``vpn watch`` tell a user's stop from its own.

        With ``keep_protection`` (a reconnect's stop) the anchor and resolvers
        are still in force, so their keys stay and the state carries
        :data:`KILLSWITCH_ARMED_DOWN` until the next start clears it.
        """
        self._close_session(reason, counters)
        state = self.read_state()
        bad_servers = state.get("bad_servers")
        stop_reason = str(reason or "stopped")
        stopped_at = time.time()
        if (
            stop_reason == "lost"
            and state.get("running") is False
            and state.get("stop_reason")
        ):
            # Nothing was running and the last stop was already recorded: a
            # second ``vpn stop`` (the app's cancel path sends two) found the
            # tunnel gone because that stop took it down, not because it was
            # lost.  Rewriting the reason turned a user's "stopped" into
            # "lost" hours later, which the app reads as a drop and
            # auto-reconnects.  The teardown above still ran.
            stop_reason = str(state["stop_reason"])
            with contextlib.suppress(TypeError, ValueError):
                stopped_at = float(state.get("stopped_at") or stopped_at)
        state.update(
            {
                "running": False,
                "started": False,
                "pid": None,
                "egress": EGRESS_DOWN,
                "stop_reason": stop_reason,
                "stopped_at": stopped_at,
            }
        )
        if bad_servers:
            state["bad_servers"] = bad_servers
        dropped = ["session_id", "session_started_at"]
        if keep_protection:
            state["warning"] = KILLSWITCH_ARMED_DOWN
        else:
            dropped.extend(_PROTECTION_KEYS)
            if state.get("warning") == KILLSWITCH_ARMED_DOWN:
                state.pop("warning", None)
        for key in dropped:
            state.pop(key, None)
        self.write_state(state)

    def rotate(
        self,
        index_next: int = 0,
        count: int = 8,
        timeout: float = START_TIMEOUT,
        poll_interval: float = POLL_INTERVAL,
        country: Optional[str] = None,
        provider: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Stop the tunnel and start it again on the next server set.

        In Auto mode (``provider="all"``) the providers and relays already
        visited for this country are carried into :meth:`start`, so each
        rotation moves to the next fastest provider and wraps around once
        every provider has had a turn.
        """
        since = time.time()
        with self._lifecycle_lock(), self._cancel_scope(since):
            return self._rotate_locked(
                index_next=index_next,
                count=count,
                timeout=timeout,
                poll_interval=poll_interval,
                country=country,
                provider=provider,
            )

    def _rotate_locked(
        self,
        index_next: int = 0,
        count: int = 8,
        timeout: float = START_TIMEOUT,
        poll_interval: float = POLL_INTERVAL,
        country: Optional[str] = None,
        provider: Optional[str] = None,
    ) -> Dict[str, Any]:
        if provider is not None:
            raw_prov = provider.strip().lower() if provider.strip() else None
            if raw_prov == "auto":
                raw_prov = "all"
            if raw_prov is not None and raw_prov != "all":
                vpn_providers.get_provider(raw_prov)
            self.provider = raw_prov
        archived = self.read_state()
        previous_country = geo.normalize_country(archived.get("target_country") or "US")
        if country is not None:
            self.country = geo.normalize_country(country)
        elif self.country == "US":
            archived_country = archived.get("target_country")
            if archived_country:
                self.country = geo.normalize_country(archived_country)
        live_path = self._runner is osascript_runner and isinstance(
            self.list_servers, types.MethodType
        )
        latency_path = live_path or self._prober is not None
        if self.provider == "all" or (self.provider is not None and latency_path):
            auto = self.provider == "all"
            rotation: Dict[str, Any] = {"providers": [], "relays": []}
            same_scope = previous_country == self.country and (
                auto or (archived.get("provider") or "") == self.provider
            )
            if same_scope:
                relays = [str(r) for r in archived.get("rotation_relays") or [] if r]
                providers = (
                    [str(p) for p in archived.get("rotation_providers") or [] if p]
                    if auto
                    else []
                )
                current_relay = str(archived.get("server") or "")
                current_provider = str(archived.get("provider") or "")
                if current_relay:
                    relays = [r for r in relays if r != current_relay] + [current_relay]
                if auto and current_provider:
                    providers = [p for p in providers if p != current_provider] + [current_provider]
                rotation = {"providers": providers, "relays": relays[-64:]}
            self.stop(reason="rotated", keep_firewall=self._keep_firewall(archived))
            return self.start(
                index=0,
                count=count,
                timeout=timeout,
                poll_interval=poll_interval,
                _rotation=rotation,
            )
        self.stop(reason="rotated", keep_firewall=self._keep_firewall(archived))
        try:
            return self.start(
                index=index_next,
                count=count,
                timeout=timeout,
                poll_interval=poll_interval,
            )
        except VpnStartCancelled:
            raise
        except VpnBackendError:
            if not index_next:
                raise
        result = self.start(
            index=0, count=count, timeout=timeout, poll_interval=poll_interval
        )
        result["note"] = f"index {int(index_next)} was past the end of the list; wrapped to 0"
        return result

    def status(
        self, check_egress: bool = True, timeout: float = 0.0
    ) -> Dict[str, Any]:
        """Running state plus the egress country — never needs root."""
        pid = self.running_pid()
        archived = self.read_state()
        target = geo.normalize_country(archived.get("target_country") or self.country)
        servers = archived.get("servers")
        endpoints = [entry for entry in servers or [] if isinstance(entry, dict)]
        server = str(
            archived.get("server")
            or (endpoints[0].get("ip") if endpoints else "")
            or ""
        )
        hostname = str(
            archived.get("hostname")
            or (endpoints[0].get("hostname") if endpoints else "")
            or ""
        )
        tunnel_if = str(archived.get("tunnel_if") or "")
        bytes_in, bytes_out = (
            self._interface_bytes(tunnel_if) if (pid is not None and tunnel_if) else (0, 0)
        )
        if pid is not None and (bytes_in, bytes_out) == (0, 0):
            # ``--no-killswitch`` records no tunnel_if, and netstat only runs
            # on the live seam; the management socket counts bytes either way.
            bytes_in, bytes_out = _management_bytes(
                self._management_query(MANAGEMENT_STATUS_COMMAND)
            )
        session_started_at: Optional[float] = None
        if pid is not None:
            raw_started = archived.get("session_started_at") or archived.get("connected_at")
            try:
                session_started_at = float(raw_started) if raw_started else None
            except (TypeError, ValueError):
                session_started_at = None
            if bytes_in or bytes_out:
                with contextlib.suppress(Exception):
                    self.sessions.update_bytes(bytes_in, bytes_out)
        uptime_s = (
            round(max(0.0, time.time() - session_started_at), 1)
            if session_started_at
            else None
        )
        state_answer = self._management_state() if pid is not None else ""
        tunnel_state = _tunnel_state(state_answer)
        result: Dict[str, Any] = {
            "running": pid is not None,
            "pid": pid,
            "server": server,
            "hostname": hostname,
            "provider": str(archived.get("provider") or ""),
            "provider_name": str(archived.get("provider_name") or ""),
            "remote": self.current_remote(answer=state_answer) if pid else "",
            # OpenVPN's own state ('' when the socket did not answer).  A live
            # pid in RECONNECTING/WAIT (after a sleep, a relay reset) carries
            # no traffic, so a client must not read ``running`` as "online".
            "tunnel_state": tunnel_state,
            "servers": endpoints,
            "index": archived.get("index", 0),
            "count": archived.get("count", len(endpoints)),
            "connected_at": archived.get("connected_at") if pid is not None else None,
            "ping_ms": archived.get("ping_ms"),
            "measured_ping_ms": archived.get("measured_ping_ms"),
            "requested_provider": str(archived.get("requested_provider") or ""),
            "auto_provider": bool(
                archived.get("auto_provider", not archived.get("requested_provider"))
            ),
            "speed_mbps": archived.get("speed_mbps"),
            "bytes_in": bytes_in,
            "bytes_out": bytes_out,
            "session_started_at": session_started_at,
            "uptime_s": uptime_s,
            "session_id": str(archived.get("session_id") or "") if pid is not None else "",
            # Written only by a deliberate stop (``_record_stop``); a start
            # replaces the whole state, so a tunnel that died on its own is
            # down with no reason.  That is how a client tells the two apart.
            "stop_reason": str(archived.get("stop_reason") or "") if pid is None else "",
            "stopped_at": archived.get("stopped_at") if pid is None else None,
            "helper_installed": self._helper_active(),
            "profile": str(self.profile_file),
            "pid_file": str(self.pid_file),
            "log_file": str(self.log_file),
            "socket_file": str(self.socket_file),
            "state_file": str(self.state_file),
            "ip": "",
            "country": "",
            "country_code": "",
            "city": "",
            "region": "",
            "server_city": str(archived.get("server_city") or "") if pid is not None else "",
            "server_region": str(archived.get("server_region") or "") if pid is not None else "",
            "egress": EGRESS_DOWN,
        }
        # The kill switch and the in-tunnel resolver are recorded by ``start``,
        # so a running tunnel reports them and a never-protected one prints
        # nothing.  ``firewall`` is copied whenever it was recorded, so a
        # ``--no-killswitch`` tunnel still says OFF rather than staying silent.
        # Only the verified flag says ON: a removal that was cancelled leaves
        # ``firewall_cleanup_pending`` instead, reported as unknown.
        if archived.get("firewall") is not None:
            result["firewall"] = bool(archived["firewall"])
        if archived.get("firewall_cleanup_pending"):
            result["firewall_cleanup_pending"] = True
            result["warning"] = KILLSWITCH_UNKNOWN
        elif pid is None and archived.get("firewall"):
            if archived.get("boot_id") and archived["boot_id"] != _boot_id():
                # The Mac rebooted since the anchor was loaded: pf starts
                # disabled and the resolver override may or may not have
                # survived, so nothing is verified.  ``vpn stop`` still runs
                # the removal and restores the saved resolvers.
                result["firewall_cleanup_pending"] = True
                result["warning"] = KILLSWITCH_UNKNOWN
            else:
                # A reconnect kept the anchor across a tunnel that is still
                # down: the host is blocked, deliberately, and the user must
                # know why.
                result["warning"] = KILLSWITCH_ARMED_DOWN
        if archived.get("dns"):
            result["dns"] = archived["dns"]
        if tunnel_if:
            result["tunnel_if"] = tunnel_if
        if pid is None:
            # The relay fields above describe the last tunnel, so the country
            # must too: a start records ``target_country`` only for non-US
            # targets, so a recorded relay without one was a US tunnel.  Only
            # with no relay on record does the caller's country stand in.
            # Without this the CLI paired the default country ("US") with the
            # last JP relay.
            result["target_country"] = (
                geo.normalize_country(archived.get("target_country") or "US")
                if server
                else target
            )
            result.update(location_fields(result))
            return result
        if target != "US":
            result["target_country"] = target
        reconnecting = bool(tunnel_state) and tunnel_state != "CONNECTED"
        if check_egress:
            result.update(self._verify_egress(timeout, target_country=target))
        elif archived.get("pid") == pid:
            for key in ("ip", "country", "country_code", "city", "region", "egress"):
                val = archived.get(key)
                if val:
                    result[key] = val
            if reconnecting:
                # The verdict on disk was taken while the tunnel was up; it
                # says nothing about a tunnel that is reconnecting now.
                result["egress"] = EGRESS_UNKNOWN
        if reconnecting and result.get("egress") != EGRESS_US and not result.get("warning"):
            result["warning"] = (
                f"OpenVPN is not connected to the relay right now ({tunnel_state}); "
                "traffic waits until it reconnects, or stop the tunnel"
            )
        result.update(location_fields(result))
        return result

    def speedtest(self, timeout: float = 15.0) -> Dict[str, Any]:
        """Measure latency via ``geo.trace_lookup`` and download throughput (~1 MB)."""
        try:
            with direct_connection():
                t0 = time.monotonic()
                info = geo.trace_lookup(timeout=min(timeout, geo.TRACE_TIMEOUT))
                latency_ms = round((time.monotonic() - t0) * 1000.0, 1)
                req = urllib.request.Request(
                    SPEEDTEST_URL, headers={"User-Agent": geo.USER_AGENT}
                )
                d0 = time.monotonic()
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    payload = resp.read()
                elapsed = max(0.001, time.monotonic() - d0)
                download_mbps = round((len(payload) * 8) / (elapsed * 1_000_000), 2)
                return {
                    "ok": True,
                    "download_mbps": download_mbps,
                    "latency_ms": latency_ms,
                    "ip": info.ip,
                    "country_code": info.country_code,
                    "error": None,
                }
        except Exception as exc:
            return {
                "ok": False,
                "download_mbps": 0.0,
                "latency_ms": 0.0,
                "ip": "",
                "country_code": "",
                "error": str(exc),
            }
