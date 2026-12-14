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
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

from . import firewall
from . import geo
from . import latency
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
    "VpnBackendError",
    "VpnBackend",
    "extract_inline_block",
    "sanitize_ovpn_config",
    "osascript_runner",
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
#: Relay/exit city lookups never wait longer than this (cached for days after).
LOCATION_LOOKUP_TIMEOUT = 2.5
SOCKET_STOP_TIMEOUT = 5.0

#: launchd job that supervises OpenVPN for us (see ``_launch_commands``).
LAUNCHD_LABEL = "com.usproxy.vpn"
#: The resolvers used *inside* the tunnel, probed in the order listed.
#: Public anycast is deliberate: it needs no relay-side resolver to forward for
#: us and is reachable over the tunnel. While the kill switch is loaded
#: everything outside the tunnel is blocked, and ``vpn stop`` removes it.
TUNNEL_DNS_SERVERS = ("1.1.1.1", "9.9.9.9")
#: ``vpn.state`` keys that describe the kill switch and in-tunnel resolver.
LEAK_PROTECTION_KEYS = ("firewall", "dns", "tunnel_if", "service", "dns_previous")
#: ``error_code`` of a start refused because another country's tunnel is up.
ERROR_OTHER_TUNNEL_RUNNING = "other_tunnel_running"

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


class VpnBackendError(RuntimeError):
    """Raised when the tunnel cannot be built, started, stopped or trusted."""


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


def extract_inline_block(config: str, tag: str) -> str:
    """Return the ``<tag>...</tag>`` block of a decoded OpenVPN profile ('' if absent).

    VPNGate's decoded profiles use CRLF line endings, so the input is
    normalised to bare LF before matching: the pattern anchors ``<tag>`` to a
    line end, and a stray carriage return would otherwise defeat every match.
    The returned block keeps LF endings and carries no trailing newline.
    """
    normalized = config.replace("\r\n", "\n").replace("\r", "\n")
    pattern = re.compile(
        rf"^[ \t]*<{re.escape(tag)}>[ \t]*\n.*?^[ \t]*</{re.escape(tag)}>[ \t]*$",
        re.MULTILINE | re.DOTALL,
    )
    match = pattern.search(normalized)
    return match.group(0).strip("\n") if match else ""


#: Inline blocks every usable OpenVPN profile must carry.
REQUIRED_INLINE_BLOCKS = ("ca", "cert", "key")
#: Optional inline crypto blocks preserved when present and identical across merged remotes.
OPTIONAL_INLINE_BLOCKS = ("tls-auth", "tls-crypt", "tls-crypt-v2")
ALL_INLINE_BLOCKS = REQUIRED_INLINE_BLOCKS + OPTIONAL_INLINE_BLOCKS

#: Dangerous or runtime-managed OpenVPN directives stripped from untrusted configs.
DANGEROUS_OVPN_DIRECTIVES = frozenset(
    {
        "script-security",
        "up",
        "down",
        "route-up",
        "route-pre-down",
        "ipchange",
        "client-connect",
        "client-disconnect",
        "learn-address",
        "auth-user-pass-verify",
        "tls-verify",
        "plugin",
        "setenv",
        "setenv-safe",
        "management",
        "management-client",
        "daemon",
        "log",
        "log-append",
        "writepid",
        "status",
        "cd",
        "chroot",
        "user",
        "group",
        "dhcp-option",
        "dns",
        "auth-user-pass",
    }
)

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


def sanitize_ovpn_config(config: str) -> str:
    """Strip dangerous/runtime-managed directives from an OpenVPN config.

    Also drops bare ``key-direction`` directives when no ``<tls-auth>`` inline
    block is present (OpenVPN 2.7.9 rejects ``key-direction`` without
    ``tls-auth``).
    """
    normalized = (config or "").replace("\r\n", "\n").replace("\r", "\n")
    has_tls_auth = bool(extract_inline_block(normalized, "tls-auth"))
    allowed_inline = set(ALL_INLINE_BLOCKS)
    cleaned: List[str] = []
    in_inline: Optional[str] = None
    skip_inline: Optional[str] = None

    for raw in normalized.splitlines():
        stripped = raw.strip()
        if skip_inline is not None:
            if stripped.lower() == f"</{skip_inline}>":
                skip_inline = None
            continue
        if in_inline is not None:
            cleaned.append(raw)
            if stripped.lower() == f"</{in_inline}>":
                in_inline = None
            continue

        if stripped.startswith("<") and stripped.endswith(">") and not stripped.startswith("</"):
            tag = stripped[1:-1].strip().lower()
            if tag in DANGEROUS_OVPN_DIRECTIVES or tag not in allowed_inline:
                skip_inline = tag
                continue
            in_inline = tag
            cleaned.append(raw)
            continue

        if not stripped or stripped.startswith("#") or stripped.startswith(";"):
            continue

        directive = stripped.split()[0].lower()
        if directive in DANGEROUS_OVPN_DIRECTIVES:
            continue
        if directive == "key-direction" and not has_tls_auth:
            continue
        cleaned.append(stripped)

    return ("\n".join(cleaned) + "\n") if cleaned else ""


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
    """Short label for one candidate: its IP, else its hostname, else ``?``."""
    return (getattr(server, "ip", "") or getattr(server, "hostname", "") or "?").strip() or "?"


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
            else (geo.trace_lookup if geo_lookup is None else None)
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
            raise VpnBackendError(busy_message)
        try:
            if self._lock_depth:
                self._lock_depth += 1
                try:
                    yield
                finally:
                    self._lock_depth -= 1
                return
            with self._file_lock(timeout, busy_message):
                yield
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
                        raise VpnBackendError(busy_message)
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
        return privileged_helper.is_ready()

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
        except OSError:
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
        except OSError:
            return None
        try:
            return int(text.split()[0])
        except (IndexError, ValueError):
            return None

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
                f"Server {getattr(server, 'hostname', '') or '?'} has neither an IP nor a remote line."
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
            "hostname": getattr(server, "hostname", "") or "",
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

        for server in chosen:
            if usable_primary is not None:
                if not primary_mergeable:
                    break
                srv_provider = _server_provider_id(server)
                srv_mergeable = bool(getattr(server, "mergeable", True))
                if srv_provider != primary_provider or not srv_mergeable:
                    # Skip non-primary providers before resolving lazy configs.
                    continue

            try:
                raw_cfg = _server_config(server, resolve=True)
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
            if usable_primary is None:
                usable_primary = server
                primary_provider = _server_provider_id(server)
                primary_mergeable = bool(getattr(server, "mergeable", True))
                primary_cfg = sanitized
                for tag in ALL_INLINE_BLOCKS:
                    blocks[tag] = extract_inline_block(sanitized, tag)
                merged_usable.append(server)
                endpoints.append(self.server_endpoint(server))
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
            endpoints.append(self.server_endpoint(server))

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
                + (f"  ({endpoint['hostname']})" if endpoint["hostname"] else "")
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

        lines.extend(
            [
                # Defence in depth: if a relay pushes dhcp-option DNS and any
                # OpenVPN 2.7 darwin path tried to apply it, the kill switch
                # would blackhole that resolver.  Keep both directives.
                'pull-filter ignore "dhcp-option DNS"',
                "dns-updown disable",
                # Keep trying the next remote on AUTH_FAILED/stall instead of
                # exiting the daemon after the first refusing relay.
                "auth-retry nointeract",
                "connect-timeout 10",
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
            target.write_text("\n".join(lines), encoding="utf-8")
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
        """Shell step that hands the root-owned pid/log/socket back to this user."""
        user = shlex.quote(_current_user() or "root")
        pid_file = shlex.quote(str(self.pid_file))
        log_file = shlex.quote(str(self.log_file))
        socket_file = shlex.quote(str(self.socket_file))
        script = (
            "for i in 1 2 3 4 5 6 7 8 9 10; do "
            f"[ -e {pid_file} ] && [ -e {log_file} ] && [ -e {socket_file} ] "
            "&& break; sleep 0.5; done; "
            f"{CHOWN} {user} {pid_file} {log_file} {socket_file} 2>/dev/null; exit 0"
        )
        return ["/bin/sh", "-c", script]

    def _kill_command(self, pid: int) -> List[str]:
        script = (
            f"{KILL} -TERM {int(pid)} 2>/dev/null; sleep 1; "
            f"{KILL} -0 {int(pid)} 2>/dev/null && {KILL} -9 {int(pid)} 2>/dev/null; "
            "exit 0"
        )
        return ["/bin/sh", "-c", script]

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

        A recorded ``firewall: True`` means an anchor may be loaded, so a plain
        ``vpn stop`` of a tunnel started before the kill switch existed stays
        prompt-free.  A state file that cannot be parsed is treated as armed:
        a torn write may have lost the ``firewall`` key while the anchor is
        still loaded, and one extra prompt is far cheaper than a blocked host.
        """
        if not state.get("firewall") and not self._state_unreadable():
            return []
        return firewall.remove_commands(str(self.state_dir))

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

    def _teardown_leak_protection(self, state: Dict[str, Any]) -> None:
        """Remove the kill switch in one privileged batch, then put the resolvers back.

        The rules always come off before the resolvers are repointed: a restore
        that ran first would hand traffic to a resolver the anchor still blocks.
        A ``VpnBackendError`` from the batch is deliberately not swallowed -- a
        cancelled administrator prompt has to leave ``vpn.state`` marked as
        armed so a second ``vpn stop`` retries instead of pretending the rules
        are gone.
        """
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
                self._run_privileged(
                    [*commands, self._flush_dns_command()], "removing the kill switch"
                )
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
        state is written as armed instead: the next ``vpn stop`` retries it.
        """
        if self._runner is not osascript_runner:
            return

        helper_active = self._helper_active()
        previous = result.get("dns_previous")
        service = ""
        tunnel_if = ""
        firewall_attempted = False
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
            # answered go first.
            verdicts = [
                (candidate, system_dns.probe(candidate))
                for candidate in TUNNEL_DNS_SERVERS
            ]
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

            firewall_attempted = True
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
            result["tunnel_if"] = tunnel_if
        except Exception:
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
                    # forgetting it: the persisted state now says armed and the
                    # next `vpn stop` retries the removal.  The original error
                    # re-raises below; this one rides along as its context.
                    result["firewall"] = True
                    result["tunnel_if"] = tunnel_if
                    self.write_state(result)
                else:
                    # The removal flushed the whole anchor, a dead tunnel's
                    # leftover rules included, so nothing is armed now.  Saying
                    # so keeps the rollback from recording that leftover as
                    # still in force (see :meth:`_leftover_protection`).
                    result["firewall"] = False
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
        remove = [
            "/bin/sh",
            "-c",
            f"/bin/launchctl remove {LAUNCHD_LABEL} 2>/dev/null; sleep 1; exit 0",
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
                    # cache (or one short lookup) names the exit's city.
                    loc = None
                    with contextlib.suppress(Exception):
                        loc = geo.ip_location(info.ip, timeout=LOCATION_LOOKUP_TIMEOUT)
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
            if remaining <= 0:
                return last
            time.sleep(min(poll_interval, remaining))

    # -- waits -------------------------------------------------------------

    def _wait_for_pid(self, timeout: float, poll_interval: float) -> Optional[int]:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            pid = self.read_pid()
            if pid and _pid_alive(pid):
                return pid
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            time.sleep(min(poll_interval, remaining))

    def _wait_for_exit(self, pid: Optional[int], timeout: float) -> bool:
        if not pid:
            return True
        deadline = time.monotonic() + max(0.0, timeout)
        while time.monotonic() < deadline:
            if not _pid_alive(pid):
                return True
            time.sleep(min(POLL_INTERVAL, max(0.0, deadline - time.monotonic())))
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
        """
        with self._lifecycle_lock():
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

        running = self.running_pid()
        if running:
            if switch:
                self.stop(reason="switched")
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
                    # so a local step failing says nothing about the relay.
                    return self._rollback(state, str(exc), demote=False)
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
                probes = latency.probe_servers(
                    candidates,
                    max_per_provider=latency.DEFAULT_MAX_PER_PROVIDER,
                    timeout=latency.DEFAULT_PROBE_TIMEOUT,
                    bad_servers=bad_ips | set(rotation_relays),
                    prober=self._prober,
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
        if leftover_previous is not None:
            extra["dns_previous"] = leftover_previous

        # Only the passwordless helper may walk several provider batches; an
        # interactive admin prompt per attempt would be unbearable.
        attempts = batches if len(batches) > 1 and self._helper_active() else batches[:1]
        result: Dict[str, Any] = {}
        for attempt_no, batch in enumerate(attempts):
            last = attempt_no == len(attempts) - 1
            try:
                result = self._launch_and_verify(
                    batch, binary, index, timeout, poll_interval, probes, extra
                )
            except VpnBackendError:
                if last:
                    raise
                continue
            relay_failed = not result.get("running") and result.get("egress") != EGRESS_US
            if last or not relay_failed:
                return result
            if self.running_pid():
                self.stop(reason="rollback")
        return result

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
        """Build a profile from ``chosen``, start OpenVPN, and verify the exit."""
        self.ensure_state_dir()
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

        # A pid file left by an earlier tunnel (a crash, a cancelled stop, a
        # rolled-back batch) must not be mistaken for the new daemon: launchd
        # returns before OpenVPN writes its own, and a recycled pid is alive,
        # so ``_wait_for_pid`` would report the stale one as started.
        self._forget_pid()
        launched_at = time.monotonic()
        if self._helper_active():
            try:
                privileged_helper.run_start(
                    self.state_dir,
                    _current_user(),
                    requires_auth=requires_auth,
                )
            except privileged_helper.PrivilegedHelperError as exc:
                raise VpnBackendError(str(exc)) from exc
        else:
            self._run_privileged(
                [
                    *self._launch_commands(binary, requires_auth=requires_auth),
                    self._ownership_command(),
                    self._flush_dns_command(),
                ],
                "starting OpenVPN",
            )

        endpoints = [self.server_endpoint(server) for server in usable]
        # Cached, else one short lookup: the tunnel is not up yet, so this is
        # the moment to name the relay's city for the connecting screen.
        server_city, server_region = _server_location(
            primary, network=self._runner is osascript_runner
        )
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
        }
        if skipped:
            result["skipped"] = list(skipped)
            result["warning"] = warning
        if self.country != "US":
            result["target_country"] = self.country

        pid = self._wait_for_pid(timeout, poll_interval)
        if pid is None:
            result["error"] = (
                f"OpenVPN did not report a pid within {timeout:g}s; "
                f"see {self.log_file}"
            )
            result.update(self._leftover_protection(result, self.read_state()))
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
        result.update(self._verify_egress(timeout, poll_interval))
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
            return self._rollback(result, self._egress_reason(result))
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
                return self._rollback(result, str(exc), demote=False)
            self._open_session(result)

        result.update(location_fields(result))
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

    def _leftover_protection(
        self, result: Dict[str, Any], archived: Dict[str, Any]
    ) -> Dict[str, Any]:
        """Leak-protection keys a dead tunnel left armed that ``result`` did not replace.

        A tunnel that died without ``stop()`` keeps its anchor loaded and its
        keys in ``vpn.state``.  A fresh attempt that fails before installing
        its own must keep them recorded: the user chose a kill switch, and
        ``vpn stop`` only removes an anchor the state says is armed.  An
        already-running tunnel's keys are its own, so they never count, and
        neither do they once this attempt touched the anchor: its cleanup
        leaves ``firewall`` set (``False`` after a removal that flushed the
        leftover too), so only an attempt that never reached the ``pf`` step
        keeps them.
        """
        if (
            result.get("already_running")
            or result.get("firewall") is not None
            or not archived.get("firewall")
        ):
            return {}
        return {
            key: archived[key]
            for key in LEAK_PROTECTION_KEYS
            if archived.get(key) is not None
        }

    def _rollback(
        self, result: Dict[str, Any], reason: str, *, demote: bool = True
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

        A kill switch left loaded by a tunnel that died on its own stays armed
        and recorded when this attempt never installed its own (see
        :meth:`_leftover_protection`): the host stays protected after a failed
        reconnect, and ``vpn stop`` can still take it off.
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
        leftover = self._leftover_protection(result, archived)
        for key in LEAK_PROTECTION_KEYS:
            if leftover:
                # Kept armed: neither the anchor nor the resolvers are touched.
                teardown_state.pop(key, None)
            elif teardown_state.get(key) is None and archived.get(key) is not None:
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
        if self._runner is osascript_runner and pid:
            self._stop_with_launchd(pid, SOCKET_STOP_TIMEOUT, teardown_state)
            self._restore_resolvers(teardown_state)
        else:
            self._teardown_leak_protection(teardown_state)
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
        # A rolled-back tunnel reports no protection of its own: the keys above
        # describe what the failed attempt had, not what is in force now.  A
        # leftover anchor that was kept is in force, so it stays recorded.
        for key in LEAK_PROTECTION_KEYS:
            result.pop(key, None)
        result.update(leftover)
        self.write_state(result)
        return result

    def stop(self, timeout: float = STOP_TIMEOUT, *, reason: str = "stopped") -> bool:
        """Stop the tunnel: the management socket first, then the pid kill.

        Every return path takes the kill switch off first and repoints the
        resolvers last, so an armed anchor can never outlive its tunnel and cut
        the host off: nothing is recorded as down until the teardown succeeded,
        which leaves a failed one armed for the next ``vpn stop`` to retry.

        ``reason`` ends the open history session ("stopped", "rotated",
        "switched", "watch-reconnect", ...); a tunnel that was already gone
        ends it as "lost" instead.
        """
        with self._lifecycle_lock():
            return self._stop_locked(timeout, reason=reason)

    def _stop_locked(self, timeout: float = STOP_TIMEOUT, *, reason: str = "stopped") -> bool:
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
            socket_stopped = self._stop_via_socket(
                SOCKET_STOP_TIMEOUT,
                status_timeout=status_timeout if want_status else None,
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
                    self._teardown_leak_protection(state)
                    raise error
                try:
                    privileged_helper.run_stop(
                        self.state_dir,
                        _current_user(),
                        pid=pid,
                        remove_firewall=bool(self._leak_teardown_commands(state)),
                    )
                except privileged_helper.PrivilegedHelperError as exc:
                    raise VpnBackendError(str(exc)) from exc
                self._wait_for_exit(pid, timeout)
                self._restore_resolvers(state)
                self._forget_pid()
                self._record_stop(reason, counters)
                return True
            self._teardown_leak_protection(state)
            self._record_stop("lost")
            return False

        status_out = []
        socket_stopped = self._stop_via_socket(
            SOCKET_STOP_TIMEOUT,
            status_timeout=status_timeout if want_status else None,
            status_out=status_out,
        )
        if want_status:
            counters = _management_bytes("".join(status_out))
        if socket_stopped:
            self._wait_for_exit(pid, timeout)
            # OpenVPN runs under a launchd job, so the management socket's
            # SIGTERM can be followed by launchd respawning the same config and
            # holding the pid file again.  Only then is the privileged batch
            # needed; a tunnel that is really gone stays untouched.
            respawned = self._respawned_pid(timeout)
            if respawned is not None:
                self._stop_with_launchd(respawned, timeout, state)
                self._restore_resolvers(state)
            else:
                self._teardown_leak_protection(state)
            self._forget_pid()
            self._record_stop(reason, counters)
            return True

        if not pid or not _pid_alive(pid):
            self._teardown_leak_protection(state)
            self._record_stop("lost")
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
            self._teardown_leak_protection(state)
            raise error

        self._stop_with_launchd(pid, timeout, state)
        self._forget_pid()
        self._restore_resolvers(state)
        self._record_stop(reason, counters)
        return True

    def _stop_with_launchd(
        self, pid: int, timeout: float, state: Optional[Dict[str, Any]] = None
    ) -> None:
        """Remove the launchd job, kill ``pid``, drop the kill switch, flush DNS.

        The leak teardown joins this batch so a stop stays one administrator
        prompt, and it is ordered after the kill so the tunnel is already gone
        when the anchor comes off.  ``_wait_for_exit`` then runs outside it:
        the wait happens only once the privileged batch has returned.
        """
        if self._helper_active():
            try:
                privileged_helper.run_stop(
                    self.state_dir,
                    _current_user(),
                    pid=pid,
                    remove_firewall=bool(self._leak_teardown_commands(state or {})),
                )
            except privileged_helper.PrivilegedHelperError as exc:
                raise VpnBackendError(str(exc)) from exc
            self._wait_for_exit(pid, timeout)
            return
        self._run_privileged(
            [
                [
                    "/bin/sh",
                    "-c",
                    f"/bin/launchctl remove {LAUNCHD_LABEL} 2>/dev/null; exit 0",
                ],
                self._kill_command(pid),
                *self._leak_teardown_commands(state or {}),
                self._flush_dns_command(),
            ],
            "stopping OpenVPN",
        )
        self._wait_for_exit(pid, timeout)

    def _respawned_pid(
        self, timeout: float, poll_interval: float = 0.5
    ) -> Optional[int]:
        """Pid still holding the tunnel after a socket stop, or ``None``.

        launchd can bring the job back seconds after the socket SIGTERM, so the
        check polls for the whole (capped) budget instead of trusting one
        sample.  An injected fake runner is the offline seam: it never reaches
        launchd, so the socket path must stay free of privileged calls and of
        any wait.
        """
        if self._runner is not osascript_runner:
            return None
        deadline = time.monotonic() + min(4.0, max(0.5, timeout))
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

    def current_remote(self, timeout: float = 1.0) -> str:
        """``ip:port`` of the relay actually carrying traffic, or ''.

        The profile lists every candidate remote and OpenVPN fails over between
        them, so its first ``remote`` line says nothing about the peer in use.
        The management socket knows; when it is gone or unresponsive the log's
        last completed ``Peer Connection Initiated with`` is used instead, with
        any later restart or failure clearing it.
        """
        remote = _connected_remote(self._management_state(timeout))
        if remote:
            return remote
        return self._log_peer()

    def _record_stop(
        self, reason: str = "stopped", counters: Optional[Tuple[int, int]] = None
    ) -> None:
        """Record the tunnel as down and drop every leak-protection key.

        A stopped tunnel has no anchor and no in-tunnel resolver, so leaving
        those keys behind would let ``vpn status`` report a kill switch that is
        not loaded and a resolver that is no longer configured.  ``stop_reason``
        and ``stopped_at`` let ``vpn watch`` tell a user's stop from its own.
        """
        self._close_session(reason, counters)
        state = self.read_state()
        bad_servers = state.get("bad_servers")
        state.update(
            {
                "running": False,
                "started": False,
                "pid": None,
                "egress": EGRESS_DOWN,
                "stop_reason": str(reason or "stopped"),
                "stopped_at": time.time(),
            }
        )
        if bad_servers:
            state["bad_servers"] = bad_servers
        for key in (
            "firewall",
            "dns",
            "tunnel_if",
            "service",
            "dns_previous",
            "session_id",
            "session_started_at",
        ):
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
        with self._lifecycle_lock():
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
            self.stop(reason="rotated")
            return self.start(
                index=0,
                count=count,
                timeout=timeout,
                poll_interval=poll_interval,
                _rotation=rotation,
            )
        self.stop(reason="rotated")
        try:
            return self.start(
                index=index_next,
                count=count,
                timeout=timeout,
                poll_interval=poll_interval,
            )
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
        result: Dict[str, Any] = {
            "running": pid is not None,
            "pid": pid,
            "server": server,
            "hostname": hostname,
            "provider": str(archived.get("provider") or ""),
            "provider_name": str(archived.get("provider_name") or ""),
            "remote": self.current_remote() if pid else "",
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
        if archived.get("firewall") is not None:
            result["firewall"] = bool(archived["firewall"])
        if archived.get("dns"):
            result["dns"] = archived["dns"]
        if tunnel_if:
            result["tunnel_if"] = tunnel_if
        if pid is None:
            result.update(location_fields(result))
            return result
        if target != "US":
            result["target_country"] = target
        if check_egress:
            result.update(self._verify_egress(timeout, target_country=target))
        elif archived.get("pid") == pid:
            for key in ("ip", "country", "country_code", "city", "region", "egress"):
                val = archived.get(key)
                if val:
                    result[key] = val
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
