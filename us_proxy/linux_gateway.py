"""Linux OpenVPN + WireGuard VPN gateway for hosting FreeVPN on a home server.

Designed to run inside a Docker container with ``NET_ADMIN`` and ``/dev/net/tun``:
- Terminates a persistent WireGuard tunnel (``wg0``, ``10.66.66.1/24``) for iPhone
  or other clients so the phone connects once with Apple's signed WireGuard app.
- Routes forwarded WireGuard traffic out through whichever free OpenVPN provider
  (``vpngate``, ``vpngate-mirror``, ``riseup``, ``coopvpn``, ``vpnbook``) is currently active
  on ``tun0``, with an ``iptables`` kill switch and TCP MSS clamping.
- Keeps inbound WireGuard and web UI traffic on ``eth0`` via a dedicated Linux
  policy-routing table so switching OpenVPN countries never cuts off control.
- Runs a local ``sing-box`` VLESS-over-WebSocket server (Quick Tunnel) that the
  web app exposes on ``/ws`` so phones connect from anywhere without Tailscale;
  its outbound sockets carry ``fwmark 0x100`` and are kernel-pinned to ``tun0``.
- Exports direct OpenVPN profiles for OpenVPN Connect and runs a watchdog that
  fails over to the next relay when the active one drops.
- Optionally runs ``freevpn-relay``, an HTTP/2 ``CONNECT`` server for Apple
  Network Relay (``com.apple.relay.managed``), so iPhones and Macs route
  traffic through the gateway with a ``.mobileconfig`` and no VPN app. Its
  sockets carry the same ``fwmark 0x100`` as sing-box.
- Manages multiple WireGuard devices (peers ``10.66.66.2``-``.254``), session
  history with daily data usage, favorites, and a scheduler for timed
  auto-rotation, quiet hours and auto-connect at boot (``gateway_store``).
- Offers the home server's own internet connection as a selectable exit
  (provider ``home``, "Home Server"): clients leave directly via ``eth0`` in
  the home server's country, detected at boot or set with
  ``FREEVPN_HOME_COUNTRY``. Turn it off with ``FREEVPN_HOME_ENABLE=0``.

Standard library only.
"""

from __future__ import annotations

import concurrent.futures
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from . import __version__, gateway_store, geo, latency, mobileconfig, qr, vpn_providers
from .vpn_backend import (
    ALL_INLINE_BLOCKS,
    EGRESS_DOWN,
    EGRESS_NOT_US,
    EGRESS_UNKNOWN,
    EGRESS_US,
    REQUIRED_INLINE_BLOCKS,
    VPNGATE_PASSWORD,
    VPNGATE_USERNAME,
    extract_inline_block,
    sanitize_ovpn_config,
)

__all__ = [
    "LinuxGatewayError",
    "LinuxVpnGateway",
    "UnknownDeviceError",
    "WG_INTERFACE",
    "WG_SUBNET",
    "WG_SERVER_IP",
    "WG_CLIENT_IP",
    "WG_DEFAULT_PORT",
    "TUN_INTERFACE",
    "TUNNEL_WS_PORT",
    "TUNNEL_WS_PATH",
    "TUNNEL_FWMARK",
    "TUNNEL_OUT_CHAIN",
    "TUNNEL_OUT6_CHAIN",
    "INPUT_CHAIN",
    "INPUT6_CHAIN",
    "TUNNEL_PRIVATE_V4",
    "SINGBOX_REJECT_CIDRS",
    "PULL_FILTER_IGNORES",
    "WATCHDOG_INTERVAL",
    "WATCHDOG_PROBE_INTERVAL",
    "WATCHDOG_MAX_RETRIES",
    "PREFERRED_AUTO_PROVIDERS",
    "WG_DEFAULT_DEVICE",
    "SCHEDULER_INTERVAL",
    "RELAY_LISTEN_PORT",
    "RELAY_EVENTS",
    "SETUP_VERSION",
    "HOME_PROVIDER_ID",
    "HOME_PROVIDER_NAME",
    "HOME_ACCT_CHAIN",
    "HOME_SERVER_ID",
]

WG_INTERFACE = "wg0"
WG_SUBNET = "10.66.66.0/24"
WG_SERVER_IP = "10.66.66.1"
WG_CLIENT_IP = "10.66.66.2"
WG_DEFAULT_PORT = 51820
WG_MTU = 1360
TS_INTERFACE = "tailscale0"
TS_SOCKET = "/var/run/tailscale/tailscaled.sock"
TS_FWMARK = "0x80000/0x80000"
TS_DEFAULT_HOSTNAME = "freevpn-gateway"
CLIENT_INTERFACES = (WG_INTERFACE, TS_INTERFACE)
TUN_INTERFACE = "tun0"
ETH_POLICY_TABLE = "100"
CONNECT_TIMEOUT = 35.0
SPEEDTEST_URL = "https://speed.cloudflare.com/__down?bytes=1000000"

#: Local sing-box VLESS/WebSocket inbound that web_app splices ``/ws`` into.
TUNNEL_WS_PORT = 10808
TUNNEL_WS_PATH = "/ws"
#: fwmark on sing-box outbound sockets; ``ip rule`` pins it to the main table.
TUNNEL_FWMARK = 0x100
TUNNEL_FWMARK_MASK = "0x100/0x100"
TUNNEL_OUT_CHAIN = "FREEVPN_OUT"
TUNNEL_OUT6_CHAIN = "FREEVPN_OUT6"
#: INPUT chains: nothing new may reach the gateway itself from tun0 (the
#: relay side), and wg0/tailscale0 peers only get the web/ws port.
INPUT_CHAIN = "FREEVPN_IN"
INPUT6_CHAIN = "FREEVPN_IN6"
#: Destinations marked tunnel traffic (sing-box, freevpn-relay) may never
#: reach: loopback, the WireGuard subnet, RFC1918, link-local and CGNAT
#: (Tailscale peers). Checked before any ACCEPT in FREEVPN_OUT.
TUNNEL_PRIVATE_V4 = (
    "127.0.0.0/8",
    WG_SUBNET,
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
)
#: sing-box route rejects on top of ``ip_is_private`` (which covers loopback,
#: RFC1918, link-local and ULA): this-host, CGNAT, IETF protocol, benchmark,
#: multicast, reserved and their IPv6 twins.
SINGBOX_REJECT_CIDRS = (
    "0.0.0.0/8",
    "100.64.0.0/10",
    "169.254.0.0/16",
    "192.0.0.0/24",
    "198.18.0.0/15",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)
#: Pushed options the gateway refuses from an (untrusted) OpenVPN relay on
#: top of ``route-nopull``: DNS/domain pushes, every IPv6 push (the firewall
#: assumes no IPv6 path), environment and Windows-only options. Routes are
#: not filtered by prefix: OpenVPN's pull-filter is a raw ``strncmp`` that a
#: relay sidesteps with a double space or an octal octet (``route 012.66.``),
#: so :data:`PROFILE_ROUTE_DIRECTIVES` refuses every pushed route instead.
PULL_FILTER_IGNORES = (
    "dhcp-option",
    "route-ipv6",
    "ifconfig-ipv6",
    "tun-ipv6",
    "setenv",
    "block-outside-dns",
)
#: The gateway does its own routing: ``route-nopull`` drops every pushed
#: ``route``/``redirect-gateway`` (pushed ``ifconfig``/``route-gateway`` still
#: apply), and the local ``redirect-gateway def1`` installs the two half
#: default routes via tun0 that the main table needs (eth0 keeps policy
#: table 100), exactly what a well-behaved relay used to push.
PROFILE_ROUTE_DIRECTIVES = ("route-nopull", "redirect-gateway def1")
#: ``/proc/<pid>/comm`` of the OpenVPN daemon; a pid file is only trusted
#: while the process behind it is still OpenVPN (pids are reused after a
#: container restart).
OPENVPN_COMM = "openvpn"
#: Seconds OpenVPN gets to exit after SIGTERM before it is SIGKILLed.
OPENVPN_STOP_GRACE = 1.5
#: Seconds disconnect() waits for a cancelled connect to let go of _op_lock.
#: A connect stuck in one slow network call (server list fetch, egress
#: probe) cannot be interrupted; past this the disconnect goes ahead, and
#: the connect cleans up after itself at its next checkpoint.
DISCONNECT_LOCK_WAIT = 2.0
PROC_ROOT = Path("/proc")
#: A relay host allowed into a ``remote`` line: an IP literal or a plain
#: hostname. Anything else (whitespace, newlines) could inject directives.
_HOSTNAME_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,252})")
#: A tunnel client counts as connected for this long after its last byte.
TUNNEL_ACTIVITY_WINDOW = 120.0
#: No phone auto-connect this soon after an explicit user disconnect.
PHONE_AUTOCONNECT_COOLDOWN = 60.0
#: A disconnect made while a phone was on the tunnel holds the VPN off for
#: that phone this long, so a phone waking from sleep does not undo it.
PHONE_AUTOCONNECT_HOLD = 30 * 60.0
#: With the VPN off, a phone counts as going out this gateway's eth0 for this
#: long after its last byte (``phone_direct_active``). Shorter than
#: TUNNEL_ACTIVITY_WINDOW so the notice clears soon after the phone stops.
DIRECT_TRAFFIC_WINDOW = 15.0
#: Bytes counted this soon after a user disconnect are the flush of tunnels
#: that disconnect closed, not a phone still routing through the gateway.
DIRECT_TRAFFIC_GRACE = 3.0
#: One-time pairing codes (``POST /api/pair``): default, min and max lifetime.
PAIR_TTL_DEFAULT = 300
PAIR_TTL_MIN = 30
PAIR_TTL_MAX = 1800
#: Upper bound on live pairing codes; the oldest is evicted past it.
PAIR_MAX_ACTIVE = 32
TUNNEL_EARLY_DATA = 2048
#: Apple Network Relay (``freevpn-relay``): public port in the profile, local
#: TLS listen port, and default certificate paths mounted at ``/certs``.
RELAY_DEFAULT_PORT = 443
RELAY_LISTEN_PORT = 8443
RELAY_DEFAULT_CERT = "/certs/relay.crt"
RELAY_DEFAULT_KEY = "/certs/relay.key"
RELAY_BINARY = "freevpn-relay"
#: Events ``freevpn-relay`` may report on ``POST /api/relay/event``.
RELAY_EVENTS = ("connect", "activity", "disconnect")
#: Largest rx/tx byte count one relay event may report (2**53, exact in every JSON parser).
RELAY_COUNTER_MAX = 2**53
#: Largest profile version a relay event may report (freevpn-relay's cap too).
RELAY_PROFILE_VERSION_MAX = 10000
#: Largest open-tunnel count (``active``) a relay event may report; far above
#: freevpn-relay's --max-tunnels default of 512.
RELAY_ACTIVE_MAX = 1 << 20
#: ``relay_profile_outdated`` stays set this long after the last CONNECT from
#: an outdated profile. A phone that still has one keeps refreshing it (iOS
#: sends a CONNECT per flow); one that deleted it and switched to Hiddify, as
#: the notice suggests, never sends a current-version CONNECT to clear it.
RELAY_OUTDATED_WINDOW = 10 * 60.0
#: Phone Setup version the PWA must have completed. A browser that finished
#: an older setup is sent through Phone Setup again, so existing iPhones pick
#: up the current relay profile (or switch to Hiddify). Raise it with
#: FREEVPN_SETUP_VERSION to force another round without a new profile.
SETUP_VERSION = mobileconfig.PROFILE_VERSION

WATCHDOG_INTERVAL = 15.0
WATCHDOG_PROBE_INTERVAL = 45.0
WATCHDOG_MAX_RETRIES = 3
#: Cert-only providers tried first in Auto mode (no login prompt, stable relays).
PREFERRED_AUTO_PROVIDERS = ("riseup", "coopvpn")
VOLUNTEER_PROVIDERS = ("vpngate", "vpngate-mirror")
TCP_PROBE_TIMEOUT = 1.5
TCP_PROBE_MAX = 16
#: Wall-clock cap on connect()'s latency probe: a dead relay is ranked as
#: unmeasured instead of holding the dial for the full probe timeout.
CONNECT_PROBE_MAX_WAIT = 1.8
#: OpenVPN's per-remote ``connect-timeout`` in the gateway profile, so a dead
#: remote hands over to the next merged one quickly.
OPENVPN_CONNECT_TIMEOUT = 5
#: How often connect() checks tun0 and the egress while a dial is in flight.
TUN_POLL_INTERVAL = 0.15
#: Relay city lookups: one batch of at most this many uncached relays, and a
#: short timeout, so naming cities never holds up a listing or a connect.
LOCATION_LOOKUP_MAX = 40
LOCATION_LOOKUP_TIMEOUT = 2.5
DIRECT_OVPN_MAX_REMOTES = 6
#: Device id of the original single iPhone peer (``client_*.key``, ``.2``).
WG_DEFAULT_DEVICE = "default"
WG_DEFAULT_DEVICE_NAME = "iPhone"
#: Extra devices get ``10.66.66.3`` .. ``10.66.66.254``.
WG_DEVICE_FIRST_HOST = 3
WG_DEVICE_LAST_HOST = 254
WG_DEVICE_NAME_MAX = 32
#: A peer counts as online while its last handshake is younger than this.
WG_ONLINE_WINDOW = 180
#: Scheduler tick: samples tun0 data usage and fires timed auto-rotation.
SCHEDULER_INTERVAL = 30.0
_TRUTHY = ("1", "true", "yes", "on")
_FALSY = ("0", "false", "no", "off")

#: Home Server exit: clients leave through this gateway's own eth0. It lives
#: at the gateway layer only; it is not a ``vpn_providers`` OpenVPN provider.
HOME_PROVIDER_ID = "home"
HOME_PROVIDER_NAME = "Home Server"
HOME_SERVER_ID = "home:direct"
#: FORWARD accounting chain for client <-> eth0 bytes. It is never flushed by
#: ``_apply_firewall`` so its counters survive firewall refreshes.
HOME_ACCT_CHAIN = "FREEVPN_HOME_ACCT"
#: Per-provider timeout for the boot-time home egress lookup.
HOME_DETECT_TIMEOUT = 4.0
HOME_ROTATE_MESSAGE = (
    "Home Server uses a single direct exit through this gateway; there is no other server to rotate to."
)
HOME_OVPN_ERROR = (
    "Home Server exit routes through this gateway directly — use Apple Network Relay, "
    "Quick Tunnel, or WireGuard in Phone Setup instead of a direct .ovpn file."
)

CommandRunner = Callable[..., subprocess.CompletedProcess]


class LinuxGatewayError(RuntimeError):
    """Raised when the Linux VPN gateway cannot configure networking or OpenVPN."""


_XTABLES_TOOLS = frozenset({"iptables", "ip6tables", "iptables-restore", "ip6tables-restore"})
XTABLES_LOCK_WAIT = "5"  # seconds to wait for the xtables lock instead of failing


def _with_xtables_wait(argv: Sequence[str]) -> List[str]:
    """Add ``-w`` to iptables commands: another netfilter user in the
    container (tailscaled reconfiguring) holds the lock for moments at a time,
    and a ``-C`` probe or restore failing with exit 4 would otherwise be read
    as "jump absent" or trigger the closed ruleset."""
    args = list(argv)
    if args and args[0] in _XTABLES_TOOLS and "-w" not in args[1:] and "--wait" not in args[1:]:
        return [args[0], "-w", XTABLES_LOCK_WAIT, *args[1:]]
    return args


def _default_runner(
    argv: Sequence[str],
    *,
    input_text: Optional[str] = None,
    timeout: float = 15.0,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        _with_xtables_wait(argv),
        input=input_text,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


def _write_private(path: Path, text: str, mode: int = 0o600) -> None:
    """Replace ``path`` with ``text`` atomically (temp file, fsync, rename).

    Secrets live here (tunnel UUID, relay and profile keys, WireGuard keys):
    a truncated one after a power cut or a full disk would invalidate every
    installed phone profile, so a failed write must leave the old file whole.
    """
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        os.fchmod(fd, mode)
        data = text.encode("utf-8")
        while data:
            data = data[os.write(fd, data):]
        os.fsync(fd)
        os.close(fd)
        fd = -1
        os.replace(tmp, str(path))
    except BaseException:
        if fd >= 0:
            os.close(fd)
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _pid_alive(pid: Optional[int], *, comm: Optional[str] = None) -> bool:
    """True when ``pid`` is alive and, with ``comm``, still runs that program.

    ``comm`` is compared with ``/proc/<pid>/comm`` (falling back to the
    basename of ``/proc/<pid>/cmdline[0]``) so a pid file left behind by a
    previous container never makes an unrelated process (or thread) pass
    for OpenVPN, or get its signals. Hosts without ``/proc`` skip the check.
    """
    if not pid or pid <= 0:
        return False
    try:
        os.kill(int(pid), 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        pass
    except OSError:
        return False
    if not comm or not PROC_ROOT.is_dir():
        return True
    return _proc_comm_matches(int(pid), comm)


def _proc_comm_matches(pid: int, comm: str) -> bool:
    proc = PROC_ROOT / str(pid)
    try:
        if proc.joinpath("comm").read_text(encoding="utf-8", errors="replace").strip() == comm[:15]:
            return True
        argv0 = proc.joinpath("cmdline").read_bytes().split(b"\0", 1)[0]
    except OSError:
        return False
    return os.path.basename(argv0.decode("utf-8", "replace")) == comm


def _profile_host(server: Any) -> str:
    """The ``remote`` host for ``server``, or "" when its ip/hostname is unsafe.

    Provider metadata is untrusted: ``ip`` must parse as an address and
    ``hostname`` must be a plain hostname, or a hostile listing could smuggle
    ``script-security``/``up`` lines into the root OpenVPN config.
    """
    ip = str(getattr(server, "ip", "") or "")
    hostname = str(getattr(server, "hostname", "") or "")
    if ip:
        try:
            return str(ipaddress.ip_address(ip))
        except ValueError:
            print(f"skipping relay {server.id!r}: unsafe ip {ip!r}", flush=True)
            return ""
    if hostname and _HOSTNAME_RE.fullmatch(hostname):
        return hostname
    print(f"skipping relay {server.id!r}: unsafe hostname {hostname!r}", flush=True)
    return ""


#: Allowed WireGuard endpoint override: host, IPv4, [IPv6], optional :port.
#: Anything else (newlines, '=', spaces) could inject lines into the .conf.
_WG_ENDPOINT_RE = re.compile(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9.-]{1,253})(:\d{1,5})?$")


class UnknownDeviceError(KeyError):
    """Raised for a WireGuard device id that does not exist (HTTP 404)."""


def _read_sys_net_bytes(interface: str) -> Tuple[int, int]:
    base = Path("/sys/class/net") / interface / "statistics"
    try:
        rx = int((base / "rx_bytes").read_text(encoding="utf-8").strip())
        tx = int((base / "tx_bytes").read_text(encoding="utf-8").strip())
        return (max(0, rx), max(0, tx))
    except (OSError, ValueError):
        return (0, 0)


def _relay_key(server: Any) -> str:
    return str(getattr(server, "ip", "") or getattr(server, "hostname", "") or "")


def _clean_relay_host(value: str) -> str:
    """FREEVPN_RELAY_HOST as a bare hostname; "" (relay off) when invalid."""
    raw = (value or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        raw = urllib.parse.urlsplit(raw).hostname or ""
    try:
        return mobileconfig.clean_hostname(raw)
    except ValueError:
        print(f"FREEVPN_RELAY_HOST {value!r} is not a hostname; Apple Network Relay disabled", flush=True)
        return ""


def _env_int(name: str, *, minimum: int) -> Optional[int]:
    """Integer env var ``name``, or None when unset or invalid (with a note)."""
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    try:
        value = int(raw)
    except ValueError:
        value = minimum - 1
    if not minimum <= value <= RELAY_PROFILE_VERSION_MAX:
        print(f"{name} {raw!r} is not a valid version; ignoring it", flush=True)
        return None
    return value


def _setup_version(explicit: Optional[int]) -> int:
    """Phone Setup version to require: never below :data:`SETUP_VERSION`."""
    value = explicit if explicit is not None else _env_int("FREEVPN_SETUP_VERSION", minimum=1)
    if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return SETUP_VERSION
    return max(SETUP_VERSION, min(value, RELAY_PROFILE_VERSION_MAX))


def _min_relay_profile_version(explicit: Optional[int]) -> int:
    """``--min-profile-version`` for freevpn-relay; 0 accepts every profile."""
    value = explicit if explicit is not None else _env_int("FREEVPN_MIN_RELAY_PROFILE_VERSION", minimum=0)
    if value is None or isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return 0
    return min(value, RELAY_PROFILE_VERSION_MAX)


def _tcp_reachable(host: str, port: int, timeout: float = TCP_PROBE_TIMEOUT) -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=timeout):
            return True
    except (OSError, ValueError):
        return False


def _is_lan_host(host: str) -> bool:
    if host.lower().endswith(".local") or host.lower() == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return False
    return addr.is_private or addr.is_loopback or addr.is_link_local


def _is_ipv4_literal(host: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(host), ipaddress.IPv4Address)
    except ValueError:
        return False


def _server_requires_auth(server: Any) -> bool:
    username = getattr(server, "username", None)
    if username is None:
        return True
    return bool(str(username).strip())


def _preserved_directives(sanitized_cfg: str) -> List[str]:
    keep_prefixes = (
        "cipher ",
        "data-ciphers ",
        "data-ciphers-fallback ",
        "auth ",
        "tls-cipher ",
        "tls-ciphersuites ",
        "tls-version-min ",
        "remote-cert-tls ",
        "key-direction ",
        "tun-mtu ",
        "mssfix ",
        "fragment ",
        "compress",
        "comp-lzo",
        "ncp-disable",
    )
    kept: List[str] = []
    seen = set()
    in_inline = False
    for raw in sanitized_cfg.splitlines():
        line = raw.strip()
        if line.startswith("<") and line.endswith(">"):
            in_inline = not line.startswith("</")
            continue
        if in_inline or not line or line.startswith("#") or line.startswith(";"):
            continue
        lower = line.lower()
        if any(lower == p.strip() or lower.startswith(p) for p in keep_prefixes):
            if lower not in seen:
                seen.add(lower)
                kept.append(line)
    return kept


class LinuxVpnGateway:
    """Manage WireGuard, policy routing, iptables kill switch, and OpenVPN on Linux."""

    def __init__(
        self,
        *,
        data_dir: str | Path = "/data",
        wg_port: int = WG_DEFAULT_PORT,
        wg_lan_host: str = "",
        wg_public_host: str = "",
        wg_tailscale_host: str = "",
        ts_hostname: str = TS_DEFAULT_HOSTNAME,
        runner: CommandRunner = _default_runner,
        geo_lookup: Optional[Callable[..., geo.GeoInfo]] = None,
        egress_probe: Optional[Callable[[], geo.GeoInfo]] = None,
        openvpn_bin: str = "/usr/sbin/openvpn",
        killswitch: bool = True,
        resolv_conf_path: Optional[str | Path] = None,
        public_url: str = "",
        tunnel_ws_port: int = TUNNEL_WS_PORT,
        enable_tailscale: Optional[bool] = None,
        enable_watchdog: Optional[bool] = None,
        prober: Optional[Callable[..., latency.ProbeResult]] = None,
        enable_scheduler: Optional[bool] = None,
        enable_phone_auto_connect: Optional[bool] = None,
        relay_host: str = "",
        relay_port: int = RELAY_DEFAULT_PORT,
        relay_listen_port: int = RELAY_LISTEN_PORT,
        relay_cert: str | Path = RELAY_DEFAULT_CERT,
        relay_key_file: str | Path = RELAY_DEFAULT_KEY,
        web_port: int = 8787,
        home_enable: Optional[bool] = None,
        home_country: Optional[str] = None,
        home_city: Optional[str] = None,
        home_region: Optional[str] = None,
        home_detect: Optional[bool] = None,
        setup_version: Optional[int] = None,
        min_relay_profile_version: Optional[int] = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.wg_dir = self.data_dir / "wg"
        self.ts_dir = self.data_dir / "tailscale"
        self.tunnel_dir = self.data_dir / "tunnel"
        self.ovpn_dir = self.data_dir / "openvpn"
        self.cache_dir = self.data_dir / "cache"
        self.store_dir = self.data_dir / "state"
        self.resolv_conf_path: Optional[Path] = (
            Path(resolv_conf_path)
            if resolv_conf_path is not None
            else (Path("/etc/resolv.conf") if runner is _default_runner else None)
        )
        self.wg_port = int(wg_port)
        self.wg_lan_host = wg_lan_host.strip()
        self.wg_public_host = wg_public_host.strip()
        self.wg_tailscale_host = wg_tailscale_host.strip()
        self.ts_hostname = (ts_hostname or TS_DEFAULT_HOSTNAME).strip()
        self._ts_proc: Optional[subprocess.Popen[Any]] = None
        self._ts_auth_url: str = ""
        self._enable_tailscale = enable_tailscale
        self.public_url = (public_url or "").strip().rstrip("/")
        self.tunnel_ws_port = int(tunnel_ws_port)
        self._runner = runner
        self._enable_watchdog = (
            bool(enable_watchdog) if enable_watchdog is not None else runner is _default_runner
        )
        # Quick Tunnel (sing-box) process + telemetry.
        self._singbox_proc: Optional[subprocess.Popen[Any]] = None
        self._singbox_ready = False
        self._tunnel_uuid = ""
        self._profile_key = ""
        self._tunnel_lock = threading.Lock()
        self._tunnel_active_conns = 0
        self._tunnel_total_conns = 0
        self._tunnel_last_activity = 0.0
        # Last connect or byte through a phone tunnel. Unlike
        # _tunnel_last_activity, a tunnel closing never moves it.
        self._tunnel_last_traffic_at = 0.0
        self._tunnel_rx_bytes = 0
        self._tunnel_tx_bytes = 0
        # The share of _tunnel_active_conns that freevpn-relay reported. A
        # relay that dies with tunnels open never sends their disconnects.
        self._relay_active_conns = 0
        # Apple Network Relay (freevpn-relay). relay_key_file is the TLS
        # private key; the relay auth secret lives in tunnel/relay_key.
        self.relay_host = _clean_relay_host(relay_host)
        self.relay_port = int(relay_port or RELAY_DEFAULT_PORT)
        self.relay_listen_port = int(relay_listen_port or RELAY_LISTEN_PORT)
        self.relay_cert = Path(relay_cert or RELAY_DEFAULT_CERT)
        self.relay_key_file = Path(relay_key_file or RELAY_DEFAULT_KEY)
        self.web_port = int(web_port)
        self._relay_proc: Optional[subprocess.Popen[Any]] = None
        self._relay_ready = False
        self._relay_secret = ""
        self._relay_notify_secret = ""
        self._relay_error = ""
        # Profile version on the last relay connect, and when a CONNECT from
        # an outdated profile was last seen (0: none since a current one).
        # Both under _tunnel_lock.
        self._relay_last_profile_version = 0
        self._relay_outdated_seen_at = 0.0
        self.setup_version = _setup_version(setup_version)
        self.min_relay_profile_version = _min_relay_profile_version(min_relay_profile_version)
        # Phone auto-connect: start the VPN when a phone arrives on the Quick
        # Tunnel. Off by default under a fake runner so tests stay offline.
        self._enable_phone_auto_connect = (
            bool(enable_phone_auto_connect)
            if enable_phone_auto_connect is not None
            else runner is _default_runner
        )
        self._last_user_disconnect_at = 0.0
        self._disconnect_with_phone = False
        # Set by an explicit disconnect, cleared by an explicit connect, and
        # persisted: an iOS relay profile keeps sending background CONNECTs
        # after the user turned the VPN off, and those must never turn it back
        # on (and close wg0 -> eth0 with the kill switch) behind their back.
        self._relay_auto_connect_blocked = False
        self._phone_ac_pending = False
        self._phone_ac_thread: Optional[threading.Thread] = None
        self._phone_auto_connected_at: Optional[float] = None
        # One-time pairing codes: code -> expiry (unix time).
        self._pair_lock = threading.Lock()
        self._pair_codes: Dict[str, float] = {}
        # Async connect/rotate + watchdog bookkeeping.
        self._async_thread: Optional[threading.Thread] = None
        self._watchdog_thread: Optional[threading.Thread] = None
        self._watchdog_stop = threading.Event()
        self._requested_provider: Optional[str] = None
        # Live relay latency probing. Real sockets are only opened with the
        # default runner (or an injected ``prober``) so tests stay offline.
        self._prober = prober
        self._latency_cache = latency.LatencyCache()
        # Per-country rotation history: providers (Auto mode) and relays
        # already visited by rotate(), deprioritized until they wrap around.
        self._rotation_providers: Dict[str, List[str]] = {}
        self._rotation_relays: Dict[str, List[str]] = {}
        self._wd_reconnecting = False
        self._wd_retries = 0
        self._wd_probe_failures = 0
        self._wd_last_rx = 0
        self._wd_last_rx_change = time.monotonic()
        self._geo_lookup = geo_lookup or geo.get_geo
        self._egress_probe = (
            egress_probe
            if egress_probe is not None
            # The fastest of three HTTPS sources wins (one stalled endpoint
            # never holds up verification); an injected geo_lookup turns it off.
            else (geo.fast_egress_probe if geo_lookup is None else None)
        )
        self.openvpn_bin = openvpn_bin
        self._op_lock = threading.RLock()
        self._lock = threading.RLock()
        self._killswitch = bool(killswitch)
        # True initially and after an explicit user disconnect() so the iPhone
        # keeps normal internet through wg0 -> eth0 when VPN is intentionally
        # turned off. Set to False once a tunnel is active so an unexpected
        # OpenVPN crash triggers the kill switch (blocks wg0 -> eth0).
        self._user_disconnected = True
        # Country to reconnect to at boot when the last run left an armed kill
        # switch with no user disconnect (set by _load_persisted_state).
        self._resume_country: Optional[str] = None
        # Last firewall refresh that failed (surfaced as ``firewall_error`` in
        # status, retried by the watchdog) and the arguments to retry it with.
        self._firewall_error = ""
        self._firewall_last: Tuple[bool, bool] = (False, False)
        # (vpn_running, home, passthrough) of the last refresh that succeeded,
        # so disconnect() can skip re-installing the rules disconnect_async()
        # just installed.
        self._firewall_applied: Optional[Tuple[bool, bool, bool]] = None
        # Bumped by every user disconnect. A connect() that started under an
        # older generation is cancelled at its next checkpoint, so Disconnect
        # never waits behind a minute of server fetches and dial attempts.
        self._connect_gen = 0
        # The thread whose connect last set ``connecting`` (the async worker
        # from the moment _run_async marks it). A failed connect settles the
        # state only while it still owns it: connects do not bump
        # _connect_gen, so a late settle from a failed watchdog or automatic
        # connect would otherwise tear down a user connect that started since.
        self._connect_owner: Optional[threading.Thread] = None
        # Wakes a cancelled connect() out of its per-attempt wait at once.
        self._cancel_wake = threading.Event()
        # Called when tun0 goes down or a new route replaces it, so open
        # phone tunnels (freevpn-relay, /ws splices) reconnect instead of
        # hanging on sockets bound to the old route.
        self._route_change_hooks: List[Callable[[], None]] = []
        self._eth_if = "eth0"
        self._eth_ip = ""
        self._eth_gw = ""
        self._wg_ready = False
        # Home Server exit. Explicit arguments win, then FREEVPN_HOME_* env
        # vars; the country/city/region left blank are filled in from the
        # egress lookup at bootstrap (only under the real runner by default,
        # so tests stay offline).
        if home_enable is None:
            env_enable = os.environ.get("FREEVPN_HOME_ENABLE", "1").strip().lower()
            home_enable = env_enable not in _FALSY
        self._home_enabled = bool(home_enable)
        self._home_detect = bool(home_detect) if home_detect is not None else runner is _default_runner
        raw_country = (
            home_country if home_country is not None else os.environ.get("FREEVPN_HOME_COUNTRY", "")
        )
        try:
            self._home_country_override = geo.normalize_country(raw_country) if raw_country.strip() else ""
        except ValueError:
            print(f"FREEVPN_HOME_COUNTRY {raw_country!r} is not a country code; ignoring it", flush=True)
            self._home_country_override = ""
        self._home_city_override = (
            home_city if home_city is not None else os.environ.get("FREEVPN_HOME_CITY", "")
        ).strip()
        self._home_region_override = (
            home_region if home_region is not None else os.environ.get("FREEVPN_HOME_REGION", "")
        ).strip()
        #: Last detected home egress: ip, country, city, region.
        self._home_detected: Dict[str, str] = {"ip": "", "country": "", "city": "", "region": ""}
        self._state: Dict[str, Any] = {
            "running": False,
            "connecting": False,
            "disconnecting": False,
            "status_detail": "",
            "pid": None,
            "country": "US",
            "country_name": "United States",
            "provider": "",
            "provider_name": "",
            "server": "",
            "hostname": "",
            "ip": "",
            "city": "",
            "region": "",
            "server_city": "",
            "server_region": "",
            "egress": EGRESS_DOWN,
            "ping_ms": None,
            "speed_mbps": None,
            "tunnel_if": "",
            "connected_at": None,
            "killswitch": self._killswitch,
            "error": None,
            "bad_servers": [],
            "index": 0,
            "requested_provider": "",
            "auto_provider": True,
            "measured_ping_ms": None,
            # "vpn" (OpenVPN on tun0), "home" (direct via eth0) or "" (idle).
            "mode": "",
            "home_detected": dict(self._home_detected),
        }
        self._load_persisted_state()
        # Multi-device WireGuard, session history, usage, schedule, favorites.
        self._enable_scheduler = (
            bool(enable_scheduler) if enable_scheduler is not None else runner is _default_runner
        )
        self._devices_lock = threading.RLock()
        self._usage_lock = threading.RLock()
        self._usage_last: Optional[Tuple[int, int]] = None
        self._scheduler_thread: Optional[threading.Thread] = None
        self._scheduler_stop = threading.Event()
        self._history = gateway_store.HistoryStore(self.store_dir / "history.json")
        self._usage = gateway_store.UsageStore(self.store_dir / "usage.json")
        self._schedule = gateway_store.ScheduleStore(
            self.store_dir / "schedule.json",
            normalize_country=geo.normalize_country,
            normalize_provider=self._normalize_provider,
        )
        self._favorites = gateway_store.FavoritesStore(
            self.store_dir / "favorites.json",
            normalize_country=geo.normalize_country,
            normalize_provider=self._normalize_provider,
            default_label=self._favorite_label,
        )

    # -- persistence ---------------------------------------------------------

    @property
    def state_file(self) -> Path:
        return self.ovpn_dir / "gateway.state"

    @property
    def profile_file(self) -> Path:
        return self.ovpn_dir / "profile.ovpn"

    @property
    def creds_file(self) -> Path:
        return self.ovpn_dir / "creds"

    @property
    def pid_file(self) -> Path:
        return self.ovpn_dir / "openvpn.pid"

    @property
    def log_file(self) -> Path:
        return self.ovpn_dir / "openvpn.log"

    def _load_persisted_state(self) -> None:
        try:
            raw = json.loads(self.state_file.read_text(encoding="utf-8"))
            if isinstance(raw, dict):
                self._killswitch = bool(raw.get("killswitch", self._killswitch))
                self._state["killswitch"] = self._killswitch
                if isinstance(raw.get("bad_servers"), list):
                    self._state["bad_servers"] = list(raw["bad_servers"])
                requested = self._normalize_provider(raw.get("requested_provider"))
                if requested is not None and requested != HOME_PROVIDER_ID and (
                    requested not in vpn_providers.PROVIDERS
                ):
                    requested = None  # a provider this version no longer has: back to Auto
                self._requested_provider = requested
                self._state["requested_provider"] = requested or ""
                self._state["auto_provider"] = requested is None
                detected = raw.get("home_detected")
                if isinstance(detected, dict):
                    for key in self._home_detected:
                        if isinstance(detected.get(key), str):
                            self._home_detected[key] = detected[key]
                    self._state["home_detected"] = dict(self._home_detected)
                # Older state files predate the key: a saved user disconnect
                # still blocks relay auto-connect across the restart.
                if "relay_auto_connect_blocked" in raw:
                    self._relay_auto_connect_blocked = bool(raw["relay_auto_connect_blocked"])
                elif raw.get("user_disconnected") is True:
                    self._relay_auto_connect_blocked = True
                # Fail closed across a restart: a tunnel was up (or being
                # re-dialed) with the kill switch armed and the user never
                # turned it off, so bootstrap must keep wg0 -> eth0 blocked
                # and dial again. Old state files lack the key: no resume.
                if (
                    self._killswitch
                    and raw.get("user_disconnected", True) is False
                    and raw.get("mode") != "home"
                ):
                    try:
                        self._resume_country = geo.normalize_country(str(raw.get("country") or "US"))
                    except ValueError:
                        self._resume_country = "US"
        except (OSError, ValueError):
            pass

    def _save_state(self) -> None:
        # Atomic: a truncated gateway.state reads as no state at all, which
        # would forget a user disconnect (relay auto-connect block) and an
        # armed kill switch across the restart.
        try:
            gateway_store.write_json_atomic(
                self.state_file,
                {
                    **self._state,
                    "user_disconnected": self._user_disconnected,
                    "relay_auto_connect_blocked": self._relay_auto_connect_blocked,
                },
                mode=0o644,
            )
        except (OSError, TypeError, ValueError):
            pass

    # -- bootstrap: policy routing, WireGuard, firewall ----------------------

    def bootstrap(self) -> Dict[str, Any]:
        """Initialize DNS, policy routing, WireGuard, Tailscale daemon, and firewall."""
        with self._lock:
            self.wg_dir.mkdir(parents=True, exist_ok=True)
            self.ts_dir.mkdir(parents=True, exist_ok=True)
            self.ovpn_dir.mkdir(parents=True, exist_ok=True)
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            self.tunnel_dir.mkdir(parents=True, exist_ok=True)
            self._configure_resolv_conf()
            self._setup_policy_routing()
            self._detect_home()
            self._ensure_wireguard()
            if self._tailscale_enabled():
                self._ensure_tailscale()
            if self._resume_country is not None:
                # The kill switch was armed when the container went down:
                # install the closed firewall first, then reconnect below.
                self._user_disconnected = False
            # A fresh container cannot have OpenVPN running: a pid file from
            # the last run names a pid that may now belong to anything.
            if self.pid_file.exists() and not self._is_openvpn_running():
                try:
                    self.pid_file.unlink()
                except OSError:
                    pass
            self._apply_firewall(vpn_running=self._is_openvpn_running())
            self._ensure_singbox()
            self._ensure_relay()
            if self._enable_watchdog:
                self._start_watchdog()
            if self._enable_scheduler:
                self._start_scheduler()
            if not self._maybe_auto_connect():
                self._maybe_resume_tunnel()
            return self.status(check_egress=False)

    def _maybe_resume_tunnel(self) -> bool:
        """Re-dial the tunnel the last run had armed, keeping the kill switch closed."""
        country = self._resume_country
        if country is None or self._is_openvpn_running():
            return False
        self.connect_async(country=country, provider=self._requested_provider, _resume=True)
        return True

    # -- Home Server exit ----------------------------------------------------

    def _detect_home(self) -> None:
        """Record this gateway's own public egress (ip/country/city/region).

        Runs while tun0 is down, so the lookup leaves via eth0. Failure keeps
        the previously detected (persisted) values; ``FREEVPN_HOME_*`` env
        vars still override whatever is detected.
        """
        if not self._home_enabled or not self._home_detect:
            return
        if self._is_openvpn_running() and self._is_tun_up():
            return  # a lookup now would report the VPN exit, not home
        try:
            try:
                info = self._geo_lookup(use_cache=False, timeout=HOME_DETECT_TIMEOUT)
            except TypeError:
                info = self._geo_lookup(use_cache=False)
        except Exception:
            info = None
        self._remember_home_egress(info)

    def _remember_home_egress(self, info: Optional[geo.GeoInfo]) -> None:
        if info is None or not getattr(info, "ip", ""):
            return
        code = str(getattr(info, "country_code", "") or "").strip().upper()
        with self._lock:
            self._home_detected["ip"] = str(info.ip)
            if code:
                self._home_detected["country"] = code
            if getattr(info, "city", ""):
                self._home_detected["city"] = str(info.city)
            if getattr(info, "region", ""):
                self._home_detected["region"] = str(info.region)
            self._state["home_detected"] = dict(self._home_detected)
            self._save_state()

    def _home_info(self) -> Dict[str, Any]:
        """The Home Server exit as the API reports it (``available`` when usable)."""
        country = self._home_country_override or self._home_detected.get("country", "")
        try:
            name = geo.country_name(country) if country else ""
        except ValueError:
            name = country
        return {
            "enabled": self._home_enabled,
            "available": bool(self._home_enabled and country),
            "provider": HOME_PROVIDER_ID,
            "provider_name": HOME_PROVIDER_NAME,
            "ip": self._home_detected.get("ip", ""),
            "country": country,
            "country_name": name,
            "city": self._home_city_override or self._home_detected.get("city", ""),
            "region": self._home_region_override or self._home_detected.get("region", ""),
        }

    def _home_available(self, country: Optional[str] = None) -> bool:
        info = self._home_info()
        if not info["available"]:
            return False
        return country is None or info["country"] == country

    def _home_mode(self) -> bool:
        return self._state.get("mode") == "home"

    def _home_server_dict(self) -> Dict[str, Any]:
        info = self._home_info()
        return {
            "id": HOME_SERVER_ID,
            "provider": HOME_PROVIDER_ID,
            "provider_name": HOME_PROVIDER_NAME,
            "hostname": self.relay_host or info["ip"] or "home",
            "ip": info["ip"],
            "port": 0,
            "proto": "direct",
            "country_code": info["country"],
            "country_name": info["country_name"],
            "city": info["city"],
            "region": info["region"],
            "location": geo.format_location(info["city"], info["region"]),
            "score": 0,
            "ping_ms": 0,
            "speed_mbps": 0.0,
            "sessions": 0,
            "uptime": 0,
            "measured_ping_ms": 0,
            "reachable": True,
            "is_home": True,
        }

    def _home_provider_detail(self) -> Dict[str, Any]:
        info = self._home_info()
        city = str(info.get("city") or "").strip()
        return {
            "id": HOME_PROVIDER_ID,
            "name": HOME_PROVIDER_NAME,
            "servers": 1,
            "best_ping_ms": 0,
            "measured_ping_ms": 0,
            "reachable": True,
            "best_speed_mbps": None,
            "cities": [city] if city else [],
        }

    def _tailscale_enabled(self) -> bool:
        """Tailscale is opt-in: explicit flag/env, or state left by an earlier login."""
        if self._enable_tailscale is not None:
            return bool(self._enable_tailscale)
        env = os.environ.get("FREEVPN_ENABLE_TAILSCALE", "").strip().lower()
        return env in _TRUTHY or (self.ts_dir / "tailscaled.state").exists()

    def _configure_resolv_conf(self) -> None:
        """Replace Docker's 127.0.0.11 host-leaking stub with direct public DNS.

        Tailscale's Exit Node DNS forwarder reads /etc/resolv.conf. Leaving
        127.0.0.11 causes Docker's host resolver to resolve client DNS outside
        tun0 (leaking the home ISP location). Pointing directly to 1.1.1.1 and
        9.9.9.9 lets our policy rules route DNS queries through tun0.
        """
        if self.resolv_conf_path is None:
            return
        content = (
            "# Managed by FreeVPN gateway so Tailscale Exit Node DNS routes via tun0\n"
            "nameserver 1.1.1.1\n"
            "nameserver 9.9.9.9\n"
            "options edns0\n"
        )
        try:
            self.resolv_conf_path.write_text(content, encoding="utf-8")
        except OSError:
            pass

    def _setup_policy_routing(self) -> None:
        """Keep eth0 replies and Tailscale outer sockets on eth0 when tun0 is default."""
        route_res = self._runner(["ip", "-4", "route", "show", "default"])
        for line in (route_res.stdout or "").splitlines():
            parts = line.split()
            if "via" in parts and "dev" in parts:
                gw = parts[parts.index("via") + 1]
                dev = parts[parts.index("dev") + 1]
                if dev not in (TUN_INTERFACE, WG_INTERFACE, TS_INTERFACE):
                    self._eth_gw = gw
                    self._eth_if = dev
                    break

        addr_res = self._runner(["ip", "-4", "-o", "addr", "show", "dev", self._eth_if])
        match = re.search(r"inet\s+(\d+\.\d+\.\d+\.\d+)/", addr_res.stdout or "")
        if match:
            self._eth_ip = match.group(1)

        if self._eth_gw and self._eth_if:
            self._runner(
                [
                    "ip",
                    "route",
                    "replace",
                    "default",
                    "via",
                    self._eth_gw,
                    "dev",
                    self._eth_if,
                    "table",
                    ETH_POLICY_TABLE,
                ]
            )
        # Route UDP/TCP port 53 (including Tailscale Exit Node DNS forwarder
        # sockets that carry fwmark 0x80000) via the main table so DNS follows
        # tun0 whenever OpenVPN is connected and never leaks via eth0.
        for proto, prio in (("udp", "80"), ("tcp", "81")):
            self._runner(
                ["ip", "rule", "del", "ipproto", proto, "dport", "53", "table", "main"]
            )
            self._runner(
                [
                    "ip",
                    "rule",
                    "add",
                    "ipproto",
                    proto,
                    "dport",
                    "53",
                    "table",
                    "main",
                    "priority",
                    prio,
                ]
            )
        # sing-box (Quick Tunnel) outbound sockets carry fwmark 0x100. Pin them
        # to the main table (tun0 while VPN is up) ahead of Tailscale's rule 90
        # and the eth0 source rule 100; the FREEVPN_OUT chain enforces the rest.
        self._runner(
            ["ip", "rule", "del", "fwmark", TUNNEL_FWMARK_MASK, "table", "main"]
        )
        self._runner(
            [
                "ip",
                "rule",
                "add",
                "fwmark",
                TUNNEL_FWMARK_MASK,
                "table",
                "main",
                "priority",
                "85",
            ]
        )
        # Keep Tailscale's own control/DERP/WireGuard sockets (fwmark 0x80000)
        # routed out eth0 so switching OpenVPN countries never drops Tailscale.
        self._runner(
            ["ip", "rule", "del", "fwmark", TS_FWMARK, "table", ETH_POLICY_TABLE]
        )
        self._runner(
            [
                "ip",
                "rule",
                "add",
                "fwmark",
                TS_FWMARK,
                "table",
                ETH_POLICY_TABLE,
                "priority",
                "90",
            ]
        )
        if self._eth_ip:
            self._runner(
                ["ip", "rule", "del", "from", self._eth_ip, "table", ETH_POLICY_TABLE]
            )
            self._runner(
                [
                    "ip",
                    "rule",
                    "add",
                    "from",
                    self._eth_ip,
                    "table",
                    ETH_POLICY_TABLE,
                    "priority",
                    "100",
                ]
            )

    def _ensure_tailscale(self) -> None:
        """Start tailscaled inside the container when installed (no-op if absent)."""
        if self._runner is not _default_runner:
            return
        ts_daemon = shutil.which("tailscaled")
        if not ts_daemon:
            return
        if self._ts_proc is not None and self._ts_proc.poll() is None:
            return
        self.ts_dir.mkdir(parents=True, exist_ok=True)
        Path(TS_SOCKET).parent.mkdir(parents=True, exist_ok=True)
        log_fp = open(self.ts_dir / "tailscaled.log", "ab")
        try:
            self._ts_proc = subprocess.Popen(
                [
                    ts_daemon,
                    f"--state={self.ts_dir / 'tailscaled.state'}",
                    f"--socket={TS_SOCKET}",
                    f"--tun={TS_INTERFACE}",
                ],
                stdin=subprocess.DEVNULL,
                stdout=log_fp,
                stderr=log_fp,
                close_fds=True,
                start_new_session=True,
            )
        finally:
            log_fp.close()

        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            if Path(TS_SOCKET).exists():
                break
            time.sleep(0.2)

        # If already authenticated from persisted state, ensure exit node flags stay applied.
        st = self.tailscale_status()
        if st.get("ts_state") == "Running":
            self._runner(
                [
                    "tailscale",
                    f"--socket={TS_SOCKET}",
                    "set",
                    "--advertise-exit-node",
                    f"--hostname={self.ts_hostname}",
                    "--accept-dns=false",
                ],
                timeout=10.0,
            )

    def tailscale_status(self) -> Dict[str, Any]:
        """Return Tailscale exit-node status inside the gateway container."""
        ts_bin = "tailscale" if self._runner is not _default_runner else (shutil.which("tailscale") or "")
        if not ts_bin:
            return {
                "ok": True,
                "ts_installed": False,
                "ts_running": False,
                "ts_state": "NotInstalled",
                "ts_ip": "",
                "ts_hostname": self.ts_hostname,
                "ts_auth_url": "",
                "ts_auth_qr_svg": "",
                "ts_exit_node": False,
                "ts_peers_online": 0,
                "ts_error": None,
            }
        res = self._runner([ts_bin, f"--socket={TS_SOCKET}", "status", "--json"], timeout=8.0)
        if res.returncode != 0 or not (res.stdout or "").strip():
            return {
                "ok": True,
                "ts_installed": True,
                "ts_running": False,
                "ts_state": "Stopped",
                "ts_ip": "",
                "ts_hostname": self.ts_hostname,
                "ts_auth_url": self._ts_auth_url,
                "ts_auth_qr_svg": "",
                "ts_exit_node": False,
                "ts_peers_online": 0,
                "ts_error": (res.stderr or res.stdout or "").strip() or None,
            }
        try:
            data = json.loads(res.stdout)
        except ValueError:
            return {
                "ok": True,
                "ts_installed": True,
                "ts_running": False,
                "ts_state": "Unknown",
                "ts_ip": "",
                "ts_hostname": self.ts_hostname,
                "ts_auth_url": self._ts_auth_url,
                "ts_auth_qr_svg": "",
                "ts_exit_node": False,
                "ts_peers_online": 0,
                "ts_error": "Could not parse tailscale status JSON",
            }

        backend_state = str(data.get("BackendState") or "Unknown")
        self_node = data.get("Self") or {}
        ts_ips = self_node.get("TailscaleIPs") or []
        ts_ip = next((str(ip) for ip in ts_ips if ":" not in str(ip)), str(ts_ips[0]) if ts_ips else "")
        auth_url = str(data.get("AuthURL") or "")
        if backend_state == "Running":
            self._ts_auth_url = ""
            auth_url = ""
        elif auth_url:
            self._ts_auth_url = auth_url
        else:
            auth_url = self._ts_auth_url

        peers_map = data.get("Peer") or {}
        peers_online = sum(
            1 for p in peers_map.values() if isinstance(p, dict) and bool(p.get("Online"))
        )
        exit_node = bool(self_node.get("ExitNodeOption"))
        qr_svg = ""
        if auth_url:
            try:
                qr_svg = qr.render_svg(qr.encode(auth_url, level="L"), quiet=4)
            except qr.QrError:
                qr_svg = ""

        return {
            "ok": True,
            "ts_installed": True,
            "ts_running": backend_state == "Running",
            "ts_state": backend_state,
            "ts_ip": ts_ip,
            "ts_hostname": str(self_node.get("HostName") or self.ts_hostname),
            "ts_auth_url": auth_url,
            "ts_auth_qr_svg": qr_svg,
            "ts_exit_node": exit_node,
            "ts_peers_online": peers_online,
            "ts_error": None,
        }

    def tailscale_up(self) -> Dict[str, Any]:
        """Bring up Tailscale as an exit node (returns AuthURL if login is required)."""
        ts_bin = "tailscale" if self._runner is not _default_runner else (shutil.which("tailscale") or "")
        if not ts_bin:
            return {"ok": False, "error": "Tailscale is not installed in this container."}
        if self._runner is _default_runner:
            self._ensure_tailscale()
        cmd = [
            ts_bin,
            f"--socket={TS_SOCKET}",
            "up",
            f"--hostname={self.ts_hostname}",
            "--advertise-exit-node",
            "--netfilter-mode=off",
            "--accept-dns=false",
            "--timeout=6s",
        ]
        res = self._runner(cmd, timeout=12.0)
        combined = f"{res.stdout or ''}\n{res.stderr or ''}"
        match = re.search(r"https://login\.tailscale\.com/\S+", combined)
        if match:
            self._ts_auth_url = match.group(0).rstrip(".,)")
        st = self.tailscale_status()
        if not st.get("ts_running") and not st.get("ts_auth_url") and res.returncode != 0:
            st["ts_error"] = (res.stderr or res.stdout or "tailscale up failed").strip()
        return st

    def tailscale_logout(self) -> Dict[str, Any]:
        """Log out of Tailscale inside the gateway container."""
        ts_bin = "tailscale" if self._runner is not _default_runner else (shutil.which("tailscale") or "")
        if not ts_bin:
            return {"ok": False, "error": "Tailscale is not installed."}
        self._runner([ts_bin, f"--socket={TS_SOCKET}", "logout"], timeout=10.0)
        self._ts_auth_url = ""
        return self.tailscale_status()

    def _ensure_wg_keys(self) -> Dict[str, str]:
        self.wg_dir.mkdir(parents=True, exist_ok=True)
        files = {
            "server_priv": self.wg_dir / "server_private.key",
            "server_pub": self.wg_dir / "server_public.key",
            "client_priv": self.wg_dir / "client_private.key",
            "client_pub": self.wg_dir / "client_public.key",
            "psk": self.wg_dir / "preshared.key",
        }
        if not all(p.exists() for p in files.values()):
            s_priv = self._gen_wg_key()
            s_pub = self._derive_wg_pub(s_priv)
            c_priv = self._gen_wg_key()
            c_pub = self._derive_wg_pub(c_priv)
            psk = self._gen_wg_psk()
            _write_private(files["server_priv"], s_priv + "\n")
            _write_private(files["server_pub"], s_pub + "\n")
            _write_private(files["client_priv"], c_priv + "\n")
            _write_private(files["client_pub"], c_pub + "\n")
            _write_private(files["psk"], psk + "\n")
        return {k: p.read_text(encoding="utf-8").strip() for k, p in files.items()}

    def _gen_wg_key(self) -> str:
        res = self._runner(["wg", "genkey"])
        key = (res.stdout or "").strip()
        if res.returncode != 0 or not key:
            raise LinuxGatewayError(f"wg genkey failed: {(res.stderr or '').strip()}")
        return key

    def _derive_wg_pub(self, private_key: str) -> str:
        res = self._runner(["wg", "pubkey"], input_text=private_key + "\n")
        pub = (res.stdout or "").strip()
        if res.returncode != 0 or not pub:
            raise LinuxGatewayError(f"wg pubkey failed: {(res.stderr or '').strip()}")
        return pub

    def _gen_wg_psk(self) -> str:
        res = self._runner(["wg", "genpsk"])
        psk = (res.stdout or "").strip()
        if res.returncode != 0 or not psk:
            raise LinuxGatewayError(f"wg genpsk failed: {(res.stderr or '').strip()}")
        return psk

    def _ensure_wireguard(self) -> None:
        keys = self._ensure_wg_keys()
        wg_conf = self.wg_dir / f"{WG_INTERFACE}.conf"
        conf_text = (
            "[Interface]\n"
            f"PrivateKey = {keys['server_priv']}\n"
            f"ListenPort = {self.wg_port}\n\n"
            "[Peer]\n"
            f"PublicKey = {keys['client_pub']}\n"
            f"AllowedIPs = {WG_CLIENT_IP}/32\n"
        )
        for dev in self._load_devices():
            if dev["id"] != WG_DEFAULT_DEVICE and dev.get("public_key"):
                conf_text += (
                    "\n[Peer]\n"
                    f"PublicKey = {dev['public_key']}\n"
                    f"AllowedIPs = {dev['address']}/32\n"
                )
        _write_private(wg_conf, conf_text)

        self._runner(["ip", "link", "del", WG_INTERFACE])
        add = self._runner(["ip", "link", "add", WG_INTERFACE, "type", "wireguard"])
        if add.returncode != 0:
            raise LinuxGatewayError(
                f"Could not create {WG_INTERFACE}: {(add.stderr or add.stdout or '').strip()}"
            )
        setconf = self._runner(["wg", "setconf", WG_INTERFACE, str(wg_conf)])
        if setconf.returncode != 0:
            raise LinuxGatewayError(
                f"Could not configure {WG_INTERFACE}: {(setconf.stderr or setconf.stdout or '').strip()}"
            )
        self._runner(["ip", "addr", "replace", f"{WG_SERVER_IP}/24", "dev", WG_INTERFACE])
        self._runner(["ip", "link", "set", "mtu", str(WG_MTU), "up", "dev", WG_INTERFACE])
        self._wg_ready = True

    def _fw(
        self,
        argv: Sequence[str],
        *,
        input_text: Optional[str] = None,
        check: bool = True,
        required: bool = True,
    ) -> Optional[subprocess.CompletedProcess]:
        """Run one firewall command and fail loudly instead of silently.

        A non-zero exit (``check``) or an OSError (fork failure under
        ``pids_limit``, missing binary) raises so the refresh falls back to
        the closed set. ``required=False`` is for ip6tables: a host with IPv6
        disabled has no IPv6 path to protect, so its failures are only logged.
        """
        try:
            if input_text is None:
                res = self._runner(argv)
            else:
                res = self._runner(argv, input_text=input_text)
            if check and res.returncode != 0:
                detail = (res.stderr or res.stdout or "").strip().splitlines()
                raise LinuxGatewayError(
                    f"{' '.join(argv)} exited {res.returncode}" + (f": {detail[-1]}" if detail else "")
                )
        except (OSError, subprocess.SubprocessError, LinuxGatewayError) as exc:
            if required:
                raise
            print(f"{argv[0]}: {exc}; IPv6 rules not refreshed", flush=True)
            return None
        return res

    def _apply_firewall(self, *, vpn_running: bool, home: bool = False) -> None:
        """Apply NAT, TCP MSS clamping, and kill switch for wg0 and tailscale0.

        ``home=True`` is the Home Server exit: eth0 *is* the intended exit,
        so client -> eth0 forwarding and marked tunnel sockets on eth0 are
        allowed whatever the kill switch says.

        The refresh never falls open: per address family, one ``-S`` listing
        and one ``<tool>-restore --noflush`` commit set FORWARD to policy DROP,
        rebuild it and swap the FREEVPN_IN/FREEVPN_OUT chains together (plus
        NAT and the MSS clamp for IPv4), and every command is checked.
        If anything fails (a fork refused under ``pids_limit``, a broken
        iptables) the minimal closed set replaces whatever was being built,
        the error is logged and kept as ``firewall_error`` in status, and
        the watchdog retries the refresh.
        """
        self._firewall_last = (bool(vpn_running), bool(home))
        self._firewall_applied = None
        key = self._firewall_key(vpn_running=vpn_running, home=home)
        try:
            self._install_firewall(vpn_running=vpn_running, home=home)
        except (OSError, subprocess.SubprocessError, LinuxGatewayError) as exc:
            error = f"firewall refresh failed: {exc}"
            try:
                self._apply_closed_firewall()
                error += " (closed rules installed until the next refresh succeeds)"
            except (OSError, subprocess.SubprocessError, LinuxGatewayError) as closed_exc:
                error += f"; installing the closed rules failed too: {closed_exc}"
            print(error, flush=True)
            self._firewall_error = error
            return
        self._firewall_error = ""
        self._firewall_applied = key

    def _firewall_key(self, *, vpn_running: bool, home: bool) -> Tuple[bool, bool, bool]:
        """What a refresh installs: (vpn_running, home, passthrough)."""
        passthrough = bool(home) or (
            not vpn_running and (not self._killswitch or self._user_disconnected)
        )
        return (bool(vpn_running), bool(home), passthrough)

    def _apply_firewall_if_changed(self, *, vpn_running: bool, home: bool = False) -> None:
        """``_apply_firewall`` unless the same rules are already installed."""
        if (
            not self._firewall_error
            and self._firewall_applied == self._firewall_key(vpn_running=vpn_running, home=home)
        ):
            return
        self._apply_firewall(vpn_running=vpn_running, home=home)

    def _retry_firewall(self) -> bool:
        """Re-run the last failed refresh (watchdog); True once it succeeded."""
        if not self._firewall_error:
            return True
        with self._lock:
            running = self._home_mode() and bool(self._state.get("running"))
            vpn_running = self._is_openvpn_running() if not running else False
            self._apply_firewall(vpn_running=vpn_running, home=running)
            return not self._firewall_error

    def _apply_closed_firewall(self) -> None:
        """Minimal closed set: no forwarding at all, marked traffic only via tun0."""
        self._fw(["iptables", "-P", "FORWARD", "DROP"])
        self._fw(["iptables", "-F", "FORWARD"])
        self._fw(["ip6tables", "-P", "FORWARD", "DROP"], required=False)
        self._fw(["ip6tables", "-F", "FORWARD"], required=False)
        self._apply_filter_chains(passthrough=False)

    def _install_firewall(self, *, vpn_running: bool, home: bool) -> None:
        """Install the full ruleset: one ``-S`` listing and one commit per family.

        Each commit sets FORWARD's policy to DROP, flushes and refills
        FORWARD, swaps FREEVPN_IN/FREEVPN_OUT and, for IPv4, the NAT
        POSTROUTING and mangle TCPMSS rules, all inside one
        ``<tool>-restore --noflush`` transaction. The filter table is
        committed first, so a commit that fails part way never leaves
        forwarding more open than the old ruleset was; the caller then
        installs the closed set.
        """
        # Allow client -> eth0 passthrough when VPN is intentionally disconnected,
        # when the kill switch is disabled, or when the Home Server exit is the
        # chosen route. Only block client -> eth0 when the kill switch is armed
        # AND OpenVPN is connecting/switching or crashed unexpectedly.
        passthrough = home or (
            not vpn_running and (not self._killswitch or self._user_disconnected)
        )

        listing = self._filter_listing("iptables")
        if listing is None:  # unreachable: a required listing raises instead
            raise LinuxGatewayError("iptables -S gave no listing")
        chains, rules = listing
        acct_decl: List[str] = []
        forward: List[str] = []
        # FREEVPN_HOME_ACCT counts home-exit bytes and is never flushed (the
        # restore would flush it if it were declared), so its counters keep
        # counting across refreshes. Only a missing chain is declared, and
        # only missing RETURN counters are added. Its FORWARD jump goes first.
        if HOME_ACCT_CHAIN not in chains:
            acct_decl.append(f":{HOME_ACCT_CHAIN} - [0:0]")
        forward.append(f"-A FORWARD -j {HOME_ACCT_CHAIN}")
        for spec in self._home_acct_specs():
            rule = " ".join(["-A", HOME_ACCT_CHAIN, *spec])
            if HOME_ACCT_CHAIN not in chains or rule not in rules:
                forward.append(rule)
        # Forward wg0 & tailscale0 <-> tun0 and NAT out tun0.
        for client_if in CLIENT_INTERFACES:
            forward.append(f"-A FORWARD -i {client_if} -o {TUN_INTERFACE} -j ACCEPT")
            forward.append(
                f"-A FORWARD -i {TUN_INTERFACE} -o {client_if} "
                "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
            )
        nat = [f"-A POSTROUTING -o {TUN_INTERFACE} -j MASQUERADE"]
        if passthrough:
            for client_if in CLIENT_INTERFACES:
                forward.append(f"-A FORWARD -i {client_if} -o {self._eth_if} -j ACCEPT")
                forward.append(
                    f"-A FORWARD -i {self._eth_if} -o {client_if} "
                    "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
                )
            nat.append(f"-A POSTROUTING -o {self._eth_if} -j MASQUERADE")

        lines = self._filter_table_lines(
            "iptables", listing, passthrough=passthrough, forward=forward, extra_decls=acct_decl
        )
        lines += ["*nat", "-F POSTROUTING", *nat, "COMMIT"]
        # Clamp TCP MSS so double-encapsulated WireGuard/Tailscale -> OpenVPN never stalls.
        lines += [
            "*mangle",
            "-F FORWARD",
            "-A FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu",
            "COMMIT",
        ]
        self._fw(["iptables-restore", "--noflush"], input_text="\n".join(lines) + "\n")

        # Block IPv6 forwarding from clients (OpenVPN relays are IPv4-only).
        # Returning icmp6-adm-prohibited makes iOS Happy Eyeballs fall back to
        # IPv4 over tun0 immediately instead of stalling on IPv6 timeouts.
        listing6 = self._filter_listing("ip6tables")
        if listing6 is not None:
            forward6 = [
                f"-A FORWARD -i {client_if} -j REJECT --reject-with icmp6-adm-prohibited"
                for client_if in CLIENT_INTERFACES
            ]
            lines6 = self._filter_table_lines(
                "ip6tables", listing6, passthrough=passthrough, forward=forward6
            )
            self._fw(
                ["ip6tables-restore", "--noflush"], input_text="\n".join(lines6) + "\n", required=False
            )

    def _filter_listing(self, tool: str) -> Optional[Tuple[set, List[str]]]:
        """``(user chains, "-A ..." rules)`` of ``tool``'s filter table, from one ``-S``.

        The listing is the verdict on which chains and jumps exist, so the
        commit only deletes a jump that is there and never stacks a second
        one. A listing that fails (the xtables lock past its wait, a broken
        binary) is no verdict: it raises for iptables, so the refresh fails
        closed, and skips the ip6tables commit (logged).
        """
        res = self._fw([tool, "-S"], required=tool == "iptables")
        if res is None:
            return None
        chains: set = set()
        rules: List[str] = []
        for raw in (res.stdout or "").splitlines():
            parts = raw.split()
            if len(parts) >= 2 and parts[0] == "-N":
                chains.add(parts[1])
            elif parts[:1] == ["-A"]:
                rules.append(" ".join(parts))
        return chains, rules

    def _filter_table_lines(
        self,
        tool: str,
        listing: Tuple[set, List[str]],
        *,
        passthrough: bool,
        forward: Optional[List[str]] = None,
        extra_decls: Sequence[str] = (),
    ) -> List[str]:
        """The ``*filter`` section of a ``<tool>-restore --noflush`` commit.

        It (re)creates FREEVPN_IN/FREEVPN_OUT, flushes and refills them and
        puts their jumps first in INPUT/OUTPUT, so there is never a moment
        with an empty chain behind an ACCEPT policy. A jump the listing shows
        is deleted (``-D``, once per copy) before ``-I 1`` in the same commit.
        With ``forward`` the commit also sets FORWARD's policy to DROP,
        flushes it and appends those rules.
        """
        if tool == "iptables":
            in_chain, out_chain = INPUT_CHAIN, TUNNEL_OUT_CHAIN
        else:
            in_chain, out_chain = INPUT6_CHAIN, TUNNEL_OUT6_CHAIN
        _chains, rules = listing
        lines = ["*filter"]
        if forward is not None:
            lines.append(":FORWARD DROP [0:0]")
        lines.extend(extra_decls)
        lines += [f":{in_chain} - [0:0]", f":{out_chain} - [0:0]"]
        if forward is not None:
            lines.append("-F FORWARD")
        lines += [f"-F {in_chain}", f"-F {out_chain}"]
        if forward:
            lines.extend(forward)
        for parent, chain in (("INPUT", in_chain), ("OUTPUT", out_chain)):
            lines.extend([f"-D {parent} -j {chain}"] * rules.count(f"-A {parent} -j {chain}"))
            lines.append(f"-I {parent} 1 -j {chain}")
        lines.extend(" ".join(rule) for rule in self._input_chain_rules(in_chain))
        lines.extend(" ".join(rule) for rule in self._output_chain_rules(out_chain, passthrough=passthrough))
        lines.append("COMMIT")
        return lines

    def _apply_filter_chains(self, *, passthrough: bool) -> None:
        """Swap FREEVPN_IN and FREEVPN_OUT atomically, per address family (closed set)."""
        for tool in ("iptables", "ip6tables"):
            required = tool == "iptables"
            listing = self._filter_listing(tool)
            if listing is None:
                continue
            lines = self._filter_table_lines(tool, listing, passthrough=passthrough)
            self._fw([f"{tool}-restore", "--noflush"], input_text="\n".join(lines) + "\n", required=required)

    def _input_chain_rules(self, chain: str) -> List[List[str]]:
        """Keep the gateway's own services off the relay and peer interfaces.

        tun0 carries an address handed out by an untrusted relay, so nothing
        new may come in from it. WireGuard and Tailscale peers only get the
        web/ws port (every ``.conf`` holder would otherwise reach WireGuard,
        the relay and anything else listening on 0.0.0.0). Replies to the
        gateway's own connections pass; eth0 and lo are left alone.
        """
        rules = [
            ["-A", chain, "-m", "conntrack", "--ctstate", "RELATED,ESTABLISHED", "-j", "ACCEPT"],
            ["-A", chain, "-i", TUN_INTERFACE, "-j", "DROP"],
        ]
        for client_if in CLIENT_INTERFACES:
            rules.append(["-A", chain, "-i", client_if, "-p", "tcp", "--dport", str(self.web_port), "-j", "ACCEPT"])
            rules.append(["-A", chain, "-i", client_if, "-j", "DROP"])
        return rules

    def _home_acct_specs(self) -> List[List[str]]:
        specs: List[List[str]] = []
        for client_if in CLIENT_INTERFACES:
            specs.append(["-i", client_if, "-o", self._eth_if, "-j", "RETURN"])
            specs.append(["-i", self._eth_if, "-o", client_if, "-j", "RETURN"])
        return specs

    def _home_acct_bytes(self) -> Tuple[int, int]:
        """(download, upload) bytes forwarded between clients and eth0."""
        res = self._runner(["iptables", "-nvx", "-L", HOME_ACCT_CHAIN])
        if res.returncode != 0:
            return (0, 0)
        down = up = 0
        for line in (res.stdout or "").splitlines():
            fields = line.split()
            # pkts bytes target prot [opt] in out source destination
            if len(fields) < 8 or not fields[0].isdigit() or not fields[1].isdigit():
                continue
            in_if, out_if = fields[-4], fields[-3]
            count = int(fields[1])
            if in_if in CLIENT_INTERFACES and out_if == self._eth_if:
                up += count
            elif in_if == self._eth_if and out_if in CLIENT_INTERFACES:
                down += count
        return (down, up)

    def _egress_bytes(self) -> Tuple[int, int]:
        """(rx, tx) bytes through the active exit, for usage and session history.

        VPN mode reads tun0. Home mode sums the FREEVPN_HOME_ACCT counters
        (WireGuard/Tailscale clients) and Quick Tunnel + Apple Network Relay
        bytes; raw eth0 counters would double-count WireGuard's outer packets
        and web UI traffic.
        """
        if not self._home_mode():
            return _read_sys_net_bytes(TUN_INTERFACE)
        down, up = self._home_acct_bytes()
        with self._tunnel_lock:
            # Tunnel rx is what phones sent (upload); tx is what they received.
            return (down + self._tunnel_tx_bytes, up + self._tunnel_rx_bytes)

    def _output_chain_rules(self, chain: str, *, passthrough: bool) -> List[List[str]]:
        """Kernel kill switch for Quick Tunnel traffic (sing-box sockets, fwmark 0x100).

        Marked traffic may never reach loopback, this gateway's own eth0
        address, the WireGuard subnet, private, link-local or CGNAT space
        (the gateway's own services, the Docker host and the home LAN), and
        otherwise only leaves via tun0. It may use eth0 only when the VPN is
        intentionally off (or the kill switch is disabled); whatever is left
        is rejected in both states, so a locally assigned public address or
        any other interface never falls through to OUTPUT's ACCEPT policy.
        Marked IPv6 is always rejected (relays are IPv4-only). Nothing marked
        legitimately uses lo: sing-box resolves via 1.1.1.1/9.9.9.9 and the
        relay's loopback notifier is unmarked.
        """
        mark = ["-A", chain, "-m", "mark", "--mark", TUNNEL_FWMARK_MASK]
        if chain == TUNNEL_OUT6_CHAIN:
            return [[*mark, "-j", "REJECT", "--reject-with", "icmp6-adm-prohibited"]]
        reject = ["-j", "REJECT", "--reject-with", "icmp-net-prohibited"]
        rules = [[*mark, "-o", "lo", *reject]]
        if self._eth_ip:
            rules.append([*mark, "-d", f"{self._eth_ip}/32", *reject])
        for cidr in TUNNEL_PRIVATE_V4:
            rules.append([*mark, "-d", cidr, *reject])
        rules.append([*mark, "-o", TUN_INTERFACE, "-j", "ACCEPT"])
        if passthrough:
            rules.append([*mark, "-o", self._eth_if, "-j", "ACCEPT"])
        rules.append([*mark, *reject])
        return rules

    def render_client_config(
        self,
        *,
        endpoint_host: Optional[str] = None,
        dns: str = "1.1.1.1",
    ) -> Dict[str, Any]:
        """Return iPhone WireGuard .conf text, endpoint presets, and an SVG QR code."""
        with self._lock:
            keys = self._ensure_wg_keys()
            endpoint = self._wg_endpoint(endpoint_host)
            config_text = self._wg_client_config(
                keys["client_priv"], WG_CLIENT_IP, keys["server_pub"], endpoint, dns
            )
            svg = self._config_qr_svg(config_text)

            presets: List[Dict[str, str]] = []
            if self.wg_lan_host:
                presets.append(
                    {
                        "id": "lan",
                        "label": "Home Wi-Fi (LAN)",
                        "host": self.wg_lan_host,
                        "endpoint": f"{self.wg_lan_host}:{self.wg_port}",
                    }
                )
            if self.wg_public_host:
                presets.append(
                    {
                        "id": "public",
                        "label": "Public IP (Port-Forward)",
                        "host": self.wg_public_host,
                        "endpoint": f"{self.wg_public_host}:{self.wg_port}",
                    }
                )

            return {
                "ok": True,
                "endpoint": endpoint,
                "wg_port": self.wg_port,
                "server_ip": WG_SERVER_IP,
                "client_ip": WG_CLIENT_IP,
                "presets": presets,
                "config": config_text,
                "qr_svg": svg,
            }

    def _wg_endpoint(self, endpoint_host: Optional[str] = None) -> str:
        host = (endpoint_host or "").strip()
        if host:
            match = _WG_ENDPOINT_RE.match(host)
            if not match:
                raise ValueError("endpoint must be a host name or IP address, optionally with :port")
            return host if match.group(2) else f"{host}:{self.wg_port}"
        # Default to LAN IP on home Wi-Fi (Tailscale IPs cannot be used
        # as WireGuard endpoints on iOS because iOS allows only one VPN).
        host = self.wg_lan_host or self.wg_public_host or "127.0.0.1"
        if ":" in host and not host.startswith("["):
            return host
        return f"{host}:{self.wg_port}"

    @staticmethod
    def _wg_client_config(
        private_key: str, address: str, server_pub: str, endpoint: str, dns: str = "1.1.1.1"
    ) -> str:
        # Compact IPv4 WireGuard config so it fits cleanly in QR version <= 10 (L)
        # and avoids iOS IPv6 stalls on an IPv4-only server tunnel.
        return (
            "[Interface]\n"
            f"PrivateKey={private_key}\n"
            f"Address={address}/32\n"
            f"DNS={dns}\n"
            f"MTU={WG_MTU}\n"
            "[Peer]\n"
            f"PublicKey={server_pub}\n"
            f"Endpoint={endpoint}\n"
            "AllowedIPs=0.0.0.0/0\n"
            "PersistentKeepalive=25\n"
        )

    @staticmethod
    def _config_qr_svg(text: str) -> str:
        try:
            return qr.render_svg(qr.encode(text, level="L"), quiet=4)
        except qr.QrError:
            return ""

    def _wg_peer_dump(self) -> Optional[Dict[str, Tuple[int, int, int]]]:
        """``{public_key: (last_handshake, rx, tx)}`` from ``wg show dump``; None if wg0 is down."""
        res = self._runner(["wg", "show", WG_INTERFACE, "dump"])
        if res.returncode != 0:
            return None
        peers: Dict[str, Tuple[int, int, int]] = {}
        lines = [ln for ln in (res.stdout or "").splitlines() if ln.strip()]
        for line in lines[1:]:  # line 0 describes the interface itself
            fields = line.split("\t")
            try:
                handshake = int(fields[4]) if len(fields) > 4 else 0
                rx = int(fields[5]) if len(fields) > 5 else 0
                tx = int(fields[6]) if len(fields) > 6 else 0
            except ValueError:
                handshake, rx, tx = 0, 0, 0
            peers[fields[0]] = (handshake, rx, tx)
        return peers

    def wireguard_stats(self) -> Dict[str, Any]:
        """Aggregate wg0 handshake and transfer counters across every device."""
        peers = self._wg_peer_dump()
        if peers is None:
            return {
                "wg_ready": self._wg_ready,
                "wg_peer_connected": False,
                "wg_last_handshake": 0,
                "wg_rx_bytes": 0,
                "wg_tx_bytes": 0,
            }
        handshake = max((p[0] for p in peers.values()), default=0)
        connected = handshake > 0 and (time.time() - handshake) < WG_ONLINE_WINDOW
        return {
            "wg_ready": True,
            "wg_peer_connected": connected,
            "wg_last_handshake": handshake,
            "wg_rx_bytes": sum(p[1] for p in peers.values()),
            "wg_tx_bytes": sum(p[2] for p in peers.values()),
            "wg_devices_online": sum(
                1 for p in peers.values() if p[0] > 0 and (time.time() - p[0]) < WG_ONLINE_WINDOW
            ),
        }

    # -- WireGuard devices (multi-peer) --------------------------------------

    @property
    def devices_file(self) -> Path:
        return self.wg_dir / "devices.json"

    def _load_devices(self) -> List[Dict[str, Any]]:
        """Stored devices, always led by the original ``default`` peer."""
        with self._devices_lock:
            raw = gateway_store.read_json(self.devices_file, {})
            items = raw.get("devices") if isinstance(raw, dict) else None
            devices: List[Dict[str, Any]] = []
            default: Optional[Dict[str, Any]] = None
            for item in items if isinstance(items, list) else []:
                if not isinstance(item, dict) or not item.get("id"):
                    continue
                if item["id"] == WG_DEFAULT_DEVICE:
                    default = dict(item)
                elif item.get("address") and item.get("public_key") and item.get("private_key"):
                    devices.append(dict(item))
            if default is None:
                key_file = self.wg_dir / "client_public.key"
                try:
                    created = key_file.stat().st_mtime
                except OSError:
                    created = time.time()
                default = {"id": WG_DEFAULT_DEVICE, "name": WG_DEFAULT_DEVICE_NAME, "created_at": created}
            default["address"] = WG_CLIENT_IP
            return [default, *devices]

    def _save_devices(self, devices: List[Dict[str, Any]]) -> None:
        gateway_store.write_json_atomic(self.devices_file, {"devices": devices})

    @staticmethod
    def _clean_device_name(name: Any) -> str:
        # Whitespace (tabs, newlines) becomes a space before other control
        # characters are dropped, so "Mom's\tiPhone" keeps its word break.
        raw = "".join(" " if ch.isspace() else ch for ch in str(name or ""))
        text = " ".join("".join(ch for ch in raw if ch.isprintable()).split())
        if not text:
            raise ValueError("Device name is required")
        return text[:WG_DEVICE_NAME_MAX]

    def _device_view(
        self, dev: Dict[str, Any], peers: Optional[Dict[str, Tuple[int, int, int]]]
    ) -> Dict[str, Any]:
        pub = str(dev.get("public_key") or "")
        if dev["id"] == WG_DEFAULT_DEVICE:
            try:
                pub = self._ensure_wg_keys()["client_pub"]
            except (OSError, LinuxGatewayError):
                pub = ""
        handshake, rx, tx = (peers or {}).get(pub, (0, 0, 0))
        return {
            "id": dev["id"],
            "name": dev.get("name") or dev["id"],
            "address": dev["address"],
            "public_key": pub,
            "created_at": dev.get("created_at"),
            "last_handshake": handshake,
            "rx_bytes": rx,
            "tx_bytes": tx,
            "online": handshake > 0 and (time.time() - handshake) < WG_ONLINE_WINDOW,
        }

    def _find_device(self, devices: List[Dict[str, Any]], device_id: Any) -> Dict[str, Any]:
        wanted = str(device_id or "").strip()
        for dev in devices:
            if dev["id"] == wanted:
                return dev
        raise UnknownDeviceError(f"Unknown device {wanted!r}")

    def list_devices(self) -> Dict[str, Any]:
        peers = self._wg_peer_dump()
        return {"ok": True, "devices": [self._device_view(d, peers) for d in self._load_devices()]}

    def add_device(self, name: Any, *, endpoint_host: Optional[str] = None) -> Dict[str, Any]:
        """Create a WireGuard peer on the next free ``10.66.66.x`` and apply it live."""
        label = self._clean_device_name(name)
        endpoint = self._wg_endpoint(endpoint_host)  # validate before creating anything
        keys = self._ensure_wg_keys()
        with self._devices_lock:
            devices = self._load_devices()
            used = {d["address"] for d in devices}
            address = next(
                (
                    f"10.66.66.{n}"
                    for n in range(WG_DEVICE_FIRST_HOST, WG_DEVICE_LAST_HOST + 1)
                    if f"10.66.66.{n}" not in used
                ),
                None,
            )
            if address is None:
                raise ValueError("No free WireGuard addresses left in 10.66.66.0/24")
            ids = {d["id"] for d in devices}
            device_id = secrets.token_hex(4)
            while device_id in ids:
                device_id = secrets.token_hex(4)
            priv = self._gen_wg_key()
            dev = {
                "id": device_id,
                "name": label,
                "address": address,
                "public_key": self._derive_wg_pub(priv),
                "private_key": priv,
                "created_at": time.time(),
            }
            if self._wg_ready:
                res = self._runner(
                    ["wg", "set", WG_INTERFACE, "peer", dev["public_key"], "allowed-ips", f"{address}/32"]
                )
                if res.returncode != 0:
                    raise LinuxGatewayError(
                        f"wg set failed: {(res.stderr or res.stdout or '').strip()}"
                    )
            try:
                self._save_devices([*devices, dev])
            except OSError:
                if self._wg_ready:
                    self._runner(["wg", "set", WG_INTERFACE, "peer", dev["public_key"], "remove"])
                raise
        config = self._wg_client_config(priv, address, keys["server_pub"], endpoint)
        return {
            "ok": True,
            "device": self._device_view(dev, None),
            "endpoint": endpoint,
            "config": config,
            "qr_svg": self._config_qr_svg(config),
        }

    def remove_device(self, device_id: Any) -> Dict[str, Any]:
        """Delete a device and drop its peer from wg0 (the default peer stays)."""
        with self._devices_lock:
            devices = self._load_devices()
            dev = self._find_device(devices, device_id)
            if dev["id"] == WG_DEFAULT_DEVICE:
                raise ValueError("The default device cannot be removed; rename it instead")
            if self._wg_ready:
                res = self._runner(["wg", "set", WG_INTERFACE, "peer", dev["public_key"], "remove"])
                if res.returncode != 0:
                    # Keep the record so the user can retry; the peer is still live.
                    raise LinuxGatewayError(
                        f"wg set failed: {(res.stderr or res.stdout or '').strip()}"
                    )
            self._save_devices([d for d in devices if d["id"] != dev["id"]])
        return {"ok": True}

    def rename_device(self, device_id: Any, name: Any) -> Dict[str, Any]:
        label = self._clean_device_name(name)
        with self._devices_lock:
            devices = self._load_devices()
            dev = self._find_device(devices, device_id)
            dev["name"] = label
            self._save_devices(devices)
        return {"ok": True, "device": self._device_view(dev, self._wg_peer_dump())}

    def render_device_config(
        self, device_id: Any, *, endpoint_host: Optional[str] = None
    ) -> Dict[str, Any]:
        """WireGuard .conf + QR for one device; ``default`` matches :meth:`render_client_config`."""
        with self._devices_lock:
            dev = self._find_device(self._load_devices(), device_id)
        if dev["id"] == WG_DEFAULT_DEVICE:
            payload = self.render_client_config(endpoint_host=endpoint_host)
        else:
            keys = self._ensure_wg_keys()
            endpoint = self._wg_endpoint(endpoint_host)
            config = self._wg_client_config(
                dev["private_key"], dev["address"], keys["server_pub"], endpoint
            )
            payload = {"ok": True, "endpoint": endpoint, "config": config, "qr_svg": self._config_qr_svg(config)}
        slug = re.sub(r"[^A-Za-z0-9]+", "-", str(dev.get("name") or dev["id"])).strip("-").lower()
        return {
            **payload,
            "device": self._device_view(dev, None),
            "filename": f"freevpn-{slug or dev['id']}.conf",
        }

    # -- Quick Tunnel: sing-box VLESS over WebSocket --------------------------

    def _ensure_tunnel_secrets(self) -> Tuple[str, str]:
        """Return (uuid, profile_key), creating and persisting them on first use."""
        with self._tunnel_lock:
            if self._tunnel_uuid and self._profile_key:
                return self._tunnel_uuid, self._profile_key
            self.tunnel_dir.mkdir(parents=True, exist_ok=True)
            uuid_file = self.tunnel_dir / "uuid"
            key_file = self.tunnel_dir / "profile_key"
            try:
                value = uuid_file.read_text(encoding="utf-8").strip()
                self._tunnel_uuid = str(uuid.UUID(value))
            except (OSError, ValueError):
                self._tunnel_uuid = str(uuid.uuid4())
                _write_private(uuid_file, self._tunnel_uuid + "\n")
            try:
                self._profile_key = key_file.read_text(encoding="utf-8").strip()
            except OSError:
                self._profile_key = ""
            if len(self._profile_key) < 16:
                self._profile_key = secrets.token_urlsafe(24)
                _write_private(key_file, self._profile_key + "\n")
            return self._tunnel_uuid, self._profile_key

    def tunnel_uuid(self) -> str:
        """The VLESS user id sing-box accepts; the web app checks it on /ws."""
        return self._ensure_tunnel_secrets()[0]
    def profile_key(self) -> str:
        """The key phone apps put in profile URLs (``?key=``) instead of the token."""
        return self._ensure_tunnel_secrets()[1]

    def verify_profile_key(self, candidate: str) -> bool:
        _uuid, key = self._ensure_tunnel_secrets()
        if not candidate or len(str(candidate)) > 128:
            return False
        # Bytes, not str: compare_digest raises on non-ASCII text (header
        # values arrive latin-1 decoded), which must be a plain False.
        return hmac.compare_digest(
            str(candidate).encode("utf-8", "surrogateescape"), key.encode("utf-8")
        )

    def build_singbox_server_config(self) -> Dict[str, Any]:
        """sing-box v1.12 server config: VLESS/WS on localhost, direct out via fwmark."""
        tunnel_uuid, _key = self._ensure_tunnel_secrets()
        resolver = {"server": "cf-dns", "strategy": "ipv4_only"}
        return {
            "log": {"level": "warn"},
            "dns": {
                "servers": [
                    {
                        "type": "udp",
                        "tag": "cf-dns",
                        "server": "1.1.1.1",
                        "server_port": 53,
                        "routing_mark": TUNNEL_FWMARK,
                    },
                    {
                        "type": "udp",
                        "tag": "quad9-dns",
                        "server": "9.9.9.9",
                        "server_port": 53,
                        "routing_mark": TUNNEL_FWMARK,
                    },
                ],
                "final": "cf-dns",
                "strategy": "ipv4_only",
            },
            "inbounds": [
                {
                    "type": "vless",
                    "tag": "vless-ws-in",
                    "listen": "127.0.0.1",
                    "listen_port": self.tunnel_ws_port,
                    "users": [{"name": "freevpn", "uuid": tunnel_uuid}],
                    "transport": {
                        "type": "ws",
                        "path": TUNNEL_WS_PATH,
                        "max_early_data": TUNNEL_EARLY_DATA,
                        "early_data_header_name": "Sec-WebSocket-Protocol",
                    },
                }
            ],
            "outbounds": [
                {
                    "type": "direct",
                    "tag": "direct",
                    "routing_mark": TUNNEL_FWMARK,
                    "domain_resolver": dict(resolver),
                }
            ],
            "route": {
                "default_domain_resolver": dict(resolver),
                # Phones may not use the tunnel to reach the gateway itself,
                # the Docker host or the home LAN. Domains are resolved first
                # so a name pointing at a private address is caught too.
                "rules": [
                    {"action": "resolve", "strategy": "ipv4_only"},
                    {"ip_is_private": True, "action": "reject"},
                    {"ip_cidr": list(SINGBOX_REJECT_CIDRS), "action": "reject"},
                ],
                "final": "direct",
            },
        }

    @property
    def singbox_config_file(self) -> Path:
        return self.tunnel_dir / "singbox-server.json"

    def _ensure_singbox(self) -> None:
        """Write the server config and (re)start sing-box when it is not running."""
        _write_private(
            self.singbox_config_file,
            json.dumps(self.build_singbox_server_config(), indent=2) + "\n",
        )
        if self._runner is not _default_runner:
            self._singbox_ready = True
            return
        if self._singbox_proc is not None and self._singbox_proc.poll() is None:
            self._singbox_ready = True
            return
        binary = shutil.which("sing-box")
        if not binary:
            self._singbox_ready = False
            return
        log_fp = open(self.tunnel_dir / "singbox.log", "ab")
        try:
            self._singbox_proc = subprocess.Popen(
                [binary, "run", "-c", str(self.singbox_config_file)],
                stdin=subprocess.DEVNULL,
                stdout=log_fp,
                stderr=log_fp,
                close_fds=True,
                start_new_session=True,
            )
        finally:
            log_fp.close()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and self._singbox_proc.poll() is None:
            if _tcp_reachable("127.0.0.1", self.tunnel_ws_port, timeout=0.3):
                break
            time.sleep(0.2)
        self._singbox_ready = self._singbox_proc.poll() is None

    def _singbox_alive(self) -> bool:
        if self._runner is not _default_runner:
            return self._singbox_ready
        return self._singbox_proc is not None and self._singbox_proc.poll() is None

    def record_tunnel_connect(self, *, source: str = "ws", relay_active: Optional[int] = None) -> None:
        """Count a new phone tunnel stream; ``source`` is ``"ws"`` or ``"relay"``.

        A relay stream also counts in ``_relay_active_conns``, under the same
        lock acquisition: a dead relay's tunnels forgotten in between would
        otherwise leave the tunnel count one too high for good.
        ``relay_active`` is the relay's own open-tunnel count, when it sent one.
        """
        now = time.time()
        with self._tunnel_lock:
            # A connect after the tunnel went quiet is a phone (re)arriving.
            arrival = self._tunnel_active_conns == 0 and (
                not self._tunnel_last_activity
                or now - self._tunnel_last_activity >= TUNNEL_ACTIVITY_WINDOW
            )
            self._tunnel_active_conns += 1
            if source == "relay":
                self._relay_active_conns += 1
                if relay_active is not None:
                    self._sync_relay_conns(relay_active)
            self._tunnel_total_conns += 1
            self._tunnel_last_activity = now
            self._tunnel_last_traffic_at = now
        if arrival:
            self._on_phone_arrival(now, source=source)

    def _phone_connected(self, now: Optional[float] = None) -> bool:
        now = time.time() if now is None else now
        with self._tunnel_lock:
            last = self._tunnel_last_activity
            return self._tunnel_active_conns > 0 or (
                bool(last) and now - last < TUNNEL_ACTIVITY_WINDOW
            )

    def _mark_user_disconnect(self) -> None:
        """Remember an explicit disconnect so phone auto-connect backs off."""
        self._last_user_disconnect_at = time.time()
        self._disconnect_with_phone = self._phone_connected(self._last_user_disconnect_at)
        self._relay_auto_connect_blocked = True

    def _clear_relay_block(self) -> None:
        """An explicit user connect lets relay traffic auto-connect again."""
        with self._lock:
            if self._relay_auto_connect_blocked:
                self._relay_auto_connect_blocked = False
                self._save_state()

    def _auto_connect_on_client_enabled(self) -> bool:
        return bool(self._schedule.get().get("auto_connect_on_client", True))

    def _on_phone_arrival(self, now: float, *, source: str = "ws") -> bool:
        """Start the gateway VPN for a phone that just turned its tunnel on.

        Never blocks the ``/ws`` handshake: the decision is cheap and the
        connect runs on a background thread. Returns True when one started.
        An iOS relay profile stays installed and keeps sending background
        CONNECTs after the user disconnects, so relay traffic never undoes an
        explicit disconnect; only an explicit connect lifts that block.
        """
        if not self._enable_phone_auto_connect or not self._auto_connect_on_client_enabled():
            return False
        if source == "relay" and self._relay_auto_connect_blocked:
            return False
        if self._last_user_disconnect_at:
            hold = PHONE_AUTOCONNECT_HOLD if self._disconnect_with_phone else PHONE_AUTOCONNECT_COOLDOWN
            if now - self._last_user_disconnect_at < hold:
                return False
        with self._tunnel_lock:
            if self._phone_ac_pending:
                return False
            self._phone_ac_pending = True
        thread = threading.Thread(target=self._phone_auto_connect, name="freevpn-phone-arrival", daemon=True)
        self._phone_ac_thread = thread
        thread.start()
        return True

    def _vpn_idle(self) -> bool:
        """True when no tunnel is up and no connect/disconnect is in flight."""
        with self._lock:
            return not (
                self._state.get("running")
                or self._state.get("connecting")
                or self._state.get("disconnecting")
                or self._wd_reconnecting
                or (self._async_thread is not None and self._async_thread.is_alive())
                or self._is_openvpn_running()
            )

    def _phone_auto_connect(self) -> None:
        try:
            if not self._vpn_idle():
                return
            with self._lock:
                country = self._state.get("country") or "US"
                provider = self._requested_provider
            self._phone_auto_connected_at = time.time()
            target = geo.normalize_country(country)
            self._run_async(
                "freevpn-phone-connect",
                f"Phone connected. Starting {geo.country_name(target)} VPN...",
                target,
                lambda: self.connect(country=target, provider=provider, _automatic=True),
            )
        finally:
            with self._tunnel_lock:
                self._phone_ac_pending = False

    def prepare_phone(
        self,
        public_origin: str = "",
        *,
        connect: Optional[bool] = None,
        country: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Quick Tunnel import data, and warm up the VPN while the phone imports it.

        ``connect`` defaults to the ``auto_connect_on_client`` setting. The
        connect is explicit (the user tapped Import), so the post-disconnect
        cooldown does not apply; it still dials with the kill switch closed
        like every connect the gateway starts on its own.
        """
        cfg = self.render_tunnel_client_config(public_origin=public_origin)
        want = self._auto_connect_on_client_enabled() if connect is None else bool(connect)
        if not want:
            vpn = "skipped"
        elif not self._vpn_idle():
            up = self._is_openvpn_running() or self._home_mode()
            vpn = "running" if up and self._state.get("running") else "busy"
        else:
            with self._lock:
                target = geo.normalize_country(country or self._state.get("country") or "US")
                provider = self._requested_provider
            # The user tapped Import: that is an explicit request for the VPN.
            self._clear_relay_block()
            self.connect_async(country=target, provider=provider, _automatic=True)
            vpn = "starting"
        return {**cfg, "vpn": vpn, "status": self.status(check_egress=False)}

    # -- one-time pairing codes ----------------------------------------------

    def _prune_pairing_codes(self, now: float) -> None:
        for code in [c for c, exp in self._pair_codes.items() if exp <= now]:
            del self._pair_codes[code]

    def create_pairing_code(self, ttl: Any = None) -> Dict[str, Any]:
        """Mint a short-lived, single-use code that unlocks the PWA on a phone."""
        if ttl is None or ttl == "":
            seconds = PAIR_TTL_DEFAULT
        else:
            if isinstance(ttl, bool):
                raise ValueError("ttl must be a whole number of seconds")
            try:
                seconds = int(ttl)
            except (TypeError, ValueError):
                raise ValueError("ttl must be a whole number of seconds") from None
        seconds = max(PAIR_TTL_MIN, min(PAIR_TTL_MAX, seconds))
        now = time.time()
        code = secrets.token_urlsafe(24)
        with self._pair_lock:
            self._prune_pairing_codes(now)
            while len(self._pair_codes) >= PAIR_MAX_ACTIVE:
                oldest = min(self._pair_codes, key=self._pair_codes.__getitem__)
                del self._pair_codes[oldest]
            self._pair_codes[code] = now + seconds
        return {"code": code, "ttl": seconds, "expires_at": int(now + seconds)}

    def claim_pairing_code(self, code: Any) -> bool:
        """Consume ``code``: True once for a live code, False otherwise."""
        candidate = str(code or "").strip()
        if not candidate or len(candidate) > 128:
            return False
        raw = candidate.encode("utf-8")
        with self._pair_lock:
            self._prune_pairing_codes(time.time())
            match = None
            # Compare against every live code in constant time per code.
            for live in list(self._pair_codes):
                if hmac.compare_digest(live.encode("utf-8"), raw):
                    match = live
            if match is None:
                return False
            del self._pair_codes[match]
            return True

    def record_tunnel_activity(self, rx_bytes: int, tx_bytes: int) -> None:
        rx, tx = max(0, int(rx_bytes)), max(0, int(tx_bytes))
        now = time.time()
        with self._tunnel_lock:
            self._tunnel_rx_bytes += rx
            self._tunnel_tx_bytes += tx
            self._tunnel_last_activity = now
            if rx or tx:
                self._tunnel_last_traffic_at = now

    def record_tunnel_disconnect(self) -> None:
        with self._tunnel_lock:
            self._tunnel_active_conns = max(0, self._tunnel_active_conns - 1)
            self._tunnel_last_activity = time.time()

    def _phone_direct_active(self, *, vpn_off: bool, now: Optional[float] = None) -> bool:
        """True while a phone tunnel goes straight out eth0 because the VPN is off.

        Unlike ``tunnel_connected``, the tunnels a disconnect closes do not
        count, and the flag drops DIRECT_TRAFFIC_WINDOW after the last byte.
        """
        if not vpn_off or (self._killswitch and not self._user_disconnected):
            return False
        now = time.time() if now is None else now
        with self._tunnel_lock:
            if self._tunnel_active_conns > 0:
                return True
            last = self._tunnel_last_traffic_at
        since = self._last_user_disconnect_at
        if since:
            since += DIRECT_TRAFFIC_GRACE
        return last > since and now - last < DIRECT_TRAFFIC_WINDOW

    def tunnel_stats(self) -> Dict[str, Any]:
        with self._tunnel_lock:
            active = self._tunnel_active_conns
            last = self._tunnel_last_activity
            recent = bool(last) and (time.time() - last) < TUNNEL_ACTIVITY_WINDOW
            return {
                "tunnel_ready": self._singbox_alive(),
                "tunnel_connected": active > 0 or recent,
                "tunnel_active_conns": active,
                "tunnel_total_conns": self._tunnel_total_conns,
                "tunnel_last_activity": last or None,
                "tunnel_rx_bytes": self._tunnel_rx_bytes,
                "tunnel_tx_bytes": self._tunnel_tx_bytes,
                "tunnel_ws_port": self.tunnel_ws_port,
            }

    # -- Apple Network Relay: freevpn-relay (HTTP/2 CONNECT) ----------------

    @property
    def relay_secret_file(self) -> Path:
        return self.tunnel_dir / "relay_key"

    def ensure_relay_key(self) -> str:
        """Return the relay auth key, creating ``tunnel/relay_key`` (0600) once."""
        with self._tunnel_lock:
            if self._relay_secret:
                return self._relay_secret
            self.tunnel_dir.mkdir(parents=True, exist_ok=True)
            try:
                key = self.relay_secret_file.read_text(encoding="utf-8").strip()
            except OSError:
                key = ""
            if len(key) < 32:
                key = secrets.token_urlsafe(24)
                _write_private(self.relay_secret_file, key + "\n")
            self._relay_secret = key
            return key

    @property
    def relay_notify_secret_file(self) -> Path:
        return self.tunnel_dir / "relay_notify_key"

    def ensure_relay_notify_key(self) -> str:
        """Return the relay -> gateway notifier secret, creating it (0600) once.

        ``freevpn-relay`` sends it as ``X-FreeVPN-Internal-Key`` on
        ``POST /api/relay/event``. It is internal to the container and distinct
        from both the relay client key and the profile key phones hold.
        """
        with self._tunnel_lock:
            if self._relay_notify_secret:
                return self._relay_notify_secret
            self.tunnel_dir.mkdir(parents=True, exist_ok=True)
            try:
                key = self.relay_notify_secret_file.read_text(encoding="utf-8").strip()
            except OSError:
                key = ""
            if len(key) < 32:
                key = secrets.token_urlsafe(24)
                _write_private(self.relay_notify_secret_file, key + "\n")
            self._relay_notify_secret = key
            return key

    def verify_relay_notify_key(self, candidate: str) -> bool:
        key = self.ensure_relay_notify_key()
        if not candidate or len(str(candidate)) > 128:
            return False
        # Bytes, not str: compare_digest raises on non-ASCII text (header
        # values arrive latin-1 decoded), which must be a plain False.
        return hmac.compare_digest(
            str(candidate).encode("utf-8", "surrogateescape"), key.encode("utf-8")
        )

    @property
    def relay_enabled(self) -> bool:
        return bool(self.relay_host)

    def _relay_files_ready(self) -> bool:
        """Both certificate files exist and this process can read them.

        The container runs with ``cap_drop: ALL``, so root no longer reads a
        bind-mounted key owned by another uid; that used to fail silently in
        freevpn-relay, which is reported as ``relay_error`` instead.
        """
        self._relay_error = ""
        hint = (
            "make /certs readable by root inside the container (CAP_DAC_OVERRIDE is "
            "dropped): chown the files to root, or add DAC_READ_SEARCH to cap_add"
        )
        for path in (self.relay_cert, self.relay_key_file):
            try:
                is_file = path.is_file()
            except OSError as exc:
                # A 0700 directory owned by another uid cannot even be
                # searched: report it, never crash the gateway at bootstrap.
                self._relay_error = f"relay certificate not readable: {path} ({exc.strerror}; {hint})"
                return False
            if not is_file:
                return False
            if not os.access(path, os.R_OK):
                self._relay_error = f"relay certificate not readable: {path} ({hint})"
                return False
        return True

    def _relay_command(self, binary: str) -> List[str]:
        argv = [
            binary,
            "--listen", f"0.0.0.0:{self.relay_listen_port}",
            "--cert", str(self.relay_cert),
            "--key", str(self.relay_key_file),
            "--key-file", str(self.relay_secret_file),
            "--fwmark", hex(TUNNEL_FWMARK),
            "--notify-url", f"http://127.0.0.1:{self.web_port}/api/relay/event",
            "--notify-secret-file", str(self.relay_notify_secret_file),
        ]
        if self.min_relay_profile_version > 0:
            argv += ["--min-profile-version", str(self.min_relay_profile_version)]
        return argv

    def _ensure_relay(self) -> None:
        """Start freevpn-relay when a relay host and its certificate are configured."""
        if not self.relay_enabled or not self._relay_files_ready():
            self._relay_ready = False
            if self._relay_error:
                print(self._relay_error, flush=True)
            return
        self.ensure_relay_key()
        self.ensure_relay_notify_key()  # authenticates its /api/relay/event reports
        if self._runner is not _default_runner:
            self._relay_ready = True
            return
        if self._relay_proc is not None and self._relay_proc.poll() is None:
            self._relay_ready = True
            return
        binary = shutil.which(RELAY_BINARY)
        if not binary:
            self._relay_ready = False
            return
        self._forget_relay_tunnels()
        log_fp = open(self.tunnel_dir / "relay.log", "ab")
        try:
            self._relay_proc = subprocess.Popen(
                self._relay_command(binary),
                stdin=subprocess.DEVNULL,
                stdout=log_fp,
                stderr=log_fp,
                close_fds=True,
                start_new_session=True,
            )
        finally:
            log_fp.close()
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and self._relay_proc.poll() is None:
            if _tcp_reachable("127.0.0.1", self.relay_listen_port, timeout=0.3):
                break
            time.sleep(0.2)
        self._relay_ready = self._relay_proc.poll() is None

    def _sync_relay_conns(self, active: int) -> None:
        """Adopt freevpn-relay's own open-tunnel count. Caller holds ``_tunnel_lock``.

        The relay drops an event when its queue is full or the POST fails, so
        a per-event count drifts; the count it reports with each event does
        not. The difference moves the shared tunnel count with it.
        """
        delta = active - self._relay_active_conns
        self._relay_active_conns = active
        if delta:
            self._tunnel_active_conns = max(0, self._tunnel_active_conns + delta)

    def _forget_relay_tunnels(self) -> None:
        """Drop the tunnels a dead freevpn-relay still had open from the stats.

        Their disconnect events never come, so the phone would look connected
        forever: ``tunnel_connected`` and ``phone_direct_active`` stuck on, and
        no later relay connect counted as a phone arriving (auto-connect).
        A new relay process starts with no tunnels.
        """
        with self._tunnel_lock:
            stale, self._relay_active_conns = self._relay_active_conns, 0
            if stale:
                self._tunnel_active_conns = max(0, self._tunnel_active_conns - stale)

    def _relay_alive(self) -> bool:
        if not self.relay_enabled:
            return False
        if self._runner is not _default_runner:
            return self._relay_ready
        return self._relay_proc is not None and self._relay_proc.poll() is None

    def _relay_watch(self) -> None:
        """Restart freevpn-relay if it exited (e.g. a certificate appeared later)."""
        if self._runner is _default_runner and self.relay_enabled and not self._relay_alive():
            self._ensure_relay()

    def stop_relay(self) -> None:
        proc, self._relay_proc = self._relay_proc, None
        self._relay_ready = False
        if proc is None or proc.poll() is not None:
            return
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    def reset_relay_tunnels(self) -> bool:
        """SIGHUP freevpn-relay: it closes every open tunnel and keeps serving.

        Tunnels opened over the old tun0 would otherwise hang until the
        relay's 10-minute idle timeout. True when a signal was sent.
        """
        proc = self._relay_proc
        if proc is None or proc.poll() is not None:
            return False
        try:
            proc.send_signal(signal.SIGHUP)
        except OSError:
            return False
        return True

    def add_route_change_hook(self, hook: Callable[[], None]) -> None:
        """Run ``hook`` whenever tun0 goes down or a new route replaces it."""
        self._route_change_hooks.append(hook)

    def _route_changed(self) -> None:
        """Close phone tunnels bound to the old route so they reconnect now."""
        self.reset_relay_tunnels()
        for hook in list(self._route_change_hooks):
            try:
                hook()
            except Exception as exc:  # a hook must never break a disconnect
                print(f"route change hook failed: {exc}", flush=True)

    def close(self) -> None:
        """Stop background helpers started by this process (relay, threads)."""
        self.stop_relay()
        self.stop_watchdog()
        self.stop_scheduler()

    def relay_status(self) -> Dict[str, Any]:
        return {
            "relay_enabled": self.relay_enabled,
            "relay_ready": self._relay_alive(),
            "relay_error": self._relay_error if self.relay_enabled else "",
        }

    def _setup_status(self) -> Dict[str, Any]:
        """Versions the PWA checks to send a browser through Phone Setup again."""
        with self._tunnel_lock:
            outdated_at = self._relay_outdated_seen_at
        return {
            "setup_version": self.setup_version,
            "relay_profile_version": mobileconfig.PROFILE_VERSION,
            "relay_profile_outdated": bool(
                self.relay_enabled and outdated_at and time.time() - outdated_at < RELAY_OUTDATED_WINDOW
            ),
            "app_version": __version__,
        }

    def relay_config(self, public_origin: str = "") -> Dict[str, Any]:
        """What the PWA needs to offer the no-app Apple profile."""
        enabled = self.relay_enabled
        excluded = self.relay_excluded_domains(public_origin) if enabled else []
        origin = self._resolve_origin(public_origin)[0]
        _uuid, key = self._ensure_tunnel_secrets()
        return {
            "ok": True,
            "enabled": enabled,
            "ready": self._relay_alive(),
            "host": self.relay_host,
            "port": self.relay_port,
            "relay_url": mobileconfig.relay_url(self.relay_host, self.relay_port) if enabled else "",
            "mobileconfig_url": (
                f"{origin}/api/relay/apple.mobileconfig?{urllib.parse.urlencode({'key': key})}"
                if enabled
                else ""
            ),
            "excluded_domains": excluded,
            "setup_version": self.setup_version,
            "profile_version": mobileconfig.PROFILE_VERSION,
        }

    def relay_excluded_domains(self, *origins: str) -> List[str]:
        """Hosts that bypass the relay: the PWA's own hosts and FREEVPN_PUBLIC_URL.

        IP literals are left out; ``ExcludedDomains`` takes domain names.
        """
        hosts = {self.relay_host, *mobileconfig.DEFAULT_EXCLUDED_DOMAINS}
        for origin in (*origins, self.public_url):
            if not origin:
                continue
            host = urllib.parse.urlsplit(origin if "://" in origin else f"//{origin}").hostname
            try:
                hosts.add(mobileconfig.clean_hostname(host or "", allow_ip=False))
            except ValueError:
                continue
        return sorted(hosts)

    def render_apple_relay_mobileconfig(self, *origins: str) -> bytes:
        """The ``.mobileconfig``; ``origins`` are PWA origins kept off the relay."""
        if not self.relay_enabled:
            raise LookupError("Apple Network Relay is not configured (set FREEVPN_RELAY_HOST)")
        return mobileconfig.build_apple_relay_mobileconfig(
            relay_host=self.relay_host,
            relay_key=self.ensure_relay_key(),
            relay_port=self.relay_port,
            excluded_domains=self.relay_excluded_domains(*origins),
        )

    def record_relay_event(
        self,
        event: str,
        rx: Any = 0,
        tx: Any = 0,
        profile_version: Any = None,
        active: Any = None,
    ) -> None:
        """Feed a freevpn-relay event into the shared tunnel stats.

        A relay ``connect`` counts like a Quick Tunnel connect, so a phone
        arriving over Apple Network Relay triggers ``auto_connect_on_client``,
        unless the user disconnected since their last explicit connect.

        ``profile_version`` is the installed profile's version, sent with
        connects and with the byte-less ``activity`` the relay reports for a
        CONNECT it refused under ``--min-profile-version``. A version below
        :data:`mobileconfig.PROFILE_VERSION` flags ``relay_profile_outdated``
        in :meth:`status`; a current one clears it.

        ``active`` is the relay's open-tunnel count once the event happened.
        When present it is authoritative (see :meth:`_sync_relay_conns`), and
        a byte-less ``activity`` carrying only a count is the relay resending
        it after a lost event: it resyncs and counts as no activity. Relays
        that predate the field keep the per-event counting.
        """
        if event not in RELAY_EVENTS:
            raise ValueError(f"event must be one of {', '.join(RELAY_EVENTS)}")
        if profile_version is not None and (
            isinstance(profile_version, bool)
            or not isinstance(profile_version, int)
            or not 1 <= profile_version <= RELAY_PROFILE_VERSION_MAX
        ):
            raise ValueError(f"profile_version must be an integer from 1 to {RELAY_PROFILE_VERSION_MAX}")
        if active is not None and (
            isinstance(active, bool) or not isinstance(active, int) or not 0 <= active <= RELAY_ACTIVE_MAX
        ):
            raise ValueError(f"active must be an integer from 0 to {RELAY_ACTIVE_MAX}")
        counters = []
        for value in (rx, tx):
            # JSON numbers only when they are integers: json.loads also yields
            # floats, Infinity and NaN, and int(inf) raises OverflowError.
            if value is None:
                value = 0
            if isinstance(value, bool) or not isinstance(value, int):
                raise ValueError("rx and tx must be integers")
            try:
                counters.append(max(0, min(int(value), RELAY_COUNTER_MAX)))
            except (TypeError, ValueError, OverflowError):
                raise ValueError("rx and tx must be integers") from None
        rx_n, tx_n = counters
        if profile_version is not None:
            with self._tunnel_lock:
                self._relay_last_profile_version = profile_version
                if profile_version < mobileconfig.PROFILE_VERSION:
                    self._relay_outdated_seen_at = time.time()
                else:
                    self._relay_outdated_seen_at = 0.0
            if event == "activity" and not (rx_n or tx_n):
                # A refused outdated CONNECT: nothing passed, so the phone
                # must not look connected.
                return
        if event == "connect":
            self.record_tunnel_connect(source="relay", relay_active=active)
        elif event == "disconnect":
            if rx_n or tx_n:
                self.record_tunnel_activity(rx_n, tx_n)
            with self._tunnel_lock:
                # One acquisition, like record_tunnel_connect: a restart's
                # forget cannot land between the two counts.
                if self._relay_active_conns > 0:
                    self._relay_active_conns -= 1
                    self._tunnel_active_conns = max(0, self._tunnel_active_conns - 1)
                    self._tunnel_last_activity = time.time()
                # else its connect was counted by a relay process that has since died
                if active is not None:
                    self._sync_relay_conns(active)
        elif active is not None and not (rx_n or tx_n):
            with self._tunnel_lock:
                self._sync_relay_conns(active)
        else:
            self.record_tunnel_activity(rx_n, tx_n)
            if active is not None:
                with self._tunnel_lock:
                    self._sync_relay_conns(active)

    def _resolve_origin(self, public_origin: str = "") -> Tuple[str, str, str, int]:
        """Return (origin, scheme, host, port) for phone-facing tunnel URLs."""
        origin = (
            (public_origin or "").strip()
            or self.public_url
            or f"http://{self.wg_lan_host or '127.0.0.1'}:8787"
        ).rstrip("/")
        parsed = urllib.parse.urlsplit(origin if "://" in origin else f"http://{origin}")
        scheme = parsed.scheme.lower() if parsed.scheme.lower() in ("http", "https") else "http"
        host = parsed.hostname or "127.0.0.1"
        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError:
            port = 443 if scheme == "https" else 80
        host_fmt = f"[{host}]" if ":" in host else host
        default_port = 443 if scheme == "https" else 80
        netloc = host_fmt if port == default_port else f"{host_fmt}:{port}"
        return f"{scheme}://{netloc}", scheme, host, port

    def _vless_uri(self, scheme: str, host: str, port: int) -> str:
        tunnel_uuid, _key = self._ensure_tunnel_secrets()
        host_fmt = f"[{host}]" if ":" in host else host
        params = ["encryption=none"] + (
            ["security=tls", f"sni={host}", "alpn=http%2F1.1"]
            if scheme == "https"
            else ["security=none"]
        )
        params += ["type=ws", f"host={host}", "path=%2Fws%3Fed%3D2048"]
        return f"vless://{tunnel_uuid}@{host_fmt}:{port}?{'&'.join(params)}#FreeVPN"

    def render_tunnel_client_config(self, public_origin: str = "") -> Dict[str, Any]:
        """Quick Tunnel import data: vless:// link, deep links, profile URLs, and QR."""
        origin, scheme, host, port = self._resolve_origin(public_origin)
        _uuid, key = self._ensure_tunnel_secrets()
        vless_uri = self._vless_uri(scheme, host, port)
        sub_url = f"{origin}/api/tunnel/sub?key={key}"
        singbox_profile_url = f"{origin}/api/tunnel/singbox.json?key={key}"
        try:
            qr_svg = qr.render_svg(qr.encode(vless_uri, level="L"), quiet=4)
        except qr.QrError:
            qr_svg = ""
        return {
            "ok": True,
            "origin": origin,
            "host": host,
            "port": port,
            "tls": scheme == "https",
            "is_lan": _is_lan_host(host),
            "ws_path": TUNNEL_WS_PATH,
            "vless_uri": vless_uri,
            "sub_url": sub_url,
            "singbox_profile_url": singbox_profile_url,
            "deep_links": {
                "hiddify": f"hiddify://import/{sub_url}#FreeVPN",
                "streisand": f"streisand://import/{sub_url}",
                "singbox": (
                    "sing-box://import-remote-profile?url="
                    f"{urllib.parse.quote(singbox_profile_url, safe='')}#FreeVPN"
                ),
            },
            "qr_svg": qr_svg,
            **self.tunnel_stats(),
            **self.relay_status(),
        }

    def render_singbox_client_json(self, public_origin: str = "") -> Dict[str, Any]:
        """sing-box v1.12 mobile TUN profile that sends everything via the gateway."""
        _origin, scheme, host, port = self._resolve_origin(public_origin)
        tunnel_uuid, _key = self._ensure_tunnel_secrets()
        resolver = {"server": "dns-direct", "strategy": "ipv4_only"}
        try:
            is_literal = bool(ipaddress.ip_address(host))
        except ValueError:
            is_literal = False

        outbound: Dict[str, Any] = {
            "type": "vless",
            "tag": "freevpn",
            "server": host,
            "server_port": port,
            "uuid": tunnel_uuid,
            "transport": {
                "type": "ws",
                "path": TUNNEL_WS_PATH,
                "headers": {"Host": host},
                "max_early_data": TUNNEL_EARLY_DATA,
                "early_data_header_name": "Sec-WebSocket-Protocol",
            },
            "domain_resolver": dict(resolver),
        }
        if scheme == "https":
            outbound["tls"] = {"enabled": True, "server_name": host, "alpn": ["http/1.1"]}

        dns: Dict[str, Any] = {
            "servers": [
                {"type": "udp", "tag": "dns-direct", "server": "1.1.1.1", "server_port": 53},
                {
                    "type": "https",
                    "tag": "dns-proxy",
                    "server": "1.1.1.1",
                    "server_port": 443,
                    "path": "/dns-query",
                    "detour": "freevpn",
                },
            ],
            "final": "dns-proxy",
            "strategy": "ipv4_only",
        }
        route_rules: List[Dict[str, Any]] = [
            {"action": "sniff"},
            {"protocol": "dns", "action": "hijack-dns"},
            {"ip_is_private": True, "action": "route", "outbound": "direct"},
        ]
        # Keep the FreeVPN PWA itself off the tunnel so the controls keep
        # working while the gateway switches countries or the kill switch fires.
        if not is_literal:
            dns["rules"] = [{"domain": [host], "action": "route", "server": "dns-direct"}]
            route_rules.append({"domain": [host], "action": "route", "outbound": "direct"})
        elif _is_ipv4_literal(host):
            route_rules.append(
                {"ip_cidr": [f"{host}/32"], "action": "route", "outbound": "direct"}
            )

        return {
            "log": {"level": "warn"},
            "dns": dns,
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "address": ["172.19.0.1/30"],
                    "mtu": 1400,
                    "auto_route": True,
                    "strict_route": True,
                    "stack": "system",
                }
            ],
            "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
            "route": {
                "rules": route_rules,
                "final": "freevpn",
                "auto_detect_interface": True,
                "default_domain_resolver": dict(resolver),
            },
        }

    # -- discovery -----------------------------------------------------------

    def list_providers(self) -> Dict[str, Any]:
        servers, errors = vpn_providers.fetch_all_servers()
        by_prov: Dict[str, List[vpn_providers.VpnServer]] = {}
        for s in servers:
            by_prov.setdefault(s.provider, []).append(s)
        items = []
        for prov in vpn_providers.list_providers():
            pid = prov["id"] if isinstance(prov, dict) else prov.id
            pname = prov["name"] if isinstance(prov, dict) else prov.name
            pdesc = prov.get("description", "") if isinstance(prov, dict) else prov.description
            preq = bool(prov.get("requires_auth", False) if isinstance(prov, dict) else prov.requires_auth)
            group = by_prov.get(pid, [])
            countries = {s.country_code.upper() for s in group if s.country_code}
            items.append(
                {
                    "id": pid,
                    "name": pname,
                    "description": pdesc,
                    "requires_auth": preq,
                    "available": pid not in errors,
                    "server_count": len(group),
                    "country_count": len(countries),
                    "error": errors.get(pid),
                }
            )
        home = self._home_info()
        if home["available"]:
            items.insert(
                0,
                {
                    "id": HOME_PROVIDER_ID,
                    "name": HOME_PROVIDER_NAME,
                    "description": f"Direct exit through this gateway ({home['country_name']})",
                    "requires_auth": False,
                    "available": True,
                    "server_count": 1,
                    "country_count": 1,
                    "error": None,
                    "is_home": True,
                },
            )
        return {"ok": True, "providers": items}

    @staticmethod
    def _normalize_provider(provider: Optional[str]) -> Optional[str]:
        """Map ``None``/``""``/``"all"``/``"auto"`` to ``None`` (Auto routing)."""
        if provider is None or not isinstance(provider, str):
            return None
        cleaned = provider.strip().lower()
        if cleaned in ("", "all", "auto"):
            return None
        return cleaned

    def _known_provider(self, provider: Optional[str]) -> Optional[str]:
        """:meth:`_normalize_provider`, refusing ids no provider (or the Home
        Server exit) answers to with ``ValueError`` before any state changes.

        A PWA can keep a provider pinned in localStorage after an update
        removed it; dialing it used to stop the running tunnel first.
        """
        prov = self._normalize_provider(provider)
        if prov is None or prov == HOME_PROVIDER_ID or prov in vpn_providers.PROVIDERS:
            return prov
        known = ", ".join([*vpn_providers.PROVIDERS, HOME_PROVIDER_ID])
        raise ValueError(f"Unknown VPN provider {prov[:40]!r}; choose from: auto, {known}")

    def _probe_enabled(self) -> bool:
        return self._prober is not None or self._runner is _default_runner

    def _probe(
        self,
        servers: Sequence[Any],
        *,
        bad_servers: Any = (),
        max_per_provider: Optional[int] = latency.DEFAULT_MAX_PER_PROVIDER,
        force: bool = False,
        max_wait: Optional[float] = None,
        cancel_event: Optional[threading.Event] = None,
    ) -> Dict[Tuple[str, int, str], latency.ProbeResult]:
        """Probe relays (bound to eth0 so tun0 never skews RTT); cached results otherwise.

        ``max_wait`` caps the whole call and ``cancel_event`` ends it at once;
        relays still in flight then rank as unmeasured.
        """
        if not self._probe_enabled():
            return {}
        return latency.probe_servers(
            servers,
            max_per_provider=max_per_provider,
            timeout=latency.DEFAULT_PROBE_TIMEOUT,
            source_ip=self._eth_ip or None,
            bad_servers=bad_servers,
            cache=self._latency_cache,
            force=force,
            prober=self._prober,
            max_wait=max_wait,
            cancel_event=cancel_event,
        )

    def _country_latency(
        self,
        country: str,
        provider: Optional[str],
        *,
        limit: int,
        probe: bool,
        force: bool = False,
    ) -> Dict[str, Any]:
        target = geo.normalize_country(country)
        prov = self._known_provider(provider)
        with_home = prov in (None, HOME_PROVIDER_ID) and self._home_available(target)
        if prov == HOME_PROVIDER_ID:
            # The home exit is never probed over OpenVPN UDP/TCP: it is local.
            servers: List[vpn_providers.VpnServer] = []
            errors: Dict[str, str] = {}
        else:
            servers, errors = vpn_providers.fetch_all_servers(country=target, provider=prov)
        with self._lock:
            bad = set(self._state.get("bad_servers") or [])
        probes = self._latency_cache.snapshot()
        if probe and servers:
            probes.update(self._probe(servers, bad_servers=bad, force=force))
        ranked = latency.rank_servers_by_latency(
            servers,
            probes=probes,
            bad_servers=bad,
            provider_explicit=prov is not None,
        )
        cap = max(1, int(limit))
        visible = ranked[:cap]
        # One bounded batch lookup names the cities of the rows on screen.
        self._enrich_locations(visible, network=True)
        details = latency.summarize_country_providers(servers, probes=probes)
        rows = [latency.enrich_server_dict(s, probes) for s in visible]
        cities = list(vpn_providers.country_cities(servers))
        if with_home:
            details.insert(0, self._home_provider_detail())
            rows.insert(0, self._home_server_dict())
            home_city = str(self._home_info().get("city") or "").strip()
            if home_city and home_city.casefold() not in {c.casefold() for c in cities}:
                cities.insert(0, home_city)
        return {
            "ok": True,
            "country": target,
            "country_name": geo.country_name(target),
            "cities": cities,
            "providers": details,
            "best_provider": details[0]["id"] if details else None,
            "best_ping_ms": details[0]["best_ping_ms"] if details else None,
            "servers": rows[:cap],
            "provider_errors": errors,
        }

    def list_countries(self, *, provider: Optional[str] = None) -> Dict[str, Any]:
        prov = self._known_provider(provider)
        if prov == HOME_PROVIDER_ID:
            countries: List[Dict[str, Any]] = []
            errors: Dict[str, str] = {}
        else:
            countries, errors = vpn_providers.list_all_countries(
                provider=prov,
                probes=self._latency_cache.snapshot(),
                # The gateway is long-lived, so uncached relay cities are looked
                # up in the background and show up on the next listing.
                warm_locations_async=True,
            )
        home = self._home_info()
        if home["available"] and prov in (None, HOME_PROVIDER_ID):
            countries = self._merge_home_country(countries, home)
        return {
            "ok": True,
            "countries": countries,
            "provider_errors": errors,
        }

    def _merge_home_country(
        self, countries: List[Dict[str, Any]], home: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """Put the home country first, led by the ``home`` provider (0 ms)."""
        code = home["country"]
        existing = next((c for c in countries if str(c.get("code") or "").upper() == code), None)
        rest = [c for c in countries if c is not existing]
        row: Dict[str, Any] = dict(existing) if existing else {
            "code": code,
            "name": home["country_name"],
            "region": geo.country_region(code),
            "servers": 0,
            "providers": [],
            "cities": [],
            "best_speed_mbps": None,
            "provider_details": [],
        }
        cities = list(row.get("cities") or [])
        home_city = str(home.get("city") or "").strip()
        if home_city and home_city.casefold() not in {c.casefold() for c in cities}:
            cities.insert(0, home_city)
        row.update(
            {
                "servers": int(row.get("servers") or 0) + 1,
                "providers": [HOME_PROVIDER_ID]
                + [p for p in row.get("providers") or [] if p != HOME_PROVIDER_ID],
                "cities": cities,
                "provider_details": [self._home_provider_detail()]
                + [d for d in row.get("provider_details") or [] if d.get("id") != HOME_PROVIDER_ID],
                "best_provider": HOME_PROVIDER_ID,
                "best_ping_ms": 0,
                "latency_measured": True,
                "is_home": True,
                "home_city": home["city"],
            }
        )
        return [row, *rest]

    def list_servers(
        self,
        *,
        country: str = "US",
        provider: Optional[str] = None,
        limit: int = 25,
        probe: bool = False,
    ) -> Dict[str, Any]:
        """Servers for one country ranked by measured (or cached) latency.

        ``probe`` measures a few relays per provider live before ranking.
        """
        payload = self._country_latency(country, provider, limit=limit, probe=probe)
        payload.pop("best_provider", None)
        payload.pop("best_ping_ms", None)
        return payload

    def probe_country(
        self,
        country: str,
        *,
        provider: Optional[str] = None,
        force: bool = False,
    ) -> Dict[str, Any]:
        """Measure every provider's relays in one country; fastest provider first."""
        return self._country_latency(country, provider, limit=25, probe=True, force=force)

    def probe_countries(
        self,
        countries: Optional[Sequence[str]] = None,
        *,
        force: bool = False,
    ) -> Dict[str, Any]:
        """Probe one healthy relay per (country, provider) and return fresh country rows.

        Without ``countries`` the active country plus the largest ones are
        probed.  Capped at 12 countries and 24 probes so it stays quick.
        """
        servers, _errors = vpn_providers.fetch_all_servers()
        with self._lock:
            bad = set(self._state.get("bad_servers") or [])
            active = str(self._state.get("country") or "")
        wanted_codes: Optional[List[str]] = None
        if countries:
            raw_list = [countries] if isinstance(countries, str) else list(countries)
            wanted_codes = []
            for raw in raw_list:
                try:
                    wanted_codes.append(geo.normalize_country(str(raw)))
                except ValueError:
                    continue
        wanted, picks = latency.pick_country_probe_targets(
            servers,
            countries=wanted_codes,
            first=[active] if active else [],
            bad_servers=bad,
            max_countries=12,
            max_probes=24,
        )
        probed = self._probe(picks, bad_servers=bad, max_per_provider=None, force=force)
        payload = self.list_countries()
        payload["probed"] = len(probed)
        payload["probed_countries"] = wanted
        return payload

    # -- relay / egress locations ---------------------------------------------

    @staticmethod
    def _enrich_locations(
        servers: Sequence[Any], *, network: bool, timeout: float = LOCATION_LOOKUP_TIMEOUT
    ) -> None:
        """Name the city/area of ``servers`` (bounded; never raises)."""
        try:
            vpn_providers.enrich_locations(
                [s for s in servers if isinstance(s, vpn_providers.VpnServer)],
                network=network,
                timeout=timeout,
                max_lookups=LOCATION_LOOKUP_MAX,
            )
        except Exception:
            pass

    def _warm_locations(self, servers: Sequence[Any]) -> None:
        """Look up uncached relay cities on a background thread (live runner only)."""
        if self._runner is not _default_runner:
            return
        try:
            vpn_providers.warm_locations(
                [s for s in servers if isinstance(s, vpn_providers.VpnServer)]
            )
        except Exception:
            pass

    @staticmethod
    def _egress_location(info: Optional[geo.GeoInfo]) -> Tuple[str, str]:
        """``(city, region)`` of the verified exit, looked up when the probe had none."""
        if info is None:
            return "", ""
        city, region = info.city or "", info.region or ""
        if not city and info.ip:
            try:
                loc = geo.ip_location(info.ip, timeout=LOCATION_LOOKUP_TIMEOUT)
            except Exception:
                loc = None
            if loc is not None and (
                not loc.country_code
                or not info.country_code
                or loc.country_code.upper() == info.country_code.upper()
            ):
                city, region = loc.city, region or loc.region
        return city, region

    def _location_fields(self, *, alive: bool, connecting: bool) -> Dict[str, Any]:
        """City/area keys of :meth:`status` (call with ``self._lock`` held).

        ``city``/``region`` describe the verified exit.  ``server_*`` describe
        the relay being dialed or in use, so a connecting screen can already
        say where it is going.  ``location`` is the best of the two and
        ``location_source`` says which one it came from.
        """
        show_server = alive or connecting
        city = str(self._state.get("city") or "") if alive else ""
        region = str(self._state.get("region") or "") if alive else ""
        server_city = str(self._state.get("server_city") or "") if show_server else ""
        server_region = str(self._state.get("server_region") or "") if show_server else ""
        egress_location = geo.format_location(city, region)
        server_location = geo.format_location(server_city, server_region)
        if egress_location:
            location, source = egress_location, "egress"
        elif server_location:
            location, source = server_location, "server"
        else:
            location, source = "", ""
        return {
            "city": city,
            "region": region,
            "server_city": server_city,
            "server_region": server_region,
            "server_location": server_location,
            "location": location,
            "location_source": source,
        }

    # -- OpenVPN lifecycle ---------------------------------------------------

    def _read_pid(self) -> Optional[int]:
        try:
            text = self.pid_file.read_text(encoding="utf-8").strip()
            pid = int(text.split()[0])
            return pid if pid > 0 else None
        except (OSError, ValueError, IndexError):
            return None

    def _openvpn_alive(self, pid: Optional[int]) -> bool:
        """``pid`` is alive and still OpenVPN (not a reused pid after a restart)."""
        return _pid_alive(pid, comm=OPENVPN_COMM)

    def _is_openvpn_running(self) -> bool:
        return self._openvpn_alive(self._read_pid())

    def _is_tun_up(self) -> bool:
        res = self._runner(["ip", "link", "show", TUN_INTERFACE])
        return res.returncode == 0

    def _tun_routed(self) -> bool:
        """tun0 exists and carries the ``redirect-gateway def1`` routes.

        OpenVPN creates tun0 before it configures it, and until the def1 half
        routes are in, the gateway's own egress probe still leaves via eth0:
        probing then is wasted, and would wrongly verify a target that
        happens to be the home country. Fake runners only model the link.
        """
        if not self._is_tun_up():
            return False
        if self._runner is not _default_runner:
            return True
        res = self._runner(["ip", "-4", "route", "show", "dev", TUN_INTERFACE])
        if res.returncode != 0:
            return False
        return any(
            line.split()[:1] in (["0.0.0.0/1"], ["default"])
            for line in (res.stdout or "").splitlines()
        )

    def _tail_log(self, count: int = 10) -> str:
        try:
            lines = [
                ln
                for ln in self.log_file.read_text(encoding="utf-8", errors="replace").splitlines()
                if ln.strip()
            ]
            return "\n".join(lines[-count:])
        except OSError:
            return ""

    @staticmethod
    def _collect_profile_parts(
        servers: Sequence[vpn_providers.VpnServer],
        max_remotes: int = 4,
    ) -> Tuple[vpn_providers.VpnServer, Dict[str, str], str, List[Tuple[str, int, str]]]:
        """Pick the first usable server plus same-CA remotes for built-in failover.

        Lazy providers (the VPNGate mirror) fetch one profile per relay, so the
        first ``max_remotes`` candidates are resolved in parallel up front:
        one round trip instead of one per remote. Anything past them (only
        reached when some of those failed) still resolves on demand.
        """
        usable_primary: Optional[vpn_providers.VpnServer] = None
        blocks: Dict[str, str] = {}
        primary_cfg = ""
        remotes: List[Tuple[str, int, str]] = []
        resolved: Dict[int, vpn_providers.ResolvedConfig] = {}
        servers = list(servers)
        if servers:
            head = servers[0]
            ahead = [head] + (
                [s for s in servers[1:] if s.provider == head.provider][: max(0, max_remotes - 1)]
                if getattr(head, "mergeable", True)
                else []
            )
            try:
                for prefetched in vpn_providers.resolve_configs_parallel(ahead):
                    resolved[id(prefetched.server)] = prefetched
            except Exception:
                resolved = {}

        for srv in servers:
            if usable_primary is not None:
                if not usable_primary.mergeable or srv.provider != usable_primary.provider:
                    continue
            outcome = resolved.get(id(srv))
            if outcome is not None:
                if not outcome.ok:
                    continue
                raw_cfg = outcome.config
            else:
                try:
                    raw_cfg = srv.resolve_config()
                except Exception:
                    continue
            if not raw_cfg or not raw_cfg.strip():
                continue
            if any(not extract_inline_block(raw_cfg, tag) for tag in REQUIRED_INLINE_BLOCKS):
                continue
            sanitized = sanitize_ovpn_config(raw_cfg)
            host = _profile_host(srv)
            if not host:
                continue
            if usable_primary is None:
                usable_primary = srv
                primary_cfg = sanitized
                for tag in ALL_INLINE_BLOCKS:
                    blocks[tag] = extract_inline_block(sanitized, tag)
                remotes.append((host, int(srv.port), srv.proto or "udp"))
                continue
            if all(blocks[tag] == extract_inline_block(sanitized, tag) for tag in ALL_INLINE_BLOCKS):
                remotes.append((host, int(srv.port), srv.proto or "udp"))
            if len(remotes) >= max_remotes:
                break

        if usable_primary is None:
            raise LinuxGatewayError("No usable OpenVPN server configuration found for that region.")
        return usable_primary, blocks, primary_cfg, remotes

    def _build_profile(self, servers: Sequence[vpn_providers.VpnServer]) -> Tuple[vpn_providers.VpnServer, bool]:
        usable_primary, blocks, primary_cfg, remotes = self._collect_profile_parts(servers)
        requires_auth = _server_requires_auth(usable_primary)
        lines: List[str] = [
            f"# FreeVPN Linux gateway profile ({usable_primary.provider_name})",
            "",
        ]
        for tag in ALL_INLINE_BLOCKS:
            if blocks.get(tag):
                lines.append(blocks[tag])
                lines.append("")
        for host, port, proto in remotes:
            lines.append(f"remote {host} {port} {proto}")

        if requires_auth and usable_primary.provider in ("vpngate", "vpngate-mirror"):
            lines.extend(
                [
                    "client",
                    f"dev {TUN_INTERFACE}",
                    "dev-type tun",
                    "tun-mtu 1400",
                    "mssfix 1360",
                    "nobind",
                    "persist-tun",
                    "resolv-retry infinite",
                    "ping 5",
                    "ping-restart 20",
                    "data-ciphers AES-128-CBC",
                    "data-ciphers-fallback AES-128-CBC",
                    "auth SHA1",
                    "cipher AES-128-CBC",
                ]
            )
        else:
            lines.extend(
                [
                    "client",
                    f"dev {TUN_INTERFACE}",
                    "dev-type tun",
                    "mssfix 1360",
                    "nobind",
                    "persist-tun",
                    "resolv-retry infinite",
                    "ping 5",
                    "ping-restart 20",
                ]
            )
            lines.extend(_preserved_directives(primary_cfg))

        lines.extend(PROFILE_ROUTE_DIRECTIVES)
        lines.extend(f'pull-filter ignore "{option}"' for option in PULL_FILTER_IGNORES)
        lines.extend(
            [
                "auth-retry nointeract",
                f"connect-timeout {OPENVPN_CONNECT_TIMEOUT}",
                "connect-retry-max 1",
                "verb 3",
                "",
            ]
        )
        _write_private(self.profile_file, "\n".join(lines), 0o600)
        if requires_auth:
            username = str(usable_primary.username or VPNGATE_USERNAME)
            password = str(usable_primary.password or VPNGATE_PASSWORD)
            _write_private(self.creds_file, f"{username}\n{password}\n", 0o600)
        return usable_primary, requires_auth

    def render_direct_ovpn(
        self,
        country: str = "US",
        provider: Optional[str] = None,
        server_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Mobile .ovpn for OpenVPN Connect (iOS/Android) that skips the home server.

        Auto mode ranks relays by latency already measured from this gateway
        and otherwise prefers cert-only providers (Riseup, CoopVPN) so the phone
        never prompts for a login. VPNGate profiles use a bare
        ``auth-user-pass`` (OpenVPN 3 rejects inline ``<auth-user-pass>``) and
        report the public ``vpn``/``vpn`` login for the user to save once.
        VPNBook works the same way with its current rotating ``vpnbook`` login.
        """
        target = geo.normalize_country(country)
        prov = self._normalize_provider(provider)
        if prov == HOME_PROVIDER_ID or server_id == HOME_SERVER_ID:
            return {"ok": False, "error": HOME_OVPN_ERROR}
        servers, _errors = vpn_providers.fetch_all_servers(country=target, provider=prov)
        if server_id:
            servers = [s for s in servers if s.id == server_id]
        if not servers:
            if prov is None and not server_id and self._home_available(target):
                return {"ok": False, "error": HOME_OVPN_ERROR}
            return {"ok": False, "error": f"No servers available for {target}."}
        with self._lock:
            bad = set(self._state.get("bad_servers") or [])
        cached = self._latency_cache.snapshot()
        measured = any(latency.server_probe_key(s) in cached for s in servers)
        ordered = self._order_candidates(
            servers,
            bad,
            provider_explicit=prov is not None,
            probes=cached if measured else None,
            use_reported_ping=measured,
        )
        try:
            primary, blocks, primary_cfg, remotes = self._collect_profile_parts(
                ordered, max_remotes=DIRECT_OVPN_MAX_REMOTES
            )
        except LinuxGatewayError as exc:
            return {"ok": False, "error": str(exc)}

        is_volunteer = primary.provider in VOLUNTEER_PROVIDERS
        requires_login = is_volunteer or _server_requires_auth(primary)
        lines: List[str] = [
            f"# FreeVPN direct profile - {primary.provider_name} - {geo.country_name(target)}",
            "client",
            "dev tun",
            "nobind",
            "persist-key",
            "persist-tun",
            "resolv-retry infinite",
            "ping 5",
            "ping-restart 20",
            "connect-timeout 10",
            "dhcp-option DNS 1.1.1.1",
        ]
        lines.extend(f"remote {host} {port} {proto}" for host, port, proto in remotes)
        preserved = _preserved_directives(primary_cfg)
        lines.extend(preserved)
        if is_volunteer and not any(ln.lower().startswith("data-ciphers ") for ln in preserved):
            lines.append("data-ciphers AES-256-GCM:AES-128-GCM:AES-128-CBC")
        if requires_login:
            lines.append("auth-user-pass")
        lines.append("verb 3")
        for tag in ALL_INLINE_BLOCKS:
            if blocks.get(tag):
                lines.append(blocks[tag])
        config = "\n".join(lines) + "\n"

        username = str(primary.username or VPNGATE_USERNAME) if requires_login else ""
        password = str(primary.password or VPNGATE_PASSWORD) if requires_login else ""
        return {
            "ok": True,
            "country": target,
            "country_name": geo.country_name(target),
            "provider": primary.provider,
            "provider_name": primary.provider_name,
            "server": primary.ip or primary.hostname,
            "remotes": len(remotes),
            "requires_login": requires_login,
            "username": username,
            "password": password,
            "filename": f"freevpn-{target.lower()}.ovpn",
            "config": config,
        }

    def _order_candidates(
        self,
        servers: Sequence[vpn_providers.VpnServer],
        bad_servers: Any,
        provider_explicit: bool,
        *,
        probes: Optional[Dict[Tuple[str, int, str], latency.ProbeResult]] = None,
        deprioritize_relays: Sequence[str] = (),
        deprioritize_providers: Sequence[str] = (),
        use_reported_ping: bool = True,
    ) -> List[vpn_providers.VpnServer]:
        """Healthy relays first, then lowest latency; Auto mode breaks ties cert-only first."""
        return latency.rank_servers_by_latency(
            servers,
            probes=probes,
            bad_servers=bad_servers or (),
            provider_explicit=provider_explicit,
            preferred_providers=PREFERRED_AUTO_PROVIDERS,
            deprioritize_relays=deprioritize_relays,
            deprioritize_providers=deprioritize_providers,
            use_reported_ping=use_reported_ping,
        )

    @staticmethod
    def _candidate_batches(
        ordered: Sequence[vpn_providers.VpnServer],
        max_attempts: int = 3,
        stride: int = 4,
    ) -> List[List[vpn_providers.VpnServer]]:
        """Spread attempts across providers / fresh relays instead of retrying one batch.

        Each batch starts at a relay no earlier batch began with, round-robin
        over providers (in ranked order) and skipping ``stride`` relays
        within a provider since one profile merges up to that many remotes.
        """
        return latency.build_provider_batches(ordered, max_attempts=max_attempts, stride=stride)

    def _start_tcp_reachability(
        self,
        servers: Sequence[vpn_providers.VpnServer],
        known: Optional[Dict[Tuple[str, int, str], latency.ProbeResult]] = None,
    ) -> List[Tuple[vpn_providers.VpnServer, "concurrent.futures.Future[bool]"]]:
        """Start 1.5s TCP connects to the first unmeasured TCP relays; don't wait.

        connect() runs this alongside its latency probe, so the two passes
        cost one round trip instead of two. Offline (fake runner) it is a no-op.
        """
        if self._runner is not _default_runner:
            return []
        measured = known or {}
        tcp = [
            s
            for s in servers
            if (s.proto or "").lower().startswith("tcp")
            and latency.server_probe_key(s) not in measured
        ][:TCP_PROBE_MAX]
        if not tcp:
            return []
        pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=len(tcp), thread_name_prefix="freevpn-tcp-probe"
        )
        try:
            return [(s, pool.submit(_tcp_reachable, s.ip or s.hostname, int(s.port))) for s in tcp]
        finally:
            # Sockets close on their own timeout; nobody has to wait for them.
            pool.shutdown(wait=False)

    def _prioritize_reachable_tcp(
        self,
        servers: Sequence[vpn_providers.VpnServer],
        known: Optional[Dict[Tuple[str, int, str], latency.ProbeResult]] = None,
        pending: Optional[List[Tuple[vpn_providers.VpnServer, "concurrent.futures.Future[bool]"]]] = None,
    ) -> List[vpn_providers.VpnServer]:
        """Demote TCP relays that refuse a 1.5s connect so OpenVPN never waits on them.

        Relays already covered by a latency probe (``known``) are not re-probed,
        and one the probe found reachable is never demoted. ``pending`` holds
        connects started earlier by :meth:`_start_tcp_reachability`; without it
        they are started (and waited for) here.
        """
        ordered = list(servers)
        if self._runner is not _default_runner:
            return ordered
        measured = known or {}
        if pending is None:
            pending = self._start_tcp_reachability(ordered, known=measured)
        if not pending:
            return ordered
        dead = set()
        for srv, future in pending:
            probe = measured.get(latency.server_probe_key(srv))
            if probe is not None and probe.reachable is True:
                continue
            try:
                ok = future.result(timeout=TCP_PROBE_TIMEOUT + 1.0)
            except Exception:
                ok = False
            if not ok:
                dead.add(id(srv))
        if not dead:
            return ordered
        return [s for s in ordered if id(s) not in dead] + [s for s in ordered if id(s) in dead]

    def _mark_bad(self, relay: str) -> None:
        if not relay:
            return
        with self._lock:
            bad_list = list(self._state.get("bad_servers") or [])
            if relay not in bad_list:
                bad_list.append(relay)
            self._state["bad_servers"] = bad_list[-20:]

    def _stop_openvpn_process(self) -> bool:
        """Stop OpenVPN: SIGTERM, then SIGKILL after 1.5 s. True if one was running.

        Callers run it outside ``_lock`` so status polls keep answering
        while OpenVPN exits.
        """
        pid = self._read_pid()
        stopped = False
        # Only ever signal a pid that still belongs to OpenVPN.
        if pid and self._openvpn_alive(pid):
            stopped = True
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
            deadline = time.monotonic() + OPENVPN_STOP_GRACE
            while time.monotonic() < deadline and self._openvpn_alive(pid):
                time.sleep(0.05)
            if self._openvpn_alive(pid):
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
                # Give the kernel a moment to reap it and drop tun0.
                deadline = time.monotonic() + 0.5
                while time.monotonic() < deadline and self._openvpn_alive(pid):
                    time.sleep(0.05)
        try:
            self.pid_file.unlink()
        except OSError:
            pass
        return stopped

    # -- connect cancellation -----------------------------------------------

    def _cancel_connects(self) -> None:
        """Cancel every connect() in flight; call before waiting on ``_op_lock``."""
        with self._lock:
            self._connect_gen += 1
        self._cancel_wake.set()

    def _connect_cancelled(self, gen: int) -> bool:
        return self._connect_gen != gen

    def _abort_connect(self) -> Dict[str, Any]:
        """End a cancelled connect: kill the OpenVPN it started, touch no state."""
        if self._stop_openvpn_process():
            self._route_changed()
        return self.status(check_egress=False)

    def _wait_unless_cancelled(self, seconds: float, gen: int) -> bool:
        """Sleep up to ``seconds``; False as soon as the connect is cancelled."""
        end = time.monotonic() + seconds
        while not self._connect_cancelled(gen):
            left = end - time.monotonic()
            if left <= 0:
                return True
            self._cancel_wake.wait(min(0.1, left))
        return False

    def _probe_egress(self, *, fallback: bool = True) -> Optional[geo.GeoInfo]:
        """Current egress, from the egress probe or else the geo lookup.

        ``fallback=False`` (connect()'s polling loop, which retries on its own)
        skips the geo lookup when an egress probe exists: the default probe
        already raced its HTTPS sources, and the lookup asks its providers one
        after another for up to 15 s each.
        """
        if self._egress_probe is not None:
            try:
                return self._egress_probe()
            except Exception:
                if not fallback:
                    return None
        try:
            return self._geo_lookup(use_cache=False)
        except Exception:
            return None

    def connect(
        self,
        *,
        country: str = "US",
        provider: Optional[str] = None,
        server_id: Optional[str] = None,
        killswitch: Optional[bool] = None,
        index: int = 0,
        timeout: float = CONNECT_TIMEOUT,
        _from_rotate: bool = False,
        _end_reason: Optional[str] = None,
        _resume: bool = False,
        _automatic: bool = False,
    ) -> Dict[str, Any]:
        """Connect to ``country``; see :meth:`_connect`.

        Bad input (unknown country or provider) raises ``ValueError`` before
        anything changes. Any other failure past that point still settles
        the state before it propagates: ``connecting`` is cleared and the
        error recorded, or the PWA would spin on "Connecting..." forever and
        the watchdog, which waits for a connect in flight, would never step in.
        """
        gen = self._connect_gen
        geo.normalize_country(country)
        self._known_provider(provider)
        try:
            return self._connect(
                gen=gen,
                country=country,
                provider=provider,
                server_id=server_id,
                killswitch=killswitch,
                index=index,
                timeout=timeout,
                _from_rotate=_from_rotate,
                _end_reason=_end_reason,
                _resume=_resume,
                _automatic=_automatic,
            )
        except Exception as exc:
            self._settle_failed_connect(gen, exc)
            raise

    def _owns_connect(self, gen: int) -> bool:
        """This thread's connect still owns ``connecting``. Caller holds ``_lock``."""
        return (
            not self._connect_cancelled(gen)
            and bool(self._state.get("connecting"))
            and self._connect_owner is threading.current_thread()
        )

    @staticmethod
    def _connect_error_message(exc: BaseException) -> str:
        """The text a failed connect shows the user; never raw exception text."""
        if isinstance(exc, (ValueError, LinuxGatewayError, vpn_providers.VpnProviderError)):
            return str(exc)
        print(f"connect failed: {type(exc).__name__}", flush=True)
        return "Connect failed unexpectedly; see the gateway log."

    def _settle_failed_connect(self, gen: int, exc: BaseException) -> None:
        """Leave a consistent state after ``connect`` raised mid-flight."""
        with self._lock:
            if not self._owns_connect(gen):
                # disconnect() owns the state now, the tunnel came up, or a
                # newer connect started since and must not be torn down.
                return
            running_vpn = self._is_openvpn_running()
        if running_vpn:
            self._stop_openvpn_process()
            self._route_changed()
        message = self._connect_error_message(exc)
        with self._lock:
            if not self._owns_connect(gen):
                return
            self._state.update(
                {
                    "running": False,
                    "connecting": False,
                    "status_detail": "",
                    "pid": None,
                    "tunnel_if": "",
                    "egress": EGRESS_DOWN,
                    "error": message,
                }
            )
            try:
                self._apply_firewall(vpn_running=False)
            except Exception:
                pass  # recorded in firewall_error and retried by the watchdog
            self._save_state()

    def _connect(
        self,
        *,
        gen: int,
        country: str = "US",
        provider: Optional[str] = None,
        server_id: Optional[str] = None,
        killswitch: Optional[bool] = None,
        index: int = 0,
        timeout: float = CONNECT_TIMEOUT,
        _from_rotate: bool = False,
        _end_reason: Optional[str] = None,
        _resume: bool = False,
        _automatic: bool = False,
    ) -> Dict[str, Any]:
        """Connect to ``country``; Auto mode (no ``provider``) picks the fastest provider.

        Before dialing, a few relays per provider are latency-probed in
        parallel and candidates are ranked lowest RTT first. Attempts then
        round-robin across every provider in the country before giving up.
        ``_from_rotate`` (set by :meth:`rotate`) deprioritizes relays and, in
        Auto mode, providers already visited by earlier rotations.
        ``_end_reason`` overrides how an open history session is closed.
        ``_resume`` (boot reconnect of a tunnel the last run had armed) keeps
        the kill switch closed while dialing instead of passthrough, and so
        does ``_automatic``: a connect nobody pressed a button for (phone
        arrival, boot schedule, phone setup) must not open wg0 -> eth0 for the
        dial, and a failed dial stays closed. Only an explicit user connect
        from an idle gateway keeps passthrough while dialing.

        ``provider="home"``, or Auto mode for the home server's own country,
        uses the Home Server exit (:meth:`_connect_home`) instead of OpenVPN.

        A user disconnect cancels a connect in flight (see
        :meth:`_cancel_connects`): it stops at its next checkpoint, kills any
        OpenVPN it started and returns without touching the state that
        :meth:`disconnect` then settles.
        """
        target = geo.normalize_country(country)
        prov = self._normalize_provider(provider)
        if not _automatic and not _resume and not self._wd_reconnecting:
            # A user connect (Home Server exit included) lifts the relay block.
            self._clear_relay_block()
        if (
            prov == HOME_PROVIDER_ID
            or server_id == HOME_SERVER_ID
            or (prov is None and not server_id and self._home_available(target))
        ):
            return self._connect_home(
                explicit=prov == HOME_PROVIDER_ID,
                killswitch=killswitch,
                _end_reason=_end_reason,
                _gen=gen,
            )
        with self._op_lock:
            if self._connect_cancelled(gen) or (self._wd_reconnecting and self._user_disconnected):
                # The user disconnected while this connect waited its turn.
                return self.status(check_egress=False)
            self._cancel_wake.clear()
            with self._lock:
                was_home = self._home_mode() and bool(self._state.get("running"))
                if killswitch is not None:
                    self._killswitch = bool(killswitch)
                was_running = self._is_openvpn_running()
                self._requested_provider = prov
                self._state["requested_provider"] = prov or ""
                self._state["auto_provider"] = prov is None
                if not _from_rotate:
                    self._rotation_providers.pop(target, None)
                    self._rotation_relays.pop(target, None)
                self._state["running"] = False
                self._state["connecting"] = True
                self._connect_owner = threading.current_thread()
                self._state["disconnecting"] = False
                self._state["status_detail"] = f"Fetching {geo.country_name(target)} servers..."
                self._state["error"] = None
                self._state["country"] = target
                self._state["country_name"] = geo.country_name(target)
                self._state["server_city"] = ""
                self._state["server_region"] = ""
                self._state["killswitch"] = self._killswitch
                self._end_session(
                    _end_reason
                    or ("watchdog" if self._wd_reconnecting else "rotate" if _from_rotate else "switch")
                )
                self._state["mode"] = ""
                self._state["region"] = ""
                if _resume:
                    self._resume_country = None
                elif _automatic:
                    self._user_disconnected = False
                elif not self._wd_reconnecting:
                    # A watchdog failover, boot resume or automatic connect
                    # keeps the kill switch armed; a user connect from an idle
                    # gateway keeps passthrough while dialing.
                    self._user_disconnected = not was_running
                bad = set(self._state.get("bad_servers") or [])
            # Outside _lock: status polls keep answering while OpenVPN exits.
            if self._stop_openvpn_process() or was_home:
                self._route_changed()
            with self._lock:
                self._apply_firewall(vpn_running=False)

            servers, _errors = vpn_providers.fetch_all_servers(
                country=target, provider=prov
            )
            if self._connect_cancelled(gen):
                return self.status(check_egress=False)
            if not servers:
                with self._lock:
                    if self._connect_cancelled(gen):
                        return self.status(check_egress=False)
                    self._state["connecting"] = False
                    self._state["status_detail"] = ""
                    self._state["running"] = False
                    self._state["error"] = f"No servers available for {target}."
                    self._save_state()
                return self.status(check_egress=False)

            if server_id:
                matched = [s for s in servers if s.id == server_id]
                if not matched:
                    with self._lock:
                        if self._connect_cancelled(gen):
                            return self.status(check_egress=False)
                        self._state["connecting"] = False
                        self._state["status_detail"] = ""
                        self._state["running"] = False
                        self._state["error"] = f"Server {server_id} not found for {target}."
                        self._save_state()
                    return self.status(check_egress=False)
                candidate_batches = [matched]
                probes: Dict[Tuple[str, int, str], latency.ProbeResult] = self._latency_cache.snapshot()
            else:
                dep_providers: List[str] = []
                dep_relays: List[str] = []
                if _from_rotate:
                    with self._lock:
                        dep_providers, dep_relays = latency.rotation_exclusions(
                            servers,
                            visited_providers=(
                                self._rotation_providers.get(target, []) if prov is None else []
                            ),
                            visited_relays=self._rotation_relays.get(target, []),
                            bad_servers=bad,
                        )
                        if prov is None:
                            self._rotation_providers[target] = list(dep_providers)
                        self._rotation_relays[target] = list(dep_relays)
                probes = self._latency_cache.snapshot()
                pending_tcp: Optional[List[Tuple[vpn_providers.VpnServer, Any]]] = None
                if self._probe_enabled():
                    with self._lock:
                        self._state["status_detail"] = (
                            f"Testing latency for {geo.country_name(target)} providers..."
                        )
                    # The TCP reachability pass runs alongside the latency
                    # probe (one round trip, not two), over the relays the
                    # cached ranking puts first.
                    pending_tcp = self._start_tcp_reachability(
                        self._order_candidates(
                            servers,
                            bad,
                            provider_explicit=prov is not None,
                            probes=probes,
                            deprioritize_relays=dep_relays,
                            deprioritize_providers=dep_providers,
                        ),
                        known=probes,
                    )
                    # Visited relays are sampled last so the next hop gets
                    # measured. A dead relay costs at most the wait cap, and
                    # a disconnect ends the probe at once.
                    probes.update(
                        self._probe(
                            servers,
                            bad_servers=set(bad) | set(dep_relays),
                            max_wait=CONNECT_PROBE_MAX_WAIT,
                            cancel_event=self._cancel_wake,
                        )
                    )
                    if self._connect_cancelled(gen):
                        return self.status(check_egress=False)
                ordered = self._order_candidates(
                    servers,
                    bad,
                    provider_explicit=prov is not None,
                    probes=probes,
                    deprioritize_relays=dep_relays,
                    deprioritize_providers=dep_providers,
                )
                if not _from_rotate and int(index) > 0:
                    start_idx = int(index) % len(ordered)
                    ordered = ordered[start_idx:] + ordered[:start_idx]
                ordered = self._prioritize_reachable_tcp(ordered, known=probes, pending=pending_tcp)
                # Every provider in the country gets a turn before giving up.
                max_attempts = max(4, len({s.provider for s in ordered}))
                candidate_batches = self._candidate_batches(ordered, max_attempts=max_attempts)

            # Name each first-choice relay's city so the connecting screen can
            # say where it is dialing. Only the cache is read here: a lookup
            # never delays the dial. Uncached relays are looked up in the
            # background and named on a later attempt or connect.
            first_choices = [batch[0] for batch in candidate_batches if batch]
            self._enrich_locations(first_choices, network=False)
            self._warm_locations(first_choices)

            per_attempt_timeout = (
                max(5.0, float(timeout))
                if len(candidate_batches) == 1
                else max(5.0, min(18.0, float(timeout)))
            )
            last_error = f"Could not connect to {target}."

            for attempt_idx, batch in enumerate(candidate_batches, start=1):
                if self._connect_cancelled(gen):
                    return self.status(check_egress=False)
                try:
                    primary, requires_auth = self._build_profile(batch)
                except LinuxGatewayError as exc:
                    last_error = str(exc)
                    continue

                # A background warm-up may have named this relay by now.
                self._enrich_locations([primary], network=False)
                probe = probes.get(latency.server_probe_key(primary))
                measured_rtt: Optional[int] = (
                    int(probe.latency_ms)
                    if probe is not None and probe.reachable is True and probe.latency_ms
                    else None
                )
                target_place = primary.location
                with self._lock:
                    self._state["server_city"] = primary.city
                    self._state["server_region"] = primary.region
                    where = f" in {target_place}" if target_place else ""
                    if measured_rtt is not None:
                        self._state["status_detail"] = (
                            f"Connecting to {primary.provider_name}{where} ({measured_rtt} ms)..."
                        )
                    else:
                        self._state["status_detail"] = (
                            f"Connecting to {primary.provider_name}{where} "
                            f"({attempt_idx}/{len(candidate_batches)})..."
                        )

                try:
                    self.log_file.write_text("", encoding="utf-8")
                except OSError:
                    pass

                cmd = [
                    self.openvpn_bin,
                    "--daemon",
                    "freevpn-gw",
                    "--script-security",
                    "1",
                    "--writepid",
                    str(self.pid_file),
                    "--log-append",
                    str(self.log_file),
                    "--config",
                    str(self.profile_file),
                ]
                if requires_auth:
                    cmd.extend(["--auth-user-pass", str(self.creds_file)])
                    cmd.extend(["--data-ciphers-fallback", "AES-128-CBC"])

                res = self._runner(cmd, timeout=15.0)
                if self._connect_cancelled(gen):
                    return self._abort_connect()
                if res.returncode != 0:
                    detail = (res.stderr or res.stdout or self._tail_log(5)).strip()
                    last_error = detail or f"OpenVPN exited with code {res.returncode}"
                    self._stop_openvpn_process()
                    continue

                deadline = time.monotonic() + per_attempt_timeout
                pid: Optional[int] = None
                tun_up = False
                egress_info: Optional[geo.GeoInfo] = None

                while time.monotonic() < deadline:
                    if pid is None:
                        pid = self._read_pid()
                    elif not self._openvpn_alive(pid):
                        break
                    if not tun_up:
                        tun_up = self._tun_routed()
                    if tun_up:
                        # Each pass already retries, so a failed probe is not
                        # followed by the slow sequential geo fallback.
                        info = self._probe_egress(fallback=False)
                        if info is not None:
                            egress_info = info
                            if info.country_code.upper() == target:
                                break
                    if not self._wait_unless_cancelled(TUN_POLL_INTERVAL, gen):
                        break
                if self._connect_cancelled(gen):
                    return self._abort_connect()

                if pid and self._openvpn_alive(pid) and tun_up and egress_info and egress_info.country_code.upper() == target:
                    egress_city, egress_region = self._egress_location(egress_info)
                    with self._lock:
                        # Checked under _lock: disconnect_async() bumps the
                        # generation under it, so a disconnect is never lost.
                        cancelled = self._connect_cancelled(gen)
                        if not cancelled:
                            self._finish_connect(
                                pid=pid,
                                target=target,
                                prov=prov,
                                primary=primary,
                                egress_info=egress_info,
                                egress_city=egress_city,
                                egress_region=egress_region,
                                measured_rtt=measured_rtt,
                                index=int(index) + (attempt_idx - 1),
                            )
                    if cancelled:
                        return self._abort_connect()
                    # Tunnels opened before tun0 existed used another route.
                    self._route_changed()
                    return self.status(check_egress=False)

                self._stop_openvpn_process()
                self._mark_bad(_relay_key(primary))
                if not tun_up:
                    tail = self._tail_log(3)
                    last_error = tail or f"Could not connect via {primary.hostname or primary.ip}"
                else:
                    observed = (
                        f"{egress_info.ip} ({egress_info.country_code})"
                        if egress_info is not None
                        else "unknown"
                    )
                    last_error = f"Egress was {observed}, expected {target}. Try another server."

            with self._lock:
                if self._connect_cancelled(gen):
                    return self.status(check_egress=False)
                self._state.update(
                    {
                        "running": False,
                        "connecting": False,
                        "status_detail": "",
                        "pid": None,
                        "tunnel_if": "",
                        "egress": EGRESS_DOWN,
                        "server_city": "",
                        "server_region": "",
                        "error": last_error,
                    }
                )
                self._apply_firewall(vpn_running=False)
                self._save_state()
            return self.status(check_egress=False)

    def _finish_connect(
        self,
        *,
        pid: int,
        target: str,
        prov: Optional[str],
        primary: vpn_providers.VpnServer,
        egress_info: geo.GeoInfo,
        egress_city: str,
        egress_region: str,
        measured_rtt: Optional[int],
        index: int,
    ) -> None:
        """Record a verified tunnel as running. Caller holds ``_lock``."""
        self._user_disconnected = False
        self._wd_last_rx = 0
        self._wd_last_rx_change = time.monotonic()
        self._wd_probe_failures = 0
        if not self._wd_reconnecting:
            self._wd_retries = 0
        self._apply_firewall(vpn_running=True)
        self._state.update(
            {
                "running": True,
                "connecting": False,
                "status_detail": "",
                "pid": pid,
                "country": target,
                "country_name": geo.country_name(target),
                "provider": primary.provider,
                "provider_name": primary.provider_name,
                "server": primary.ip or primary.hostname,
                "hostname": primary.hostname or primary.ip,
                "ip": egress_info.ip,
                "city": egress_city,
                "region": egress_region,
                "server_city": primary.city,
                "server_region": primary.region,
                "egress": EGRESS_US,
                "ping_ms": measured_rtt
                or getattr(primary, "ping_ms", None)
                or getattr(primary, "ping", None),
                "measured_ping_ms": measured_rtt,
                "requested_provider": prov or "",
                "auto_provider": prov is None,
                "speed_mbps": primary.speed_mbps,
                "tunnel_if": TUN_INTERFACE,
                "connected_at": time.time(),
                "killswitch": self._killswitch,
                "error": None,
                "index": index,
                "mode": "vpn",
            }
        )
        self._save_state()
        self._start_session(
            target,
            primary.provider,
            primary.ip or primary.hostname,
            city=egress_city or primary.city,
            region=egress_region if egress_city else primary.region,
        )

    def _connect_home(
        self,
        *,
        explicit: bool,
        killswitch: Optional[bool] = None,
        _end_reason: Optional[str] = None,
        _gen: Optional[int] = None,
    ) -> Dict[str, Any]:
        """Route clients straight out this gateway's eth0 (the Home Server exit).

        Ends any OpenVPN session, opens the firewall for client -> eth0 (the
        kill switch does not apply: eth0 is the chosen exit) and opens a
        history session. ``explicit`` pins ``provider="home"``; otherwise the
        user stays in Auto mode for the home country. A user disconnect
        while it probes the egress cancels it, like :meth:`connect`.
        """
        gen = self._connect_gen if _gen is None else _gen
        with self._op_lock:
            if self._connect_cancelled(gen):
                return self.status(check_egress=False)
            self._cancel_wake.clear()
            with self._lock:
                if killswitch is not None:
                    self._killswitch = bool(killswitch)
                    self._state["killswitch"] = self._killswitch
                home = self._home_info()
                if not home["available"]:
                    reason = (
                        "Home Server exit is turned off (FREEVPN_HOME_ENABLE=0)."
                        if not home["enabled"]
                        else "Home Server location is unknown; set FREEVPN_HOME_COUNTRY "
                        "or restart the gateway while it is online."
                    )
                    self._state.update({"connecting": False, "status_detail": "", "error": reason})
                    self._save_state()
                    return self.status(check_egress=False)
                target = home["country"]
                self._requested_provider = HOME_PROVIDER_ID if explicit else None
                self._state["requested_provider"] = self._requested_provider or ""
                self._state["auto_provider"] = not explicit
                self._rotation_providers.pop(target, None)
                self._rotation_relays.pop(target, None)
                home_place = geo.format_location(home["city"], home["region"])
                self._connect_owner = threading.current_thread()
                self._state.update(
                    {
                        "running": False,
                        "connecting": True,
                        "disconnecting": False,
                        "status_detail": (
                            f"Switching to {HOME_PROVIDER_NAME} in {home_place}..."
                            if home_place
                            else f"Switching to {HOME_PROVIDER_NAME} exit..."
                        ),
                        "error": None,
                        "country": target,
                        "country_name": home["country_name"],
                        "server_city": home["city"],
                        "server_region": home["region"],
                    }
                )
                self._end_session(_end_reason or "switch")
                # eth0 is the exit now, so the kill switch has nothing to guard:
                # treat it like an intentional VPN-off for the watchdog.
                self._user_disconnected = True
                self._wd_retries = 0
                self._wd_probe_failures = 0
                self._state["mode"] = "home"
            # Outside _lock: status polls keep answering while OpenVPN exits.
            stopped = self._stop_openvpn_process()
            with self._lock:
                self._apply_firewall(vpn_running=False, home=True)
            if stopped:
                self._route_changed()

            # Network probe outside _lock so status() stays responsive.
            info = self._probe_egress()
            observed = str(getattr(info, "country_code", "") or "").upper() if info else ""
            if info is not None and (not observed or observed == target):
                self._remember_home_egress(info)
            home = self._home_info()
            with self._lock:
                if self._connect_cancelled(gen):
                    return self.status(check_egress=False)
                if info is not None and observed and observed != target:
                    egress = EGRESS_NOT_US
                    detail = (
                        f"Egress {info.ip} geolocates to {observed}, not {target}; "
                        "set FREEVPN_HOME_COUNTRY if the home location is wrong."
                    )
                else:
                    egress = EGRESS_US if observed else EGRESS_UNKNOWN
                    detail = ""
                ip = (info.ip if info is not None else "") or home["ip"]
                self._state.update(
                    {
                        "running": True,
                        "connecting": False,
                        "disconnecting": False,
                        "status_detail": "",
                        "mode": "home",
                        "pid": None,
                        "provider": HOME_PROVIDER_ID,
                        "provider_name": HOME_PROVIDER_NAME,
                        "country": target,
                        "country_name": home["country_name"],
                        "city": home["city"],
                        "region": home["region"],
                        "server_city": home["city"],
                        "server_region": home["region"],
                        "ip": ip,
                        "server": ip or "home",
                        "hostname": self.relay_host or ip or "home",
                        "egress": egress,
                        "egress_detail": detail,
                        "ping_ms": 0,
                        "measured_ping_ms": 0,
                        "speed_mbps": None,
                        "tunnel_if": self._eth_if,
                        "connected_at": time.time(),
                        "killswitch": self._killswitch,
                        "error": None,
                        "index": 0,
                    }
                )
                self._save_state()
                self._start_session(
                    target,
                    HOME_PROVIDER_ID,
                    ip or "home",
                    city=home["city"],
                    region=home["region"],
                )
            return self.status(check_egress=False)

    def disconnect(self) -> Dict[str, Any]:
        # Cancel a connect in flight first, or this waits on _op_lock until
        # every one of its dial attempts has run.
        self._cancel_connects()
        locked = self._op_lock.acquire(timeout=DISCONNECT_LOCK_WAIT)
        try:
            return self._disconnect_now()
        finally:
            if locked:
                self._op_lock.release()

    def _disconnect_now(self) -> Dict[str, Any]:
        """Tear the tunnel down. Callers cancelled connects first."""
        with self._lock:
            self._user_disconnected = True
            self._mark_user_disconnect()
            self._wd_retries = 0
            self._wd_probe_failures = 0
            self._state["disconnecting"] = True
            self._state["running"] = False
            self._state["connecting"] = False
            self._state["status_detail"] = "Stopping VPN tunnel..."
            self._end_session("disconnect")
            was_vpn = self._state.get("mode") == "vpn"
            self._state["mode"] = ""
        # Outside _lock: status polls keep answering while OpenVPN exits.
        if self._stop_openvpn_process() or was_vpn:
            # Phone tunnels bound to tun0 would hang until they time out.
            self._route_changed()
        with self._lock:
            # disconnect_async() usually installed these rules already.
            self._apply_firewall_if_changed(vpn_running=False)
            self._state.update(
                {
                    "running": False,
                    "connecting": False,
                    "disconnecting": False,
                    "status_detail": "",
                    "pid": None,
                    "tunnel_if": "",
                    "ip": "",
                    "city": "",
                    "region": "",
                    "server_city": "",
                    "server_region": "",
                    "egress_detail": "",
                    "egress": EGRESS_DOWN,
                    "connected_at": None,
                    "error": None,
                }
            )
            self._save_state()
        return self.status(check_egress=False)

    def disconnect_async(self, *, delay: float = 0.25) -> Dict[str, Any]:
        """Return clean disconnecting status immediately, then stop OpenVPN.

        When the user taps Disconnect from their iPhone while routing through
        tun0 -> Cloudflare Tunnel -> this gateway, tearing down tun0 before
        flushing the HTTP 200 response severs the response TCP socket and
        triggers a spurious network error in Safari. Delaying the OpenVPN
        teardown by ~250ms lets the HTTP response arrive cleanly first.
        A connect in flight is cancelled now, not after the delay.
        """
        self._cancel_connects()
        with self._lock:
            self._user_disconnected = True
            self._mark_user_disconnect()
            self._apply_firewall(vpn_running=False)
            self._state.update(
                {
                    "running": False,
                    "connecting": False,
                    "disconnecting": True,
                    "status_detail": "Stopping VPN tunnel...",
                    "ip": "",
                    "city": "",
                    "region": "",
                    "egress": EGRESS_DOWN,
                    "connected_at": None,
                    "error": None,
                }
            )
            snapshot = self.status(check_egress=False)

        def _worker() -> None:
            if delay > 0:
                time.sleep(delay)
            self.disconnect()

        threading.Thread(target=_worker, name="freevpn-disconnect", daemon=True).start()
        return snapshot

    def rotate(
        self,
        *,
        country: Optional[str] = None,
        provider: Optional[str] = None,
        _end_reason: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Move to the next relay; Auto mode moves to the next fastest provider.

        ``provider=None`` keeps the user's mode (Auto or the pinned provider),
        never the provider Auto happened to land on, so Auto keeps rotating
        across every provider in the country and wraps around cleanly.
        The Home Server exit has a single direct route, so rotating it is a
        no-op that reports :data:`HOME_ROTATE_MESSAGE`.
        """
        if country:
            geo.normalize_country(country)
        if provider is not None:
            self._known_provider(provider)
        noop = self._home_rotate_noop(country, provider)
        if noop is not None:
            return noop
        with self._lock:
            target = (
                geo.normalize_country(country)
                if country
                else (self._state.get("country") or "US")
            )
            prov = (
                self._normalize_provider(provider)
                if provider is not None
                else self._requested_provider
            )
            next_index = int(self._state.get("index", 0)) + 1
            current_relay = str(self._state.get("server") or "")
            current_provider = str(self._state.get("provider") or "")
            if (self._state.get("country") or "US") == target:
                if current_relay:
                    relays = [r for r in self._rotation_relays.get(target, []) if r != current_relay]
                    self._rotation_relays[target] = (relays + [current_relay])[-64:]
                if prov is None and current_provider:
                    provs = [p for p in self._rotation_providers.get(target, []) if p != current_provider]
                    self._rotation_providers[target] = provs + [current_provider]
        if _end_reason:
            return self.connect(
                country=target, provider=prov, index=next_index, _from_rotate=True, _end_reason=_end_reason
            )
        return self.connect(country=target, provider=prov, index=next_index, _from_rotate=True)

    def _home_rotate_noop(
        self, country: Optional[str], provider: Optional[str]
    ) -> Optional[Dict[str, Any]]:
        """Status + message when a rotate would only re-pick the Home Server exit."""
        with self._lock:
            if not self._home_mode() or not self._state.get("running"):
                return None
            home_country = self._state.get("country") or ""
            if country and geo.normalize_country(country) != home_country:
                return None
            prov = self._normalize_provider(provider)
            if provider is not None and prov not in (None, HOME_PROVIDER_ID):
                return None
            # rotate_async's worker arrives here with connecting=True set.
            self._state.update({"connecting": False, "status_detail": ""})
            return {**self.status(check_egress=False), "ok": True, "rotated": False, "message": HOME_ROTATE_MESSAGE}

    # -- async connect/rotate ------------------------------------------------

    def _run_async(self, name: str, detail: str, target: Optional[str], fn: Callable[[], Any]) -> Dict[str, Any]:
        """Mark the gateway as connecting, run ``fn`` on a daemon thread, return now."""
        with self._lock:
            if self._async_thread is not None and self._async_thread.is_alive():
                return self.status(check_egress=False)
            self._state.update(
                {"connecting": True, "disconnecting": False, "status_detail": detail, "error": None}
            )
            if target:
                self._state["country"] = target
                self._state["country_name"] = geo.country_name(target)
            snapshot = self.status(check_egress=False)
            gen = self._connect_gen

            def _worker() -> None:
                if self._connect_cancelled(gen):
                    return  # the user disconnected before this thread ran
                try:
                    fn()
                except Exception as exc:  # surface failures to the UI, opaquely
                    with self._lock:
                        if not self._owns_connect(gen):
                            # connect() settled it already, or a disconnect or
                            # a newer connect owns the state now.
                            return
                    message = self._connect_error_message(exc)
                    with self._lock:
                        if self._owns_connect(gen):
                            self._state.update(
                                {"connecting": False, "status_detail": "", "error": message}
                            )

            self._async_thread = threading.Thread(target=_worker, name=name, daemon=True)
            self._connect_owner = self._async_thread
            self._async_thread.start()
            return snapshot

    def connect_async(
        self,
        *,
        country: str = "US",
        provider: Optional[str] = None,
        server_id: Optional[str] = None,
        killswitch: Optional[bool] = None,
        index: int = 0,
        _resume: bool = False,
        _automatic: bool = False,
    ) -> Dict[str, Any]:
        target = geo.normalize_country(country)
        prov = self._known_provider(provider)
        if not _automatic and not _resume:
            self._clear_relay_block()
        detail = f"Fetching {geo.country_name(target)} servers..."
        if prov == HOME_PROVIDER_ID or server_id == HOME_SERVER_ID or (
            prov is None and not server_id and self._home_available(target)
        ):
            home = self._home_info()
            if home["available"]:
                target = home["country"]
                detail = f"Switching to {HOME_PROVIDER_NAME} exit..."
        return self._run_async(
            "freevpn-connect",
            detail,
            target,
            lambda: (
                # Only a boot resume or an automatic connect carries the private
                # kwargs, so ordinary callers (and their tests) see the public
                # signature.
                self.connect(
                    country=target,
                    provider=provider,
                    server_id=server_id,
                    killswitch=killswitch,
                    index=index,
                    _end_reason="restart",
                    _resume=True,
                )
                if _resume
                else self.connect(
                    country=target,
                    provider=provider,
                    server_id=server_id,
                    killswitch=killswitch,
                    index=index,
                    _automatic=True,
                )
                if _automatic
                else self.connect(
                    country=target,
                    provider=provider,
                    server_id=server_id,
                    killswitch=killswitch,
                    index=index,
                )
            ),
        )

    def rotate_async(
        self,
        *,
        country: Optional[str] = None,
        provider: Optional[str] = None,
    ) -> Dict[str, Any]:
        target = geo.normalize_country(country) if country else None
        if provider is not None:
            self._known_provider(provider)
        noop = self._home_rotate_noop(target, provider)
        if noop is not None:
            return noop
        return self._run_async(
            "freevpn-rotate",
            "Switching to another server...",
            target,
            lambda: self.rotate(country=target, provider=provider),
        )

    # -- health watchdog -----------------------------------------------------

    def _start_watchdog(self) -> None:
        if self._watchdog_thread is not None and self._watchdog_thread.is_alive():
            return
        self._watchdog_stop.clear()

        def _loop() -> None:
            while not self._watchdog_stop.wait(WATCHDOG_INTERVAL):
                try:
                    self._watchdog_tick()
                except Exception:
                    pass

        self._watchdog_thread = threading.Thread(target=_loop, name="freevpn-watchdog", daemon=True)
        self._watchdog_thread.start()

    def stop_watchdog(self) -> None:
        self._watchdog_stop.set()

    def _watchdog_busy(self) -> bool:
        """A connect, disconnect or async job is in flight. Caller holds ``_lock``."""
        return bool(
            self._state.get("connecting")
            or self._state.get("disconnecting")
            or (self._async_thread is not None and self._async_thread.is_alive())
        )

    def _watchdog_stale(self, tunnel: Any) -> bool:
        """The user acted since the tick judged ``tunnel``. Caller holds ``_lock``."""
        return bool(
            self._user_disconnected
            or self._home_mode()
            or self._watchdog_busy()
            or self._state.get("connected_at") != tunnel
        )

    def _watchdog_failover(self, reason: str, tunnel: Any = None) -> str:
        """Blacklist the active relay and reconnect to the next one in the same country.

        ``tunnel`` is the ``connected_at`` the tick judged. The tick probes
        the egress outside every lock, for seconds, so a user disconnect or
        connect may have happened since: then the verdict is stale and the
        watchdog stands down instead of blacklisting the relay and redialing
        over the user's choice.
        """
        with self._lock:
            if self._watchdog_stale(tunnel):
                return "idle"
            if self._wd_retries >= WATCHDOG_MAX_RETRIES:
                if not self._state.get("error"):
                    self._state["error"] = (
                        f"{reason}; {WATCHDOG_MAX_RETRIES} automatic reconnects failed. "
                        "Pick another country or server."
                    )
                return "gave_up"
            self._wd_retries += 1
            self._wd_probe_failures = 0
            country = self._state.get("country") or "US"
            index = int(self._state.get("index", 0)) + 1
            dead = str(self._state.get("server") or "")
            self._state["status_detail"] = "Relay dropped — reconnecting..."
            self._wd_reconnecting = True
        self._mark_bad(dead)
        try:
            self.connect(country=country, provider=self._requested_provider, index=index)
        finally:
            with self._lock:
                self._wd_reconnecting = False
        return "reconnect"

    def _watchdog_tick(self) -> str:
        """One health check; returns the action taken (for logs and tests)."""
        if self._runner is _default_runner and self._singbox_proc is not None and not self._singbox_alive():
            self._ensure_singbox()
        if self._firewall_error and not self._retry_firewall():
            return "firewall_retry"

        with self._lock:
            busy = self._watchdog_busy()
            if self._home_mode():
                # eth0 is the exit: nothing to fail over to, never dial OpenVPN.
                return "home"
            if self._user_disconnected or busy:
                return "idle"
            proc_alive = self._is_openvpn_running()
            tun_up = proc_alive and self._is_tun_up()
            country = str(self._state.get("country") or "US").upper()
            tunnel = self._state.get("connected_at")

        if not tun_up:
            return self._watchdog_failover("Relay dropped", tunnel)

        rx, _tx = _read_sys_net_bytes(TUN_INTERFACE)
        now = time.monotonic()
        with self._lock:
            if rx > self._wd_last_rx:
                self._wd_last_rx = rx
                self._wd_last_rx_change = now
                self._wd_probe_failures = 0
                self._wd_retries = 0
                return "healthy"
            if now - self._wd_last_rx_change < WATCHDOG_PROBE_INTERVAL:
                return "healthy"
            self._wd_last_rx_change = now

        info = self._probe_egress()
        if info is not None and info.country_code.upper() == country:
            with self._lock:
                self._wd_probe_failures = 0
                self._wd_retries = 0
            return "healthy"
        with self._lock:
            if self._watchdog_stale(tunnel):
                return "idle"
            self._wd_probe_failures += 1
            failures = self._wd_probe_failures
        if failures < 2:
            return "probe_failed"
        return self._watchdog_failover("Relay stopped passing traffic", tunnel)

    # -- session history + data usage ----------------------------------------

    def _sample_usage(self) -> None:
        """Credit exit bytes since the last sample to the open session and today."""
        with self._usage_lock:
            if self._history.active is None:
                self._usage_last = None
                return
            try:
                rx, tx = self._egress_bytes()
            except (OSError, subprocess.SubprocessError):
                # A fork refused under pids_limit (home mode reads iptables):
                # keep the baseline and credit the bytes on the next sample.
                # Raising here would strand a disconnect mid-way.
                return
            last = self._usage_last
            self._usage_last = (rx, tx)
            if last is None or rx < last[0] or tx < last[1]:
                # No baseline yet, or tun0 was recreated (counters went
                # backwards): re-baseline instead of crediting the whole
                # counter, which may hold bytes from before this session.
                return
            d_rx, d_tx = rx - last[0], tx - last[1]
            if d_rx or d_tx:
                try:
                    self._history.add_bytes(d_rx, d_tx)
                    self._usage.add(d_rx, d_tx)
                except OSError:
                    pass  # accounting is best-effort; never break status/history

    def _start_session(
        self, country: str, provider: str, server: str, *, city: str = "", region: str = ""
    ) -> None:
        # Baseline and session open under one lock so a concurrent scheduler
        # sample cannot see "no active session" and wipe the fresh baseline.
        with self._usage_lock:
            self._usage_last = self._egress_bytes()
            try:
                self._history.start(
                    country=country, provider=provider, server=server, city=city, region=region
                )
            except OSError:
                pass  # history is best-effort; never fail a working connection

    def _end_session(self, reason: str) -> None:
        """Close the open history session (no-op when none); call before tun0 goes away."""
        with self._usage_lock:
            if self._history.active is None:
                return
            self._sample_usage()
            try:
                self._history.end(reason)
            except OSError:
                pass
            self._usage_last = None

    def history(self, *, limit: int = 50) -> Dict[str, Any]:
        """Newest-first sessions (the live one first, ``ended_at=None``) plus totals."""
        self._sample_usage()
        snap = self._history.snapshot(limit=max(0, min(int(limit), gateway_store.HISTORY_MAX_SESSIONS)))
        usage = self._usage.summary(days=1)
        snap["totals"]["usage"] = {
            "today_rx": usage["today"]["rx"],
            "today_tx": usage["today"]["tx"],
            "month_rx": usage["month"]["rx"],
            "month_tx": usage["month"]["tx"],
        }
        return {"ok": True, **snap}

    def clear_history(self) -> Dict[str, Any]:
        """Forget finished sessions; the live session and usage counters are kept."""
        self._history.clear()
        return {"ok": True}

    def usage(self, *, days: int = 30) -> Dict[str, Any]:
        self._sample_usage()
        return {"ok": True, **self._usage.summary(days=max(1, min(int(days), 366)))}

    # -- schedule: timed auto-rotate, quiet hours, boot auto-connect ----------

    def get_schedule(self) -> Dict[str, Any]:
        return {"ok": True, **self._schedule.get()}

    def update_schedule(self, patch: Dict[str, Any]) -> Dict[str, Any]:
        fields = ("auto_rotate_minutes", "auto_connect", "quiet_hours", "auto_connect_on_client")
        return {"ok": True, **self._schedule.update({k: patch[k] for k in fields if k in patch})}

    def _start_scheduler(self) -> None:
        if self._scheduler_thread is not None and self._scheduler_thread.is_alive():
            return
        self._scheduler_stop.clear()

        def _loop() -> None:
            while not self._scheduler_stop.wait(SCHEDULER_INTERVAL):
                try:
                    self._scheduler_tick()
                except Exception:
                    pass

        self._scheduler_thread = threading.Thread(target=_loop, name="freevpn-scheduler", daemon=True)
        self._scheduler_thread.start()

    def stop_scheduler(self) -> None:
        self._scheduler_stop.set()

    def _scheduler_tick(self, now: Optional[float] = None) -> str:
        """Sample usage, then rotate when the auto-rotate interval has elapsed.

        Returns the action taken (for tests): ``off``, ``idle``, ``quiet``,
        ``waiting`` or ``rotate``.
        """
        self._relay_watch()
        self._sample_usage()
        sched = self._schedule.get()
        minutes = int(sched.get("auto_rotate_minutes") or 0)
        if minutes <= 0:
            return "off"
        now = time.time() if now is None else now
        with self._lock:
            busy = bool(
                self._state.get("connecting")
                or self._state.get("disconnecting")
                or self._wd_reconnecting
                or (self._async_thread is not None and self._async_thread.is_alive())
            )
            if self._home_mode() and self._state.get("running"):
                return "home"  # a single direct exit: nothing to rotate to
            if self._user_disconnected or busy or not self._state.get("running"):
                return "idle"
            connected_at = float(self._state.get("connected_at") or now)
        if gateway_store.in_quiet_hours(sched.get("quiet_hours") or {}, now):
            return "quiet"
        if now - connected_at < minutes * 60:
            return "waiting"
        self._run_async(
            "freevpn-auto-rotate",
            "Auto-rotating to a fresh server...",
            None,
            lambda: self.rotate(_end_reason="auto_rotate"),
        )
        return "rotate"

    def _maybe_auto_connect(self) -> bool:
        """Start the boot auto-connect from the schedule, unless already connected."""
        ac = self._schedule.get().get("auto_connect") or {}
        if not ac.get("enabled") or self._is_openvpn_running():
            return False
        country = ac.get("country") or "US"
        try:
            provider = self._known_provider(ac.get("provider"))
        except ValueError:
            provider = None  # saved before an update removed it: Auto, not a failed boot
        ac = {**ac, "provider": provider}
        if self._resume_country is not None:
            # The resume rides along so the kill switch stays closed while dialing.
            self.connect_async(country=country, provider=ac.get("provider"), _resume=True)
        else:
            self.connect_async(country=country, provider=ac.get("provider"), _automatic=True)
        return True

    # -- favorites -----------------------------------------------------------

    @staticmethod
    def _favorite_label(country: str, provider: Optional[str]) -> str:
        name = geo.country_name(country)
        if not provider:
            return name
        if provider == HOME_PROVIDER_ID:
            return f"{name} - {HOME_PROVIDER_NAME}"
        prov = vpn_providers.PROVIDERS.get(provider)
        return f"{name} - {getattr(prov, 'name', provider)}"

    def list_favorites(self) -> Dict[str, Any]:
        return {"ok": True, "favorites": self._favorites.list()}

    def update_favorites(self, body: Dict[str, Any]) -> Dict[str, Any]:
        action = str(body.get("action") or "").strip().lower()
        if action == "add":
            items = self._favorites.add(
                country=body.get("country"), provider=body.get("provider"), label=body.get("label")
            )
        elif action == "remove":
            items = self._favorites.remove(country=body.get("country"), provider=body.get("provider"))
        else:
            raise ValueError('action must be "add" or "remove"')
        return {"ok": True, "favorites": items}

    def set_killswitch(self, enabled: bool) -> Dict[str, Any]:
        with self._lock:
            self._killswitch = bool(enabled)
            self._state["killswitch"] = self._killswitch
            self._apply_firewall(
                vpn_running=self._is_openvpn_running(),
                home=self._home_mode() and bool(self._state.get("running")),
            )
            self._save_state()
            return self.status(check_egress=False)

    def speedtest(self, timeout: float = 15.0) -> Dict[str, Any]:
        info = self._probe_egress()
        t0 = time.monotonic()
        try:
            req = urllib.request.Request(
                SPEEDTEST_URL, headers={"User-Agent": "us-proxy-gateway/2.4"}
            )
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                t_first = time.monotonic()
                data = resp.read()
                t_end = time.monotonic()
        except (urllib.error.URLError, OSError, ValueError) as exc:
            return {"ok": False, "error": f"Speed test failed: {exc}"}

        elapsed = max(0.001, t_end - t_first)
        mbps = round((len(data) * 8.0) / (elapsed * 1_000_000.0), 2)
        latency_ms = round((t_first - t0) * 1000.0, 1)
        return {
            "ok": True,
            "download_mbps": mbps,
            "latency_ms": latency_ms,
            "bytes": len(data),
            "ip": info.ip if info else self._state.get("ip", ""),
            "country_code": info.country_code if info else self._state.get("country", ""),
        }

    def _status_tailscale(self) -> Dict[str, Any]:
        """Tailscale fields for status(); no subprocess while Tailscale is off."""
        if self._ts_proc is None and not self._tailscale_enabled():
            return {"ts_installed": False, "ts_running": False, "ts_state": "Disabled"}
        return self.tailscale_status()

    def status(self, *, check_egress: bool = False) -> Dict[str, Any]:
        """Gateway status for the PWA. ``check_egress`` refreshes the exit IP first.

        The egress probe can take seconds (longer when its HTTPS sources
        stall and the geo lookup falls back provider by provider), so it runs
        before ``_lock`` is taken: a Disconnect tapped meanwhile is not held up.
        """
        if check_egress:
            self._refresh_egress()
        return self._status()

    def _refresh_egress(self) -> None:
        """Probe the exit outside ``_lock``; store it only if the same tunnel is still up."""
        with self._lock:
            up = bool(self._state.get("running")) and not (
                self._state.get("connecting") or self._state.get("disconnecting")
            )
            tunnel = self._state.get("connected_at")
            home_mode = self._home_mode()
        if not up:
            return
        info = self._probe_egress()
        if info is None:
            return
        with self._lock:
            if (
                not self._state.get("running")
                or self._state.get("connecting")
                or self._state.get("disconnecting")
                or self._state.get("connected_at") != tunnel
            ):
                return  # the tunnel changed while we probed: the answer is stale
            self._state["ip"] = info.ip
            city, region = self._egress_location(info)
            if city or (not home_mode and not self._state.get("city")):
                self._state["city"] = city
                self._state["region"] = region

    def _status(self) -> Dict[str, Any]:
        # `tailscale status` can take seconds: never run it under _lock.
        ts = self._status_tailscale()
        with self._lock:
            connecting = bool(self._state.get("connecting"))
            disconnecting = bool(self._state.get("disconnecting"))
            home_mode = self._home_mode()
            verified_running = bool(self._state.get("running"))
            if home_mode:
                # The Home Server exit is eth0 itself: no OpenVPN pid or tun0.
                alive = bool(verified_running and not connecting and not disconnecting)
            else:
                proc_alive = self._is_openvpn_running()
                try:
                    tun_up = self._is_tun_up() if proc_alive else False
                except (OSError, subprocess.SubprocessError):
                    # `ip` could not run (fork refused under pids_limit, or it
                    # hung): no verdict, so the last one stands rather than a
                    # 500 or a healthy tunnel marked dropped.
                    tun_up = proc_alive and verified_running
                # Only report running when OpenVPN is alive, tun0 actually exists,
                # egress was verified, and no connect/disconnect transition is active.
                alive = bool(
                    verified_running
                    and proc_alive
                    and tun_up
                    and not connecting
                    and not disconnecting
                )
            if verified_running and not connecting and not disconnecting and not alive:
                self._state.update(
                    {
                        "running": False,
                        "pid": None,
                        "tunnel_if": "",
                        "egress": EGRESS_DOWN,
                        "connected_at": None,
                    }
                )
                self._end_session("dropped")
                self._apply_firewall(vpn_running=False)
                self._save_state()

            try:
                bytes_in, bytes_out = self._egress_bytes() if alive else (0, 0)
            except (OSError, subprocess.SubprocessError):
                bytes_in, bytes_out = 0, 0
            if alive:
                mode = "home" if home_mode else "vpn"
            else:
                mode = "idle"
            try:
                wg = self.wireguard_stats()
            except (OSError, subprocess.SubprocessError):
                wg = {
                    "wg_ready": self._wg_ready,
                    "wg_peer_connected": False,
                    "wg_last_handshake": 0,
                    "wg_rx_bytes": 0,
                    "wg_tx_bytes": 0,
                }
            return {
                "ok": True,
                "running": alive,
                "connecting": connecting,
                "disconnecting": disconnecting,
                "status_detail": self._state.get("status_detail", ""),
                "pid": self._read_pid() if alive and not home_mode else None,
                "mode": mode,
                "country": self._state.get("country", "US"),
                "country_name": self._state.get("country_name", "United States"),
                "provider": self._state.get("provider", ""),
                "provider_name": self._state.get("provider_name", ""),
                "server": self._state.get("server", ""),
                "hostname": self._state.get("hostname", ""),
                "ip": self._state.get("ip", "") if alive else "",
                **self._location_fields(alive=alive, connecting=connecting),
                "egress": self._state.get("egress", EGRESS_DOWN) if alive else EGRESS_DOWN,
                "egress_detail": self._state.get("egress_detail", "") if alive else "",
                "ping_ms": self._state.get("ping_ms"),
                "measured_ping_ms": self._state.get("measured_ping_ms"),
                "requested_provider": self._requested_provider or "",
                "auto_provider": self._requested_provider is None,
                "speed_mbps": self._state.get("speed_mbps"),
                "tunnel_if": (self._eth_if if home_mode else TUN_INTERFACE) if alive else "",
                "bytes_in": bytes_in,
                "bytes_out": bytes_out,
                "connected_at": self._state.get("connected_at") if alive else None,
                "killswitch": self._killswitch,
                "error": self._state.get("error"),
                "firewall_error": self._firewall_error,
                "home_exit": self._home_info(),
                **wg,
                "ts_installed": ts.get("ts_installed", False),
                "ts_running": ts.get("ts_running", False),
                "ts_state": ts.get("ts_state", ""),
                "ts_ip": ts.get("ts_ip", ""),
                "ts_hostname": ts.get("ts_hostname", self.ts_hostname),
                "ts_exit_node": ts.get("ts_exit_node", False),
                "reconnecting": self._wd_reconnecting,
                "auto_connect_on_client": self._auto_connect_on_client_enabled(),
                "phone_auto_connected_at": self._phone_auto_connected_at,
                **self.tunnel_stats(),
                "phone_direct_active": self._phone_direct_active(
                    vpn_off=not alive and not connecting and not disconnecting
                ),
                **self.relay_status(),
                **self._setup_status(),
            }
