"""Async HTTP/HTTPS forward proxy with pool, Tor, auto and direct upstreams.

``CONNECT`` tunnels retry the next candidate upstream *before* the 200
response is relayed to the client, so a dead proxy never breaks an already
established tunnel.  Failures after 200 are treated as a closed stream.

The listener also speaks SOCKS5 (RFC 1928 ``CONNECT``, with optional RFC 1929
username/password): a first byte of ``0x05`` selects SOCKS, anything else is
parsed as HTTP.  ``socks_port`` adds a second listener with the same handler.
Every destination goes through a :class:`~us_proxy.routing.RuleSet` that picks
``proxy`` / ``direct`` / ``block``.  Requests addressed to the proxy itself
serve ``/proxy.pac`` and the ``/__us-proxy/`` JSON endpoints (stats, rules,
route).

Destinations are canonicalised before routing (``127.1`` is ``127.0.0.1``) and
clients that are not on this host may not use the proxy as a pivot into the
host itself, link-local or (unless ``allow_lan_destinations``) private ranges;
``direct`` connections re-check every resolved address so a public name that
resolves to an internal address is refused too.
"""

from __future__ import annotations

import asyncio
import atexit
import base64
import errno
import hmac
import ipaddress
import json
import os
import re
import signal
import socket
import struct
import subprocess
import time
import urllib.parse
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Collection, Dict, List, Optional, Sequence, Tuple, Union

from .pool import ProxyPool, cache_file
from .proxy_stats import ProxyStats
from .routing import Decision, RuleSet
from .tor_backend import DEFAULT_SOCKS_PORT, TorBackend

__all__ = [
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "STATE_DIR",
    "STATE_FILE",
    "MODES",
    "ProxyServerError",
    "PortInUseError",
    "UpstreamError",
    "Socks5Error",
    "USProxyServer",
    "socks5_connect",
    "parse_credentials",
    "fetch_stats",
    "normalize_destination",
    "process_start_time",
    "read_state",
    "clear_state",
    "run_server",
]

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080
MODES = frozenset({"auto", "pool", "tor", "direct"})

STATE_DIR = Path.home() / ".us-proxy"
STATE_FILE = STATE_DIR / "proxy.state"

HEAD_TIMEOUT = 30.0
BODY_TIMEOUT = 60.0
UPSTREAM_TIMEOUT = 10.0
MAX_BODY_BYTES = 4 * 1024 * 1024
MAX_CONNECT_ATTEMPTS = 5
RELAY_CHUNK = 65536
# Resource caps: total and per-peer concurrent connections, and how long an
# established tunnel may sit with no bytes in either direction.
MAX_CONNECTIONS = 512
MAX_CONNECTIONS_PER_PEER = 64
IDLE_TIMEOUT = 600.0
OVERLOAD_PEEK_TIMEOUT = 1.0

LOCAL_PREFIX = "/__us-proxy/"
PAC_PATHS = frozenset({"/proxy.pac", "/wpad.dat"})
PAC_CONTENT_TYPE = "application/x-ns-proxy-autoconfig"
AUTH_REALM = "us-proxy"
_SAFE_AUTHORITY = re.compile(r"^[A-Za-z0-9.\-:\[\]]+$")
# RFC 7230 token (header field names).
_HEADER_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
# Characters that can appear in the IPv4 shorthands ``inet_aton`` accepts
# (``127.1``, ``0x7f000001``, ``0177.0.0.1``); used as a pre-filter so host
# names are never handed to ``inet_aton``, which tolerates trailing garbage.
_IPV4_NUMERIC = re.compile(r"^[0-9A-Fa-fx.]+$")
# One DNS label: letters, digits, underscores and inner hyphens, at most 63
# characters.  Underscores are not valid in host names (RFC 1123) but are
# legal DNS labels (RFC 2181); browsers and curl accept them, so we do too.
_HOST_LABEL = re.compile(r"^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$")
# What the upstream request builders accept as a host: a bare literal.
_CLEAN_HOST = re.compile(r"^[A-Za-z0-9._\-:]+$")
# RFC 7230 Content-Length: one or more digits, no sign, no whitespace.  Capped
# at 18 digits so the value always fits a 64-bit integer.
_CONTENT_LENGTH = re.compile(r"^[0-9]{1,18}$")
# RFC 1918, CGNAT and IPv6 ULA: reachable from the proxy host's LAN only.
_LAN_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
)
# "This network" (RFC 1122): never a destination, treated like 0.0.0.0.
_THIS_NETWORK = ipaddress.ip_network("0.0.0.0/8")

HOP_BY_HOP = {
    "connection",
    "proxy-connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-authenticate",
    "te",
    "trailer",
    "upgrade",
}

SOCKS5_REPLIES = {
    1: "general SOCKS server failure",
    2: "connection not allowed by ruleset",
    3: "network unreachable",
    4: "host unreachable",
    5: "connection refused",
    6: "TTL expired",
    7: "command not supported",
    8: "address type not supported",
}


class ProxyServerError(RuntimeError):
    """Base error for the proxy server."""


class PortInUseError(ProxyServerError):
    """Raised when the listen address is already taken."""


class UpstreamError(ProxyServerError):
    """Raised when no upstream can serve a request."""


class Socks5Error(UpstreamError):
    """Raised when the SOCKS5 handshake fails."""


class _BodyTooLarge(Exception):
    """A chunked request body grew past ``MAX_BODY_BYTES``."""


# ---------------------------------------------------------------------------
# request parsing helpers
# ---------------------------------------------------------------------------


class _Headers:
    def __init__(self, items: Sequence[Tuple[str, str]]) -> None:
        self._items = list(items)

    def get(self, name: str, default: Optional[str] = None) -> Optional[str]:
        wanted = name.lower()
        for key, value in self._items:
            if key.lower() == wanted:
                return value
        return default

    def get_all(self, name: str) -> List[str]:
        wanted = name.lower()
        return [value for key, value in self._items if key.lower() == wanted]

    def items(self) -> List[Tuple[str, str]]:
        return list(self._items)


@dataclass
class _Request:
    method: str
    target: str
    version: str
    headers: _Headers

    @property
    def is_connect(self) -> bool:
        return self.method == "CONNECT"


def _parse_request(raw: bytes) -> _Request:
    text = raw.decode("latin-1")
    lines = text.split("\r\n")
    request_line = lines[0].strip() if lines else ""
    parts = request_line.split()
    if len(parts) != 3:
        raise ValueError("Malformed request line")
    method, target, version = parts
    if not version.upper().startswith("HTTP/"):
        raise ValueError("Malformed request line")
    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        name, separator, value = line.partition(":")
        if not separator:
            raise ValueError("Malformed header line")
        name, value = name.strip(), value.strip()
        # Only CRLF terminates a line here; a bare LF or CR left inside a
        # name or value would be re-emitted verbatim and read as a line
        # break by the next hop (header injection past our hop-by-hop
        # filtering).
        if not _HEADER_TOKEN.match(name):
            raise ValueError(f"Invalid header name {name!r}")
        if any(ch in value for ch in "\r\n\x00"):
            raise ValueError(f"Invalid characters in header {name}")
        headers.append((name, value))
    return _Request(method.upper(), target, version, _Headers(headers))


def _split_host_port(value: str, default_port: int) -> Tuple[str, int]:
    """Split ``host``, ``host:port`` or ``[v6]:port`` (no DNS lookup)."""
    text = (value or "").strip()
    if not text:
        return "", default_port
    if text.startswith("["):
        host, _, rest = text.partition("]")
        host = host[1:]
        if rest.startswith(":"):
            _, _, port_text = rest.partition(":")
            try:
                return host, int(port_text)
            except ValueError:
                return host, default_port
        return host, default_port
    if text.count(":") > 1:
        # A bare IPv6 literal ("::1", "2001:db8::1") carries no port; only the
        # bracketed form above can.
        return text, default_port
    host, separator, port_text = text.rpartition(":")
    if separator and port_text.isdigit():
        # ":443" has no host; report it empty so callers reject it.
        return host, int(port_text)
    return text, default_port


def _format_host_port(host: str, port: int) -> str:
    """Format ``host:port``, bracketing IPv6 literals."""
    formatted = f"[{host}]" if ":" in host and not host.startswith("[") else host
    return f"{formatted}:{port}"


def parse_credentials(value: str | Tuple[str, str] | None) -> Optional[Tuple[str, str]]:
    """Parse ``user:pass`` into ``(user, pass)``; ``None``/empty disables auth."""
    if value is None or value == "":
        return None
    if isinstance(value, tuple):
        user, password = value
    else:
        user, separator, password = str(value).partition(":")
        if not separator:
            raise ValueError("proxy credentials must look like user:pass")
    if not user:
        raise ValueError("proxy credentials need a non-empty user name")
    if len(user.encode("utf-8")) > 255 or len(password.encode("utf-8")) > 255:
        raise ValueError("SOCKS5 limits user name and password to 255 bytes each")
    return (user, password)


#: A parsed v4 or v6 literal (the public types, not ipaddress's private base).
IPAddress = Union[ipaddress.IPv4Address, ipaddress.IPv6Address]


def _ip(host: str) -> Optional[IPAddress]:
    try:
        address = ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
    except ValueError:
        return None
    # ``::ffff:127.0.0.1`` is loopback; Python 3.11 does not say so itself.
    mapped = getattr(address, "ipv4_mapped", None)
    return mapped or address


def normalize_destination(host: str) -> str:
    """Canonical destination host: IP literals in standard form, names lower-cased.

    ``inet_aton`` shorthands (``127.1``, ``0x7f000001``, ``2130706433``,
    ``0177.0.0.1``) are rewritten to dotted quads so routing rules and the loop
    guard see the same address the resolver would use.  Raises ``ValueError``
    for an empty host or a name that is not a valid DNS name (letters, digits,
    underscores and hyphens per label, 253 characters at most, optional trailing
    dot).
    """
    text = (host or "").strip()
    if text.startswith("[") and text.endswith("]"):
        text = text[1:-1]
    if not text:
        raise ValueError("Destination host is empty")
    address = _ip(text)
    if address is not None:
        return str(address)
    if _IPV4_NUMERIC.match(text):
        try:
            return str(ipaddress.IPv4Address(socket.inet_aton(text)))
        except OSError:
            pass
    name = text[:-1] if text.endswith(".") else text
    labels = name.split(".")
    if (
        not name
        or len(name) > 253
        or not all(_HOST_LABEL.match(label) for label in labels)
        or labels[-1].isdigit()  # "1.2.3.4.5": neither an address nor a name
    ):
        raise ValueError(f"Invalid destination host {host!r}")
    return name.lower()


def _check_port(port: int) -> int:
    if not 0 < int(port) <= 65535:
        raise ValueError(f"Invalid destination port {port}")
    return int(port)


def _assert_clean_host(host: str, port: int, error: type = UpstreamError) -> None:
    """Defence in depth for the upstream request builders.

    The handlers already canonicalise destinations; this refuses anything that
    is not a bare literal (brackets, whitespace, CR/LF) or an out-of-range port
    before it is interpolated into a CONNECT line or a SOCKS5 request.
    """
    if not host or not _CLEAN_HOST.match(host) or not 0 < int(port) <= 65535:
        raise error(f"refusing malformed destination {host!r}:{port!r}")


def _forbidden_reason(
    address: IPAddress,
    allow_lan: bool = False,
    own_addresses: Collection[IPAddress] = (),
) -> Optional[str]:
    """Why a remote client may not reach ``address`` from this host, or None.

    Anything that is not globally routable is refused; ``allow_lan`` carves out
    only the private networks and the proxy host's own addresses.  6to4 and
    Teredo addresses embed an IPv4 address the kernel would tunnel to when such
    an interface is configured, so the embedded address must pass as well.
    """
    if address.is_loopback:
        return "loopback"
    if address.is_unspecified or (address.version == 4 and address in _THIS_NETWORK):
        return "unspecified"
    if address.is_link_local:
        return "link-local"
    if address.is_multicast:
        return "multicast"
    if address.is_reserved:
        return "reserved"
    if address.version == 6:
        embedded: List[IPAddress] = []
        sixtofour = getattr(address, "sixtofour", None)
        if sixtofour is not None:
            embedded.append(sixtofour)
        teredo = getattr(address, "teredo", None)
        if teredo is not None:
            embedded.extend(teredo)  # (server, client)
        for inner in embedded:
            reason = _forbidden_reason(inner, allow_lan, own_addresses)
            if reason is not None:
                return f"{reason} (embedded IPv4 {inner})"
    if getattr(address, "is_site_local", False) or any(
        address.version == network.version and address in network
        for network in _LAN_NETWORKS
    ):
        return None if allow_lan else "private network"
    if address in own_addresses:
        return None if allow_lan else "the proxy host"
    if not address.is_global:
        return "reserved"
    return None


def process_start_time(pid: int) -> Optional[str]:
    """Start time of ``pid`` as the OS reports it, or None when unavailable.

    Linux: field 22 of ``/proc/PID/stat`` (clock ticks since boot).  Elsewhere
    ``ps -o lstart=`` (BSD/macOS).  Callers compare the value as an opaque
    string, so a recycled PID is recognised as a different process.
    """
    try:
        with open(f"/proc/{pid}/stat", "rb") as handle:
            stat = handle.read()
    except OSError:
        stat = b""
    if stat:
        # ``comm`` may contain spaces and parentheses; the fixed fields start
        # after the last ')' with field 3 (state), so field 22 is index 19.
        fields = stat.rpartition(b")")[2].split()
        if len(fields) >= 20:
            return fields[19].decode("ascii", "replace")
    try:
        result = subprocess.run(
            ["ps", "-o", "lstart=", "-p", str(int(pid))],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    text = result.stdout.strip()
    return text or None


# ---------------------------------------------------------------------------
# SOCKS5 client (RFC 1928)
# ---------------------------------------------------------------------------


def _encode_socks_destination(host: str, port: int) -> bytes:
    _assert_clean_host(host, port, Socks5Error)
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        name = host.encode("idna")
        if len(name) > 255:
            raise Socks5Error(f"Host name too long for SOCKS5: {host!r}")
        payload = b"\x03" + bytes([len(name)]) + name
    else:
        payload = (b"\x01" if address.version == 4 else b"\x04") + address.packed
    return payload + struct.pack(">H", port)


async def socks5_connect(
    proxy_host: str,
    proxy_port: int,
    dest_host: str,
    dest_port: int,
    timeout: float = UPSTREAM_TIMEOUT,
) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """Open a SOCKS5 tunnel to ``dest_host:dest_port``.

    The destination is sent as a DNS name (``socks5h`` semantics), so name
    resolution happens at the proxy, not locally.
    """
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(proxy_host, proxy_port), timeout
        )
    except (OSError, asyncio.TimeoutError) as exc:
        raise Socks5Error(
            f"cannot reach SOCKS5 proxy {proxy_host}:{proxy_port}: {exc}"
        ) from exc
    try:
        writer.write(b"\x05\x01\x00")
        await asyncio.wait_for(writer.drain(), timeout)
        greeting = await asyncio.wait_for(reader.readexactly(2), timeout)
        if greeting != b"\x05\x00":
            raise Socks5Error("SOCKS5 proxy requires authentication")
        writer.write(b"\x05\x01\x00" + _encode_socks_destination(dest_host, dest_port))
        await asyncio.wait_for(writer.drain(), timeout)
        head = await asyncio.wait_for(reader.readexactly(4), timeout)
        if head[0] != 5:
            raise Socks5Error("SOCKS5 proxy replied with a non-SOCKS5 version")
        if head[1] != 0:
            raise Socks5Error(
                SOCKS5_REPLIES.get(head[1], f"SOCKS5 reply code {head[1]}")
            )
        address_type = head[3]
        if address_type == 1:
            await asyncio.wait_for(reader.readexactly(4), timeout)
        elif address_type == 4:
            await asyncio.wait_for(reader.readexactly(16), timeout)
        elif address_type == 3:
            length = (await asyncio.wait_for(reader.readexactly(1), timeout))[0]
            await asyncio.wait_for(reader.readexactly(length), timeout)
        else:
            raise Socks5Error(f"Unsupported SOCKS5 address type {address_type}")
        await asyncio.wait_for(reader.readexactly(2), timeout)
        return reader, writer
    except BaseException:
        writer.close()
        raise


# ---------------------------------------------------------------------------
# upstream candidates
# ---------------------------------------------------------------------------


@dataclass
class Upstream:
    kind: str  # "direct" | "http" | "socks"
    host: str
    port: int
    label: str


# ---------------------------------------------------------------------------
# server
# ---------------------------------------------------------------------------


class USProxyServer:
    """A single-threaded asyncio forward proxy in front of US egress options."""

    def __init__(
        self,
        host: str = DEFAULT_HOST,
        port: int = DEFAULT_PORT,
        mode: str = "auto",
        pool: Optional[ProxyPool] = None,
        tor: Optional[TorBackend] = None,
        upstream_timeout: float = UPSTREAM_TIMEOUT,
        state_dir: str | Path = STATE_DIR,
        socks_port: Optional[int] = None,
        rules: Optional[RuleSet | str | Path] = None,
        auth: Optional[str | Tuple[str, str]] = None,
        stats: Optional[ProxyStats] = None,
        allow_lan_destinations: bool = False,
        public_pac: bool = False,
        max_connections: int = MAX_CONNECTIONS,
        max_connections_per_peer: int = MAX_CONNECTIONS_PER_PEER,
        idle_timeout: Optional[float] = IDLE_TIMEOUT,
    ) -> None:
        selected = (mode or "auto").strip().lower()
        if selected not in MODES:
            raise ValueError(
                f"Unknown upstream mode {mode!r}; expected one of {', '.join(sorted(MODES))}"
            )
        self.host = host
        self.port = int(port)
        self.mode = selected
        self.pool = pool
        self.tor = tor
        self.upstream_timeout = upstream_timeout
        self.state_dir = Path(state_dir).expanduser()
        self.socks_port = int(socks_port) if socks_port is not None else None
        if rules is None:
            self.rules = RuleSet()
        elif isinstance(rules, RuleSet):
            self.rules = rules
        else:
            self.rules = RuleSet.from_file(rules)
        self.auth = parse_credentials(auth)
        self._auth_token = (
            f"{self.auth[0]}:{self.auth[1]}".encode("utf-8") if self.auth else b""
        )
        self.stats = stats if stats is not None else ProxyStats()
        # Remote (non-local) clients may reach RFC 1918 / CGNAT destinations
        # and the proxy host's own addresses only when the operator opts in.
        self.allow_lan_destinations = bool(allow_lan_destinations)
        # Serve the PAC (an exact map of the rule set) to remote clients that
        # present no credentials.
        self.public_pac = bool(public_pac)
        self.max_connections = max(1, int(max_connections))
        self.max_connections_per_peer = max(1, int(max_connections_per_peer))
        self.idle_timeout = float(idle_timeout) if idle_timeout else None
        self._server: Optional[asyncio.Server] = None
        self._socks_server: Optional[asyncio.Server] = None
        self._started_at: Optional[float] = None
        self._background: List[asyncio.Task] = []
        self._connections = 0
        self._peer_connections: Dict[str, int] = {}
        self._clients: set[asyncio.Task] = set()
        self._stopped: Optional[asyncio.Event] = None
        # Addresses of this host's interfaces, discovered at start when the
        # listener is reachable from elsewhere; empty for loopback binds.
        self._own_addresses: set[IPAddress] = set()

    # -- state file -------------------------------------------------------

    @property
    def state_file(self) -> Path:
        return self.state_dir / "proxy.state"

    @property
    def bound_address(self) -> Tuple[str, int]:
        if self._server is None or not self._server.sockets:
            return (self.host, self.port)
        address = self._server.sockets[0].getsockname()
        return (str(address[0]), int(address[1]))

    @property
    def socks_address(self) -> Optional[Tuple[str, int]]:
        if self._socks_server is None or not self._socks_server.sockets:
            return (self.host, self.socks_port) if self.socks_port is not None else None
        address = self._socks_server.sockets[0].getsockname()
        return (str(address[0]), int(address[1]))

    @property
    def country(self) -> str:
        return (
            getattr(self.pool, "country", None)
            or getattr(self.tor, "country", None)
            or "US"
        )

    def _listen_ports(self) -> set[int]:
        ports = {self.bound_address[1]}
        socks = self.socks_address
        if socks is not None:
            ports.add(socks[1])
        return ports

    def write_state(self) -> None:
        if self._started_at is None:
            return
        host, port = self.bound_address
        payload: Dict[str, Any] = {
            "pid": os.getpid(),
            "host": host,
            "port": port,
            "mode": self.mode,
            "start_time": datetime.fromtimestamp(self._started_at).isoformat(
                timespec="seconds"
            ),
        }
        # The OS's own start time for this PID lets ``us-proxy stop`` tell a
        # recycled PID from the proxy that wrote the file.
        proc_start = process_start_time(os.getpid())
        if proc_start:
            payload["proc_start"] = proc_start
        country = self.country
        if country != "US":
            payload["country"] = country
        socks = self.socks_address
        if self._socks_server is not None and socks is not None:
            payload["socks_port"] = socks[1]
        if self.auth is not None:
            payload["auth"] = True
        if self.rules.source:
            payload["rules"] = self.rules.source
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            self.state_file.write_text(
                json.dumps(payload, indent=2) + "\n", encoding="utf-8"
            )
        except OSError:
            pass

    # -- lifecycle --------------------------------------------------------

    async def _listen(self, port: int) -> asyncio.Server:
        try:
            return await asyncio.start_server(self._handle_client, self.host, port)
        except OSError as exc:
            if exc.errno == errno.EADDRINUSE:
                raise PortInUseError(
                    f"Address {self.host}:{port} is already in use. "
                    "Choose another port with --port <number>."
                    if port == self.port
                    else f"Address {self.host}:{port} is already in use. "
                    "Choose another port with --socks-port <number>."
                ) from exc
            raise ProxyServerError(
                f"Could not bind {self.host}:{port}: {exc}"
            ) from exc

    def _attach_pool_cache(self) -> None:
        """Persist good pool proxies under the state dir across restarts."""
        attach = getattr(self.pool, "attach_cache", None)
        if not callable(attach) or getattr(self.pool, "cache_path", True) is not None:
            return
        try:
            loaded = attach(cache_file(self.state_dir, self.country))
        except Exception:  # noqa: BLE001 - a bad cache must never block startup
            return
        revalidate = getattr(self.pool, "revalidate", None)
        if loaded and callable(revalidate):
            # Cached proxies may have died while we were down; re-probe them in
            # the background so the first requests do not wait on dead ones.
            self._background.append(asyncio.create_task(revalidate()))

    async def start(self) -> "USProxyServer":
        if self.mode in {"pool", "auto"} and self.pool is None:
            self.pool = ProxyPool()
        if self.mode in {"tor", "auto"} and self.tor is None:
            self.tor = TorBackend()
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            pass
        self._server = await self._listen(self.port)
        if self.socks_port is not None:
            try:
                self._socks_server = await self._listen(self.socks_port)
            except BaseException:
                self._server.close()
                self._server = None
                raise
        self._started_at = time.time()
        bound = _ip(self.bound_address[0])
        if bound is None or not bound.is_loopback:
            self._own_addresses = await self._discover_own_addresses()
        self._attach_pool_cache()
        self.write_state()
        return self

    async def _discover_own_addresses(self) -> set[IPAddress]:
        """Best-effort list of this host's interface addresses (stdlib only).

        Combines the bound address, what the host name resolves to and the
        source address of the default route (a connected UDP socket sends no
        packet).  Used to keep remote clients from tunnelling back into the
        proxy host and to recognise clients that connect from this host.
        """
        found: set[IPAddress] = set()
        bound = _ip(self.bound_address[0])
        if bound is not None and not bound.is_unspecified:
            found.add(bound)
        loop = asyncio.get_running_loop()
        try:
            infos = await asyncio.wait_for(
                loop.getaddrinfo(socket.gethostname(), None), self.upstream_timeout
            )
        except (OSError, UnicodeError, asyncio.TimeoutError):
            infos = []
        for info in infos:
            address = _ip(str(info[4][0]))
            if address is not None:
                found.add(address)
        for family, probe in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
            try:
                with socket.socket(family, socket.SOCK_DGRAM) as sock:
                    sock.connect((probe, 9))
                    address = _ip(str(sock.getsockname()[0]))
            except OSError:
                continue
            if address is not None and not address.is_unspecified:
                found.add(address)
        return found

    async def serve_forever(self) -> None:
        """Block until :meth:`close` or cancellation; ``start`` already serves.

        ``Server.serve_forever`` is deliberately not used: on cancellation it
        awaits ``wait_closed`` before returning, which (3.12+) waits for every
        client handler and lets one idle client stall shutdown for the whole
        head timeout.  ``close`` cancels the handlers first.
        """
        if self._server is None:
            raise ProxyServerError("Server is not started")
        self._stopped = asyncio.Event()
        await self._stopped.wait()

    async def close(self) -> None:
        if self._stopped is not None:
            self._stopped.set()
        for task in self._background:
            task.cancel()
        if self._background:
            await asyncio.gather(*self._background, return_exceptions=True)
        self._background = []
        servers = []
        for attr in ("_server", "_socks_server"):
            server = getattr(self, attr)
            setattr(self, attr, None)
            if server is not None:
                server.close()
                servers.append(server)
        # ``wait_closed`` (3.12+) waits for every client handler; an idle
        # client could otherwise hold shutdown for the whole head timeout.
        clients = [task for task in self._clients if not task.done()]
        for task in clients:
            task.cancel()
        if clients:
            await asyncio.gather(*clients, return_exceptions=True)
        for server in servers:
            try:
                await server.wait_closed()
            except (OSError, asyncio.TimeoutError):
                pass
        save = getattr(self.pool, "save_cache", None)
        if callable(save) and getattr(self.pool, "cache_path", None) is not None:
            try:
                save()
            except Exception:  # noqa: BLE001 - shutdown must not fail on the cache
                pass
        clear_state(self.state_file)

    async def __aenter__(self) -> "USProxyServer":
        return await self.start()

    async def __aexit__(self, *exc_info: Any) -> None:
        await self.close()

    # -- stats ------------------------------------------------------------

    def stats_snapshot(self) -> Dict[str, Any]:
        """Live counters plus the proxy's configuration, JSON-ready."""
        payload = self.stats.snapshot()
        host, port = self.bound_address
        socks = self.socks_address if self._socks_server is not None else None
        payload.update(
            {
                "pid": os.getpid(),
                "mode": self.mode,
                "country": self.country,
                "listen": {"host": host, "port": port},
                "socks_port": socks[1] if socks else None,
                "auth": self.auth is not None,
                "rules": {
                    "source": self.rules.source,
                    "count": len(self.rules),
                    "default": self.rules.default,
                    "builtin_bypass": self.rules.builtin,
                },
            }
        )
        if self.pool is not None:
            health = getattr(self.pool, "health", None)
            try:
                payload["pool"] = {
                    "size": self.pool.size(),
                    "proxies": health()[:20] if callable(health) else [],
                }
            except Exception:  # noqa: BLE001 - stats must not fail on a fake pool
                payload["pool"] = None
        if self.tor is not None:
            try:
                payload["tor"] = {
                    "running": bool(self.tor.is_running()),
                    "socks_port": self.tor.socks_port,
                }
            except Exception:  # noqa: BLE001
                payload["tor"] = None
        return payload

    # -- routing ----------------------------------------------------------

    def _route(self, host: str, port: int) -> Decision:
        return self.rules.decide(host, port)

    def _is_self(self, host: str, port: int) -> bool:
        """True when ``host:port`` is one of this proxy's own listeners."""
        if port not in self._listen_ports():
            return False
        name = (host or "").strip("[]").lower().rstrip(".")
        if name in {"localhost", self.host.lower()}:
            return True
        address = _ip(name)
        if address is None:
            return False
        if address.is_loopback or address.is_unspecified:
            # 0.0.0.0 / :: reach the local host, so they loop back to us too.
            return True
        # Bound to every interface: any private address on our port is us.
        return self.host in {"", "0.0.0.0", "::"} and (
            address.is_private or address.is_link_local
        )

    # -- destination policy -----------------------------------------------

    def _destination_policy(self, host: str, writer: asyncio.StreamWriter) -> Optional[str]:
        """Reason to refuse ``host`` for this client, or None.

        Clients on this host keep full access (their own LAN included).  Any
        other client may not use the proxy as a pivot into the proxy host,
        link-local / cloud-metadata ranges or, unless ``allow_lan_destinations``
        is set, private networks.  Host names are vetted once resolved
        (``_open_direct``) or left to the upstream, which never resolves them
        on this host.
        """
        if self._peer_is_local(writer):
            return None
        address = _ip(host)
        if address is None:
            return None
        return _forbidden_reason(address, self.allow_lan_destinations, self._own_addresses)

    # -- connection handling ----------------------------------------------

    def _peer_host(self, writer: asyncio.StreamWriter) -> str:
        get_extra_info = getattr(writer, "get_extra_info", None)
        peer = get_extra_info("peername") if callable(get_extra_info) else None
        return str(peer[0]) if peer else ""

    def _over_capacity(self, peer: str, local: bool = False) -> bool:
        """Global cap for everyone; the per-peer cap only for other hosts.

        Every local application arrives as 127.0.0.1 when the proxy is the
        system proxy, so the per-peer cap would throttle the owner's own
        browsers rather than a noisy remote client.
        """
        if self._connections >= self.max_connections:
            return True
        return not local and self._peer_connections.get(peer, 0) >= self.max_connections_per_peer

    async def _refuse_overloaded(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Answer in the client's own protocol, briefly, then close."""
        self.stats.overloaded += 1
        try:
            first = await asyncio.wait_for(reader.readexactly(1), OVERLOAD_PEEK_TIMEOUT)
        except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError, OSError):
            first = b""
        try:
            if first == b"\x05":
                writer.write(b"\x05\xff")  # no acceptable authentication method
                await writer.drain()
            else:
                await self._send_error(
                    writer, 503, "Service Unavailable", "Too many connections; retry later."
                )
        except (ConnectionError, OSError):
            pass

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        peer = self._peer_host(writer)
        if self._over_capacity(peer, self._peer_is_local(writer)):
            try:
                await self._refuse_overloaded(reader, writer)
            finally:
                try:
                    writer.close()
                except (OSError, RuntimeError):
                    pass
            return
        self._connections += 1
        self._peer_connections[peer] = self._peer_connections.get(peer, 0) + 1
        self.stats.connection_opened()
        task = asyncio.current_task()
        if task is not None:
            self._clients.add(task)
        try:
            try:
                first = await asyncio.wait_for(reader.readexactly(1), HEAD_TIMEOUT)
            except (
                asyncio.TimeoutError,
                asyncio.IncompleteReadError,
                ConnectionError,
                OSError,
            ):
                return
            if first == b"\x05":
                await self._handle_socks(reader, writer)
                return

            try:
                head = first + await asyncio.wait_for(
                    reader.readuntil(b"\r\n\r\n"), HEAD_TIMEOUT
                )
            except (
                asyncio.TimeoutError,
                asyncio.IncompleteReadError,
                asyncio.LimitOverrunError,
                ConnectionError,
                OSError,
            ):
                return

            try:
                request = _parse_request(head)
            except ValueError as exc:
                await self._send_error(writer, 400, "Bad Request", str(exc))
                return

            if await self._serve_local(request, writer):
                return

            if not self._http_authorized(request):
                self.stats.auth_failures += 1
                await self._send_error(
                    writer,
                    407,
                    "Proxy Authentication Required",
                    "This proxy requires a user name and password.",
                    extra_headers=[
                        ("Proxy-Authenticate", f'Basic realm="{AUTH_REALM}"')
                    ],
                )
                return

            if request.is_connect:
                host, port = _split_host_port(request.target, 443)
                if not host:
                    await self._send_error(
                        writer, 400, "Bad Request", "CONNECT requires host:port"
                    )
                    return
                await self._handle_connect(request, host, port, reader, writer)
            else:
                await self._handle_http(request, reader, writer)
        except (ConnectionError, asyncio.CancelledError, OSError):
            pass
        finally:
            if task is not None:
                self._clients.discard(task)
            self._connections = max(0, self._connections - 1)
            remaining = self._peer_connections.get(peer, 0) - 1
            if remaining > 0:
                self._peer_connections[peer] = remaining
            else:
                self._peer_connections.pop(peer, None)
            self.stats.connection_closed()
            try:
                writer.close()
            except (OSError, RuntimeError):
                pass

    # -- authentication ---------------------------------------------------

    def _check_basic(self, header: Optional[str]) -> bool:
        if self.auth is None:
            return False
        scheme, _, token = (header or "").strip().partition(" ")
        if scheme.lower() != "basic" or not token:
            return False
        try:
            decoded = base64.b64decode(token.strip(), validate=True)
        except ValueError:
            return False
        return hmac.compare_digest(decoded, self._auth_token)

    def _http_authorized(self, request: _Request) -> bool:
        if self.auth is None:
            return True
        return self._check_basic(request.headers.get("proxy-authorization"))

    # -- local endpoints --------------------------------------------------

    def _local_path(self, request: _Request) -> Optional[str]:
        """Path when the request is addressed to the proxy itself, else None."""
        if request.is_connect:
            return None
        target = request.target
        if target.startswith("/"):
            host_header = request.headers.get("host")
            path = target.split("?", 1)[0]
            if not host_header:
                return target if path in PAC_PATHS or path.startswith(LOCAL_PREFIX) else None
            _, port = _split_host_port(host_header, 80)
            return target if port in self._listen_ports() else None
        if target.startswith("http://"):
            try:
                parsed = urllib.parse.urlsplit(target)
                hostname = normalize_destination(parsed.hostname or "")
                port = parsed.port or 80
            except ValueError:
                return None  # _handle_http reports the malformed target
            if self._is_self(hostname, port):
                return urllib.parse.urlunsplit(
                    ("", "", parsed.path or "/", parsed.query, "")
                )
        return None

    def _peer_is_loopback(self, writer: asyncio.StreamWriter) -> bool:
        address = _ip(self._peer_host(writer))
        return bool(address is not None and address.is_loopback)

    def _peer_is_local(self, writer: asyncio.StreamWriter) -> bool:
        """True for clients connecting from this host (loopback or own address)."""
        if self._peer_is_loopback(writer):
            return True
        address = _ip(self._peer_host(writer))
        return address is not None and address in self._own_addresses

    def _local_credentials_ok(self, request: _Request) -> bool:
        return self._check_basic(request.headers.get("proxy-authorization")) or self._check_basic(
            request.headers.get("authorization")
        )

    async def _refuse_local(self, writer: asyncio.StreamWriter, what: str) -> None:
        """401 when credentials could help, 403 when nothing remote is allowed."""
        if self.auth is not None:
            self.stats.auth_failures += 1
            await self._send_error(
                writer,
                401,
                "Unauthorized",
                "Credentials required.",
                extra_headers=[("WWW-Authenticate", f'Basic realm="{AUTH_REALM}"')],
            )
            return
        self.stats.policy_rejections += 1
        await self._send_error(
            writer, 403, "Forbidden", f"{what} is only served to clients on the proxy host."
        )

    def _pac_host(self, request: _Request) -> str:
        """``host`` for the PAC's PROXY line: the name the client used for us."""
        host_header = (request.headers.get("host") or "").strip()
        if host_header and _SAFE_AUTHORITY.match(host_header):
            host, _ = _split_host_port(host_header, self.port)
            if host:
                return host
        host, _ = self.bound_address
        return "127.0.0.1" if host in {"", "0.0.0.0", "::"} else host

    async def _serve_local(
        self, request: _Request, writer: asyncio.StreamWriter
    ) -> bool:
        target = self._local_path(request)
        if target is None:
            return False
        self.stats.request("local")
        parsed = urllib.parse.urlsplit(target)
        path = parsed.path
        if request.method not in {"GET", "HEAD"}:
            await self._send_error(writer, 405, "Method Not Allowed", "Use GET.")
            return True
        head_only = request.method == "HEAD"
        remote = not self._peer_is_local(writer)
        if path in PAC_PATHS:
            # The PAC is an exact map of the (often private) rule set: remote
            # clients get it with credentials or when the operator opted in,
            # and never with the rule-origin comments.
            if remote and not self.public_pac and not self._local_credentials_ok(request):
                await self._refuse_local(writer, "The PAC file")
                return True
            pac = self.rules.to_pac(
                self._pac_host(request), self.bound_address[1], comments=not remote
            )
            await self._send_response(
                writer, 200, "OK", pac.encode("utf-8"), PAC_CONTENT_TYPE, head_only=head_only
            )
            return True
        if path.startswith(LOCAL_PREFIX):
            if remote and not self._local_credentials_ok(request):
                await self._refuse_local(writer, "This endpoint")
                return True
            name = path[len(LOCAL_PREFIX):].strip("/")
            query = urllib.parse.parse_qs(parsed.query)
            if name == "stats":
                payload: Any = self.stats_snapshot()
            elif name == "rules":
                payload = self.rules.to_dict()
            elif name == "route":
                dest = (query.get("host") or [""])[0]
                if not dest:
                    await self._send_error(writer, 400, "Bad Request", "host= is required")
                    return True
                dest_host, dest_port = _split_host_port(dest, 443)
                try:
                    ports = query.get("port")
                    if ports:
                        dest_port = int(ports[0])
                except ValueError:
                    await self._send_error(writer, 400, "Bad Request", "invalid port")
                    return True
                payload = {
                    "host": dest_host,
                    "port": dest_port,
                    **self._route(dest_host, dest_port).to_dict(),
                }
            else:
                await self._send_error(
                    writer,
                    404,
                    "Not Found",
                    "us-proxy endpoints: /proxy.pac, /__us-proxy/stats, "
                    "/__us-proxy/rules, /__us-proxy/route?host=H&port=P",
                )
                return True
            body = (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")
            await self._send_response(
                writer, 200, "OK", body, "application/json", head_only=head_only
            )
            return True
        await self._send_error(
            writer,
            404,
            "Not Found",
            "This is the us-proxy forward proxy. Configure it as an HTTP or "
            "SOCKS5 proxy, or fetch /proxy.pac.",
        )
        return True

    # -- SOCKS5 inbound (RFC 1928 / RFC 1929) ------------------------------

    async def _socks_reply(
        self,
        writer: asyncio.StreamWriter,
        code: int,
        bind: Optional[Tuple[str, int]] = None,
    ) -> None:
        address = b"\x01\x00\x00\x00\x00"
        port = 0
        if bind is not None:
            ip = _ip(str(bind[0]))
            if ip is not None:
                address = (b"\x01" if ip.version == 4 else b"\x04") + ip.packed
                port = int(bind[1])
        writer.write(b"\x05" + bytes([code]) + b"\x00" + address + struct.pack(">H", port))
        await writer.drain()

    async def _socks_userpass(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> bool:
        """RFC 1929 sub-negotiation; any credentials pass when auth is off."""
        read = lambda n: asyncio.wait_for(reader.readexactly(n), HEAD_TIMEOUT)  # noqa: E731
        version = (await read(1))[0]
        user = await read((await read(1))[0])
        password = await read((await read(1))[0])
        ok = version == 1
        if ok and self.auth is not None:
            ok = hmac.compare_digest(
                user, self.auth[0].encode("utf-8")
            ) & hmac.compare_digest(password, self.auth[1].encode("utf-8"))
        writer.write(b"\x01" + (b"\x00" if ok else b"\x01"))
        await writer.drain()
        return ok

    async def _handle_socks(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Serve one SOCKS5 client; the version byte was already consumed."""
        self.stats.request("socks")
        read = lambda n: asyncio.wait_for(reader.readexactly(n), HEAD_TIMEOUT)  # noqa: E731
        try:
            count = (await read(1))[0]
            methods = await read(count) if count else b""
            if self.auth is not None:
                method = 2 if 2 in methods else 0xFF
            else:
                method = 0 if 0 in methods else (2 if 2 in methods else 0xFF)
            writer.write(b"\x05" + bytes([method]))
            await writer.drain()
            if method == 0xFF:
                if self.auth is not None:
                    self.stats.auth_failures += 1
                return
            if method == 2 and not await self._socks_userpass(reader, writer):
                self.stats.auth_failures += 1
                return

            version, command, _, address_type = await read(4)
            if version != 5:
                return
            if address_type == 1:
                host = str(ipaddress.IPv4Address(await read(4)))
            elif address_type == 4:
                host = str(ipaddress.IPv6Address(await read(16)))
            elif address_type == 3:
                host = (await read((await read(1))[0])).decode("utf-8", "replace")
            else:
                await self._socks_reply(writer, 8)
                return
            port = struct.unpack(">H", await read(2))[0]
        except (asyncio.TimeoutError, asyncio.IncompleteReadError):
            return

        if command != 1:
            await self._socks_reply(writer, 7)
            return
        try:
            # An empty ATYP 3 name would resolve to loopback; reject it here
            # like the HTTP path does.
            host = normalize_destination(host)
            _check_port(port)
        except ValueError:
            await self._socks_reply(writer, 1)
            return
        decision = self._route(host, port)
        self.stats.routed(decision.action)
        if decision.action == "block" or self._is_self(host, port):
            await self._socks_reply(writer, 2)
            return
        if self._destination_policy(host, writer) is not None:
            self.stats.policy_rejections += 1
            await self._socks_reply(writer, 2)
            return
        candidates = await self._candidates(host, port, decision.action)
        if not candidates:
            self.stats.errors += 1
            await self._socks_reply(writer, 1)
            return
        opened, _, last_error = await self._open_with_failover(
            candidates, host, port, restricted=not self._peer_is_local(writer)
        )
        if opened is None:
            self.stats.errors += 1
            code = 5 if isinstance(last_error, ConnectionRefusedError) else 4
            await self._socks_reply(writer, code)
            return
        up_reader, up_writer, _ = opened
        try:
            get_extra_info = getattr(up_writer, "get_extra_info", None)
            bind = get_extra_info("sockname") if callable(get_extra_info) else None
            await self._socks_reply(writer, 0, bind if bind else None)
        except BaseException:
            up_writer.close()
            raise
        await self._relay_tunnel(reader, writer, up_reader, up_writer)

    # -- CONNECT ----------------------------------------------------------

    async def _handle_connect(
        self,
        request: _Request,
        host: str,
        port: int,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self.stats.request("connect")
        try:
            host = normalize_destination(host)
            port = _check_port(port)
        except ValueError as exc:
            await self._send_error(writer, 400, "Bad Request", str(exc))
            return
        decision = self._route(host, port)
        self.stats.routed(decision.action)
        if decision.action == "block":
            await self._send_error(
                writer, 403, "Forbidden", f"Blocked by us-proxy rule: {decision.reason}"
            )
            return
        if self._is_self(host, port):
            await self._send_error(
                writer, 508, "Loop Detected", "Refusing to tunnel to the proxy itself."
            )
            return
        refused = self._destination_policy(host, writer)
        if refused is not None:
            self.stats.policy_rejections += 1
            await self._send_error(
                writer, 403, "Forbidden", f"Destination {host} is not allowed for remote clients ({refused})."
            )
            return
        candidates = await self._candidates(host, port, decision.action)
        if not candidates:
            self.stats.errors += 1
            await self._send_error(
                writer, 502, "Bad Gateway", self._unavailable_hint()
            )
            return

        opened, failures, _ = await self._open_with_failover(
            candidates, host, port, restricted=not self._peer_is_local(writer)
        )
        if opened is None:
            self.stats.errors += 1
            await self._send_error(
                writer,
                502,
                "Bad Gateway",
                (
                    f"No upstream could reach {host}:{port}. " + " | ".join(failures)
                    if failures
                    else "No upstream available."
                ),
            )
            return

        up_reader, up_writer, _ = opened
        # Only announce success once the tunnel exists; failover after this
        # point is impossible because the client already believes it works.
        try:
            writer.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            await writer.drain()
        except BaseException:
            up_writer.close()
            raise
        await self._relay_tunnel(reader, writer, up_reader, up_writer)

    async def _open_with_failover(
        self, candidates: Sequence[Upstream], host: str, port: int, restricted: bool = False
    ) -> Tuple[
        Optional[Tuple[asyncio.StreamReader, asyncio.StreamWriter, Upstream]],
        List[str],
        Optional[BaseException],
    ]:
        """Try each candidate in order; ``(opened, failures, last_error)``."""
        failures: List[str] = []
        last_error: Optional[BaseException] = None
        for index, upstream in enumerate(candidates):
            try:
                up_reader, up_writer = await self._open_upstream(upstream, host, port, restricted)
            except Exception as exc:  # noqa: BLE001 - report and try the next one
                failures.append(f"{upstream.label}: {exc}")
                last_error = exc
                self._mark_upstream_failed(upstream, exc)
                if index + 1 < len(candidates):
                    self.stats.failovers += 1
                continue
            self._mark_upstream_ok(upstream)
            return (up_reader, up_writer, upstream), failures, None
        return None, failures, last_error

    async def _relay_tunnel(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        up_reader: asyncio.StreamReader,
        up_writer: asyncio.StreamWriter,
    ) -> None:
        # ``activity`` is the time of the last byte in either direction; a
        # tunnel idle for ``idle_timeout`` is torn down (a one-way transfer
        # keeps it alive).
        activity = [time.monotonic()]
        tasks = (
            asyncio.create_task(self._pipe(reader, up_writer, self.stats.add_up, activity)),
            asyncio.create_task(self._pipe(up_reader, writer, self.stats.add_down, activity)),
        )
        try:
            pending = set(tasks)
            while pending:
                timeout = None
                if self.idle_timeout:
                    timeout = self.idle_timeout - (time.monotonic() - activity[0])
                    if timeout <= 0:
                        break
                done, pending = await asyncio.wait(
                    pending, timeout=timeout, return_when=asyncio.FIRST_EXCEPTION
                )
                if any(not task.cancelled() and task.exception() is not None for task in done):
                    break
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            try:
                up_writer.close()
            except (OSError, RuntimeError):
                pass

    @staticmethod
    async def _pipe(
        source: asyncio.StreamReader,
        destination: asyncio.StreamWriter,
        counter: Optional[Any] = None,
        activity: Optional[List[float]] = None,
    ) -> None:
        try:
            while True:
                chunk = await source.read(RELAY_CHUNK)
                if activity is not None:
                    activity[0] = time.monotonic()
                if not chunk:
                    can_write_eof = getattr(destination, "can_write_eof", None)
                    if callable(can_write_eof) and can_write_eof():
                        try:
                            destination.write_eof()
                        except (OSError, RuntimeError):
                            pass
                    break
                destination.write(chunk)
                if counter is not None:
                    counter(len(chunk))
                await destination.drain()
        except (ConnectionError, OSError):
            try:
                destination.close()
            except (OSError, RuntimeError):
                pass
            raise

    # -- plain HTTP -------------------------------------------------------

    async def _handle_http(
        self,
        request: _Request,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self.stats.request("http")
        try:
            host, port, path = self._http_target(request)
        except ValueError as exc:
            await self._send_error(writer, 400, "Bad Request", str(exc))
            return

        body = b""
        chunked = False
        length_header: Optional[str] = None
        length_values = {value.strip() for value in request.headers.get_all("content-length")}
        if len(length_values) > 1:
            # RFC 7230 3.3.2: differing Content-Length values are a framing
            # error; identical duplicates may be collapsed into one.
            await self._send_error(writer, 400, "Bad Request", "Conflicting Content-Length")
            return
        if length_values:
            length_header = length_values.pop()
        encoding = request.headers.get("transfer-encoding")
        if encoding is not None:
            # RFC 7230 3.3.3: both headers at once is a smuggling vector.
            if length_header is not None:
                await self._send_error(
                    writer, 400, "Bad Request", "Transfer-Encoding and Content-Length together"
                )
                return
            if encoding.strip().lower() != "chunked":
                await self._send_error(
                    writer, 501, "Not Implemented", f"Transfer-Encoding {encoding!r} is not supported."
                )
                return
            chunked = True
            try:
                body = await self._read_chunked_body(reader)
            except ValueError as exc:
                await self._send_error(writer, 400, "Bad Request", str(exc))
                return
            except _BodyTooLarge:
                await self._send_error(
                    writer,
                    413,
                    "Payload Too Large",
                    f"Request bodies above {MAX_BODY_BYTES} bytes are not supported.",
                )
                return
            except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
                return
        elif length_header is not None:
            # ``int()`` would accept "+5", " 5", "5_0" and Unicode digits that
            # the next hop may read differently; only plain ASCII digits pass.
            if not _CONTENT_LENGTH.match(length_header):
                await self._send_error(writer, 400, "Bad Request", "Invalid Content-Length")
                return
            length = int(length_header)
            if length > MAX_BODY_BYTES:
                await self._send_error(
                    writer,
                    413,
                    "Payload Too Large",
                    f"Request bodies above {MAX_BODY_BYTES} bytes are not supported.",
                )
                return
            if length:
                try:
                    body = await asyncio.wait_for(reader.readexactly(length), BODY_TIMEOUT)
                except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
                    return

        decision = self._route(host, port)
        self.stats.routed(decision.action)
        if decision.action == "block":
            await self._send_error(
                writer, 403, "Forbidden", f"Blocked by us-proxy rule: {decision.reason}"
            )
            return
        if self._is_self(host, port):
            await self._send_error(
                writer, 508, "Loop Detected", "Refusing to forward to the proxy itself."
            )
            return
        refused = self._destination_policy(host, writer)
        if refused is not None:
            self.stats.policy_rejections += 1
            await self._send_error(
                writer, 403, "Forbidden", f"Destination {host} is not allowed for remote clients ({refused})."
            )
            return
        candidates = await self._candidates(host, port, decision.action)
        if not candidates:
            self.stats.errors += 1
            await self._send_error(writer, 502, "Bad Gateway", self._unavailable_hint())
            return

        restricted = not self._peer_is_local(writer)
        failures: List[str] = []
        for index, upstream in enumerate(candidates):
            try:
                up_reader, up_writer = await self._open_upstream(upstream, host, port, restricted)
            except Exception as exc:  # noqa: BLE001
                failures.append(f"{upstream.label}: {exc}")
                self._mark_upstream_failed(upstream, exc)
                if index + 1 < len(candidates):
                    self.stats.failovers += 1
                continue

            delivered = False
            try:
                request_head = self._build_http_head(
                    request,
                    upstream,
                    host,
                    port,
                    path,
                    body_length=len(body) if chunked or length_header is not None else None,
                )
                up_writer.write(request_head)
                if body:
                    up_writer.write(body)
                await asyncio.wait_for(up_writer.drain(), self.upstream_timeout)
                self.stats.add_up(len(request_head) + len(body))
                await self._relay_response(up_reader, writer, self.stats.add_down)
                delivered = True
            except Exception as exc:  # noqa: BLE001
                failures.append(f"{upstream.label}: {exc}")
                self._mark_upstream_failed(upstream, exc)
                if index + 1 < len(candidates):
                    self.stats.failovers += 1
            finally:
                try:
                    up_writer.close()
                except (OSError, RuntimeError):
                    pass
            if delivered:
                self._mark_upstream_ok(upstream)
                return

        self.stats.errors += 1
        await self._send_error(
            writer,
            502,
            "Bad Gateway",
            "Upstream request failed: " + " | ".join(failures),
        )

    @staticmethod
    async def _read_chunked_body(reader: asyncio.StreamReader) -> bytes:
        """Decode a chunked request body (RFC 7230 4.1), capped at MAX_BODY_BYTES.

        Raises ``ValueError`` on malformed framing and ``_BodyTooLarge`` past
        the cap; trailers are read and dropped.
        """
        body = bytearray()
        while True:
            line = await asyncio.wait_for(reader.readline(), BODY_TIMEOUT)
            size_text = line.split(b";", 1)[0].strip()
            try:
                size = int(size_text, 16)
            except ValueError:
                raise ValueError("Malformed chunk size") from None
            if size == 0:
                break
            if len(body) + size > MAX_BODY_BYTES:
                raise _BodyTooLarge()
            body += await asyncio.wait_for(reader.readexactly(size), BODY_TIMEOUT)
            if await asyncio.wait_for(reader.readexactly(2), BODY_TIMEOUT) != b"\r\n":
                raise ValueError("Malformed chunk terminator")
        while True:
            line = await asyncio.wait_for(reader.readline(), BODY_TIMEOUT)
            if line in (b"\r\n", b"\n", b""):
                break
        return bytes(body)

    def _http_target(self, request: _Request) -> Tuple[str, int, str]:
        target = request.target
        if target.startswith(("http://", "https://")):
            parsed = urllib.parse.urlsplit(target)
            if parsed.scheme.lower() == "https":
                raise ValueError("HTTPS URLs must use CONNECT")
            if not parsed.hostname:
                raise ValueError("Absolute URL without a host")
            port = parsed.port or 80  # ValueError for a port out of range
            path = urllib.parse.urlunsplit(
                ("", "", parsed.path or "/", parsed.query, "")
            )
            return normalize_destination(parsed.hostname), _check_port(port), path
        host_header = request.headers.get("host")
        if not host_header:
            raise ValueError("Request is missing a Host header")
        host, port = _split_host_port(host_header, 80)
        if not host:
            raise ValueError("Host header has no host name")
        return normalize_destination(host), _check_port(port), target or "/"

    def _build_http_head(
        self,
        request: _Request,
        upstream: Upstream,
        host: str,
        port: int,
        path: str,
        body_length: Optional[int] = None,
    ) -> bytes:
        # ``_open_upstream`` already established a CONNECT tunnel for HTTP
        # upstreams, so the peer socket talks directly to the origin server and
        # expects origin-form ``path``.
        target = path
        header_items = [
            (name, value)
            for name, value in request.headers.items()
            if name.lower() not in HOP_BY_HOP
        ]
        if body_length is not None:
            # The body was read in full (chunked and decoded, or framed by a
            # validated Content-Length): forward it framed by one canonical
            # Content-Length rather than the client's own header bytes.
            header_items = [
                (name, value)
                for name, value in header_items
                if name.lower() not in {"transfer-encoding", "content-length"}
            ]
            header_items.append(("Content-Length", str(body_length)))
        if not any(name.lower() == "host" for name, _ in header_items):
            formatted_host = (
                f"[{host}]" if ":" in host and not host.startswith("[") else host
            )
            header_items.append(
                ("Host", formatted_host if port == 80 else f"{formatted_host}:{port}")
            )
        header_items.append(("Connection", "close"))
        lines = [f"{request.method} {target} {request.version or 'HTTP/1.1'}"]
        lines.extend(f"{name}: {value}" for name, value in header_items)
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1", "replace")

    async def _relay_response(
        self,
        up_reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        counter: Optional[Any] = None,
    ) -> None:
        # Status line and headers are read in one go; a headerless response
        # ("HTTP/1.1 200 OK\r\n\r\n") still terminates on the same delimiter.
        head = await asyncio.wait_for(
            up_reader.readuntil(b"\r\n\r\n"), self.upstream_timeout
        )
        if not head.startswith(b"HTTP/"):
            raise UpstreamError("upstream did not send an HTTP response")
        try:
            writer.write(head)
            if counter is not None:
                counter(len(head))
            await writer.drain()
        except (ConnectionError, OSError):
            return
        # The forwarded request asked for ``Connection: close``, so the body
        # ends at EOF; chunked bodies are relayed verbatim.  Once the response
        # head reached the client the request cannot be retried.
        try:
            while True:
                chunk = await up_reader.read(RELAY_CHUNK)
                if not chunk:
                    break
                writer.write(chunk)
                if counter is not None:
                    counter(len(chunk))
                await writer.drain()
        except (ConnectionError, OSError, asyncio.TimeoutError):
            return

    # -- upstream plumbing ------------------------------------------------

    async def _candidates(
        self, host: str, port: int, action: Optional[str] = None
    ) -> List[Upstream]:
        if self.mode == "direct" or action == "direct":
            return [Upstream("direct", host, port, "direct")]

        candidates: List[Upstream] = []
        if self.mode == "tor":
            if self.tor is not None and self.tor.is_running():
                candidates.append(
                    Upstream("socks", "127.0.0.1", self.tor.socks_port, "tor")
                )
            return candidates

        if (
            self.mode == "auto"
            and self.tor is not None
            and self.tor.is_running()
        ):
            candidates.append(
                Upstream("socks", "127.0.0.1", self.tor.socks_port, "tor")
            )

        if self.pool is not None:
            if self.pool.size() == 0:
                # An empty pool triggers one sweep; overlapping requests wait
                # on the pool's lock and its cooldown keeps a burst of
                # failures from re-sweeping.  A slow or failing sweep must
                # degrade this request to a 502, never raise out of it.
                try:
                    await self.pool.ensure_ready()
                except Exception:  # noqa: BLE001 - pool failures degrade to a 502
                    pass
            try:
                proxies = self.pool.candidates(MAX_CONNECT_ATTEMPTS)
            except Exception:  # noqa: BLE001 - a broken pool is not fatal
                proxies = []
            for proxy in proxies:
                candidates.append(
                    Upstream("http", proxy.host, proxy.port, f"proxy {proxy.address}")
                )
        return candidates[:MAX_CONNECT_ATTEMPTS]

    def _unavailable_hint(self) -> str:
        socks_port = self.tor.socks_port if self.tor is not None else DEFAULT_SOCKS_PORT
        if self.mode == "tor":
            return (
                f"Tor is not running on 127.0.0.1:{socks_port}. Start it with "
                "'us-proxy tor start' or use --mode pool."
            )
        if self.mode == "auto":
            return (
                "Neither Tor nor the proxy pool has a usable US egress right now. "
                "Start Tor or refresh the pool and retry."
            )
        return "The proxy pool is empty. Refresh the pool and retry."

    async def _open_upstream(
        self, upstream: Upstream, host: str, port: int, restricted: bool = False
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if upstream.kind == "direct":
            return await asyncio.wait_for(
                self._open_direct(host, port, restricted), self.upstream_timeout
            )
        if upstream.kind == "socks":
            return await socks5_connect(
                upstream.host,
                upstream.port,
                host,
                port,
                timeout=self.upstream_timeout,
            )
        return await self._http_tunnel(upstream.host, upstream.port, host, port)

    async def _open_direct(
        self, host: str, port: int, restricted: bool
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        """Resolve ``host`` here, vet every address, then connect to one of them.

        ``restricted`` (a client not on this host) applies the destination
        policy to the resolved addresses, so a public name pointing at
        127.0.0.1 or 169.254.169.254 (DNS rebinding, ``*.nip.io``) is refused.
        The socket is connected to the vetted address itself; the name is not
        resolved a second time.
        """
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as exc:
            raise UpstreamError(f"cannot resolve {host}: {exc}") from exc
        if not infos:
            raise UpstreamError(f"{host} has no addresses")
        listen_ports = self._listen_ports()
        for info in infos:
            address = _ip(str(info[4][0]))
            if address is None:
                raise UpstreamError(f"{host} resolved to an unusable address {info[4][0]!r}")
            if restricted:
                reason = _forbidden_reason(address, self.allow_lan_destinations, self._own_addresses)
                if reason is not None:
                    self.stats.policy_rejections += 1
                    raise UpstreamError(f"{host} resolves to {address} ({reason}); refused")
            if port in listen_ports and (
                address.is_loopback or address.is_unspecified or address in self._own_addresses
            ):
                raise UpstreamError(f"{host} resolves to the proxy itself; refused")
        last_error: Optional[OSError] = None
        for family, kind, proto, _, sockaddr in infos:
            sock = socket.socket(family, kind, proto)
            try:
                sock.setblocking(False)
                await loop.sock_connect(sock, sockaddr)
            except OSError as exc:
                sock.close()
                last_error = exc
                continue
            except BaseException:
                sock.close()
                raise
            return await asyncio.open_connection(sock=sock)
        raise last_error if last_error is not None else UpstreamError(f"cannot connect to {host}")

    async def _http_tunnel(
        self, proxy_host: str, proxy_port: int, host: str, port: int
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(proxy_host, proxy_port), self.upstream_timeout
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise UpstreamError(
                f"cannot reach proxy {proxy_host}:{proxy_port}: {exc}"
            ) from exc
        try:
            _assert_clean_host(host, port)
            authority = _format_host_port(host, port)
            request = (
                f"CONNECT {authority} HTTP/1.1\r\n"
                f"Host: {authority}\r\n"
                "Proxy-Connection: keep-alive\r\n\r\n"
            )
            writer.write(request.encode("latin-1"))
            await asyncio.wait_for(writer.drain(), self.upstream_timeout)
            status_line = await asyncio.wait_for(
                reader.readline(), self.upstream_timeout
            )
            if not status_line:
                raise UpstreamError("upstream proxy closed the connection")
            text = status_line.decode("latin-1", "replace").strip()
            parts = text.split(None, 2)
            code = 0
            if len(parts) >= 2 and parts[1].isdigit():
                code = int(parts[1])
            if code != 200:
                hint = " (authentication required)" if code == 407 else ""
                raise UpstreamError(f"upstream proxy replied {code or text}{hint}")
            while True:
                line = await asyncio.wait_for(reader.readline(), self.upstream_timeout)
                if line in (b"\r\n", b"\n", b""):
                    break
            return reader, writer
        except BaseException:
            writer.close()
            raise

    def _mark_upstream_failed(
        self, upstream: Upstream, error: Optional[BaseException] = None
    ) -> None:
        self.stats.upstream_failed(upstream.label, str(error) if error else "")
        if self.pool is not None and upstream.kind == "http":
            self.pool.mark_failed((upstream.host, upstream.port))

    def _mark_upstream_ok(self, upstream: Upstream) -> None:
        self.stats.upstream_ok(upstream.label)
        mark_success = getattr(self.pool, "mark_success", None)
        if upstream.kind == "http" and callable(mark_success):
            mark_success((upstream.host, upstream.port))

    # -- responses --------------------------------------------------------

    async def _send_response(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        body: bytes,
        content_type: str,
        extra_headers: Sequence[Tuple[str, str]] = (),
        head_only: bool = False,
    ) -> None:
        lines = [
            f"HTTP/1.1 {status} {reason}",
            f"Content-Type: {content_type}",
            f"Content-Length: {len(body)}",
            "Cache-Control: no-store",
        ]
        lines.extend(f"{name}: {value}" for name, value in extra_headers)
        lines.append("Connection: close")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")
        try:
            writer.write(head if head_only else head + body)
            await writer.drain()
        except (ConnectionError, OSError):
            pass

    async def _send_error(
        self,
        writer: asyncio.StreamWriter,
        status: int,
        reason: str,
        message: str,
        extra_headers: Sequence[Tuple[str, str]] = (),
    ) -> None:
        body = (message.rstrip() + "\n").encode("utf-8", "replace")
        await self._send_response(
            writer,
            status,
            reason,
            body,
            "text/plain; charset=utf-8",
            extra_headers=extra_headers,
        )


# ---------------------------------------------------------------------------
# module helpers
# ---------------------------------------------------------------------------


def read_state(state_file: str | Path = STATE_FILE) -> Dict[str, Any]:
    """Read the proxy state file, returning ``{}`` when absent or invalid."""
    path = Path(state_file).expanduser()
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def clear_state(state_file: str | Path = STATE_FILE) -> None:
    path = Path(state_file).expanduser()
    try:
        path.unlink()
    except OSError:
        pass


def _clear_own_state(state_file: str | Path) -> None:
    """Remove the state file only if this process wrote it (atexit hook)."""
    if read_state(state_file).get("pid") == os.getpid():
        clear_state(state_file)


def fetch_stats(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    timeout: float = 1.5,
    opener: Optional[Any] = None,
) -> Dict[str, Any]:
    """GET the running proxy's ``/__us-proxy/stats`` JSON (no proxy, no DNS)."""
    import urllib.request

    target = (host or DEFAULT_HOST).strip().strip("[]")
    if target in {"", "0.0.0.0"}:
        target = "127.0.0.1"
    elif target == "::":
        target = "::1"
    url = f"http://{_format_host_port(target, int(port))}{LOCAL_PREFIX}stats"
    if opener is None:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=timeout) as response:
        data = json.loads(response.read().decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("stats endpoint returned a non-object")
    return data


def run_server(
    host: str = DEFAULT_HOST,
    port: int = DEFAULT_PORT,
    mode: str = "auto",
    pool: Optional[ProxyPool] = None,
    tor: Optional[TorBackend] = None,
    socks_port: Optional[int] = None,
    rules: Optional[RuleSet | str | Path] = None,
    auth: Optional[str | Tuple[str, str]] = None,
    allow_lan_destinations: bool = False,
    public_pac: bool = False,
    max_connections: int = MAX_CONNECTIONS,
    max_connections_per_peer: int = MAX_CONNECTIONS_PER_PEER,
    idle_timeout: Optional[float] = IDLE_TIMEOUT,
) -> None:
    """Blocking entry point used by the CLI."""
    server = USProxyServer(
        host=host,
        port=port,
        mode=mode,
        pool=pool,
        tor=tor,
        socks_port=socks_port,
        rules=rules,
        auth=auth,
        allow_lan_destinations=allow_lan_destinations,
        public_pac=public_pac,
        max_connections=max_connections,
        max_connections_per_peer=max_connections_per_peer,
        idle_timeout=idle_timeout,
    )
    # A crash or an unhandled signal must not leave a state file behind that
    # points ``us-proxy stop`` at whatever process inherits our PID.
    atexit.register(_clear_own_state, server.state_file)

    async def main() -> None:
        await server.start()
        loop = asyncio.get_running_loop()
        task = asyncio.current_task()
        assert task is not None  # always set inside a running coroutine
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, task.cancel)
            except (NotImplementedError, RuntimeError, ValueError, AttributeError):
                pass  # Windows, or not the main thread
        try:
            await server.serve_forever()
        except asyncio.CancelledError:
            pass
        finally:
            await server.close()

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
