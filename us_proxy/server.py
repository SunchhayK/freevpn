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
"""

from __future__ import annotations

import asyncio
import base64
import errno
import hmac
import ipaddress
import json
import os
import re
import struct
import time
import urllib.parse
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from .pool import ProxyPool, cache_file
from .proxy_stats import ProxyStats
from .routing import Decision, RuleSet, RulesError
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

LOCAL_PREFIX = "/__us-proxy/"
PAC_PATHS = frozenset({"/proxy.pac", "/wpad.dat"})
PAC_CONTENT_TYPE = "application/x-ns-proxy-autoconfig"
AUTH_REALM = "us-proxy"
_SAFE_AUTHORITY = re.compile(r"^[A-Za-z0-9.\-:\[\]]+$")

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
    headers: List[Tuple[str, str]] = []
    for line in lines[1:]:
        if not line:
            continue
        name, separator, value = line.partition(":")
        if not separator:
            continue
        headers.append((name.strip(), value.strip()))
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


def _ip(host: str) -> Optional[ipaddress._BaseAddress]:
    try:
        return ipaddress.ip_address(host.strip("[]").split("%", 1)[0])
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# SOCKS5 client (RFC 1928)
# ---------------------------------------------------------------------------


def _encode_socks_destination(host: str, port: int) -> bytes:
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
        self._server: Optional[asyncio.AbstractServer] = None
        self._socks_server: Optional[asyncio.AbstractServer] = None
        self._started_at: Optional[float] = None
        self._background: List[asyncio.Task] = []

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

    async def _listen(self, port: int) -> asyncio.AbstractServer:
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
        self._attach_pool_cache()
        self.write_state()
        return self

    async def serve_forever(self) -> None:
        if self._server is None:
            raise ProxyServerError("Server is not started")
        async with self._server:
            await self._server.serve_forever()

    async def close(self) -> None:
        for task in self._background:
            task.cancel()
        if self._background:
            await asyncio.gather(*self._background, return_exceptions=True)
        self._background = []
        for attr in ("_server", "_socks_server"):
            server = getattr(self, attr)
            setattr(self, attr, None)
            if server is not None:
                server.close()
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

    # -- connection handling ----------------------------------------------

    async def _handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        self.stats.connection_opened()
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
            self.stats.connection_closed()
            try:
                writer.close()
            except (OSError, RuntimeError):
                pass

    # -- authentication ---------------------------------------------------

    def _check_basic(self, header: Optional[str]) -> bool:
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
            parsed = urllib.parse.urlsplit(target)
            if parsed.hostname and self._is_self(parsed.hostname, parsed.port or 80):
                return urllib.parse.urlunsplit(
                    ("", "", parsed.path or "/", parsed.query, "")
                )
        return None

    def _peer_is_loopback(self, writer: asyncio.StreamWriter) -> bool:
        get_extra_info = getattr(writer, "get_extra_info", None)
        peer = get_extra_info("peername") if callable(get_extra_info) else None
        if not peer:
            return False
        address = _ip(str(peer[0]))
        return bool(address is not None and address.is_loopback)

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
        if path in PAC_PATHS:
            pac = self.rules.to_pac(self._pac_host(request), self.bound_address[1])
            await self._send_response(
                writer, 200, "OK", pac.encode("utf-8"), PAC_CONTENT_TYPE, head_only=head_only
            )
            return True
        if path.startswith(LOCAL_PREFIX):
            if (
                self.auth is not None
                and not self._peer_is_loopback(writer)
                and not self._check_basic(request.headers.get("proxy-authorization"))
                and not self._check_basic(request.headers.get("authorization"))
            ):
                self.stats.auth_failures += 1
                await self._send_error(
                    writer,
                    401,
                    "Unauthorized",
                    "Credentials required.",
                    extra_headers=[("WWW-Authenticate", f'Basic realm="{AUTH_REALM}"')],
                )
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
                    dest_port = int((query.get("port") or [dest_port])[0])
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
        decision = self._route(host, port)
        self.stats.routed(decision.action)
        if decision.action == "block" or self._is_self(host, port):
            await self._socks_reply(writer, 2)
            return
        candidates = await self._candidates(host, port, decision.action)
        if not candidates:
            self.stats.errors += 1
            await self._socks_reply(writer, 1)
            return
        opened, _, last_error = await self._open_with_failover(candidates, host, port)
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
        candidates = await self._candidates(host, port, decision.action)
        if not candidates:
            self.stats.errors += 1
            await self._send_error(
                writer, 502, "Bad Gateway", self._unavailable_hint()
            )
            return

        opened, failures, _ = await self._open_with_failover(candidates, host, port)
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
        self, candidates: Sequence[Upstream], host: str, port: int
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
                up_reader, up_writer = await self._open_upstream(upstream, host, port)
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
        tasks = (
            asyncio.create_task(self._pipe(reader, up_writer, self.stats.add_up)),
            asyncio.create_task(self._pipe(up_reader, writer, self.stats.add_down)),
        )
        try:
            _, pending = await asyncio.wait(
                tasks, return_when=asyncio.FIRST_EXCEPTION
            )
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
    ) -> None:
        try:
            while True:
                chunk = await source.read(RELAY_CHUNK)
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
        length_header = request.headers.get("content-length")
        if length_header:
            try:
                length = int(length_header)
            except ValueError:
                await self._send_error(writer, 400, "Bad Request", "Invalid Content-Length")
                return
            if length < 0 or length > MAX_BODY_BYTES:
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
        candidates = await self._candidates(host, port, decision.action)
        if not candidates:
            self.stats.errors += 1
            await self._send_error(writer, 502, "Bad Gateway", self._unavailable_hint())
            return

        failures: List[str] = []
        for index, upstream in enumerate(candidates):
            try:
                up_reader, up_writer = await self._open_upstream(upstream, host, port)
            except Exception as exc:  # noqa: BLE001
                failures.append(f"{upstream.label}: {exc}")
                self._mark_upstream_failed(upstream, exc)
                if index + 1 < len(candidates):
                    self.stats.failovers += 1
                continue

            delivered = False
            try:
                request_head = self._build_http_head(request, upstream, host, port, path)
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

    def _http_target(self, request: _Request) -> Tuple[str, int, str]:
        target = request.target
        if target.startswith(("http://", "https://")):
            parsed = urllib.parse.urlsplit(target)
            if parsed.scheme.lower() == "https":
                raise ValueError("HTTPS URLs must use CONNECT")
            if not parsed.hostname:
                raise ValueError("Absolute URL without a host")
            port = parsed.port or 80
            path = urllib.parse.urlunsplit(
                ("", "", parsed.path or "/", parsed.query, "")
            )
            return parsed.hostname, port, path
        host_header = request.headers.get("host")
        if not host_header:
            raise ValueError("Request is missing a Host header")
        host, port = _split_host_port(host_header, 80)
        if not host:
            raise ValueError("Host header has no host name")
        return host, port, target or "/"

    def _build_http_head(
        self,
        request: _Request,
        upstream: Upstream,
        host: str,
        port: int,
        path: str,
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
        self, upstream: Upstream, host: str, port: int
    ) -> Tuple[asyncio.StreamReader, asyncio.StreamWriter]:
        if upstream.kind == "direct":
            return await asyncio.wait_for(
                asyncio.open_connection(host, port), self.upstream_timeout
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
) -> None:
    """Blocking entry point used by the CLI."""

    async def main() -> None:
        server = USProxyServer(
            host=host,
            port=port,
            mode=mode,
            pool=pool,
            tor=tor,
            socks_port=socks_port,
            rules=rules,
            auth=auth,
        )
        await server.start()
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
