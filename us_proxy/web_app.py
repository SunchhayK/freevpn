"""Stdlib HTTP server & JSON API for the FreeVPN phone PWA web app.

Also multiplexes the Quick Tunnel: ``GET /ws`` WebSocket upgrades are spliced
as raw TCP into the gateway's local sing-box VLESS inbound, so phones connect
through the same port (and Cloudflare Tunnel) as the web UI.
"""

from __future__ import annotations

import base64
import hmac
import ipaddress
import json
import os
import secrets
import selectors
import tempfile
import socket
import sys
import threading
import time
import traceback
import urllib.parse
import uuid as uuid_mod
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from . import linux_gateway, metrics, mobileconfig, qr, vpn_providers, web_routes

__all__ = ["DEFAULT_WEB_PORT", "create_server", "run_gateway_server"]

DEFAULT_WEB_PORT = 8787
WEB_UI_DIR = Path(__file__).resolve().parent / "web_ui"
#: Where ``run_gateway_server`` keeps the token it generates when FREEVPN_TOKEN is unset.
WEB_TOKEN_FILE = "web_token"

_CONTENT_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".webmanifest": "application/manifest+json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".ico": "image/x-icon",
}
_MANIFEST_TYPE = "application/manifest+json; charset=utf-8"
SERVICE_NAME = "freevpn-gateway"
_LOOPBACK_ADDRS = ("127.0.0.1", "::1", "::ffff:127.0.0.1")

#: Host header suffixes that are always ours: LAN / mDNS / Tailscale names
#: cannot be pointed at this gateway by a stranger (DNS rebinding).
_PRIVATE_HOST_SUFFIXES = (".local", ".lan", ".home.arpa", ".internal", ".ts.net", ".localhost")
_HOST_HELP = "set FREEVPN_PUBLIC_URL or FREEVPN_ALLOWED_HOSTS to the name this gateway is reached by"

WS_MAX_SESSIONS = 256
# Concurrent /ws splices per client address.  A phone without mux opens one
# WebSocket per TCP flow (a browser alone keeps a dozen), so this bounds abuse
# without throttling one busy phone.
WS_MAX_PER_CLIENT = 64
WS_IDLE_LIMIT = 300.0  # seconds without traffic before a splice is dropped
#: With a client's slots all taken, its splices idle this long are closed to
#: make room for a new one. Every phone on the home Wi-Fi reaches cloudflared
#: from the same public IP (one key), and a phone that slept on the LAN
#: leaves dead splices that would otherwise hold slots for WS_IDLE_LIMIT.
WS_EVICT_IDLE = 60.0
#: How long a new splice waits for an evicted one to give its slot back.
WS_EVICT_WAIT = 2.0
#: Seconds a splice may stay unauthenticated (no VLESS header with our user id from the client).
WS_AUTH_DEADLINE = 20.0
_WS_SELECT_TIMEOUT = 30.0
_WS_HEAD_LIMIT = 16 * 1024  # largest HTTP response head accepted from sing-box
CLAIM_RATE = 10  # failed pairing-code claims per client per CLAIM_PERIOD seconds
CLAIM_PERIOD = 60.0
CLAIM_MAX_KEYS = 1024
CLAIM_FAIL_DELAY = 0.25  # seconds a failed claim is held before it is answered

_CSP = "; ".join(
    (
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        # verify.js asks these echo services for the phone's public IP.
        "connect-src 'self' https://ipv4.icanhazip.com https://api4.ipify.org https://ifconfig.me",
        "frame-src 'self'",  # install.html downloads the mobileconfig in a hidden iframe
        # 'self', not 'none': WebKit applies frame-ancestors to the framed
        # mobileconfig response before it can become a profile download.
        "frame-ancestors 'self'",
        "base-uri 'none'",
        "form-action 'self'",
    )
)
_SECURITY_HEADERS = (
    ("Content-Security-Policy", _CSP),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Frame-Options", "SAMEORIGIN"),
    ("Permissions-Policy", "camera=(), microphone=(), geolocation=()"),
)


def _security_headers() -> Tuple[Tuple[str, str], ...]:
    """Headers every response carries; see ``GatewayRequestHandler.end_headers``."""
    return _SECURITY_HEADERS


def _same_secret(candidate: str, expected: str) -> bool:
    """Constant-time compare that tolerates non-ASCII input (header values are latin-1)."""
    return hmac.compare_digest(
        candidate.encode("utf-8", "surrogateescape"), expected.encode("utf-8", "surrogateescape")
    )


def _host_name(hostport: str) -> str:
    """``Host`` header without the port, lower-cased; '' when malformed."""
    value = hostport.strip().lower().rstrip(".")
    if not value or any(c in value for c in "/@ \\?#"):
        return ""
    if value.startswith("["):
        end = value.find("]")
        return value[1:end] if end > 0 else ""
    if value.count(":") == 1:
        value = value.rsplit(":", 1)[0]
    return value


def _is_loopback_host(host: str) -> bool:
    name = host.strip().lower()
    if name == "localhost":
        return True
    try:
        addr = ipaddress.ip_address(name)
    except ValueError:
        return False
    if addr.version == 6 and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_loopback


def _parse_networks(spec: str) -> List[ipaddress._BaseNetwork]:
    nets: List[ipaddress._BaseNetwork] = []
    for item in spec.replace(";", ",").split(","):
        item = item.strip()
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            print(f"FREEVPN_TRUSTED_PROXIES: ignoring invalid network {item!r}", file=sys.stderr)
    return nets


def _origin_netloc(parts: urllib.parse.SplitResult) -> str:
    """``host:port`` with the scheme's default port made explicit, lower-cased."""
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        return ""
    if port is None:
        port = 443 if parts.scheme == "https" else 80
    return f"{host}:{port}" if host else ""


def _ip_literal(text: str) -> str:
    """``text`` as a canonical IP address, or "" when it is not one."""
    candidate = text.strip().strip("[]")
    if not candidate or len(candidate) > 64:
        return ""
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return ""


class _RateLimiter:
    """Per-key token bucket: ``rate`` events per ``period`` seconds.

    ``allow`` checks and spends in one step; ``blocked`` / ``hit`` split the
    two so a caller can charge only failed attempts. The table never holds
    more than ``max_keys`` buckets: refilled ones are forgotten first, then
    the least recently seen.
    """

    def __init__(self, rate: int = CLAIM_RATE, period: float = CLAIM_PERIOD, max_keys: int = CLAIM_MAX_KEYS) -> None:
        self.rate = float(rate)
        self.period = float(period)
        self.max_keys = int(max_keys)
        self._lock = threading.Lock()
        self._buckets: Dict[str, Tuple[float, float]] = {}

    def _tokens(self, key: str, now: float) -> float:
        tokens, last = self._buckets.get(key, (self.rate, now))
        return min(self.rate, tokens + (now - last) * self.rate / self.period)

    def _bound(self, keep: str, now: float) -> None:
        """Forget refilled buckets first, then the least recently seen ones
        that still have a token, and only then blocked ones: a flood of
        made-up keys must not evict (and so unblock) a locked-out client."""
        if len(self._buckets) <= self.max_keys:
            return
        for peer, (left, seen) in list(self._buckets.items()):
            if peer != keep and left + (now - seen) * self.rate / self.period >= self.rate:
                del self._buckets[peer]
        for blocked_pass in (False, True):
            while len(self._buckets) > self.max_keys:
                candidates = (
                    p for p in self._buckets if p != keep and (self._tokens(p, now) < 1.0) == blocked_pass
                )
                oldest = min(candidates, key=lambda p: self._buckets[p][1], default=None)
                if oldest is None:
                    break
                del self._buckets[oldest]

    def blocked(self, key: str) -> bool:
        """True when ``key`` has no token left; spends nothing."""
        with self._lock:
            return self._tokens(key, time.monotonic()) < 1.0

    def hit(self, key: str) -> None:
        """Spend one token for ``key`` (a failed attempt)."""
        now = time.monotonic()
        with self._lock:
            tokens = self._tokens(key, now)
            self._buckets[key] = (max(0.0, tokens - 1.0), now)
            self._bound(key, now)

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            tokens = self._tokens(key, now)
            allowed = tokens >= 1.0
            self._buckets[key] = (tokens - 1.0 if allowed else tokens, now)
            self._bound(key, now)
            return allowed

    def size(self) -> int:
        with self._lock:
            return len(self._buckets)


class _WsSession:
    """One live /ws splice: its client key, sing-box socket and last byte time."""

    __slots__ = ("key", "upstream", "last_io", "evicting")

    def __init__(self, key: str, upstream: socket.socket) -> None:
        self.key = key
        self.upstream = upstream
        self.last_io = time.monotonic()
        # Claimed by one ws_client_acquire_evicting caller, under
        # _ws_clients_lock, so concurrent callers each close their own.
        self.evicting = False


class GatewayHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    request_queue_size = 64

    def __init__(
        self,
        server_address: tuple[str, int],
        gateway: linux_gateway.LinuxVpnGateway,
        *,
        auth_token: str = "",
        allowed_hosts: Iterable[str] = (),
        trusted_proxies: Optional[str] = None,
        token_file: Optional[Path] = None,
    ) -> None:
        self.gateway = gateway
        self.auth_token = auth_token.strip()
        # Where ``POST /api/token/rotate`` persists a new token; None when the
        # token came from FREEVPN_TOKEN / the command line (rotation refused).
        self.token_file = Path(token_file) if token_file else None
        # Extra Host names this gateway answers for (DNS-rebinding guard);
        # public_url / WireGuard hosts on the gateway are always allowed.
        names = list(allowed_hosts) + os.environ.get("FREEVPN_ALLOWED_HOSTS", "").split(",")
        self.allowed_hosts: Set[str] = {_host_name(n) for n in names if _host_name(n)}
        spec = os.environ.get("FREEVPN_TRUSTED_PROXIES", "") if trusted_proxies is None else trusted_proxies
        self.trusted_proxies = _parse_networks(spec)
        self.ws_slots = threading.BoundedSemaphore(WS_MAX_SESSIONS)
        self.ws_per_client = WS_MAX_PER_CLIENT
        self._ws_clients: Dict[str, int] = {}
        self._ws_clients_lock = threading.Lock()
        self._ws_released = threading.Condition(self._ws_clients_lock)
        # sing-box side of every live /ws splice, for reset_ws_splices().
        self._ws_upstreams: Set[socket.socket] = set()
        self._ws_sessions: Set[_WsSession] = set()
        self._rotate_lock = threading.Lock()
        self.claim_limiter = _RateLimiter()
        super().__init__(server_address, GatewayRequestHandler)
        add_hook = getattr(gateway, "add_route_change_hook", None)
        if callable(add_hook):
            add_hook(self.reset_ws_splices)

    def ws_client_acquire(self, key: str) -> bool:
        """Take one of ``ws_per_client`` splice slots for ``key``; False when full."""
        with self._ws_clients_lock:
            held = self._ws_clients.get(key, 0)
            if held >= self.ws_per_client:
                return False
            self._ws_clients[key] = held + 1
            return True

    def ws_client_release(self, key: str) -> None:
        with self._ws_clients_lock:
            held = self._ws_clients.get(key, 0) - 1
            if held > 0:
                self._ws_clients[key] = held
            else:
                self._ws_clients.pop(key, None)
            self._ws_released.notify_all()

    def ws_client_acquire_evicting(self, key: str) -> bool:
        """``ws_client_acquire``, closing ``key``'s idle splices when it is full.

        Only splices with no byte in either direction for WS_EVICT_IDLE are
        closed, longest idle first and just enough for one more; then this
        waits up to WS_EVICT_WAIT for their threads to give the slots back.
        Each caller claims its victims, so concurrent callers for one key
        (a page load opening several flows at once) close one splice each
        instead of all picking the same one. A client whose splices are all
        busy, or already claimed, still gets False (a 503).
        """
        if self.ws_client_acquire(key):
            return True
        now = time.monotonic()
        with self._ws_clients_lock:
            idle = sorted(
                (
                    sess
                    for sess in self._ws_sessions
                    if sess.key == key and not sess.evicting and now - sess.last_io >= WS_EVICT_IDLE
                ),
                key=lambda sess: sess.last_io,
            )
            surplus = self._ws_clients.get(key, 0) - self.ws_per_client + 1
            victims = idle[: max(1, surplus)] if idle else []
            for sess in victims:
                sess.evicting = True
        if not victims:
            return False
        for sess in victims:
            try:
                sess.upstream.shutdown(socket.SHUT_RDWR)  # wakes its splice loop, which ends
            except OSError:
                pass
        deadline = time.monotonic() + WS_EVICT_WAIT
        with self._ws_clients_lock:
            while True:
                held = self._ws_clients.get(key, 0)
                if held < self.ws_per_client:
                    self._ws_clients[key] = held + 1
                    return True
                left = deadline - time.monotonic()
                if left <= 0:
                    return False
                self._ws_released.wait(left)

    def ws_clients(self) -> Dict[str, int]:
        with self._ws_clients_lock:
            return dict(self._ws_clients)

    def ws_track(self, upstream: socket.socket, key: str = "") -> _WsSession:
        session = _WsSession(key, upstream)
        with self._ws_clients_lock:
            self._ws_upstreams.add(upstream)
            self._ws_sessions.add(session)
        return session

    def ws_untrack(self, upstream: socket.socket, session: Optional[_WsSession] = None) -> None:
        with self._ws_clients_lock:
            self._ws_upstreams.discard(upstream)
            if session is not None:
                self._ws_sessions.discard(session)

    def reset_ws_splices(self) -> int:
        """End every /ws splice now; returns how many were open.

        sing-box's outbound sockets are pinned to tun0. When tun0 goes away
        (or is replaced) the phone's streams through them would hang until
        WS_IDLE_LIMIT, so the gateway calls this on every route change and
        the phone reconnects at once. Shutting down the sing-box side wakes
        the splice loop, which then closes both ends itself.
        """
        with self._ws_clients_lock:
            upstreams = list(self._ws_upstreams)
        for sock in upstreams:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        return len(upstreams)

    def rotate_token(self) -> str:
        """Replace the bearer token in place and in ``token_file``; return the new one."""
        if not self.auth_token:
            raise ValueError("No admin token is configured; nothing to rotate")
        if self.token_file is None:
            raise ValueError(
                "The admin token comes from FREEVPN_TOKEN (or --token); change it there and restart the gateway"
            )
        with self._rotate_lock:
            new = secrets.token_urlsafe(32)
            # Write-then-rename through a private temp file unique to this
            # call: a crash mid-write never leaves a truncated token, and two
            # rotations cannot swap each other's files or leave memory and
            # disk disagreeing (the lock orders them).
            self.token_file.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=self.token_file.name + ".", dir=str(self.token_file.parent))
            try:
                os.fchmod(fd, 0o600)
                os.write(fd, (new + "\n").encode("utf-8"))
                os.close(fd)
                fd = -1
                os.replace(tmp_name, self.token_file)
            except BaseException:
                if fd >= 0:
                    os.close(fd)
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass
                raise
            self.auth_token = new
            return new


_SPLICE_CHUNK = 32 * 1024
_VLESS_HEADER_LEN = 17  # version byte + 16-byte user id
_GATE_MAX_BYTES = 64 * 1024  # client bytes inspected before an undecided session is refused


class _VlessGate:
    """Decides whether a /ws client is one of our phones.

    sing-box upgrades first and authenticates afterwards, and writes its VLESS
    response only with the first bytes back from the destination, so neither
    the 101 nor the timing of upstream bytes says anything about the client
    (its control frames fooled an earlier version). The gateway holds the one
    VLESS user id sing-box accepts, so it checks the header itself: the first
    17 bytes of client payload (early data from the upgrade request, then the
    unmasked payload of its data frames) must be version 0 and that id.

    ``feed`` mirrors the client->server stream and returns True once the id
    checked out, False once it cannot (bad id, malformed framing, too much
    noise) and None while undecided. Control frames are skipped.
    """

    def __init__(self, user_id: bytes, early_data: bytes = b"") -> None:
        self._id = bytes(user_id)
        self._header = early_data[:_VLESS_HEADER_LEN]
        self._buf = b""  # partial frame header
        self._remaining = 0  # payload bytes left in the current frame
        self._mask = b""
        self._mask_pos = 0
        self._data_frame = False  # the frame being consumed carries message payload
        self._message_open = False  # a data message has started (continuations belong to it)
        self._seen = 0
        self.verdict: Optional[bool] = None
        if len(self._header) >= _VLESS_HEADER_LEN:
            self.verdict = self._check()

    def _check(self) -> bool:
        head = self._header[:_VLESS_HEADER_LEN]
        return head[0] == 0 and hmac.compare_digest(head[1:], self._id)

    def feed(self, data: bytes) -> Optional[bool]:
        if self.verdict is not None:
            return self.verdict
        self._seen += len(data)
        view = memoryview(data)
        while len(view):
            if self._remaining:
                take = min(self._remaining, len(view))
                chunk = bytes(view[:take])
                view = view[take:]
                self._remaining -= take
                if self._data_frame:
                    need = _VLESS_HEADER_LEN - len(self._header)
                    if need > 0:
                        plain = bytes(
                            b ^ self._mask[(self._mask_pos + i) % 4] for i, b in enumerate(chunk[:need])
                        )
                        self._header += plain
                    self._mask_pos = (self._mask_pos + take) % 4
                    if len(self._header) >= _VLESS_HEADER_LEN:
                        self.verdict = self._check()
                        return self.verdict
                continue
            self._buf += bytes(view)
            view = view[len(view):]
            consumed = self._parse_frame_header()
            if consumed is None:
                break  # need more bytes for the header
            if consumed < 0:
                self.verdict = False
                return False
            rest, self._buf = self._buf[consumed:], b""
            view = memoryview(rest)
        if self.verdict is None and self._seen > _GATE_MAX_BYTES:
            self.verdict = False
        return self.verdict

    def _parse_frame_header(self) -> Optional[int]:
        """Length of the frame header at the start of ``_buf``; None when
        incomplete, -1 when it is not a masked client frame we understand."""
        buf = self._buf
        if len(buf) < 2:
            return None
        opcode = buf[0] & 0x0F
        if not buf[1] & 0x80:
            return -1  # client frames must be masked (RFC 6455 §5.1)
        length = buf[1] & 0x7F
        pos = 2
        if length == 126:
            if len(buf) < 4:
                return None
            length = int.from_bytes(buf[2:4], "big")
            pos = 4
        elif length == 127:
            if len(buf) < 10:
                return None
            length = int.from_bytes(buf[2:10], "big")
            pos = 10
        if len(buf) < pos + 4:
            return None
        if opcode in (0x1, 0x2):
            self._data_frame = self._message_open = True
        elif opcode == 0x0:
            self._data_frame = self._message_open  # continuation of the data message, if one started
        elif opcode in (0x8, 0x9, 0xA):
            self._data_frame = False  # control frame (may interleave): skip its payload
        else:
            return -1
        self._mask = buf[pos : pos + 4]
        self._mask_pos = 0
        self._remaining = length
        return pos + 4


def _query_value(query: Dict[str, List[str]], name: str) -> Optional[str]:
    """First ``name=`` value of a ``parse_qs`` result, or None when absent."""
    values = query.get(name)
    return values[0] if values else None


#: ``send_error`` wording, matching the API's own JSON errors.
_ERROR_TEXT: Dict[int, str] = {HTTPStatus.NOT_FOUND: "Not found", HTTPStatus.NOT_IMPLEMENTED: "Method not allowed"}
_TRUTHY = ("1", "true", "yes", "on")
_FALSY = ("0", "false", "no", "off")


def _body_str(body: Dict[str, Any], name: str) -> Optional[str]:
    """A JSON string field; None when absent, null or empty."""
    value = body.get(name)
    if value is None or value == "":
        return None
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    return value


def _body_bool(body: Dict[str, Any], name: str, default: Optional[bool]) -> Optional[bool]:
    """A JSON boolean field. ``bool("false")`` is True, so strings and
    numbers are read by meaning and anything else is refused."""
    value = body.get(name)
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str) and value.strip().lower() in _TRUTHY + _FALSY:
        return value.strip().lower() in _TRUTHY
    raise ValueError(f"{name} must be true or false")


def _body_int(body: Dict[str, Any], name: str, default: int, *, maximum: int = 10_000) -> int:
    """A non-negative whole-number JSON field (bools, floats and junk refused)."""
    value = body.get(name)
    if value is None or value == "":
        return default
    if isinstance(value, str) and value.strip().isdigit():
        value = int(value.strip())
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        raise ValueError(f"{name} must be a whole number from 0 to {maximum}")
    return value


def _query_int(query: Dict[str, List[str]], name: str, default: int) -> int:
    raw = (_query_value(query, name) or "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        raise ValueError(f"{name} must be an integer") from None


def _early_data(header_value: str) -> bytes:
    """sing-box reads base64url (unpadded) early data from the upgrade request."""
    value = (header_value or "").strip()
    if not value or len(value) > 4096:
        return b""
    try:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError):
        return b""


_WS_FORWARD_HEADERS = (
    "Host",
    "Upgrade",
    "Connection",
    "Sec-WebSocket-Key",
    "Sec-WebSocket-Version",
    "Sec-WebSocket-Protocol",
    "Sec-WebSocket-Extensions",
    "User-Agent",
)


class GatewayRequestHandler(BaseHTTPRequestHandler):
    server: GatewayHTTPServer  # type: ignore[assignment]
    # Unbuffered reads: nothing past the request headers is ever buffered, so
    # a /ws upgrade can hand the raw socket to the tunnel without losing bytes.
    rbufsize = 0
    # Seconds a client may take to send the request line, headers and body
    # before the connection is dropped (slowloris). /ws clears it once spliced.
    timeout = 30
    server_version = SERVICE_NAME
    sys_version = ""

    def log_message(self, format: str, *args: Any) -> None:
        # Keep container stdout concise.
        pass

    def version_string(self) -> str:
        return SERVICE_NAME  # no Python / BaseHTTP version in ``Server:``

    def end_headers(self) -> None:
        # One choke point: every response (JSON, static, send_error) gets the
        # security headers, including the CSP that backstops the PWA's innerHTML.
        for name, value in _security_headers():
            self.send_header(name, value)
        super().end_headers()

    # -- request trust: Host allowlist, proxies, origins ----------------------

    def _host_allowed(self, hostport: str) -> bool:
        """True when ``hostport`` names this gateway: IP literals, LAN names,
        the configured public / WireGuard hosts, or FREEVPN_ALLOWED_HOSTS."""
        name = _host_name(hostport)
        if not name:
            return False
        try:
            ipaddress.ip_address(name)
            return True
        except ValueError:
            pass
        if name == "localhost" or "." not in name or name.endswith(_PRIVATE_HOST_SUFFIXES):
            return True
        return name in self._configured_hosts()

    def _reject_unknown_host(self) -> bool:
        """Answer 421 for a Host we were not configured to serve (DNS rebinding)."""
        host = (self.headers.get("Host") or "").strip()
        if not host and self.request_version == "HTTP/1.0":
            return False
        if self._host_allowed(host):
            return False
        self.close_connection = True
        self._send_json(
            {"ok": False, "error": f"Host {host!r} is not served by this gateway; {_HOST_HELP}"},
            HTTPStatus.MISDIRECTED_REQUEST,
        )
        return True

    def _peer_is_trusted_proxy(self) -> bool:
        """Forwarding headers are believed only from loopback (cloudflared next
        to us) or a FREEVPN_TRUSTED_PROXIES network; anyone else can forge them."""
        if not self.client_address:
            return False
        peer = str(self.client_address[0])
        if peer in _LOOPBACK_ADDRS:
            return True
        try:
            addr = ipaddress.ip_address(peer)
        except ValueError:
            return False
        if addr.version == 6 and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        return any(addr in net for net in self.server.trusted_proxies)

    def _configured_hosts(self) -> Set[str]:
        """Names the operator configured for this gateway (never IP-literal or LAN-style guesses)."""
        gw = self.server.gateway
        configured = [
            urllib.parse.urlsplit(str(getattr(gw, "public_url", "") or "")).hostname or "",
            str(getattr(gw, "wg_lan_host", "") or ""),
            str(getattr(gw, "wg_public_host", "") or ""),
        ]
        return self.server.allowed_hosts | {_host_name(h) for h in configured if _host_name(h)}

    def _origin_matches_request(self, origin: str) -> bool:
        """``Origin`` must be this gateway (CSRF guard): the host this request
        arrived on, or a name the operator configured for it (FREEVPN_PUBLIC_URL,
        FREEVPN_ALLOWED_HOSTS, WireGuard hosts). The latter keeps the PWA working
        behind a reverse proxy that rewrites ``Host`` to the upstream address;
        arbitrary IP literals and LAN-style names are not accepted here, since any
        page on the LAN could claim one.
        """
        parsed = urllib.parse.urlsplit(origin.strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc or "@" in parsed.netloc:
            return False
        own_url = urllib.parse.urlsplit(self._request_origin({}))
        if bool(own_url.netloc) and parsed.netloc.lower() == own_url.netloc.lower():
            return True
        # A configured name is accepted over https, or over plain http only
        # when this request itself came in over plain http: a page served
        # from http://vpn.example.com (a spoofed LAN host) is not the https
        # gateway's own origin.
        if parsed.scheme != "https" and parsed.scheme != own_url.scheme:
            return False
        name = _host_name(parsed.netloc)
        if not name or name not in self._configured_hosts():
            return False
        public = urllib.parse.urlsplit(str(getattr(self.server.gateway, "public_url", "") or ""))
        if _host_name(public.netloc) == name:
            # FREEVPN_PUBLIC_URL names the exact origin for this host: scheme
            # and port included (https://vpn.example.com:4443 is not it).
            return _origin_netloc(parsed) == _origin_netloc(public)
        return True

    def _client_key(self) -> str:
        """Who to rate-limit: the forwarded client behind a trusted proxy (every
        internet client arrives from one cloudflared peer), else the TCP peer.
        Forwarding headers from anyone else are attacker-controlled and ignored."""
        peer = str(self.client_address[0]) if self.client_address else ""
        if self._peer_is_trusted_proxy():
            return self._client_ip()[:64] or peer
        return peer

    def _client_ip(self) -> str:
        """The forwarded client address, as the proxies in front of us report it.

        ``CF-Connecting-IP`` is overwritten by Cloudflare, so it is taken as is.
        ``X-Forwarded-For`` is appended to by every hop, so the client-supplied
        part is on the left; the right-most element that is not one of our
        own trusted proxies (or loopback) is the address the last trusted hop
        actually saw. Anything that is not an IP literal is ignored.
        """
        cf_ip = _ip_literal(self.headers.get("CF-Connecting-IP") or "")
        if cf_ip:
            return cf_ip
        xff = (self.headers.get("X-Forwarded-For") or "").strip()
        if xff:
            hops = [_ip_literal(h) for h in xff.split(",")]
            for hop in reversed(hops):
                if hop and not self._is_trusted_proxy_address(hop):
                    return hop
        if self.client_address:
            return str(self.client_address[0]).strip()
        return ""

    def _is_trusted_proxy_address(self, text: str) -> bool:
        if text in _LOOPBACK_ADDRS:
            return True
        try:
            addr = ipaddress.ip_address(text)
        except ValueError:
            return False
        if addr.version == 6 and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if addr.is_loopback:
            return True
        return any(addr in net for net in self.server.trusted_proxies)

    def _attach_client_status(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        client_ip = self._client_ip()
        is_public = False
        if client_ip:
            try:
                is_public = bool(ipaddress.ip_address(client_ip).is_global)
            except ValueError:
                is_public = False
        vpn_ip = str(payload.get("ip") or "").strip()
        if is_public:
            client_protected: Optional[bool] = bool(
                payload.get("running") and vpn_ip and client_ip == vpn_ip
            )
        else:
            client_protected = None
        enriched = dict(payload)
        enriched["client_ip"] = client_ip
        enriched["client_is_public"] = is_public
        enriched["client_protected"] = client_protected
        # Quick Tunnel clients reach the PWA outside the tunnel (so controls
        # survive country switches), so their client IP never matches the VPN.
        enriched["phone_tunnel_active"] = bool(
            payload.get("tunnel_connected")
            or payload.get("wg_peer_connected")
            or client_protected is True
        )
        return enriched

    def _request_origin(self, query: Dict[str, Any]) -> str:
        """Public origin the phone used: ?origin= override, then proxy headers, then Host.

        The override and a forwarded host must pass the Host allowlist, and
        forwarding headers count only from a trusted proxy peer: whoever picks
        the origin picks the server every profile and QR code points at.
        """
        override = str((query.get("origin") or [""])[0]).strip().rstrip("/")
        if override:
            parsed = urllib.parse.urlsplit(override)
            if (
                parsed.scheme in ("http", "https")
                and parsed.netloc
                and "@" not in parsed.netloc
                and self._host_allowed(parsed.netloc)
            ):
                return f"{parsed.scheme}://{parsed.netloc}"
        proto = ""
        host = ""
        if self._peer_is_trusted_proxy():
            proto = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
            if not proto:
                try:
                    visitor = json.loads(self.headers.get("CF-Visitor") or "{}")
                    proto = str(visitor.get("scheme") or "").lower() if isinstance(visitor, dict) else ""
                except ValueError:
                    proto = ""
            host = (self.headers.get("X-Forwarded-Host") or "").split(",")[0].strip()
            if host and not self._host_allowed(host):
                host = ""
        if proto not in ("http", "https"):
            proto = "http"
        host = host or (self.headers.get("Host") or "").strip()
        if not host or any(c in host for c in "/@ "):
            return ""
        return f"{proto}://{host}"

    def _tunnel_origin(self, query: Dict[str, Any]) -> str:
        """?origin= wins, then FREEVPN_PUBLIC_URL, then whatever host the phone used."""
        if (query.get("origin") or [""])[0]:
            explicit = self._request_origin({"origin": query["origin"]})
            if explicit:
                return explicit
        return self.server.gateway.public_url or self._request_origin({})

    def _profile_key_ok(self, query: Dict[str, Any]) -> bool:
        key = str((query.get("key") or [""])[0])
        return bool(key) and self.server.gateway.verify_profile_key(key)

    def _is_direct_loopback(self) -> bool:
        """True for a request from this host that no proxy relayed."""
        if not self.client_address or str(self.client_address[0]) not in _LOOPBACK_ADDRS:
            return False
        # cloudflared or another local proxy also connects from loopback, but
        # it adds forwarding headers; freevpn-relay never does.
        return not any(
            self.headers.get(name)
            for name in ("CF-Connecting-IP", "X-Forwarded-For", "X-Forwarded-Host", "X-Real-IP", "Forwarded")
        )

    def _relay_event(self) -> None:
        """``POST /api/relay/event``: freevpn-relay reports tunnel activity."""
        gw = self.server.gateway
        key = self.headers.get("X-FreeVPN-Internal-Key", "")
        # Gateways that hand the relay its own notify key check that one; the
        # profile key (which every phone profile carries) is only the fallback.
        verify = getattr(gw, "verify_relay_notify_key", None) or gw.verify_profile_key
        if not self._is_direct_loopback() or not (key and verify(key)):
            self._send_json({"ok": False, "error": "Forbidden"}, HTTPStatus.FORBIDDEN)
            return
        try:
            body = self._read_json_body()
        except (ValueError, UnicodeDecodeError) as exc:
            self._reject_body(str(exc))
            return
        try:
            gw.record_relay_event(
                str(body.get("event") or ""),
                body.get("rx", 0),
                body.get("tx", 0),
                profile_version=body.get("profile_version"),
                active=body.get("active"),
            )
        except (ValueError, OverflowError) as exc:
            self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return
        self._send_json({"ok": True})

    def _send_apple_mobileconfig(self, query: Dict[str, Any]) -> None:
        """``GET /api/relay/apple.mobileconfig``: the no-app iPhone/Mac profile."""
        gw = self.server.gateway
        if not gw.relay_enabled:
            self._send_json(
                {"ok": False, "error": "Apple Network Relay is not configured (set FREEVPN_RELAY_HOST)"},
                HTTPStatus.NOT_FOUND,
            )
            return
        # Keep both the public PWA origin and the host this request used
        # (e.g. a LAN name) off the relay, so the PWA always stays reachable.
        body = gw.render_apple_relay_mobileconfig(self._tunnel_origin(query), self._request_origin({}))
        self._send_bytes(
            body,
            mobileconfig.MOBILECONFIG_CONTENT_TYPE,
            extra_headers={"Content-Disposition": 'attachment; filename="FreeVPN-Relay.mobileconfig"'},
        )

    def _send_bytes(
        self,
        body: bytes,
        content_type: str,
        *,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle_ws_tunnel(self) -> None:
        """Splice a WebSocket upgrade into sing-box's local VLESS/WS inbound."""
        self.close_connection = True
        if "websocket" not in (self.headers.get("Upgrade") or "").lower():
            body = b"WebSocket upgrade required\n"
            self.send_response(HTTPStatus.UPGRADE_REQUIRED)
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        # Global cap, then a per-client cap so one address cannot hold every
        # slot; both are taken before any upstream byte and always given back.
        srv = self.server
        client_key = self._client_key()
        if not srv.ws_slots.acquire(blocking=False):
            self._send_json({"ok": False, "error": "Too many tunnel sessions"}, HTTPStatus.SERVICE_UNAVAILABLE)
            return
        try:
            if not srv.ws_client_acquire_evicting(client_key):
                self._send_json(
                    {"ok": False, "error": "Too many tunnel sessions from this address"},
                    HTTPStatus.SERVICE_UNAVAILABLE,
                )
                return
            try:
                self._splice_ws(client_key)
            finally:
                srv.ws_client_release(client_key)
        finally:
            srv.ws_slots.release()

    def _splice_ws(self, client_key: str = "") -> None:
        gw = self.server.gateway
        try:
            upstream = socket.create_connection(("127.0.0.1", gw.tunnel_ws_port), timeout=5.0)
        except OSError:
            self._send_json({"ok": False, "error": "Quick Tunnel is not running"}, HTTPStatus.BAD_GATEWAY)
            return
        srv = self.server
        session = srv.ws_track(upstream, client_key)
        try:
            self._splice_ws_loop(gw, upstream, session)
        finally:
            srv.ws_untrack(upstream, session)

    def _splice_ws_loop(
        self, gw: linux_gateway.LinuxVpnGateway, upstream: socket.socket, session: Optional[_WsSession] = None
    ) -> None:
        client = self.connection
        for sock in (client, upstream):
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
            except OSError:
                pass
            sock.settimeout(None)

        lines = [f"GET {self.path} HTTP/1.1"]
        for name in _WS_FORWARD_HEADERS:
            value = self.headers.get(name)
            if value:
                lines.append(f"{name}: {value}")
        # A TCP upgrade is not a phone, and neither is anything sing-box
        # writes back (it upgrades before it authenticates and answers
        # control frames for anyone). The session counts (and may auto-connect
        # the VPN) once sing-box accepted the upgrade *and* the client's VLESS
        # header carries our user id (_VlessGate); a client whose header does
        # not is dropped at once, and one that never sends it hits
        # WS_AUTH_DEADLINE.
        try:
            user_id = uuid_mod.UUID(gw.tunnel_uuid()).bytes
        except (AttributeError, ValueError, OSError):
            user_id = b""
        gate = _VlessGate(user_id, _early_data(self.headers.get("Sec-WebSocket-Protocol") or ""))
        head = b""  # upstream bytes until the HTTP response head has passed
        head_done = False
        connected = False
        rx = tx = 0
        started = last_io = last_flush = time.monotonic()
        sel = selectors.DefaultSelector()
        try:
            upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
            sel.register(client, selectors.EVENT_READ, upstream)
            sel.register(upstream, selectors.EVENT_READ, client)
            open_sides = 2
            while open_sides:
                timeout = _WS_SELECT_TIMEOUT
                if not connected:
                    # Unauthenticated splices get WS_AUTH_DEADLINE, not WS_IDLE_LIMIT.
                    timeout = min(timeout, max(0.01, WS_AUTH_DEADLINE - (time.monotonic() - started)))
                events = sel.select(timeout=timeout)
                now = time.monotonic()
                if not connected and now - started >= WS_AUTH_DEADLINE:
                    break
                if not events:
                    if now - last_io > WS_IDLE_LIMIT:
                        break  # idle splice: free the thread and the sing-box slot
                    continue
                last_io = now
                if session is not None:
                    session.last_io = now
                for key, _mask in events:
                    src, dst = key.fileobj, key.data
                    data = src.recv(_SPLICE_CHUNK)  # type: ignore[union-attr]
                    if not data:
                        if src is upstream:
                            # sing-box is done (bad UUID, or the session ended):
                            # never wait for the client to notice.
                            if head:
                                client.sendall(head)
                            open_sides = 0
                            break
                        sel.unregister(src)
                        open_sides -= 1
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        continue
                    if src is client:
                        dst.sendall(data)
                        rx += len(data)
                        verdict = gate.feed(data) if user_id else None
                        if verdict is False:
                            open_sides = 0  # not our phone: do not wait for sing-box
                            break
                        if verdict and head_done and not connected:
                            connected = True
                            gw.record_tunnel_connect()
                        continue
                    payload = data
                    if not head_done:
                        head += data
                        end = head.find(b"\r\n\r\n")
                        if end < 0:
                            if len(head) > _WS_HEAD_LIMIT:
                                open_sides = 0  # not an HTTP response: give up
                                break
                            continue
                        head_done = True
                        if not head.startswith(b"HTTP/1.1 101 "):
                            # Rejected upgrade (400/404): hand it over and stop.
                            client.sendall(head)
                            tx += len(head)
                            open_sides = 0
                            break
                        client.sendall(head[: end + 4])
                        tx += end + 4
                        payload, head = head[end + 4 :], b""
                        if gate.verdict and not connected:
                            connected = True
                            gw.record_tunnel_connect()
                        if not payload:
                            continue
                    dst.sendall(payload)
                    tx += len(payload)
                if connected and (rx or tx) and now - last_flush >= 1.0:
                    gw.record_tunnel_activity(rx, tx)
                    rx = tx = 0
                    last_flush = now
        except OSError:
            pass
        finally:
            sel.close()
            if connected:
                if rx or tx:
                    gw.record_tunnel_activity(rx, tx)
                gw.record_tunnel_disconnect()
            upstream.close()

    def _send_json(self, payload: Dict[str, Any], status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, filename: str) -> None:
        target = (WEB_UI_DIR / filename).resolve()
        if target.parent != WEB_UI_DIR.resolve() or not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        data = target.read_bytes()
        if target.name == "manifest.json":
            ctype = _MANIFEST_TYPE
        else:
            ctype = _CONTENT_TYPES.get(target.suffix.lower(), "application/octet-stream")
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_static(self, filename: str) -> None:
        static_dir = (WEB_UI_DIR / "static").resolve()
        target = (static_dir / filename).resolve()
        if (
            target.parent != static_dir
            or target.suffix.lower() not in _CONTENT_TYPES
            or not target.is_file()
        ):
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        self._send_bytes(
            target.read_bytes(), _CONTENT_TYPES[target.suffix.lower()]
        )

    def _send_service_worker(self) -> None:
        # Served from the root so the worker's scope can cover the whole app.
        target = WEB_UI_DIR / "static" / "sw.js"
        if not target.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        self._send_bytes(
            target.read_bytes(),
            _CONTENT_TYPES[".js"],
            extra_headers={"Service-Worker-Allowed": "/"},
        )

    def _send_metrics(self) -> None:
        """Prometheus text exposition; never fails the scrape over a bad snapshot."""
        try:
            metrics.SCRAPES.inc()
        except Exception:
            pass
        parts = []
        try:
            parts.append(metrics.gateway_metrics(self.server.gateway).expose())
        except Exception:
            parts.append(
                "# HELP usproxy_gateway_up 1 while the gateway answers status().\n"
                "# TYPE usproxy_gateway_up gauge\n"
                "usproxy_gateway_up 0\n"
            )
        try:
            parts.append(metrics.REGISTRY.expose())
        except Exception:
            pass
        self._send_bytes("".join(parts).encode("utf-8"), metrics.CONTENT_TYPE)

    def _dispatch_extension(self, method: str, path: str, arg: Dict[str, Any]) -> bool:
        """Run a ``web_routes`` handler for ``path``; return False if none matches."""
        get_routes, post_routes = web_routes.load_routes()
        handler = (get_routes if method == "GET" else post_routes).get(path)
        if handler is None:
            return False
        result = handler(self, self.server.gateway, arg)
        if result is not None:
            self._send_json(result)
        return True

    def _authorized(self) -> bool:
        token = self.server.auth_token
        if not token:
            return True
        header = self.headers.get("Authorization", "")
        if header.startswith("Bearer "):
            return _same_secret(header[7:].strip(), token)
        # The admin token never travels in a URL (logs, history, QR photos):
        # phones download profiles with the per-install profile key instead.
        return False

    def send_response(self, code: int, message: Optional[str] = None) -> None:
        self.status_sent = int(code)
        super().send_response(code, message)

    def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
        """Every error is ``{"ok": false, "error": ...}``, never BaseHTTPRequestHandler's
        HTML page: unknown paths, unsupported methods (501), malformed request
        lines (400), oversized headers (431) and request-line timeouts alike."""
        try:
            short = _ERROR_TEXT.get(code) or self.responses[HTTPStatus(code)][0]
        except (ValueError, KeyError):
            short = "Error"
        self.close_connection = True
        body = json.dumps({"ok": False, "error": short}).encode("utf-8")
        self.send_response(code, message)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Connection", "close")
        if code == HTTPStatus.NOT_IMPLEMENTED:
            self.send_header("Allow", "GET, POST")
        # Called before the request line parsed too (400, 414): command may be ''.
        if getattr(self, "command", "") != "HEAD":
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            self.send_header("Content-Length", "0")
            self.end_headers()

    def _read_json_body(self) -> Dict[str, Any]:
        # Any failure here leaves unread bytes on the socket, so callers close
        # the connection (see _reject_body) instead of parsing them as a request.
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            raise ValueError("Content-Length must be an integer") from None
        if length < 0:
            raise ValueError("Content-Length must be an integer")
        if length == 0:
            return {}
        if length > 65536:
            raise ValueError("Request body too large")
        # rfile is unbuffered (rbufsize = 0), so a single read may return short.
        chunks = []
        remaining = length
        while remaining > 0:
            chunk = self.rfile.read(remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        try:
            data = json.loads(b"".join(chunks).decode("utf-8"))
        except (ValueError, RecursionError):
            # No parser detail (byte offsets, codec names) in the answer.
            raise ValueError("Invalid JSON body") from None
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object")
        return data

    def _reject_body(self, message: str, status: int = HTTPStatus.BAD_REQUEST) -> None:
        """4xx/501 for a body we did not (fully) read: never keep the socket."""
        self.close_connection = True
        self._send_json({"ok": False, "error": message}, status)

    def _send_exception(self, exc: BaseException) -> None:
        """Map a handler exception to a JSON error without echoing internals."""
        if isinstance(exc, linux_gateway.UnknownDeviceError):
            message = str(exc.args[0] if exc.args else exc)
            self._send_json({"ok": False, "error": message}, HTTPStatus.NOT_FOUND)
        elif isinstance(exc, vpn_providers.VpnProviderError):
            # A provider's server list could not be fetched or parsed: upstream trouble.
            self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_GATEWAY)
        elif isinstance(exc, (ValueError, linux_gateway.LinuxGatewayError)):
            # Bad input / known gateway failure (UnicodeDecodeError and
            # JSONDecodeError are ValueErrors): the message is safe to show.
            self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
        elif isinstance(exc, FileNotFoundError):
            # A gateway tool (wg, openvpn) is missing: name it, not the errno/path noise.
            self._send_json(
                {"ok": False, "error": f"No such file or directory: {exc.filename!r}"},
                HTTPStatus.BAD_REQUEST,
            )
        else:
            # Method and path only: the query may carry a profile key.
            path = urllib.parse.urlsplit(self.path).path
            print(f"{SERVICE_NAME}: unhandled error for {self.command} {path}", file=sys.stderr)
            traceback.print_exception(type(exc), exc, exc.__traceback__, file=sys.stderr)
            self._send_json({"ok": False, "error": "Internal error"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    status_sent = 0

    def do_GET(self) -> None:
        # One handler serves every request on a keep-alive connection: reset.
        self.status_sent = 0
        self._do_get()

    def _do_get(self) -> None:
        if self._reject_unknown_host():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)

        if path in ("/", "/index.html", "/setup", "/setup/"):
            # /setup (optionally ?pair=CODE) opens the PWA straight into Phone Setup.
            self._send_file("index.html")
            return
        if path in ("/install", "/install/"):
            # Relay profile hand-off page (opened from Phone Setup).
            self._send_file("install.html")
            return
        if path in ("/style.css", "/app.js", "/manifest.json", "/icon.svg"):
            self._send_file(path.lstrip("/"))
            return
        if path.startswith("/static/"):
            # Extra UI assets live in web_ui/static/ (no subdirectories).
            self._send_static(path[len("/static/"):])
            return
        if path == "/sw.js":
            self._send_service_worker()
            return
        if path == "/healthz":
            # Liveness only, no gateway state or version: open so Docker
            # HEALTHCHECK and scripts/smoke.sh work when FREEVPN_TOKEN is set.
            self._send_json({"ok": True, "service": SERVICE_NAME})
            return
        if path == "/metrics":
            if not self._authorized():
                self._send_json({"ok": False, "error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
                return
            self._send_metrics()
            return
        if path == "/ws":
            # VLESS authenticates each session with its 128-bit UUID.
            self._handle_ws_tunnel()
            return

        if not path.startswith("/api/"):
            self.send_error(HTTPStatus.NOT_FOUND)
            return

        gw = self.server.gateway
        if path in ("/api/tunnel/singbox.json", "/api/tunnel/sub"):
            # Profile URLs are imported by phone apps that cannot send a Bearer header.
            if not (self._profile_key_ok(query) or self._authorized()):
                self._send_json({"ok": False, "error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
                return
            origin = self._tunnel_origin(query)
            if path == "/api/tunnel/singbox.json":
                body = json.dumps(gw.render_singbox_client_json(public_origin=origin), indent=2)
                self._send_bytes(body.encode("utf-8"), "application/json; charset=utf-8")
            else:
                uri = gw.render_tunnel_client_config(public_origin=origin)["vless_uri"]
                self._send_bytes(
                    base64.b64encode((uri + "\n").encode("utf-8")),
                    "text/plain; charset=utf-8",
                    extra_headers={
                        "Profile-Title": "base64:" + base64.b64encode(b"FreeVPN").decode("ascii"),
                        "Profile-Update-Interval": "24",
                    },
                )
            return
        if path == "/api/relay/apple.mobileconfig":
            # iOS Safari downloads profiles by plain navigation: no Bearer header.
            if not (self._profile_key_ok(query) or self._authorized()):
                self._send_json({"ok": False, "error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
                return
            try:
                self._send_apple_mobileconfig(query)
            except Exception as exc:
                self._send_exception(exc)
            return

        # OpenVPN Connect fetches a scanned .ovpn URL without a Bearer header,
        # so that one route also takes the profile key instead of the token.
        ovpn_key_ok = path == "/api/ovpn/profile" and self._profile_key_ok(query)
        if not (ovpn_key_ok or self._authorized()):
            self._send_json({"ok": False, "error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
            return

        try:
            if path == "/api/status":
                check_egress = (query.get("egress") or ["0"])[0] in ("1", "true", "yes")
                self._send_json(
                    self._attach_client_status(gw.status(check_egress=check_egress))
                )
            elif path == "/api/providers":
                self._send_json(gw.list_providers())
            elif path == "/api/countries":
                prov = _query_value(query, "provider")
                self._send_json(gw.list_countries(provider=prov))
            elif path == "/api/servers":
                country = (query.get("country") or ["US"])[0]
                prov = _query_value(query, "provider")
                limit = max(1, min(200, _query_int(query, "limit", 25)))
                probe = (query.get("probe") or ["0"])[0] in ("1", "true", "yes")
                self._send_json(
                    gw.list_servers(country=country, provider=prov, limit=limit, probe=probe)
                )
            elif path == "/api/tailscale/status":
                self._send_json(gw.tailscale_status())
            elif path == "/api/tunnel/config":
                self._send_json(gw.render_tunnel_client_config(public_origin=self._tunnel_origin(query)))
            elif path == "/api/ovpn/profile":
                payload = gw.render_direct_ovpn(
                    country=(query.get("country") or ["US"])[0],
                    provider=_query_value(query, "provider") or None,
                    server_id=_query_value(query, "server_id") or None,
                )
                if not payload.get("ok"):
                    self._send_json(payload, HTTPStatus.NOT_FOUND)
                elif (query.get("download") or ["0"])[0] in ("1", "true"):
                    self._send_bytes(
                        payload["config"].encode("utf-8"),
                        "application/x-openvpn-profile",
                        extra_headers={
                            "Content-Disposition": f'attachment; filename="{payload["filename"]}"'
                        },
                    )
                else:
                    self._send_json(self._with_ovpn_download(payload, query))
            elif path == "/api/wireguard/config":
                endpoint = _query_value(query, "endpoint")
                payload = gw.render_client_config(endpoint_host=endpoint)
                if (query.get("download") or ["0"])[0] in ("1", "true"):
                    body = payload["config"].encode("utf-8")
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.send_header(
                        "Content-Disposition", 'attachment; filename="freevpn-iphone.conf"'
                    )
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self._send_json(payload)
            elif not self._dispatch_extension("GET", path, query):
                self._send_json({"ok": False, "error": "Not found"}, HTTPStatus.NOT_FOUND)
        except Exception as exc:
            self._send_exception(exc)

    def _with_ovpn_download(self, payload: Dict[str, Any], query: Dict[str, Any]) -> Dict[str, Any]:
        """Add a phone-scannable download URL (and its QR) for a direct .ovpn."""
        params = {"country": payload["country"], "download": "1"}
        for name in ("provider", "server_id"):
            value = (query.get(name) or [""])[0]
            if value:
                params[name] = value
        # The profile key, never FREEVPN_TOKEN: this URL ends up in a QR on screen.
        if self.server.auth_token:
            params["key"] = self.server.gateway.profile_key()
        origin = self._tunnel_origin(query) or "http://127.0.0.1:8787"
        url = f"{origin}/api/ovpn/profile?{urllib.parse.urlencode(params)}"
        try:
            qr_svg = qr.render_svg(qr.encode(url, level="L"), quiet=4)
        except qr.QrError:
            qr_svg = ""
        return {**payload, "download_url": url, "qr_svg": qr_svg}

    def _claim_pairing_code(self) -> None:
        """Trade a live one-time pairing code for the gateway token, exactly once."""
        # Only failed claims count, per client (the forwarded address behind a
        # trusted proxy, else the TCP peer): a stranger's guesses never lock a
        # phone with a real code out beyond its own bucket.
        limiter = self.server.claim_limiter
        key = self._client_key()
        if limiter.blocked(key):
            self._reject_body("Too many pairing attempts; try again in a minute", HTTPStatus.TOO_MANY_REQUESTS)
            return

        def failed(message: str, status: int, close: bool = False) -> None:
            limiter.hit(key)
            time.sleep(CLAIM_FAIL_DELAY)  # slows guessing loops without hurting a real phone
            if close:
                self._reject_body(message, status)
            else:
                self._send_json({"ok": False, "error": message}, status)

        try:
            body = self._read_json_body()
        except (ValueError, UnicodeDecodeError):
            failed("Invalid JSON body", HTTPStatus.BAD_REQUEST, close=True)
            return
        code = body.get("code")
        if not isinstance(code, str) or not code.strip():
            failed("code is required", HTTPStatus.BAD_REQUEST)
            return
        claim = getattr(self.server.gateway, "claim_pairing_code", None)
        if claim is None or not claim(code):
            failed("This pairing link is invalid or expired. Make a new one.", HTTPStatus.UNAUTHORIZED)
            return
        self._send_json({"ok": True, "token": self.server.auth_token})

    def do_POST(self) -> None:
        self.status_sent = 0
        if self._reject_unknown_host():
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            self.close_connection = True
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        # Only Content-Length bodies: a chunked body left on a keep-alive socket
        # would be parsed as the next request (smuggling behind a proxy).
        if self.headers.get("Transfer-Encoding"):
            self._reject_body("Transfer-Encoding is not supported; send Content-Length", HTTPStatus.NOT_IMPLEMENTED)
            return
        # JSON only (no cross-site text/plain forms), and a browser's Origin must
        # be our own host: together they stop CSRF without any CORS preflight.
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype != "application/json":
            self._reject_body("Content-Type must be application/json", HTTPStatus.UNSUPPORTED_MEDIA_TYPE)
            return
        origin = (self.headers.get("Origin") or "").strip()
        if origin and not self._origin_matches_request(origin):
            self._reject_body("Cross-origin request refused", HTTPStatus.FORBIDDEN)
            return
        if path == "/api/pair/claim":
            # Open on purpose: the one-time code is the credential.
            self._claim_pairing_code()
            return
        if path == "/api/relay/event":
            # Loopback + the relay's internal key, not the Bearer token:
            # freevpn-relay runs in the same container and never sees the token.
            try:
                self._relay_event()
            except Exception as exc:
                self._send_exception(exc)
            return
        if not self._authorized():
            self._send_json({"ok": False, "error": "Unauthorized"}, HTTPStatus.UNAUTHORIZED)
            return

        gw = self.server.gateway
        try:
            body = self._read_json_body()
        except (ValueError, UnicodeDecodeError) as exc:
            self._reject_body(str(exc))
            return
        try:
            if path == "/api/token/rotate":
                # The new token is returned exactly once; every other paired
                # device is logged out and must pair again.
                self._send_json({"ok": True, "token": self.server.rotate_token()})
            elif path == "/api/connect":
                connect = gw.connect_async if _body_bool(body, "async", False) else gw.connect
                # No provider (or "auto"/"all") connects in Auto lowest-latency mode.
                res = connect(
                    country=_body_str(body, "country") or "US",
                    provider=_body_str(body, "provider"),
                    server_id=_body_str(body, "server_id"),
                    killswitch=_body_bool(body, "killswitch", None),
                    index=_body_int(body, "index", 0),
                )
                self._send_json(self._attach_client_status(res))
            elif path == "/api/disconnect":
                if _body_bool(body, "async", False):
                    self._send_json(self._attach_client_status(gw.disconnect_async()))
                else:
                    self._send_json(self._attach_client_status(gw.disconnect()))
            elif path == "/api/rotate":
                rotate = gw.rotate_async if _body_bool(body, "async", False) else gw.rotate
                # Omitted provider keeps the current mode (Auto or pinned);
                # "auto"/"all" switches to Auto; an id pins that provider.
                res = rotate(
                    country=_body_str(body, "country"),
                    provider=_body_str(body, "provider"),
                )
                self._send_json(self._attach_client_status(res))
            elif path == "/api/probe":
                country = _body_str(body, "country")
                if country:
                    self._send_json(
                        gw.probe_country(
                            country,
                            provider=_body_str(body, "provider"),
                            force=bool(_body_bool(body, "force", True)),
                        )
                    )
                else:
                    countries = body.get("countries") or None
                    if countries is not None and not (
                        isinstance(countries, list) and all(isinstance(c, str) for c in countries)
                    ):
                        raise ValueError("countries must be a list of country codes")
                    self._send_json(
                        gw.probe_countries(
                            countries=countries[:64] if countries else None,
                            force=bool(_body_bool(body, "force", False)),
                        )
                    )
            elif path == "/api/killswitch":
                enabled = bool(_body_bool(body, "enabled", True))
                self._send_json(self._attach_client_status(gw.set_killswitch(enabled)))
            elif path == "/api/speedtest":
                self._send_json(gw.speedtest())
            elif path == "/api/tailscale/up":
                self._send_json(gw.tailscale_up())
            elif path == "/api/tailscale/logout":
                self._send_json(gw.tailscale_logout())
            elif not self._dispatch_extension("POST", path, body):
                self._send_json({"ok": False, "error": "Not found"}, HTTPStatus.NOT_FOUND)
        except Exception as exc:
            self._send_exception(exc)


def create_server(
    gateway: linux_gateway.LinuxVpnGateway,
    *,
    host: str = "0.0.0.0",
    port: int = DEFAULT_WEB_PORT,
    auth_token: str = "",
    allowed_hosts: Iterable[str] = (),
    token_file: Optional[Path] = None,
) -> GatewayHTTPServer:
    return GatewayHTTPServer(
        (host, int(port)), gateway, auth_token=auth_token, allowed_hosts=allowed_hosts, token_file=token_file
    )


def _token_file_for(host: str, auth_token: str, data_dir: str | Path) -> Optional[Path]:
    """``<data_dir>/web_token`` when that is where the running token lives, else None.

    A token given explicitly or via FREEVPN_TOKEN would come back after a
    restart, so ``POST /api/token/rotate`` must refuse to rotate it.
    """
    if (auth_token or os.environ.get("FREEVPN_TOKEN", "")).strip() or _is_loopback_host(host):
        return None
    if os.environ.get("FREEVPN_INSECURE_NO_TOKEN", "").strip() == "1":
        return None
    return Path(data_dir) / WEB_TOKEN_FILE


def _public_url_warning(host: str, public_url: str) -> str:
    """One line for stderr when pair links will be built from the request origin."""
    if _is_loopback_host(host) or public_url.strip():
        return ""
    return (
        f"{SERVICE_NAME}: FREEVPN_PUBLIC_URL is not set; pairing links, QR codes and phone profiles "
        f"use the address each request arrives with. Behind a reverse proxy or cloudflared that is not "
        f"on loopback, set FREEVPN_PUBLIC_URL or list the proxy network in FREEVPN_TRUSTED_PROXIES "
        f"so https:// and the public host are recognised."
    )


def _resolve_auth_token(host: str, auth_token: str, data_dir: str | Path) -> str:
    """The bearer token the server starts with.

    Loopback binds keep whatever was given (the smoke test runs without one).
    Anywhere else an empty token would publish the admin API to the whole LAN,
    so one is generated and kept 0600 in ``<data_dir>/web_token`` unless the
    operator opts out with ``FREEVPN_INSECURE_NO_TOKEN=1``.
    """
    token = (auth_token or os.environ.get("FREEVPN_TOKEN", "")).strip()
    if token or _is_loopback_host(host):
        return token
    if os.environ.get("FREEVPN_INSECURE_NO_TOKEN", "").strip() == "1":
        print(
            f"{SERVICE_NAME}: WARNING: FREEVPN_INSECURE_NO_TOKEN=1, the API on {host} accepts "
            "every request without a token",
            file=sys.stderr,
        )
        return ""
    token_file = Path(data_dir) / WEB_TOKEN_FILE
    try:
        token = token_file.read_text(encoding="utf-8").strip()
    except OSError:
        token = ""
    action = "reusing the token in"
    if not token:
        token = secrets.token_urlsafe(32)
        linux_gateway._write_private(token_file, token + "\n")
        action = "generated a token, stored 0600 in"
    print(
        f"{SERVICE_NAME}: FREEVPN_TOKEN is not set; {action} {token_file}. Pair phones with "
        "it (or the pairing QR). FREEVPN_TOKEN overrides it; FREEVPN_INSECURE_NO_TOKEN=1 "
        "disables authentication entirely.",
        file=sys.stderr,
    )
    return token


def run_gateway_server(
    *,
    host: str = "0.0.0.0",
    port: int = DEFAULT_WEB_PORT,
    data_dir: str | Path = "/data",
    wg_port: int = linux_gateway.WG_DEFAULT_PORT,
    wg_tailscale_host: str = "",
    wg_lan_host: str = "",
    wg_public_host: str = "",
    auth_token: str = "",
    relay_host: str = "",
    bootstrap: bool = True,
) -> None:
    env = os.environ.get
    gw = linux_gateway.LinuxVpnGateway(
        data_dir=data_dir,
        wg_port=wg_port,
        wg_lan_host=wg_lan_host or os.environ.get("FREEVPN_WG_LAN", ""),
        wg_public_host=wg_public_host or os.environ.get("FREEVPN_WG_PUBLIC", ""),
        wg_tailscale_host=wg_tailscale_host or os.environ.get("FREEVPN_WG_TAILSCALE", ""),
        ts_hostname=os.environ.get("FREEVPN_TS_HOSTNAME", linux_gateway.TS_DEFAULT_HOSTNAME),
        public_url=os.environ.get("FREEVPN_PUBLIC_URL", ""),
        relay_host=relay_host or env("FREEVPN_RELAY_HOST", ""),
        relay_port=int(env("FREEVPN_RELAY_PORT") or linux_gateway.RELAY_DEFAULT_PORT),
        relay_listen_port=int(env("FREEVPN_RELAY_LISTEN_PORT") or linux_gateway.RELAY_LISTEN_PORT),
        relay_cert=env("FREEVPN_RELAY_CERT") or linux_gateway.RELAY_DEFAULT_CERT,
        relay_key_file=env("FREEVPN_RELAY_KEY") or linux_gateway.RELAY_DEFAULT_KEY,
        web_port=port,
    )
    if bootstrap:
        gw.bootstrap()
    token_file = _token_file_for(host, auth_token, data_dir)
    srv = create_server(
        gw,
        host=host,
        port=port,
        auth_token=_resolve_auth_token(host, auth_token, data_dir),
        token_file=token_file,
    )
    warning = _public_url_warning(host, gw.public_url)
    if warning:
        print(warning, file=sys.stderr, flush=True)
    print(f"FreeVPN gateway listening on http://{host}:{port} (WireGuard UDP :{wg_port})", flush=True)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
        gw.close()
