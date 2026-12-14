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
import socket
import sys
import threading
import time
import traceback
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from . import linux_gateway, metrics, mobileconfig, qr, web_routes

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

#: GET endpoints a download ticket may unlock (phones fetch these by plain
#: navigation or QR scan, so they cannot send a Bearer header).
_TICKET_PATHS = frozenset(
    {
        "/api/ovpn/profile",
        "/api/wireguard/config",
        "/api/devices/config",
        "/api/relay/apple.mobileconfig",
        "/api/tunnel/singbox.json",
        "/api/tunnel/sub",
    }
)
TICKET_TTL = 300.0
TICKET_MAX_ACTIVE = 32

WS_MAX_SESSIONS = 128
WS_IDLE_LIMIT = 300.0  # seconds without traffic before a splice is dropped
_WS_SELECT_TIMEOUT = 30.0
CLAIM_RATE = 10  # pairing-code claims per peer per CLAIM_PERIOD seconds
CLAIM_PERIOD = 60.0

_CSP = "; ".join(
    (
        "default-src 'self'",
        "script-src 'self'",
        "style-src 'self'",
        "img-src 'self' data:",
        # verify.js asks these echo services for the phone's public IP.
        "connect-src 'self' https://ipv4.icanhazip.com https://api4.ipify.org https://ifconfig.me",
        "frame-src 'self'",  # install.html downloads the mobileconfig in a hidden iframe
        "frame-ancestors 'none'",
        "base-uri 'none'",
        "form-action 'self'",
    )
)
_SECURITY_HEADERS = (
    ("Content-Security-Policy", _CSP),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Frame-Options", "DENY"),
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
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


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


class _DownloadTickets:
    """Short-lived capabilities for header-less GET downloads.

    ``POST /api/download/ticket`` mints one bound to an exact path and query;
    the QR / download URL carries it instead of the admin token. A ticket is
    valid until it expires (phones often fetch a download twice), capped at
    ``TICKET_MAX_ACTIVE`` live tickets, oldest evicted first.
    """

    def __init__(self, ttl: float = TICKET_TTL, max_active: int = TICKET_MAX_ACTIVE) -> None:
        self.ttl = float(ttl)
        self.max_active = int(max_active)
        self._lock = threading.Lock()
        self._live: Dict[str, Tuple[str, float]] = {}

    @staticmethod
    def canonical(path: str, query: str) -> str:
        pairs = sorted(
            (k, v) for k, v in urllib.parse.parse_qsl(query, keep_blank_values=True) if k != "ticket"
        )
        return path + "?" + urllib.parse.urlencode(pairs)

    def _prune(self, now: float) -> None:
        for ticket in [t for t, (_bound, exp) in self._live.items() if exp <= now]:
            del self._live[ticket]

    def mint(self, path: str, query: str) -> str:
        now = time.monotonic()
        ticket = secrets.token_urlsafe(24)
        with self._lock:
            self._prune(now)
            while len(self._live) >= self.max_active:
                oldest = min(self._live, key=lambda t: self._live[t][1])
                del self._live[oldest]
            self._live[ticket] = (self.canonical(path, query), now + self.ttl)
        return ticket

    def check(self, path: str, query: str) -> bool:
        presented = (urllib.parse.parse_qs(query).get("ticket") or [""])[0]
        if not presented or len(presented) > 128:
            return False
        raw = presented.encode("utf-8", "surrogateescape")
        with self._lock:
            self._prune(time.monotonic())
            match = None
            # Constant time per live ticket, like claim_pairing_code.
            for live in list(self._live):
                if hmac.compare_digest(live.encode("utf-8"), raw):
                    match = live
            if match is None:
                return False
            bound, _exp = self._live[match]
        return bound == self.canonical(path, query)

    def live_count(self) -> int:
        with self._lock:
            self._prune(time.monotonic())
            return len(self._live)


class _RateLimiter:
    """Per-peer token bucket: ``rate`` events per ``period`` seconds."""

    def __init__(self, rate: int = CLAIM_RATE, period: float = CLAIM_PERIOD) -> None:
        self.rate = float(rate)
        self.period = float(period)
        self._lock = threading.Lock()
        self._buckets: Dict[str, Tuple[float, float]] = {}

    def allow(self, key: str) -> bool:
        now = time.monotonic()
        with self._lock:
            tokens, last = self._buckets.get(key, (self.rate, now))
            tokens = min(self.rate, tokens + (now - last) * self.rate / self.period)
            allowed = tokens >= 1.0
            self._buckets[key] = (tokens - 1.0 if allowed else tokens, now)
            if len(self._buckets) > 4096:
                # Forget peers whose bucket has refilled; they carry no state.
                for peer, (left, seen) in list(self._buckets.items()):
                    if peer != key and left + (now - seen) * self.rate / self.period >= self.rate:
                        del self._buckets[peer]
            return allowed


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
    ) -> None:
        self.gateway = gateway
        self.auth_token = auth_token.strip()
        # Extra Host names this gateway answers for (DNS-rebinding guard);
        # public_url / WireGuard hosts on the gateway are always allowed.
        names = list(allowed_hosts) + os.environ.get("FREEVPN_ALLOWED_HOSTS", "").split(",")
        self.allowed_hosts: Set[str] = {_host_name(n) for n in names if _host_name(n)}
        spec = os.environ.get("FREEVPN_TRUSTED_PROXIES", "") if trusted_proxies is None else trusted_proxies
        self.trusted_proxies = _parse_networks(spec)
        self.tickets = _DownloadTickets()
        self.ws_slots = threading.BoundedSemaphore(WS_MAX_SESSIONS)
        self.claim_limiter = _RateLimiter()
        super().__init__(server_address, GatewayRequestHandler)


_SPLICE_CHUNK = 32 * 1024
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
        if name in self.server.allowed_hosts:
            return True
        gw = self.server.gateway
        configured = [
            urllib.parse.urlsplit(str(getattr(gw, "public_url", "") or "")).hostname or "",
            str(getattr(gw, "wg_lan_host", "") or ""),
            str(getattr(gw, "wg_public_host", "") or ""),
        ]
        return name in {_host_name(h) for h in configured if h}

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

    def _origin_matches_request(self, origin: str) -> bool:
        """``Origin`` must name the host this request arrived on (CSRF guard)."""
        parsed = urllib.parse.urlsplit(origin.strip())
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            return False
        own = urllib.parse.urlsplit(self._request_origin({})).netloc
        return bool(own) and parsed.netloc.lower() == own.lower()

    def _client_ip(self) -> str:
        cf_ip = (self.headers.get("CF-Connecting-IP") or "").strip()
        if cf_ip:
            return cf_ip
        xff = (self.headers.get("X-Forwarded-For") or "").strip()
        if xff:
            return xff.split(",")[0].strip()
        if self.client_address:
            return str(self.client_address[0]).strip()
        return ""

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
        if not self._is_direct_loopback() or not (key and gw.verify_profile_key(key)):
            self._send_json({"ok": False, "error": "Forbidden"}, HTTPStatus.FORBIDDEN)
            return
        try:
            body = self._read_json_body()
        except (ValueError, UnicodeDecodeError) as exc:
            self._reject_body(str(exc))
            return
        try:
            gw.record_relay_event(
                str(body.get("event") or ""), body.get("rx", 0), body.get("tx", 0)
            )
        except ValueError as exc:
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

        slots = self.server.ws_slots
        if not slots.acquire(blocking=False):
            self._send_json({"ok": False, "error": "Too many tunnel sessions"}, HTTPStatus.SERVICE_UNAVAILABLE)
            return
        try:
            self._splice_ws()
        finally:
            slots.release()

    def _splice_ws(self) -> None:
        gw = self.server.gateway
        try:
            upstream = socket.create_connection(("127.0.0.1", gw.tunnel_ws_port), timeout=5.0)
        except OSError:
            self._send_json({"ok": False, "error": "Quick Tunnel is not running"}, HTTPStatus.BAD_GATEWAY)
            return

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
        # A TCP upgrade is not a phone: sing-box only answers once the VLESS
        # UUID checked out, so the session counts (and may auto-connect the
        # VPN) from the first upstream byte, never before.
        connected = False
        rx = tx = 0
        last_io = last_flush = time.monotonic()
        sel = selectors.DefaultSelector()
        try:
            upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
            sel.register(client, selectors.EVENT_READ, upstream)
            sel.register(upstream, selectors.EVENT_READ, client)
            open_sides = 2
            while open_sides:
                events = sel.select(timeout=_WS_SELECT_TIMEOUT)
                now = time.monotonic()
                if not events:
                    if now - last_io > WS_IDLE_LIMIT:
                        break  # idle splice: free the thread and the sing-box slot
                    continue
                last_io = now
                for key, _mask in events:
                    src, dst = key.fileobj, key.data
                    data = src.recv(_SPLICE_CHUNK)  # type: ignore[union-attr]
                    if not data:
                        sel.unregister(src)
                        open_sides -= 1
                        try:
                            dst.shutdown(socket.SHUT_WR)
                        except OSError:
                            pass
                        continue
                    dst.sendall(data)
                    if src is client:
                        rx += len(data)
                    else:
                        tx += len(data)
                        if not connected:
                            connected = True
                            gw.record_tunnel_connect()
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
        # The admin token never travels in a URL (logs, history, QR photos).
        # A download ticket from POST /api/download/ticket may stand in, for
        # the GET download endpoints only.
        if self.command == "GET":
            parsed = urllib.parse.urlparse(self.path)
            if parsed.path in _TICKET_PATHS:
                return self.server.tickets.check(parsed.path, parsed.query)
        return False

    def _read_json_body(self) -> Dict[str, Any]:
        # Any failure here leaves unread bytes on the socket, so callers close
        # the connection (see _reject_body) instead of parsing them as a request.
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            raise ValueError("Content-Length must be an integer") from None
        if length <= 0:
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
        data = json.loads(b"".join(chunks).decode("utf-8"))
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
            print(f"{SERVICE_NAME}: unhandled error for {self.command} {self.path}", file=sys.stderr)
            traceback.print_exception(type(exc), exc, exc.__traceback__, file=sys.stderr)
            self._send_json({"ok": False, "error": "Internal error"}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def do_GET(self) -> None:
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

        if not self._authorized():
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
                prov = (query.get("provider") or [None])[0]
                self._send_json(gw.list_countries(provider=prov))
            elif path == "/api/servers":
                country = (query.get("country") or ["US"])[0]
                prov = (query.get("provider") or [None])[0]
                limit = int((query.get("limit") or ["25"])[0])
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
                    provider=(query.get("provider") or [None])[0] or None,
                    server_id=(query.get("server_id") or [None])[0] or None,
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
                endpoint = (query.get("endpoint") or [None])[0]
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
        qs = urllib.parse.urlencode(params)
        if self.server.auth_token:
            # A short-lived ticket, never the admin token, goes into the QR.
            qs += "&ticket=" + self.server.tickets.mint("/api/ovpn/profile", qs)
        origin = self._tunnel_origin(query) or "http://127.0.0.1:8787"
        url = f"{origin}/api/ovpn/profile?{qs}"
        try:
            qr_svg = qr.render_svg(qr.encode(url, level="L"), quiet=4)
        except qr.QrError:
            qr_svg = ""
        return {**payload, "download_url": url, "qr_svg": qr_svg}

    def _mint_download_ticket(self, body: Dict[str, Any]) -> Dict[str, Any]:
        """``POST /api/download/ticket {"path"}``: a URL the PWA can hand to a plain link."""
        target = body.get("path")
        if not isinstance(target, str) or not target.startswith("/api/"):
            raise ValueError("path must be an /api/ download path")
        parsed = urllib.parse.urlsplit(target)
        if parsed.scheme or parsed.netloc or parsed.fragment or parsed.path not in _TICKET_PATHS:
            raise ValueError("path is not a download endpoint")
        if "ticket" in urllib.parse.parse_qs(parsed.query, keep_blank_values=True):
            raise ValueError("path already carries a ticket")
        ticket = self.server.tickets.mint(parsed.path, parsed.query)
        url = parsed.path + "?" + (parsed.query + "&" if parsed.query else "") + "ticket=" + ticket
        return {"ok": True, "url": url, "expires_in": int(self.server.tickets.ttl)}

    def _claim_pairing_code(self) -> None:
        """Trade a live one-time pairing code for the gateway token, exactly once."""
        # Keyed on the TCP peer, never X-Forwarded-For (attacker-controlled).
        peer = str(self.client_address[0]) if self.client_address else ""
        if not self.server.claim_limiter.allow(peer):
            self._reject_body("Too many pairing attempts; try again in a minute", HTTPStatus.TOO_MANY_REQUESTS)
            return
        try:
            body = self._read_json_body()
        except (ValueError, UnicodeDecodeError):
            self._reject_body("Invalid JSON body")
            return
        code = body.get("code")
        if not isinstance(code, str) or not code.strip():
            self._send_json({"ok": False, "error": "code is required"}, HTTPStatus.BAD_REQUEST)
            return
        claim = getattr(self.server.gateway, "claim_pairing_code", None)
        if claim is None or not claim(code):
            self._send_json(
                {"ok": False, "error": "This pairing link is invalid or expired. Make a new one."},
                HTTPStatus.UNAUTHORIZED,
            )
            return
        self._send_json({"ok": True, "token": self.server.auth_token})

    def do_POST(self) -> None:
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
            # Loopback + profile key, not the Bearer token: freevpn-relay
            # runs in the same container and only knows the profile key.
            self._relay_event()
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
            if path == "/api/download/ticket":
                self._send_json(self._mint_download_ticket(body))
            elif path == "/api/connect":
                connect = gw.connect_async if body.get("async") else gw.connect
                # No provider (or "auto"/"all") connects in Auto lowest-latency mode.
                res = connect(
                    country=str(body.get("country") or "US"),
                    provider=body.get("provider") or None,
                    server_id=body.get("server_id") or None,
                    killswitch=body.get("killswitch"),
                    index=int(body.get("index") or 0),
                )
                self._send_json(self._attach_client_status(res))
            elif path == "/api/disconnect":
                if body.get("async"):
                    self._send_json(self._attach_client_status(gw.disconnect_async()))
                else:
                    self._send_json(self._attach_client_status(gw.disconnect()))
            elif path == "/api/rotate":
                rotate = gw.rotate_async if body.get("async") else gw.rotate
                # Omitted provider keeps the current mode (Auto or pinned);
                # "auto"/"all" switches to Auto; an id pins that provider.
                res = rotate(
                    country=body.get("country") or None,
                    provider=body.get("provider") or None,
                )
                self._send_json(self._attach_client_status(res))
            elif path == "/api/probe":
                if body.get("country"):
                    self._send_json(
                        gw.probe_country(
                            str(body["country"]),
                            provider=body.get("provider") or None,
                            force=bool(body.get("force", True)),
                        )
                    )
                else:
                    self._send_json(
                        gw.probe_countries(
                            countries=body.get("countries") or None,
                            force=bool(body.get("force", False)),
                        )
                    )
            elif path == "/api/killswitch":
                enabled = bool(body.get("enabled", True))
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
) -> GatewayHTTPServer:
    return GatewayHTTPServer((host, int(port)), gateway, auth_token=auth_token, allowed_hosts=allowed_hosts)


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
    srv = create_server(
        gw,
        host=host,
        port=port,
        auth_token=_resolve_auth_token(host, auth_token, data_dir),
    )
    print(f"FreeVPN gateway listening on http://{host}:{port} (WireGuard UDP :{wg_port})", flush=True)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
        gw.close()
