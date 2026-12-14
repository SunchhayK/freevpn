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
import selectors
import socket
import time
import urllib.parse
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional

from . import __version__, linux_gateway, metrics, mobileconfig, qr, web_routes

__all__ = ["DEFAULT_WEB_PORT", "create_server", "run_gateway_server"]

DEFAULT_WEB_PORT = 8787
WEB_UI_DIR = Path(__file__).resolve().parent / "web_ui"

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


class GatewayHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        gateway: linux_gateway.LinuxVpnGateway,
        *,
        auth_token: str = "",
    ) -> None:
        self.gateway = gateway
        self.auth_token = auth_token.strip()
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

    def log_message(self, format: str, *args: Any) -> None:
        # Keep container stdout concise.
        pass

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
        """Public origin the phone used: ?origin= override, then proxy headers, then Host."""
        override = str((query.get("origin") or [""])[0]).strip().rstrip("/")
        if override:
            parsed = urllib.parse.urlsplit(override)
            if parsed.scheme in ("http", "https") and parsed.netloc and "@" not in parsed.netloc:
                return f"{parsed.scheme}://{parsed.netloc}"
        proto = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
        if not proto:
            try:
                visitor = json.loads(self.headers.get("CF-Visitor") or "{}")
                proto = str(visitor.get("scheme") or "").lower() if isinstance(visitor, dict) else ""
            except ValueError:
                proto = ""
        if proto not in ("http", "https"):
            proto = "http"
        host = (self.headers.get("X-Forwarded-Host") or "").split(",")[0].strip()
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
            gw.record_relay_event(
                str(body.get("event") or ""), body.get("rx", 0), body.get("tx", 0)
            )
        except (ValueError, UnicodeDecodeError) as exc:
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
        gw.record_tunnel_connect()
        rx = tx = 0
        last_flush = time.monotonic()
        sel = selectors.DefaultSelector()
        try:
            upstream.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
            sel.register(client, selectors.EVENT_READ, upstream)
            sel.register(upstream, selectors.EVENT_READ, client)
            open_sides = 2
            while open_sides:
                for key, _mask in sel.select(timeout=30.0):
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
                if rx or tx:
                    now = time.monotonic()
                    if now - last_flush >= 1.0:
                        gw.record_tunnel_activity(rx, tx)
                        rx = tx = 0
                        last_flush = now
        except OSError:
            pass
        finally:
            sel.close()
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
            candidate = header[7:].strip()
            return hmac.compare_digest(candidate, token)
        parsed = urllib.parse.urlparse(self.path)
        query = urllib.parse.parse_qs(parsed.query)
        q_token = (query.get("token") or [""])[0]
        return bool(q_token) and hmac.compare_digest(q_token, token)

    def _read_json_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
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

    def do_GET(self) -> None:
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
            # Liveness only, no gateway state: open so Docker HEALTHCHECK and
            # scripts/smoke.sh work when FREEVPN_TOKEN is set.
            self._send_json({"ok": True, "service": SERVICE_NAME, "version": __version__})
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
            except ValueError as exc:
                self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)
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
            self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)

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
        try:
            body = self._read_json_body()
        except (ValueError, UnicodeDecodeError):
            self._send_json({"ok": False, "error": "Invalid JSON body"}, HTTPStatus.BAD_REQUEST)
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
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if not path.startswith("/api/"):
            self.send_error(HTTPStatus.NOT_FOUND)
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
            if path == "/api/connect":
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
            self._send_json({"ok": False, "error": str(exc)}, HTTPStatus.BAD_REQUEST)


def create_server(
    gateway: linux_gateway.LinuxVpnGateway,
    *,
    host: str = "0.0.0.0",
    port: int = DEFAULT_WEB_PORT,
    auth_token: str = "",
) -> GatewayHTTPServer:
    return GatewayHTTPServer((host, int(port)), gateway, auth_token=auth_token)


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
        auth_token=auth_token or os.environ.get("FREEVPN_TOKEN", ""),
    )
    print(f"FreeVPN gateway listening on http://{host}:{port} (WireGuard UDP :{wg_port})", flush=True)
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
        gw.close()
