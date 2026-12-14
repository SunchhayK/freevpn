"""Regression tests for the web-app security audit fixes.

Host allowlist (DNS rebinding), CSRF guards on POST, download tickets instead
of ``?token=``, /ws session accounting and limits, bytes-safe secret compares,
error mapping, proxy-header trust, pairing-claim rate limit, chunked bodies and
the generated-token default. Everything runs on loopback with a fake runner.
"""

from __future__ import annotations

import base64
import contextlib
import http.client
import io
import json
import os
import socket
import stat
import tempfile
import threading
import time
import unittest
import uuid
from email.message import Message
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from unittest import mock

from us_proxy import linux_gateway, vpn_providers, web_app

from test_gateway_devices import make_gateway
from test_linux_gateway import WS_CLOSE, WS_PONG, make_server, vless_header, ws_frame

TOKEN = "s3cret-token"
WEB_UI = Path(web_app.WEB_UI_DIR)


UPGRADE_101 = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"


class _Upstream:
    """Loopback stand-in for sing-box's VLESS/WS inbound.

    Like sing-box it answers the upgrade as soon as the request head is in,
    before anything resembling a VLESS header was seen; what follows (the
    VLESS response after a good UUID, or a close after a bad one) is up to
    the test. Bytes the client sends after the upgrade land in ``frames``.
    """

    def __init__(self, status: bytes = UPGRADE_101) -> None:
        self.status = status
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.conns: list = []
        self.frames: list = []  # per connection: bytes received after the request head
        self.accepted = threading.Event()
        self.got_frame = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.conns.append(conn)
            self.frames.append(b"")
            threading.Thread(target=self._handle, args=(conn, len(self.conns) - 1), daemon=True).start()

    def _handle(self, conn: socket.socket, index: int) -> None:
        buf = b""
        try:
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            _head, early = buf.split(b"\r\n\r\n", 1)
            conn.sendall(self.status)  # the upgrade: written before any UUID check
            self.accepted.set()
            if early:
                self.frames[index] += early
                self.got_frame.set()
            while True:
                data = conn.recv(4096)
                if not data:
                    return
                self.frames[index] += data
                self.got_frame.set()
        except OSError:
            return

    def wait_frame(self, timeout: float = 5.0) -> bool:
        return self.got_frame.wait(timeout)

    def send(self, data: bytes) -> None:
        """What sing-box writes after it accepted the UUID and dialled: the VLESS response."""
        self.conns[-1].sendall(data)

    def close_last(self) -> None:
        """sing-box drops a session whose first frame was not a valid VLESS
        header, and like sing-box writes a WebSocket close frame first."""
        try:
            self.conns[-1].sendall(WS_CLOSE)
        except OSError:
            pass
        try:
            self.conns[-1].shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.conns[-1].close()

    def close(self) -> None:
        for c in self.conns:
            try:
                c.close()
            except OSError:
                pass
        self.sock.close()


class _Server:
    def __init__(self, tmp: str, token: str = TOKEN, **gw_kwargs: Any) -> None:
        self.gw, self.runner = make_gateway(tmp, **gw_kwargs)
        self.gw.bootstrap()
        self.srv = web_app.create_server(
            self.gw, host="127.0.0.1", port=0, auth_token=token, allowed_hosts=("vpn.example.com",)
        )
        self.port = self.srv.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()

    def request(
        self,
        method: str,
        path: str,
        *,
        body: Any = None,
        headers: Optional[Dict[str, str]] = None,
        token: Optional[str] = TOKEN,
        raw_body: Optional[bytes] = None,
    ) -> Tuple[int, Message, bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            hdrs = dict(headers or {})
            data = raw_body
            if body is not None:
                data = json.dumps(body).encode("utf-8")
                hdrs.setdefault("Content-Type", "application/json")
            if token:
                hdrs.setdefault("Authorization", f"Bearer {token}")
            conn.request(method, path, body=data, headers=hdrs)
            resp = conn.getresponse()
            return resp.status, resp.headers, resp.read()
        finally:
            conn.close()

    def json(self, method: str, path: str, **kwargs: Any) -> Tuple[int, Dict[str, Any]]:
        status, _h, raw = self.request(method, path, **kwargs)
        return status, json.loads(raw.decode("utf-8"))


class SecurityTestCase(unittest.TestCase):
    gw_kwargs: Dict[str, Any] = {}

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.server = _Server(self._tmp.name, **self.gw_kwargs)
        self.addCleanup(self.server.close)
        self.gw = self.server.gw


# -- #1 Host allowlist, Content-Type and Origin on POST -------------------------


class TestHostAllowlist(SecurityTestCase):
    def test_unknown_host_is_421_on_every_path(self):
        for method, path in (("GET", "/"), ("GET", "/healthz"), ("GET", "/api/status"), ("GET", "/ws"),
                             ("GET", "/api/tunnel/sub?key=x"), ("POST", "/api/pair/claim"), ("POST", "/api/disconnect")):
            with self.subTest(method=method, path=path):
                body = {} if method == "POST" else None
                status, headers, raw = self.server.request(
                    method, path, body=body, headers={"Host": "evil.attacker.example"}
                )
                self.assertEqual(status, 421)
                err = json.loads(raw)["error"]
                self.assertIn("evil.attacker.example", err)
                self.assertIn("FREEVPN_PUBLIC_URL", err)
                self.assertIn("FREEVPN_ALLOWED_HOSTS", err)

    def test_allowed_host_shapes(self):
        self.gw.public_url = "https://Public.Example.NET"
        self.gw.wg_public_host = "wg.example.org"
        for host in ("127.0.0.1:1", "192.168.1.10:8787", "[::1]:8787", "[fe80::1]", "localhost",
                     "localhost:8787", "nas", "nas:8787", "nas.lan", "gw.local", "gw.home.arpa",
                     "box.internal", "gw.tail1234.ts.net", "VPN.EXAMPLE.COM", "vpn.example.com.",
                     "public.example.net", "192.168.1.5", "wg.example.org:51820"):
            with self.subTest(host=host):
                status, _h, _b = self.server.request("GET", "/healthz", headers={"Host": host}, token=None)
                self.assertEqual(status, 200)
        for host in ("evil.example", "vpn.example.com.evil.example", "evil.example/x", "a@vpn.example.com",
                     "public.example.net.attacker.example", "lan", "ts.net"):
            with self.subTest(host=host):
                status, _h, _b = self.server.request("GET", "/healthz", headers={"Host": host}, token=None)
                self.assertEqual(status, 421 if "." in host else 200, host)

    def test_env_allowlist(self):
        with mock.patch.dict(os.environ, {"FREEVPN_ALLOWED_HOSTS": " Extra.Example.com:8787, other.example "}):
            srv = web_app.create_server(self.gw, host="127.0.0.1", port=0, auth_token=TOKEN)
        srv.server_close()
        self.assertEqual(srv.allowed_hosts, {"extra.example.com", "other.example"})

    def test_http10_without_host_is_served(self):
        with socket.create_connection(("127.0.0.1", self.server.port), timeout=5) as s:
            s.sendall(b"GET /healthz HTTP/1.0\r\n\r\n")
            self.assertTrue(s.recv(64).startswith(b"HTTP/1.0 200"))


class TestPostGuards(SecurityTestCase):
    def test_non_json_content_type_is_415_and_closes(self):
        before = self.gw.get_schedule()["auto_rotate_minutes"]
        for ctype in ("text/plain", "application/x-www-form-urlencoded", "multipart/form-data", ""):
            with self.subTest(ctype=ctype):
                hdrs = {"Content-Type": ctype} if ctype else {}
                status, headers, raw = self.server.request(
                    "POST", "/api/schedule", raw_body=b'{"auto_rotate_minutes": 5}', headers=hdrs
                )
                self.assertEqual(status, 415)
                self.assertFalse(json.loads(raw)["ok"])
        self.assertEqual(self.gw.get_schedule()["auto_rotate_minutes"], before)
        status, _h, _b = self.server.request(
            "POST", "/api/schedule", raw_body=b"{}", headers={"Content-Type": "application/json; charset=utf-8"}
        )
        self.assertEqual(status, 200)

    def test_cross_origin_post_is_403(self):
        for origin in ("https://evil.example", "null", "http://127.0.0.1:1", "garbage"):
            with self.subTest(origin=origin):
                status, _h, raw = self.server.request("POST", "/api/schedule", body={}, headers={"Origin": origin})
                self.assertEqual(status, 403)
                self.assertIn("Cross-origin", json.loads(raw)["error"])
        # The PWA's own origin (Host of this request) passes.
        status, _h, _b = self.server.request(
            "POST", "/api/schedule", body={}, headers={"Origin": f"http://127.0.0.1:{self.server.port}"}
        )
        self.assertEqual(status, 200)
        # Behind a trusted proxy the browser sees https; only the host matters.
        status, _h, _b = self.server.request(
            "POST", "/api/schedule", body={},
            headers={"Origin": "https://vpn.example.com", "Host": "vpn.example.com", "X-Forwarded-Proto": "https"},
        )
        self.assertEqual(status, 200)

    def test_origin_may_be_a_configured_host_when_the_proxy_rewrites_host(self):
        # nginx's default proxy_set_header Host $proxy_host hands us the upstream
        # address; the browser's Origin still names the public host, which the
        # operator listed (FREEVPN_ALLOWED_HOSTS / FREEVPN_PUBLIC_URL / WireGuard).
        own_host = f"127.0.0.1:{self.server.port}"
        self.gw.public_url = "https://public.example.net"
        for origin in ("https://vpn.example.com", "https://public.example.net", "http://192.168.1.5:8787"):
            with self.subTest(origin=origin):
                status, _h, _b = self.server.request(
                    "POST", "/api/schedule", body={}, headers={"Origin": origin, "Host": own_host}
                )
                self.assertEqual(status, 200)
        # Not every host the Host check tolerates: a LAN page could claim these.
        for origin in ("http://192.168.1.77:8000", "http://printer.lan", "http://localhost:9", "http://nas",
                       "https://vpn.example.com.evil.example", "https://user@vpn.example.com"):
            with self.subTest(origin=origin):
                status, _h, raw = self.server.request(
                    "POST", "/api/schedule", body={}, headers={"Origin": origin, "Host": own_host}
                )
                self.assertEqual(status, 403, raw)
        # Reached over https (the proxy says so), a configured name is only
        # accepted over https: http://vpn.example.com is some other page.
        # FREEVPN_PUBLIC_URL also fixes the port for its host; an allowlisted
        # name without a URL accepts any port.
        for origin, expected in (("https://vpn.example.com", 200), ("http://vpn.example.com", 403),
                                 ("https://vpn.example.com:4443", 200),
                                 ("http://public.example.net", 403), ("https://public.example.net", 200),
                                 ("https://public.example.net:443", 200), ("https://public.example.net:4443", 403),
                                 ("https://PUBLIC.example.net", 200)):
            with self.subTest(origin=origin, proxied="https"):
                status, _h, raw = self.server.request(
                    "POST", "/api/schedule", body={},
                    headers={"Origin": origin, "Host": own_host, "X-Forwarded-Proto": "https"},
                )
                self.assertEqual(status, expected, raw)

    def test_open_endpoints_also_require_json_and_same_origin(self):
        status, _h, _b = self.server.request(
            "POST", "/api/pair/claim", raw_body=b'{"code": "x"}', headers={"Content-Type": "text/plain"}, token=None
        )
        self.assertEqual(status, 415)
        status, _h, _b = self.server.request(
            "POST", "/api/pair/claim", body={"code": "x"}, headers={"Origin": "https://evil.example"}, token=None
        )
        self.assertEqual(status, 403)


# -- #12 chunked bodies ---------------------------------------------------------


class TestBodies(SecurityTestCase):
    def test_transfer_encoding_is_501_and_closes(self):
        status, headers, raw = self.server.request(
            "POST", "/api/schedule", raw_body=b"5\r\n{}   \r\n0\r\n\r\n",
            headers={"Content-Type": "application/json", "Transfer-Encoding": "chunked"},
        )
        self.assertEqual(status, 501)
        self.assertIn("Transfer-Encoding", json.loads(raw)["error"])
        # The unread chunked body must never be parsed as a second request.
        self._assert_closed_after(
            b"POST /api/schedule HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
            b"Authorization: Bearer " + TOKEN.encode() + b"\r\nTransfer-Encoding: chunked\r\n\r\n"
            b"2\r\n{}\r\n0\r\n\r\nGET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            b" 501 ",
        )

    def _assert_closed_after(self, raw_request: bytes, status_marker: bytes) -> None:
        """The pipelined second request in ``raw_request`` must never be answered."""
        with socket.create_connection(("127.0.0.1", self.server.port), timeout=5) as s:
            s.sendall(raw_request)
            buf = b""
            try:
                while True:
                    chunk = s.recv(65536)
                    if not chunk:
                        break
                    buf += chunk
            except ConnectionResetError:
                pass  # closing with unread bytes queued sends RST on some stacks
        if buf:
            self.assertIn(status_marker, buf.split(b"\r\n", 1)[0])
        self.assertLessEqual(buf.count(b"HTTP/1."), 1, buf)
        self.assertNotIn(b'"service"', buf)  # the smuggled GET /healthz got nothing

    def test_bad_json_closes_the_connection(self):
        for raw_body, path, token in ((b"not json", "/api/schedule", TOKEN), (b"[1]", "/api/schedule", TOKEN),
                                      (b"{", "/api/pair/claim", None)):
            with self.subTest(body=raw_body, path=path):
                status, headers, _b = self.server.request(
                    "POST", path, raw_body=raw_body, headers={"Content-Type": "application/json"}, token=token
                )
                self.assertEqual(status, 400)
        self._assert_closed_after(
            b"POST /api/pair/claim HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\n"
            b"Content-Length: 3\r\n\r\n{\r\nGET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            b" 400 ",
        )

    def test_oversized_body_is_400(self):
        status, headers, raw = self.server.request(
            "POST", "/api/schedule", raw_body=b"{" + b" " * 70000 + b"}", headers={"Content-Type": "application/json"}
        )
        self.assertEqual(status, 400)
        self.assertIn("too large", json.loads(raw)["error"])


# -- #2 download tickets ---------------------------------------------------------


class TestDownloadTickets(SecurityTestCase):
    PATH = "/api/devices/config?download=1&id=default"

    def _mint(self, path: str = PATH, **kwargs: Any) -> Tuple[int, Dict[str, Any]]:
        return self.server.json("POST", "/api/download/ticket", body={"path": path}, **kwargs)

    def test_mint_requires_token_and_download_path(self):
        self.assertEqual(self._mint(token=None)[0], 401)
        self.assertEqual(self._mint(token="wrong")[0], 401)
        for bad in ("/api/devices", "/api/status", "https://evil.example/api/devices/config", "//x/api/devices/config",
                    "/api/devices/config?ticket=abc", "/metrics", "/api/devices/config#frag", "", 5):
            with self.subTest(path=bad):
                status, data = self._mint(bad)
                self.assertEqual(status, 400)
                self.assertFalse(data["ok"])
        self.assertEqual(self.server.srv.tickets.live_count(), 0)

    def test_ticket_unlocks_exactly_its_path(self):
        status, data = self._mint()
        self.assertEqual(status, 200)
        self.assertTrue(data["url"].startswith(self.PATH + "&ticket="))
        self.assertEqual(data["expires_in"], 120)
        ticket = data["url"].rsplit("ticket=", 1)[1]
        self.assertGreaterEqual(len(ticket), 32)

        # Parameter order does not matter, the parameter set does; a refused
        # check never spends the ticket.
        for other in (
            f"/api/devices/config?download=1&id=other&ticket={ticket}",
            f"/api/devices/config?download=1&ticket={ticket}",
            f"/api/devices/config?download=1&id=default&endpoint=evil.example&ticket={ticket}",
            f"/api/wireguard/config?download=1&id=default&ticket={ticket}",
            f"/api/devices?download=1&id=default&ticket={ticket}",
            f"/api/devices/config?download=1&id=default&ticket={ticket[:-1]}",
            "/api/devices/config?download=1&id=default&ticket=",
            "/api/devices/config?download=1&id=default&ticket=caf%C3%A9",
        ):
            with self.subTest(path=other):
                self.assertEqual(self.server.request("GET", other, token=None)[0], 401)
        reordered = f"/api/devices/config?id=default&ticket={ticket}&download=1"
        status, headers, raw = self.server.request("GET", reordered, token=None)
        self.assertEqual(status, 200)
        self.assertIn("attachment", headers["Content-Disposition"])
        self.assertIn("[Interface]", raw.decode("utf-8"))

    def test_ticket_is_single_use_with_a_double_fetch_grace(self):
        _status, data = self._mint()
        tickets = self.server.srv.tickets
        self.assertEqual(self.server.request("GET", data["url"], token=None)[0], 200)
        # Phones often fetch a download twice: one more use shortly after.
        self.assertEqual(self.server.request("GET", data["url"], token=None)[0], 200)
        self.assertEqual(self.server.request("GET", data["url"], token=None)[0], 401)
        self.assertEqual(tickets.live_count(), 0)

        _status, data = self._mint()
        ticket = data["url"].rsplit("ticket=", 1)[1]
        self.assertEqual(self.server.request("GET", data["url"], token=None)[0], 200)
        with tickets._lock:
            bound, exp, used = tickets._live[ticket]
            self.assertGreater(used, 0.0)
            tickets._live[ticket] = (bound, exp, used - web_app.TICKET_GRACE - 1)
        self.assertEqual(self.server.request("GET", data["url"], token=None)[0], 401)  # grace over
        self.assertEqual(web_app.TICKET_TTL, 120.0)
        self.assertEqual(web_app.TICKET_GRACE, 10.0)

    def test_only_a_200_spends_the_ticket(self):
        _status, data = self._mint("/api/ovpn/profile?country=US&download=1")
        tickets = self.server.srv.tickets
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([], {})):
            self.assertEqual(self.server.request("GET", data["url"], token=None)[0], 404)
        self.assertEqual(tickets.live_count(), 1)
        path, _q, query = data["url"].partition("?")
        self.assertTrue(tickets.check(path, query))
        self.assertEqual([used for (_b, _e, used) in tickets._live.values()], [0.0])  # never started the grace clock

    def test_ticket_only_for_the_download_variant(self):
        for path in ("/api/ovpn/profile?country=US", "/api/wireguard/config", "/api/devices/config?id=default",
                     "/api/devices/config?download=0&id=default"):
            with self.subTest(path=path):
                status, data = self._mint(path)
                self.assertEqual(status, 400)
                self.assertIn("download=1", data["error"])
        for path in ("/api/ovpn/profile?country=US&download=1", "/api/wireguard/config?download=true",
                     "/api/relay/apple.mobileconfig", "/api/tunnel/sub", "/api/tunnel/singbox.json"):
            with self.subTest(path=path):
                self.assertEqual(self._mint(path)[0], 200)

    def test_ticket_is_get_only(self):
        _status, data = self._mint("/api/relay/apple.mobileconfig")
        status, _h, _b = self.server.request("POST", data["url"], body={}, token=None)
        self.assertEqual(status, 401)

    def test_expired_ticket_is_rejected(self):
        _status, data = self._mint()
        tickets = self.server.srv.tickets
        ticket = data["url"].rsplit("ticket=", 1)[1]
        with tickets._lock:
            bound, _exp, used = tickets._live[ticket]
            tickets._live[ticket] = (bound, time.monotonic() - 1, used)
        self.assertEqual(self.server.request("GET", data["url"], token=None)[0], 401)
        self.assertEqual(tickets.live_count(), 0)

    def test_live_tickets_are_capped_oldest_first(self):
        first = self._mint()[1]["url"]
        for _ in range(web_app.TICKET_MAX_ACTIVE):
            self._mint()
        self.assertEqual(self.server.srv.tickets.live_count(), web_app.TICKET_MAX_ACTIVE)
        self.assertEqual(self.server.request("GET", first, token=None)[0], 401)

    def test_ovpn_qr_url_carries_a_ticket_not_the_token(self):
        servers = [make_server("vpngate", "203.0.113.1")]
        with mock.patch.object(vpn_providers, "fetch_all_servers", return_value=(servers, {})):
            status, meta = self.server.json("GET", "/api/ovpn/profile?country=US", headers={"Host": "vpn.example.com"})
            self.assertEqual(status, 200)
            url = meta["download_url"]
            self.assertTrue(url.startswith("http://vpn.example.com/api/ovpn/profile?country=US&download=1&ticket="))
            self.assertNotIn(TOKEN, url)
            self.assertNotIn(TOKEN, meta["qr_svg"])
            path = url[len("http://vpn.example.com"):]
            status, headers, raw = self.server.request("GET", path, token=None)
            self.assertEqual(status, 200)
            self.assertEqual(headers["Content-Type"], "application/x-openvpn-profile")
            self.assertIn("remote 203.0.113.1", raw.decode("utf-8"))

    def test_ticket_authorized_requests_never_mint_another_ticket(self):
        # A leaked ticket must not chain: only the admin (Bearer) gets a download URL with a ticket.
        handler = web_app.GatewayRequestHandler.__new__(web_app.GatewayRequestHandler)
        handler.headers = Message()
        handler.headers["Host"] = "vpn.example.com"
        handler.server = self.server.srv
        handler.client_address = ("127.0.0.1", 4321)
        payload = {"ok": True, "country": "US", "config": "x", "filename": "f.ovpn"}
        handler.auth_via = "ticket"
        out = handler._with_ovpn_download(payload, {"country": ["US"]})
        self.assertEqual(out["download_url"], "http://vpn.example.com/api/ovpn/profile?country=US&download=1")
        self.assertEqual(self.server.srv.tickets.live_count(), 0)
        handler.auth_via = "bearer"
        out = handler._with_ovpn_download(payload, {"country": ["US"]})
        self.assertIn("&ticket=", out["download_url"])
        self.assertEqual(self.server.srv.tickets.live_count(), 1)

    def test_pwa_downloads_go_through_tickets(self):
        app = (WEB_UI / "app.js").read_text(encoding="utf-8")
        sheets = (WEB_UI / "static" / "sheets.js").read_text(encoding="utf-8")
        self.assertIn('"/api/download/ticket"', app)
        self.assertIn("bindDownload", sheets)
        for src, name in ((app, "app.js"), (sheets, "sheets.js")):
            self.assertNotIn("token=", src, name)
            self.assertNotIn("withToken", src, name)


# -- #3 / #4 /ws accounting and limits -------------------------------------------


def _recv_all(sock: socket.socket, timeout: float = 5.0) -> bytes:
    """Everything until the peer closes (or ``timeout`` of silence)."""
    sock.settimeout(timeout)
    buf = b""
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            buf += chunk
    except (socket.timeout, ConnectionResetError):
        pass
    return buf


class TestTunnelSplice(unittest.TestCase):
    """sing-box upgrades first and authenticates afterwards, so neither the 101
    nor anything it writes back proves a phone: the gateway checks the VLESS
    user id in the client's own header."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.up = _Upstream()
        self.addCleanup(self.up.close)
        # Auto-connect on, as in production: a miscounted session would dial the VPN.
        self.server = _Server(self._tmp.name, tunnel_ws_port=self.up.port, enable_phone_auto_connect=True)
        self.addCleanup(self.server.close)
        self.gw = self.server.gw
        self.user_id = uuid.UUID(self.gw.tunnel_uuid()).bytes
        patcher = mock.patch.object(self.gw, "_on_phone_arrival", return_value=False)
        self.arrival = patcher.start()
        self.addCleanup(patcher.stop)

    def _upgrade(self, extra: bytes = b"", early: bytes = b"") -> socket.socket:
        c = socket.create_connection(("127.0.0.1", self.server.port), timeout=5)
        c.sendall(b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                  b"Sec-WebSocket-Key: x\r\nSec-WebSocket-Version: 13\r\n" + extra + b"\r\n" + early)
        return c

    def _upgraded(self, extra: bytes = b"") -> socket.socket:
        client = self._upgrade(extra)
        self.addCleanup(client.close)
        self.assertTrue(self.up.accepted.wait(5))
        client.settimeout(5)
        self.assertTrue(client.recv(len(UPGRADE_101)).startswith(b"HTTP/1.1 101"))
        return client

    def _counts(self) -> Tuple[int, int, bool]:
        stats = self.gw.tunnel_stats()
        return stats["tunnel_active_conns"], stats["tunnel_total_conns"], stats["tunnel_connected"]

    def _wait_active(self, want: int) -> None:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and self.gw.tunnel_stats()["tunnel_active_conns"] != want:
            time.sleep(0.02)

    def test_bare_upgrade_with_bad_uuid_is_not_a_phone(self):
        client = self._upgraded()
        time.sleep(0.1)
        self.assertEqual(self._counts(), (0, 0, False))  # the 101 alone proves nothing
        with mock.patch.object(self.gw, "record_tunnel_disconnect") as disc:
            client.sendall(ws_frame(vless_header(b"\x00" * 16)))  # a header, but not our id
            # The gateway drops the session itself; sing-box's close frame
            # (which it writes on a bad id) must not be mistaken for anything.
            self.assertEqual(_recv_all(client), b"")
            time.sleep(0.1)
        disc.assert_not_called()
        self.arrival.assert_not_called()
        self.assertEqual(self._counts(), (0, 0, False))
        self.assertEqual(self.gw.tunnel_stats()["tunnel_rx_bytes"], 0)

    def test_session_counts_once_the_header_carries_our_id(self):
        client = self._upgraded()
        self.assertEqual(self._counts(), (0, 0, False))
        frame = ws_frame(vless_header(self.user_id), mask=b"\xa1\x02\xc3\x7f")
        client.sendall(frame)
        self.assertTrue(self.up.wait_frame())
        self._wait_active(1)
        # Counted before sing-box answered anything: a phone that dials a
        # silent destination (or one the kill switch blocks while the VPN is
        # still down) is still a phone, and auto-connect must see it.
        self.assertEqual(self._counts(), (1, 1, True))
        self.arrival.assert_called_once()
        self.assertEqual(self.up.frames[-1], frame)  # relayed untouched
        self.up.send(b"\x82\x02\x00\x00")  # the VLESS response, whenever it comes
        self.assertEqual(client.recv(4), b"\x82\x02\x00\x00")
        self.assertEqual(self._counts(), (1, 1, True))  # counted once

        client.close()
        self.up.close_last()  # sing-box drops its side once the phone is gone
        self._wait_active(0)
        stats = self.gw.tunnel_stats()
        self.assertEqual((stats["tunnel_active_conns"], stats["tunnel_total_conns"]), (0, 1))
        self.assertEqual(stats["tunnel_rx_bytes"], len(frame))
        self.assertGreaterEqual(stats["tunnel_tx_bytes"], len(UPGRADE_101) + 4)

    def test_header_may_arrive_in_pieces_and_after_control_frames(self):
        client = self._upgraded()
        header = vless_header(self.user_id)
        client.sendall(ws_frame(b"", opcode=0x9))  # ping first
        self.up.send(WS_PONG)  # which sing-box answers for anyone
        self.assertEqual(client.recv(2), WS_PONG)
        # Then the header as two frames (text + continuation), the second
        # frame split across TCP writes mid-user-id.
        first = ws_frame(header[:5], opcode=0x1, fin=False, mask=b"\x10\x20\x30\x40")
        second = ws_frame(header[5:], opcode=0x0, mask=b"\x05\x06\x07\x08")
        client.sendall(first + second[:9])
        time.sleep(0.15)
        self.assertEqual(self._counts(), (0, 0, False))
        client.sendall(second[9:])
        self._wait_active(1)
        self.assertEqual(self._counts(), (1, 1, True))
        self.arrival.assert_called_once()

    def test_early_data_in_the_upgrade_request_authenticates(self):
        early = base64.urlsafe_b64encode(vless_header(self.user_id) + b"GET / HTTP/1.1").rstrip(b"=")
        client = self._upgraded(b"Sec-WebSocket-Protocol: " + early + b"\r\n")
        self._wait_active(1)
        self.assertEqual(self._counts(), (1, 1, True))  # right after the 101, no frame needed
        self.arrival.assert_called_once()
        client.close()

    def test_upstream_bytes_never_count(self):
        client = self._upgraded()
        # Nothing sing-box writes is evidence: an unsolicited blob, a pong to
        # a ping, the close frame it sends on a bad id.
        self.up.send(b"unsolicited")
        self.assertEqual(client.recv(11), b"unsolicited")  # still relayed
        client.sendall(ws_frame(b"", opcode=0x9))
        self.up.send(WS_PONG)
        self.assertEqual(client.recv(2), WS_PONG)
        time.sleep(0.15)
        self.assertEqual(self._counts(), (0, 0, False))
        with mock.patch.object(self.gw, "record_tunnel_disconnect") as disc:
            self.up.close_last()  # close frame, then FIN
            self.assertEqual(_recv_all(client), WS_CLOSE)
            time.sleep(0.1)
        disc.assert_not_called()
        self.arrival.assert_not_called()
        self.assertEqual(self._counts(), (0, 0, False))

    def test_unauthenticated_splice_hits_the_auth_deadline(self):
        with mock.patch.object(web_app, "WS_AUTH_DEADLINE", 0.3):
            client = self._upgraded()
            started = time.monotonic()
            # Pings keep the idle timer happy (and get pongs), not the deadline.
            for _ in range(3):
                client.sendall(ws_frame(b"", opcode=0x9))
                self.up.send(WS_PONG)
                time.sleep(0.05)
            self.assertEqual(_recv_all(client).replace(WS_PONG, b""), b"")
            self.assertLess(time.monotonic() - started, 3.0)
        self.assertEqual(self._counts(), (0, 0, False))
        self.arrival.assert_not_called()
        self.assertEqual(web_app.WS_AUTH_DEADLINE, 20.0)

    def test_malformed_client_framing_ends_the_session(self):
        client = self._upgraded()
        client.sendall(b"not a WebSocket frame at all")  # 'n' = 0x6e: unmasked, reserved opcode
        self.assertEqual(_recv_all(client), b"")
        self.assertEqual(self._counts(), (0, 0, False))
        self.arrival.assert_not_called()

    def test_session_cap_returns_503(self):
        self.server.srv.ws_slots = threading.BoundedSemaphore(1)
        first = self._upgrade()
        self.addCleanup(first.close)
        self.assertTrue(self.up.accepted.wait(5))
        second = self._upgrade()
        self.addCleanup(second.close)
        resp = _recv_all(second)
        self.assertIn(b" 503 ", resp.split(b"\r\n", 1)[0])
        self.assertIn(b"Too many tunnel sessions", resp)

    def test_per_client_cap_and_release(self):
        self.server.srv.ws_per_client = 1
        first = self._upgrade()
        self.addCleanup(first.close)
        self.assertTrue(self.up.accepted.wait(5))
        second = self._upgrade()
        resp = _recv_all(second)
        second.close()
        self.assertIn(b" 503 ", resp.split(b"\r\n", 1)[0])
        self.assertIn(b"from this address", resp)
        self.assertEqual(self.server.srv.ws_clients(), {"127.0.0.1": 1})
        # Behind a trusted (loopback) proxy the forwarded client is the key.
        self.up.accepted.clear()
        third = self._upgrade(b"CF-Connecting-IP: 203.0.113.9\r\n")
        self.addCleanup(third.close)
        self.assertTrue(self.up.accepted.wait(5))
        self.assertEqual(self.server.srv.ws_clients(), {"127.0.0.1": 1, "203.0.113.9": 1})
        # Closing releases both the global and the per-client slot.
        first.close()
        self.up.conns[0].close()
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and "127.0.0.1" in self.server.srv.ws_clients():
            time.sleep(0.02)
        self.assertEqual(self.server.srv.ws_clients(), {"203.0.113.9": 1})
        self.assertEqual(self.server.srv.ws_slots._value, web_app.WS_MAX_SESSIONS - 1)

    def test_idle_splice_is_dropped(self):
        with mock.patch.object(web_app, "_WS_SELECT_TIMEOUT", 0.05), mock.patch.object(web_app, "WS_IDLE_LIMIT", 0.2):
            client = self._upgrade()
            self.addCleanup(client.close)
            self.assertTrue(self.up.accepted.wait(5))
            self.assertTrue(_recv_all(client).startswith(b"HTTP/1.1 101"))  # then the server closed
        self.assertEqual(self.gw.tunnel_stats()["tunnel_total_conns"], 0)

    def test_server_limits(self):
        self.assertEqual(web_app.GatewayRequestHandler.timeout, 30)
        self.assertEqual(web_app.GatewayHTTPServer.request_queue_size, 64)
        self.assertEqual(web_app.WS_MAX_SESSIONS, 128)
        self.assertEqual(web_app.WS_MAX_PER_CLIENT, 8)
        self.assertEqual(web_app.WS_IDLE_LIMIT, 300.0)
        self.assertEqual(web_app.WS_AUTH_DEADLINE, 20.0)


    def test_rejected_upgrade_is_forwarded_and_frees_the_slot(self):
        # sing-box answers 400/404 for a bad path or handshake and may keep
        # its socket open; the splice must not wait for the client.
        self.up.status = b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nnot found"
        self.server.srv.ws_slots = threading.BoundedSemaphore(1)
        client = self._upgrade()
        self.addCleanup(client.close)
        self.assertTrue(self.up.accepted.wait(5))
        resp = _recv_all(client)
        self.assertTrue(resp.startswith(b"HTTP/1.1 404 Not Found"))
        self.assertTrue(resp.endswith(b"not found"))
        self.assertEqual(self._counts(), (0, 0, False))
        self.arrival.assert_not_called()
        self.up.accepted.clear()
        again = self._upgrade()  # the slot is free again for a real phone
        self.addCleanup(again.close)
        self.assertTrue(self.up.accepted.wait(5))
        self.assertTrue(_recv_all(again).startswith(b"HTTP/1.1 404"))
        self.assertEqual(self.server.srv.ws_clients(), {})

    def test_slow_request_header_times_out(self):
        with mock.patch.object(web_app.GatewayRequestHandler, "timeout", 0.3):
            with socket.create_connection(("127.0.0.1", self.server.port), timeout=5) as s:
                s.sendall(b"GET /healthz HTTP/1.1\r\nHost: x\r\n")
                self.assertEqual(s.recv(16), b"")  # dropped, never answered


# -- #8 bytes-safe compares ------------------------------------------------------


class TestNonAscii(SecurityTestCase):
    def test_profile_key_and_bearer(self):
        self.assertFalse(self.gw.verify_profile_key("caf\xe9"))
        self.assertFalse(self.gw.verify_profile_key(""))
        self.assertFalse(self.gw.verify_profile_key("x" * 200))
        self.assertTrue(self.gw.verify_profile_key(self.gw._ensure_tunnel_secrets()[1]))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            status, _h, _b = self.server.request("GET", "/api/tunnel/sub?key=%C3%A9", token=None)
            self.assertEqual(status, 401)
            status, _h, _b = self.server.request("GET", "/api/version", headers={"Authorization": "Bearer caf\xe9"}, token=None)
            self.assertEqual(status, 401)
            status, _h, _b = self.server.request("GET", "/api/tunnel/sub?key=%C3%A9&ticket=%C3%A9", token=None)
            self.assertEqual(status, 401)
        self.assertNotIn("Traceback", err.getvalue())


# -- #9 error mapping ------------------------------------------------------------


class TestErrorMapping(SecurityTestCase):
    def test_known_errors_keep_their_message(self):
        with mock.patch.object(self.gw, "list_providers", side_effect=ValueError("bad thing")):
            status, data = self.server.json("GET", "/api/providers")
        self.assertEqual((status, data), (400, {"ok": False, "error": "bad thing"}))
        with mock.patch.object(self.gw, "list_providers", side_effect=linux_gateway.LinuxGatewayError("wg set failed")):
            status, data = self.server.json("GET", "/api/providers")
        self.assertEqual((status, data), (400, {"ok": False, "error": "wg set failed"}))
        with mock.patch.object(self.gw, "list_providers", side_effect=FileNotFoundError(2, "No such file or directory", "wg")):
            status, data = self.server.json("GET", "/api/providers")
        self.assertEqual((status, data), (400, {"ok": False, "error": "No such file or directory: 'wg'"}))
        status, data = self.server.json("GET", "/api/devices/config?id=nope")
        self.assertEqual((status, data), (404, {"ok": False, "error": "Unknown device 'nope'"}))

    def test_unexpected_errors_are_opaque_and_logged(self):
        err = io.StringIO()
        with mock.patch.object(self.gw, "list_providers", side_effect=RuntimeError("/data/secret path and more")), \
                contextlib.redirect_stderr(err):
            status, data = self.server.json("GET", "/api/providers")
            with mock.patch.object(self.gw, "set_killswitch", side_effect=KeyError("boom")):
                status2, data2 = self.server.json("POST", "/api/killswitch", body={"enabled": False})
            time.sleep(0.1)
        self.assertEqual((status, data), (500, {"ok": False, "error": "Internal error"}))
        self.assertEqual((status2, data2), (500, {"ok": False, "error": "Internal error"}))
        log = err.getvalue()
        self.assertIn("RuntimeError: /data/secret path and more", log)
        self.assertIn("GET /api/providers", log)
        self.assertIn("KeyError: 'boom'", log)

    def test_error_log_omits_the_query_string(self):
        # ?key= (profile key) and ?ticket= would otherwise land in docker logs.
        _status, data = self.server.json("POST", "/api/download/ticket", body={"path": "/api/ovpn/profile?country=US&download=1"})
        ticket = data["url"].rsplit("ticket=", 1)[1]
        err = io.StringIO()
        with mock.patch.object(self.gw, "render_direct_ovpn", side_effect=RuntimeError("boom")), \
                mock.patch.object(self.gw, "list_providers", side_effect=RuntimeError("boom")), \
                contextlib.redirect_stderr(err):
            status, _data = self.server.json("GET", data["url"], token=None)
            status2, _data2 = self.server.json("GET", "/api/providers?key=PROFILEKEYSECRET42")
            time.sleep(0.1)
        self.assertEqual((status, status2), (500, 500))
        log = err.getvalue()
        self.assertIn("GET /api/ovpn/profile\n", log)
        self.assertIn("GET /api/providers\n", log)
        self.assertNotIn(ticket, log)
        self.assertNotIn("PROFILEKEYSECRET42", log)
        self.assertNotIn("?", log.split("Traceback", 1)[0])

    def test_healthz_has_no_version(self):
        status, data = self.server.json("GET", "/healthz", token=None)
        self.assertEqual((status, data), (200, {"ok": True, "service": "freevpn-gateway"}))


# -- #10 origin trust -----------------------------------------------------------


class TestOriginTrust(SecurityTestCase):
    def _origin(self, path: str, headers: Dict[str, str]) -> str:
        status, data = self.server.json("GET", path, headers=headers)
        self.assertEqual(status, 200, data)
        return data["origin"]

    def test_origin_override_needs_an_allowed_host(self):
        own = self.server.base
        self.assertEqual(self._origin("/api/tunnel/config?origin=https://attacker.example", {}), own)
        self.assertEqual(self._origin("/api/tunnel/config?origin=https://vpn.example.com", {}), "https://vpn.example.com")
        self.assertEqual(self._origin("/api/tunnel/config?origin=http://10.0.0.5:8787", {}), "http://10.0.0.5:8787")
        self.assertEqual(self._origin("/api/tunnel/config?origin=http://gw.lan:8787", {}), "http://gw.lan:8787")
        key = self.gw._ensure_tunnel_secrets()[1]
        status, data = self.server.json(
            "GET", f"/api/tunnel/singbox.json?key={key}&origin=https://attacker.example", token=None
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["outbounds"][0]["server"], "127.0.0.1")

    def test_forwarded_host_from_loopback_proxy_must_be_allowed(self):
        self.assertEqual(self._origin("/api/tunnel/config", {"X-Forwarded-Host": "attacker.example"}), self.server.base)
        self.assertEqual(
            self._origin("/api/tunnel/config", {"X-Forwarded-Host": "vpn.example.com", "X-Forwarded-Proto": "https"}),
            "https://vpn.example.com",
        )
        self.assertEqual(
            self._origin("/api/tunnel/config", {"Host": "vpn.example.com", "CF-Visitor": '{"scheme":"https"}'}),
            "https://vpn.example.com",
        )

    def test_forwarding_headers_from_untrusted_peers_are_ignored(self):
        handler = web_app.GatewayRequestHandler.__new__(web_app.GatewayRequestHandler)
        handler.headers = Message()
        handler.headers["Host"] = "vpn.example.com"
        handler.headers["X-Forwarded-Proto"] = "https"
        handler.headers["X-Forwarded-Host"] = "vpn.example.com"
        handler.server = self.server.srv
        handler.client_address = ("203.0.113.9", 4321)
        self.assertFalse(handler._peer_is_trusted_proxy())
        self.assertEqual(handler._request_origin({}), "http://vpn.example.com")
        handler.client_address = ("127.0.0.1", 4321)
        self.assertTrue(handler._peer_is_trusted_proxy())
        self.assertEqual(handler._request_origin({}), "https://vpn.example.com")
        handler.client_address = ("::ffff:10.1.2.3", 4321)
        self.assertFalse(handler._peer_is_trusted_proxy())
        with mock.patch.dict(os.environ, {"FREEVPN_TRUSTED_PROXIES": "10.1.0.0/16, fd00::/8, nonsense"}), \
                contextlib.redirect_stderr(io.StringIO()):
            srv = web_app.create_server(self.gw, host="127.0.0.1", port=0, auth_token=TOKEN)
        srv.server_close()
        handler.server = srv
        self.assertTrue(handler._peer_is_trusted_proxy())
        handler.client_address = ("10.2.0.1", 1)
        self.assertFalse(handler._peer_is_trusted_proxy())
        handler.client_address = ("fd00::5", 1)
        self.assertTrue(handler._peer_is_trusted_proxy())


# -- #11 pairing claim rate limit -------------------------------------------------


class TestClaimRateLimit(SecurityTestCase):
    def setUp(self) -> None:
        super().setUp()
        # The 250 ms failure delay is covered by its own test; keep the rest quick.
        self.default_delay = web_app.CLAIM_FAIL_DELAY
        patcher = mock.patch.object(web_app, "CLAIM_FAIL_DELAY", 0.0)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _claim(self, code: str, **headers: str) -> int:
        return self.server.request("POST", "/api/pair/claim", body={"code": code}, token=None, headers=headers)[0]

    def test_eleventh_failure_in_a_minute_is_429(self):
        statuses = [self._claim(f"guess{i}") for i in range(web_app.CLAIM_RATE + 2)]
        self.assertEqual(statuses[:web_app.CLAIM_RATE], [401] * web_app.CLAIM_RATE)
        self.assertEqual(statuses[web_app.CLAIM_RATE:], [429, 429])
        # The same client is throttled even with a real code; the code survives.
        code = self.gw.create_pairing_code()["code"]
        self.assertEqual(self._claim(code), 429)
        self.assertTrue(self.gw.claim_pairing_code(code))

    def test_only_failures_count(self):
        with mock.patch.object(self.server.srv, "claim_limiter", web_app._RateLimiter(rate=2, period=60.0)):
            for _ in range(5):  # five good claims in a row: never throttled
                self.assertEqual(self._claim(self.gw.create_pairing_code()["code"]), 200)
            self.assertEqual([self._claim("bad"), self._claim(""), self._claim("bad")], [401, 400, 429])

    def test_failed_claims_are_slowed_down(self):
        with mock.patch.object(web_app, "CLAIM_FAIL_DELAY", 0.25), mock.patch.object(web_app.time, "sleep") as slept:
            self.assertEqual(self._claim("nope"), 401)
            self.assertEqual(self._claim(self.gw.create_pairing_code()["code"]), 200)
        slept.assert_called_once_with(0.25)
        self.assertEqual(self.default_delay, 0.25)

    def test_bucket_refills_and_is_bounded(self):
        limiter = web_app._RateLimiter(rate=2, period=60.0, max_keys=3)
        now = [1000.0]
        with mock.patch.object(web_app.time, "monotonic", side_effect=lambda: now[0]):
            self.assertEqual([limiter.allow("a") for _ in range(3)], [True, True, False])
            self.assertTrue(limiter.allow("b"))  # another client has its own bucket
            self.assertTrue(limiter.blocked("a"))
            self.assertFalse(limiter.blocked("b"))  # peeking spends nothing
            self.assertFalse(limiter.blocked("b"))
            limiter.hit("b")
            self.assertTrue(limiter.blocked("b"))
            now[0] += 30.0
            self.assertEqual([limiter.allow("a") for _ in range(2)], [True, False])
            self.assertTrue(limiter.blocked("a"))
            for key in "cdefgh":
                limiter.hit(key)
            self.assertLessEqual(limiter.size(), 3)
            # The flood of one-failure keys is what gets forgotten; a client
            # that is locked out stays locked out.
            self.assertTrue(limiter.blocked("a"))
            now[0] += 60.0
            self.assertFalse(limiter.blocked("a"))  # time, not eviction, refills it
        self.assertEqual(web_app.CLAIM_MAX_KEYS, 1024)

    def test_key_is_the_forwarded_client_behind_a_trusted_proxy_only(self):
        # Every internet client reaches a cloudflared-fronted gateway from one
        # loopback peer; their failures must not share a bucket ...
        with mock.patch.object(self.server.srv, "claim_limiter", web_app._RateLimiter(rate=1, period=60.0)):
            self.assertEqual(self._claim("x", **{"CF-Connecting-IP": "203.0.113.7"}), 401)
            self.assertEqual(self._claim("x", **{"CF-Connecting-IP": "203.0.113.7"}), 429)
            self.assertEqual(self._claim("x", **{"CF-Connecting-IP": "198.51.100.9"}), 401)
            # nginx appends the real peer: the forged left-hand hop changes nothing.
            self.assertEqual(self._claim("x", **{"X-Forwarded-For": "203.0.113.50, 198.51.100.77"}), 401)
            self.assertEqual(self._claim("x", **{"X-Forwarded-For": "203.0.113.51, 198.51.100.77"}), 429)
            self.assertEqual(self._claim("x", **{"X-Forwarded-For": "198.51.100.78"}), 401)
            code = self.gw.create_pairing_code()["code"]
            self.assertEqual(self._claim(code, **{"CF-Connecting-IP": "203.0.113.200"}), 200)
        # ... while forwarding headers from an untrusted peer are ignored.
        handler = web_app.GatewayRequestHandler.__new__(web_app.GatewayRequestHandler)
        handler.headers = Message()
        handler.headers["X-Forwarded-For"] = "198.51.100.10"
        handler.headers["CF-Connecting-IP"] = "203.0.113.7"
        handler.server = self.server.srv
        handler.client_address = ("203.0.113.9", 4321)
        self.assertEqual(handler._client_key(), "203.0.113.9")
        handler.client_address = ("127.0.0.1", 4321)
        self.assertEqual(handler._client_key(), "203.0.113.7")
        del handler.headers["CF-Connecting-IP"]
        self.assertEqual(handler._client_key(), "198.51.100.10")
        # Our own proxies on the right are skipped; junk is not an address.
        handler.headers.replace_header("X-Forwarded-For", "198.51.100.10, 127.0.0.1, ::1")
        self.assertEqual(handler._client_key(), "198.51.100.10")
        handler.headers.replace_header("X-Forwarded-For", "evil, 198.51.100.11, [::ffff:127.0.0.1]")
        self.assertEqual(handler._client_key(), "198.51.100.11")
        handler.headers.replace_header("X-Forwarded-For", "evil, more evil")
        self.assertEqual(handler._client_key(), "127.0.0.1")
        handler.headers["CF-Connecting-IP"] = "not-an-ip"
        self.assertEqual(handler._client_key(), "127.0.0.1")

    def test_blocked_buckets_survive_a_flood_of_fresh_keys(self):
        limiter = web_app._RateLimiter(rate=2, period=600.0, max_keys=8)
        for _ in range(3):
            limiter.hit("victim")
        self.assertTrue(limiter.blocked("victim"))
        for i in range(200):
            limiter.hit(f"forged-{i}")  # one failure each: not blocked, evictable
        self.assertLessEqual(limiter.size(), 8)
        self.assertTrue(limiter.blocked("victim"))


# -- #1 generated token default -----------------------------------------------------


class TestResolveAuthToken(unittest.TestCase):
    def _resolve(self, host: str, token: str = "", env: Optional[Dict[str, str]] = None) -> Tuple[str, str, Path]:
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, env or {}, clear=False):
            for key in ("FREEVPN_TOKEN", "FREEVPN_INSECURE_NO_TOKEN"):
                if not env or key not in env:
                    os.environ.pop(key, None)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                result = web_app._resolve_auth_token(host, token, tmp)
            return result, err.getvalue(), Path(tmp) / web_app.WEB_TOKEN_FILE

    def test_loopback_keeps_an_empty_token(self):
        for host in ("127.0.0.1", "::1", "localhost"):
            token, log, path = self._resolve(host)
            self.assertEqual((token, log), ("", ""))
            self.assertFalse(path.exists())

    def test_explicit_or_env_token_wins(self):
        self.assertEqual(self._resolve("0.0.0.0", "given")[0], "given")
        self.assertEqual(self._resolve("0.0.0.0", env={"FREEVPN_TOKEN": " from-env "})[0], "from-env")

    def test_non_loopback_generates_and_persists_0600(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FREEVPN_TOKEN", None)
            os.environ.pop("FREEVPN_INSECURE_NO_TOKEN", None)
            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                first = web_app._resolve_auth_token("0.0.0.0", "", tmp)
                second = web_app._resolve_auth_token("0.0.0.0", "", tmp)
            path = Path(tmp) / "web_token"
            self.assertGreaterEqual(len(first), 32)
            self.assertEqual(first, second)
            self.assertEqual(path.read_text().strip(), first)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            log = err.getvalue()
            self.assertIn("generated a token", log)
            self.assertIn("reusing the token", log)
            self.assertIn(str(path), log)
            self.assertIn("FREEVPN_TOKEN", log)
            self.assertIn("FREEVPN_INSECURE_NO_TOKEN=1", log)
            self.assertNotIn(first, log)  # the secret itself stays out of the logs

    def test_explicit_opt_out(self):
        token, log, path = self._resolve("0.0.0.0", env={"FREEVPN_INSECURE_NO_TOKEN": "1"})
        self.assertEqual(token, "")
        self.assertIn("WARNING", log)
        self.assertFalse(path.exists())
        token, _log, _path = self._resolve("0.0.0.0", env={"FREEVPN_INSECURE_NO_TOKEN": "yes"})
        self.assertNotEqual(token, "")  # only the literal 1 opts out

    def test_token_file_only_when_the_token_lives_there(self):
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("FREEVPN_TOKEN", None)
            os.environ.pop("FREEVPN_INSECURE_NO_TOKEN", None)
            self.assertEqual(web_app._token_file_for("0.0.0.0", "", "/data"), Path("/data/web_token"))
            self.assertIsNone(web_app._token_file_for("127.0.0.1", "", "/data"))
            self.assertIsNone(web_app._token_file_for("0.0.0.0", "given", "/data"))
            with mock.patch.dict(os.environ, {"FREEVPN_TOKEN": "env"}):
                self.assertIsNone(web_app._token_file_for("0.0.0.0", "", "/data"))
            with mock.patch.dict(os.environ, {"FREEVPN_INSECURE_NO_TOKEN": "1"}):
                self.assertIsNone(web_app._token_file_for("0.0.0.0", "", "/data"))

    def test_public_url_warning(self):
        self.assertEqual(web_app._public_url_warning("127.0.0.1", ""), "")
        self.assertEqual(web_app._public_url_warning("0.0.0.0", "https://vpn.example.com"), "")
        text = web_app._public_url_warning("0.0.0.0", "")
        self.assertTrue(text.startswith("freevpn-gateway: FREEVPN_PUBLIC_URL is not set"))
        self.assertIn("FREEVPN_TRUSTED_PROXIES", text)
        self.assertNotIn("\n", text)


# -- token lifecycle: rotate from the PWA, forget a gateway -------------------------


class TestTokenRotation(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.gw, _runner = make_gateway(self._tmp.name)
        self.gw.bootstrap()
        self.token_file = Path(self._tmp.name) / web_app.WEB_TOKEN_FILE
        self.token_file.write_text(TOKEN + "\n")
        self.srv = web_app.create_server(
            self.gw, host="127.0.0.1", port=0, auth_token=TOKEN, token_file=self.token_file
        )
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.port = self.srv.server_address[1]

    def _post(self, token: Optional[str]) -> Tuple[int, Dict[str, Any]]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            headers = {"Content-Type": "application/json"}
            if token is not None:
                headers["Authorization"] = f"Bearer {token}"
            conn.request("POST", "/api/token/rotate", body=b"{}", headers=headers)
            resp = conn.getresponse()
            return resp.status, json.loads(resp.read())
        finally:
            conn.close()

    def test_rotate_persists_and_swaps_the_token_once(self):
        self.assertEqual(self._post(None)[0], 401)
        self.assertEqual(self._post("wrong")[0], 401)
        status, data = self._post(TOKEN)
        self.assertEqual(status, 200)
        new = data["token"]
        self.assertGreaterEqual(len(new), 32)
        self.assertNotEqual(new, TOKEN)
        self.assertEqual(self.srv.auth_token, new)
        self.assertEqual(self.token_file.read_text().strip(), new)
        self.assertEqual(stat.S_IMODE(self.token_file.stat().st_mode), 0o600)
        self.assertFalse(self.token_file.with_name("web_token.tmp").exists())
        self.assertEqual(self._post(TOKEN)[0], 401)  # every other device is logged out
        status, data = self._post(new)
        self.assertEqual(status, 200)
        self.assertNotEqual(data["token"], new)

    def test_concurrent_rotations_leave_memory_and_disk_agreeing(self):
        results: list = []
        errors: list = []

        def rotate() -> None:
            try:
                results.append(self.srv.rotate_token())
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

        threads = [threading.Thread(target=rotate) for _ in range(12)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(5)
        self.assertEqual(errors, [])
        self.assertEqual(len(set(results)), 12)
        self.assertEqual(self.token_file.read_text().strip(), self.srv.auth_token)
        self.assertIn(self.srv.auth_token, results)
        leftovers = [
            p.name for p in self.token_file.parent.iterdir()
            if p.name.startswith(self.token_file.name) and p.name != self.token_file.name
        ]
        self.assertEqual(leftovers, [])
        self.assertEqual(stat.S_IMODE(self.token_file.stat().st_mode), 0o600)

    def test_rotate_refused_when_the_token_comes_from_the_environment(self):
        self.srv.token_file = None
        status, data = self._post(TOKEN)
        self.assertEqual(status, 400)
        self.assertIn("FREEVPN_TOKEN", data["error"])
        self.assertEqual(self.srv.auth_token, TOKEN)
        self.assertEqual(self.token_file.read_text().strip(), TOKEN)

    def test_pwa_offers_rotate_and_forget(self):
        sheets = (WEB_UI / "static" / "sheets.js").read_text(encoding="utf-8")
        index = (WEB_UI / "index.html").read_text(encoding="utf-8")
        i18n = (WEB_UI / "static" / "i18n.js").read_text(encoding="utf-8")
        self.assertIn('"/api/token/rotate"', sheets)
        for needle in ('"forgetGatewayBtn"', '"rotateTokenBtn"', 'writeStore("freevpn_token"', '"freevpn_phone_linked"'):
            self.assertIn(needle, sheets, needle)
        for el_id in ("forgetGatewayBtn", "rotateTokenBtn", "accessStatus"):
            self.assertIn(f'id="{el_id}"', index, el_id)
        for key in ("access.title", "access.rotate", "access.rotateConfirm", "access.rotated", "access.forget",
                    "access.forgetConfirm"):
            self.assertIn(f'"{key}"', i18n, key)


# -- #6 launch-URL confirmation (static check of the PWA) ---------------------------


class TestLaunchGuard(unittest.TestCase):
    def test_app_confirms_third_party_launches(self):
        app = (WEB_UI / "app.js").read_text(encoding="utf-8")
        body = app[app.index("function launchIsFirstParty"): app.index("function runLaunch")]
        self.assertIn('document.referrer !== ""', body)
        self.assertIn("(display-mode: standalone)", body)
        self.assertIn("navigator.standalone === true", body)
        run = app[app.index("function runLaunch"): app.index('$("tokenForm").onsubmit')]
        self.assertIn("launchIsFirstParty()", run)
        self.assertIn("confirmLaunch(launch)", run)
        self.assertIn("window.confirm(", app[app.index("function confirmLaunch"): app.index("function runLaunch")])
        # The setup / pairing launch never changes VPN state and needs no prompt.
        self.assertLess(run.index("openSetup();"), run.index("launchIsFirstParty()"))
        i18n = (WEB_UI / "static" / "i18n.js").read_text(encoding="utf-8")
        self.assertIn('"launch.confirm"', i18n)
        self.assertIn('"launch.cancelled"', i18n)

    def test_auto_run_needs_the_per_install_nonce(self):
        # An in-scope link captured by the installed app (Android WebAPK, no
        # referrer) looks first-party; only our own shortcut URLs carry the nonce.
        app = (WEB_UI / "app.js").read_text(encoding="utf-8")
        sheets = (WEB_UI / "static" / "sheets.js").read_text(encoding="utf-8")
        self.assertIn('"freevpn_shortcut_nonce"', app)
        self.assertIn("crypto.getRandomValues", app)
        read = app[app.index("function readLaunch"): app.index("function cleanLaunchUrl")]
        self.assertIn('params.get("n")', read)
        run = app[app.index("function runLaunch"): app.index('$("tokenForm").onsubmit')]
        self.assertIn("launchHasNonce(launch)", run)
        self.assertIn("launchHasNonce(launch) && launchIsFirstParty()", run)
        nonce_fn = app[app.index("function launchHasNonce"): app.index("function confirmLaunch")]
        self.assertIn("shortcutNonce()", nonce_fn)
        # Settings shows the nonce-bearing URLs; the static manifest shortcuts have none.
        self.assertIn('"&n=" + encodeURIComponent(A.shortcutNonce())', sheets)
        manifest = json.loads((WEB_UI / "manifest.json").read_text(encoding="utf-8"))
        self.assertFalse(any("&n=" in s["url"] or "?n=" in s["url"] for s in manifest["shortcuts"]))


if __name__ == "__main__":
    unittest.main()


class TestVlessGate(unittest.TestCase):
    """The client-side WebSocket parser behind /ws authentication."""

    USER = bytes(range(16))

    def _gate(self, early: bytes = b"") -> web_app._VlessGate:
        return web_app._VlessGate(self.USER, early)

    def test_accepts_only_our_id_in_a_data_frame(self):
        self.assertTrue(self._gate().feed(ws_frame(vless_header(self.USER), mask=b"\x01\x02\x03\x04")))
        self.assertTrue(self._gate().feed(ws_frame(vless_header(self.USER), opcode=0x1)))  # text frame too
        self.assertFalse(self._gate().feed(ws_frame(vless_header(b"\xff" * 16))))
        self.assertFalse(self._gate().feed(ws_frame(b"\x01" + self.USER)))  # wrong version byte
        self.assertFalse(self._gate().feed(ws_frame(vless_header(self.USER[:-1] + b"\x00"))))

    def test_byte_at_a_time_and_long_frames(self):
        gate = self._gate()
        frame = ws_frame(vless_header(self.USER) + b"x" * 300, mask=b"\x9a\x8b\x7c\x6d")  # 2-byte length
        verdicts = {gate.feed(bytes([b])) for b in frame[:-1]}
        self.assertEqual(verdicts, {None, True})
        self.assertTrue(gate.feed(frame[-1:]))
        gate = self._gate()
        frame = ws_frame(vless_header(self.USER) + b"y" * 70000)  # 8-byte length
        self.assertTrue(gate.feed(frame[:60]))

    def test_control_frames_are_skipped_not_believed(self):
        gate = self._gate()
        self.assertIsNone(gate.feed(ws_frame(b"", opcode=0x9)))  # ping
        self.assertIsNone(gate.feed(ws_frame(b"hello", opcode=0xA, mask=b"\x11\x22\x33\x44")))  # pong
        self.assertIsNone(gate.feed(ws_frame(b"\x03\xe8", opcode=0x8)))  # close
        self.assertTrue(gate.feed(ws_frame(vless_header(self.USER))))
        # A ping whose payload happens to be a valid header is still a ping.
        self.assertIsNone(self._gate().feed(ws_frame(vless_header(self.USER), opcode=0x9)))

    def test_fragmented_header(self):
        gate = self._gate()
        header = vless_header(self.USER)
        self.assertIsNone(gate.feed(ws_frame(header[:3], opcode=0x2, fin=False, mask=b"\x01\x02\x03\x04")))
        self.assertIsNone(gate.feed(ws_frame(b"", opcode=0x9)))  # interleaved control frame
        self.assertTrue(gate.feed(ws_frame(header[3:], opcode=0x0, mask=b"\x05\x06\x07\x08")))

    def test_malformed_framing_fails(self):
        unmasked = bytes([0x82, 26]) + vless_header(self.USER)
        self.assertFalse(self._gate().feed(unmasked))
        self.assertFalse(self._gate().feed(ws_frame(vless_header(self.USER), opcode=0x3)))  # reserved
        self.assertFalse(self._gate().feed(b"GET / HTTP/1.1\r\n"))

    def test_too_much_noise_fails(self):
        gate = self._gate()
        ping = ws_frame(b"", opcode=0x9)
        verdict = None
        for _ in range(web_app._GATE_MAX_BYTES // len(ping) + 2):
            verdict = gate.feed(ping)
            if verdict is not None:
                break
        self.assertFalse(verdict)

    def test_early_data(self):
        self.assertTrue(self._gate(vless_header(self.USER)).verdict)
        self.assertFalse(self._gate(vless_header(b"\x00" * 16)).verdict)
        # Short early data is completed by the first frame.
        gate = self._gate(vless_header(self.USER)[:10])
        self.assertIsNone(gate.verdict)
        self.assertTrue(gate.feed(ws_frame(vless_header(self.USER)[10:], mask=b"\x01\x01\x01\x01")))
        self.assertEqual(web_app._early_data(base64.urlsafe_b64encode(b"\x00abc").decode().rstrip("=")), b"\x00abc")
        self.assertEqual(web_app._early_data("chat, superchat"), b"")
        self.assertEqual(web_app._early_data(""), b"")
