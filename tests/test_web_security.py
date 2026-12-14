"""Regression tests for the web-app security audit fixes.

Host allowlist (DNS rebinding), CSRF guards on POST, download tickets instead
of ``?token=``, /ws session accounting and limits, bytes-safe secret compares,
error mapping, proxy-header trust, pairing-claim rate limit, chunked bodies and
the generated-token default. Everything runs on loopback with a fake runner.
"""

from __future__ import annotations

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
from email.message import Message
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from unittest import mock

from us_proxy import linux_gateway, vpn_providers, web_app

from test_gateway_devices import make_gateway
from test_linux_gateway import make_server

TOKEN = "s3cret-token"
WEB_UI = Path(web_app.WEB_UI_DIR)


class _Upstream:
    """Loopback stand-in for sing-box that answers only when told to."""

    def __init__(self) -> None:
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.conns: list = []
        self.accepted = threading.Event()
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.conns.append(conn)
            self.accepted.set()

    def reply(self, data: bytes = b"HTTP/1.1 101 Switching Protocols\r\n\r\n") -> None:
        self.conns[-1].sendall(data)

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
        self.assertEqual(data["expires_in"], 300)
        ticket = data["url"].rsplit("ticket=", 1)[1]
        self.assertGreaterEqual(len(ticket), 32)

        status, headers, raw = self.server.request("GET", data["url"], token=None)
        self.assertEqual(status, 200)
        self.assertIn("attachment", headers["Content-Disposition"])
        self.assertIn("[Interface]", raw.decode("utf-8"))

        # Reusable within its lifetime (phones often fetch a download twice).
        self.assertEqual(self.server.request("GET", data["url"], token=None)[0], 200)
        # Parameter order does not matter, the parameter set does.
        reordered = f"/api/devices/config?id=default&ticket={ticket}&download=1"
        self.assertEqual(self.server.request("GET", reordered, token=None)[0], 200)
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

    def test_ticket_is_get_only(self):
        _status, data = self._mint("/api/relay/apple.mobileconfig")
        status, _h, _b = self.server.request("POST", data["url"], body={}, token=None)
        self.assertEqual(status, 401)

    def test_expired_ticket_is_rejected(self):
        _status, data = self._mint()
        tickets = self.server.srv.tickets
        ticket = data["url"].rsplit("ticket=", 1)[1]
        with tickets._lock:
            bound, _exp = tickets._live[ticket]
            tickets._live[ticket] = (bound, time.monotonic() - 1)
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

    def test_pwa_downloads_go_through_tickets(self):
        app = (WEB_UI / "app.js").read_text(encoding="utf-8")
        sheets = (WEB_UI / "static" / "sheets.js").read_text(encoding="utf-8")
        self.assertIn('"/api/download/ticket"', app)
        self.assertIn("bindDownload", sheets)
        for src, name in ((app, "app.js"), (sheets, "sheets.js")):
            self.assertNotIn("token=", src, name)
            self.assertNotIn("withToken", src, name)


# -- #3 / #4 /ws accounting and limits -------------------------------------------


class TestTunnelSplice(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.up = _Upstream()
        self.addCleanup(self.up.close)
        self.server = _Server(self._tmp.name, tunnel_ws_port=self.up.port, enable_phone_auto_connect=False)
        self.addCleanup(self.server.close)
        self.gw = self.server.gw

    def _upgrade(self) -> socket.socket:
        c = socket.create_connection(("127.0.0.1", self.server.port), timeout=5)
        c.sendall(b"GET /ws HTTP/1.1\r\nHost: 127.0.0.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                  b"Sec-WebSocket-Key: x\r\nSec-WebSocket-Version: 13\r\n\r\n")
        return c

    def test_session_counts_only_after_upstream_answers(self):
        client = self._upgrade()
        self.addCleanup(client.close)
        self.assertTrue(self.up.accepted.wait(5))
        client.sendall(b"garbage before auth")
        time.sleep(0.3)
        stats = self.gw.tunnel_stats()
        self.assertEqual((stats["tunnel_active_conns"], stats["tunnel_total_conns"]), (0, 0))
        self.assertFalse(stats["tunnel_connected"])
        self.assertEqual(stats["tunnel_rx_bytes"], 0)

        self.up.reply()  # sing-box accepted the VLESS UUID
        client.settimeout(5)
        self.assertTrue(client.recv(64).startswith(b"HTTP/1.1 101"))
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not self.gw.tunnel_stats()["tunnel_active_conns"]:
            time.sleep(0.02)
        stats = self.gw.tunnel_stats()
        self.assertEqual((stats["tunnel_active_conns"], stats["tunnel_total_conns"]), (1, 1))
        self.assertTrue(stats["tunnel_connected"])

        client.close()
        self.up.conns[-1].close()  # sing-box drops its side once the phone is gone
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and self.gw.tunnel_stats()["tunnel_active_conns"]:
            time.sleep(0.02)
        self.assertEqual(self.gw.tunnel_stats()["tunnel_active_conns"], 0)

    def test_unanswered_upgrade_never_records_a_disconnect_either(self):
        client = self._upgrade()
        self.assertTrue(self.up.accepted.wait(5))
        with mock.patch.object(self.gw, "record_tunnel_disconnect") as disc:
            client.close()
            self.up.conns[-1].close()
            time.sleep(0.3)
        disc.assert_not_called()
        self.assertEqual(self.gw.tunnel_stats()["tunnel_total_conns"], 0)

    def test_session_cap_returns_503(self):
        self.server.srv.ws_slots = threading.BoundedSemaphore(1)
        first = self._upgrade()
        self.addCleanup(first.close)
        self.assertTrue(self.up.accepted.wait(5))
        second = self._upgrade()
        self.addCleanup(second.close)
        second.settimeout(5)
        head = second.recv(4096)
        self.assertIn(b" 503 ", head.split(b"\r\n", 1)[0])
        self.assertIn(b"Too many tunnel sessions", head)

    def test_idle_splice_is_dropped(self):
        with mock.patch.object(web_app, "_WS_SELECT_TIMEOUT", 0.05), mock.patch.object(web_app, "WS_IDLE_LIMIT", 0.2):
            client = self._upgrade()
            self.addCleanup(client.close)
            self.assertTrue(self.up.accepted.wait(5))
            client.settimeout(5)
            self.assertEqual(client.recv(16), b"")  # server closed the idle splice
        self.assertEqual(self.gw.tunnel_stats()["tunnel_total_conns"], 0)

    def test_server_limits(self):
        self.assertEqual(web_app.GatewayRequestHandler.timeout, 30)
        self.assertEqual(web_app.GatewayHTTPServer.request_queue_size, 64)
        self.assertEqual(web_app.WS_MAX_SESSIONS, 128)
        self.assertEqual(web_app.WS_IDLE_LIMIT, 300.0)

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
    def test_eleventh_attempt_in_a_minute_is_429(self):
        statuses = [self.server.request("POST", "/api/pair/claim", body={"code": f"guess{i}"}, token=None)[0]
                    for i in range(web_app.CLAIM_RATE + 2)]
        self.assertEqual(statuses[:web_app.CLAIM_RATE], [401] * web_app.CLAIM_RATE)
        self.assertEqual(statuses[web_app.CLAIM_RATE:], [429, 429])
        # A real code is also throttled: the limit is per peer, not per outcome.
        code = self.gw.create_pairing_code()["code"]
        status, headers, _b = self.server.request("POST", "/api/pair/claim", body={"code": code}, token=None)
        self.assertEqual(status, 429)
        self.assertTrue(self.gw.claim_pairing_code(code))  # the code itself was not consumed

    def test_bucket_refills_per_peer_and_ignores_forwarded_for(self):
        limiter = web_app._RateLimiter(rate=2, period=60.0)
        now = [1000.0]
        with mock.patch.object(web_app.time, "monotonic", side_effect=lambda: now[0]):
            self.assertEqual([limiter.allow("a") for _ in range(3)], [True, True, False])
            self.assertTrue(limiter.allow("b"))  # another peer has its own bucket
            now[0] += 30.0
            self.assertEqual([limiter.allow("a") for _ in range(2)], [True, False])
        with mock.patch.object(self.server.srv, "claim_limiter", web_app._RateLimiter(rate=1, period=60.0)):
            self.server.request("POST", "/api/pair/claim", body={"code": "x"}, token=None)
            status, _h, _b = self.server.request(
                "POST", "/api/pair/claim", body={"code": "x"}, token=None, headers={"X-Forwarded-For": "203.0.113.7"}
            )
        self.assertEqual(status, 429)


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


if __name__ == "__main__":
    unittest.main()
