"""Offline tests for the gateway management HTTP API and the ``gateway-admin`` CLI.

The HTTP tests run a real :class:`us_proxy.web_app.GatewayHTTPServer` on
127.0.0.1 (ephemeral port) over a :class:`LinuxVpnGateway` driven by a fake
command runner. The CLI tests mock ``urllib.request.urlopen``. Nothing touches
the network beyond loopback.
"""

from __future__ import annotations

import argparse
import contextlib
import http.client
import http.server
import io
import json
import os
import stat
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from unittest import mock

from us_proxy import linux_gateway, web_app
from us_proxy.commands import gateway_admin

from test_gateway_devices import make_gateway

TOKEN = "s3cret-token"
# Bypass any proxy from the environment: these requests only go to loopback.
_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class _Server:
    """A live gateway web app on an ephemeral loopback port."""

    def __init__(self, tmp: str, token: str = TOKEN) -> None:
        self.gw, self.runner = make_gateway(tmp)
        self.gw.bootstrap()
        # vpn.example.com plays the operator's public name: ``Host`` and
        # ``origin`` values outside the allowlist are refused (DNS rebinding).
        self.srv = web_app.create_server(
            self.gw, host="127.0.0.1", port=0, auth_token=token, allowed_hosts=("vpn.example.com",)
        )
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def close(self) -> None:
        self.srv.shutdown()
        self.srv.server_close()
        self.thread.join(5)

    def request(
        self,
        path: str,
        *,
        body: Optional[Dict[str, Any]] = None,
        query: Optional[Dict[str, Any]] = None,
        token: Optional[str] = TOKEN,
    ) -> Tuple[int, Dict[str, str], bytes]:
        url = self.base + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method="POST" if data is not None else "GET")
        if data is not None:
            req.add_header("Content-Type", "application/json")
        if token:
            req.add_header("Authorization", f"Bearer {token}")
        try:
            with _OPENER.open(req, timeout=10) as resp:
                return resp.status, dict(resp.headers), resp.read()
        except urllib.error.HTTPError as exc:
            return exc.code, dict(exc.headers), exc.read()

    def json(self, path: str, **kwargs: Any) -> Tuple[int, Dict[str, Any]]:
        status, _headers, raw = self.request(path, **kwargs)
        return status, json.loads(raw.decode("utf-8"))


class GatewayApiTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.server = _Server(self._tmp.name)
        self.gw = self.server.gw

    def tearDown(self) -> None:
        self.server.close()
        self._tmp.cleanup()


class TestAuth(GatewayApiTestCase):
    ROUTES = [
        ("GET", "/api/devices"),
        ("GET", "/api/devices/config"),
        ("GET", "/api/history"),
        ("GET", "/api/usage"),
        ("GET", "/api/schedule"),
        ("GET", "/api/favorites"),
        ("POST", "/api/devices"),
        ("POST", "/api/devices/rename"),
        ("POST", "/api/devices/remove"),
        ("POST", "/api/history/clear"),
        ("POST", "/api/schedule"),
        ("POST", "/api/favorites"),
    ]

    def test_every_route_requires_the_bearer_token(self):
        for method, path in self.ROUTES:
            body = {} if method == "POST" else None
            for token in (None, "wrong-token"):
                with self.subTest(method=method, path=path, token=token):
                    status, data = self.server.json(path, body=body, token=token)
                    self.assertEqual(status, 401)
                    self.assertEqual(data, {"ok": False, "error": "Unauthorized"})
        # Nothing was created by the rejected POSTs.
        self.assertEqual(len(self.gw.list_devices()["devices"]), 1)

    def test_query_token_is_rejected(self):
        # The admin token only travels in the Authorization header: URLs end up
        # in proxy logs, browser history and QR photos.
        for path in ("/api/devices", "/api/devices/config", "/metrics"):
            with self.subTest(path=path):
                status, data = self.server.json(path, query={"token": TOKEN}, token=None)
                self.assertEqual(status, 401)
                self.assertEqual(data, {"ok": False, "error": "Unauthorized"})

    def test_non_ascii_bearer_is_a_plain_401(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.srv.server_address[1], timeout=5)
        try:
            conn.request("GET", "/api/devices", headers={"Authorization": "Bearer caf\xe9"})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 401)
            self.assertEqual(json.loads(resp.read()), {"ok": False, "error": "Unauthorized"})
        finally:
            conn.close()


class TestDeviceRoutes(GatewayApiTestCase):
    def test_list_and_add(self):
        status, data = self.server.json("/api/devices")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual([d["id"] for d in data["devices"]], ["default"])

        status, added = self.server.json("/api/devices", body={"name": "Pixel 8"})
        self.assertEqual(status, 200)
        self.assertTrue(added["ok"])
        dev = added["device"]
        self.assertEqual((dev["name"], dev["address"]), ("Pixel 8", "10.66.66.3"))
        self.assertNotIn("private_key", dev)
        self.assertIn("Endpoint=192.168.1.5:51820\n", added["config"])
        self.assertTrue(added["qr_svg"].startswith("<svg "))

        status, data = self.server.json("/api/devices")
        self.assertEqual([d["name"] for d in data["devices"]], ["iPhone", "Pixel 8"])
        for d in data["devices"]:
            self.assertNotIn("private_key", d)

    def test_add_with_endpoint_override_and_validation(self):
        status, added = self.server.json("/api/devices", body={"name": "Laptop", "endpoint": "vpn.example.net"})
        self.assertEqual(status, 200)
        self.assertEqual(added["endpoint"], "vpn.example.net:51820")
        self.assertIn("Endpoint=vpn.example.net:51820\n", added["config"])

        status, err = self.server.json("/api/devices", body={"name": "   "})
        self.assertEqual(status, 400)
        self.assertEqual(err, {"ok": False, "error": "Device name is required"})

        # A newline in the endpoint would inject extra lines into the .conf.
        status, err = self.server.json(
            "/api/devices", body={"name": "Evil", "endpoint": "1.2.3.4\nPostUp=touch /tmp/x"}
        )
        self.assertEqual(status, 400)
        self.assertFalse(err["ok"])
        self.assertIn("endpoint", err["error"])
        self.assertEqual(len(self.gw.list_devices()["devices"]), 2)

    def test_config_json_download_and_404(self):
        dev = self.server.json("/api/devices", body={"name": "Mom's Tablet"})[1]["device"]

        status, cfg = self.server.json("/api/devices/config", query={"id": dev["id"]})
        self.assertEqual(status, 200)
        self.assertTrue(cfg["ok"])
        self.assertEqual(cfg["filename"], "freevpn-mom-s-tablet.conf")
        self.assertIn(f"Address={dev['address']}/32\n", cfg["config"])
        self.assertEqual(cfg["device"]["id"], dev["id"])

        # Default id is "default" and matches the legacy single-peer config.
        status, default_cfg = self.server.json("/api/devices/config", query={"endpoint": "203.0.113.9"})
        self.assertEqual(status, 200)
        self.assertEqual(default_cfg["config"], self.gw.render_client_config(endpoint_host="203.0.113.9")["config"])
        self.assertEqual(default_cfg["endpoint"], "203.0.113.9:51820")

        status, headers, raw = self.server.request(
            "/api/devices/config", query={"id": dev["id"], "download": "1"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers["Content-Type"], "text/plain; charset=utf-8")
        self.assertEqual(
            headers["Content-Disposition"], 'attachment; filename="freevpn-mom-s-tablet.conf"'
        )
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(raw.decode("utf-8"), cfg["config"])

        # download=0 stays JSON.
        status, headers, raw = self.server.request(
            "/api/devices/config", query={"id": dev["id"], "download": "0"}
        )
        self.assertTrue(headers["Content-Type"].startswith("application/json"))

        status, err = self.server.json("/api/devices/config", query={"id": "nope"})
        self.assertEqual(status, 404)
        self.assertEqual(err, {"ok": False, "error": "Unknown device 'nope'"})

        status, err = self.server.json("/api/devices/config", query={"id": dev["id"], "endpoint": "a b"})
        self.assertEqual(status, 400)

    def test_rename(self):
        dev = self.server.json("/api/devices", body={"name": "Pixel"})[1]["device"]
        status, data = self.server.json(
            "/api/devices/rename", body={"id": dev["id"], "name": " Work\n Laptop "}
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["device"]["name"], "Work Laptop")
        status, data = self.server.json("/api/devices/rename", body={"id": "default", "name": "Old Phone"})
        self.assertEqual((status, data["device"]["name"]), (200, "Old Phone"))
        self.assertEqual(
            [d["name"] for d in self.gw.list_devices()["devices"]], ["Old Phone", "Work Laptop"]
        )

        status, err = self.server.json("/api/devices/rename", body={"id": "missing", "name": "X"})
        self.assertEqual(status, 404)
        self.assertFalse(err["ok"])
        status, err = self.server.json("/api/devices/rename", body={"id": dev["id"], "name": "\t"})
        self.assertEqual(status, 400)

    def test_remove(self):
        dev = self.server.json("/api/devices", body={"name": "Pixel"})[1]["device"]
        self.server.runner.commands.clear()
        status, data = self.server.json("/api/devices/remove", body={"id": dev["id"]})
        self.assertEqual((status, data), (200, {"ok": True}))
        self.assertIn(["wg", "set", "wg0", "peer", dev["public_key"], "remove"], self.server.runner.commands)

        status, err = self.server.json("/api/devices/remove", body={"id": dev["id"]})
        self.assertEqual(status, 404)
        self.assertFalse(err["ok"])

        status, err = self.server.json("/api/devices/remove", body={"id": "default"})
        self.assertEqual(status, 400)
        self.assertIn("cannot be removed", err["error"])

    def test_remove_keeps_device_when_wg_revoke_fails(self):
        dev = self.server.json("/api/devices", body={"name": "Pixel"})[1]["device"]
        self.server.runner.fail_wg_set = True
        status, err = self.server.json("/api/devices/remove", body={"id": dev["id"]})
        self.assertEqual(status, 400)
        self.assertIn("wg set failed", err["error"])
        self.assertIn(dev["id"], [d["id"] for d in self.gw.list_devices()["devices"]])


class TestHistoryUsageRoutes(GatewayApiTestCase):
    def _seed_history(self) -> None:
        for i in range(3):
            self.gw._history.start(country="US", provider=f"p{i}", server=f"198.51.100.{i}")
            self.gw._history.add_bytes(100 * (i + 1), 10)
            self.gw._history.end("disconnect")
        self.gw._usage.add(600, 30)

    def test_history_limit_and_totals(self):
        self._seed_history()
        status, data = self.server.json("/api/history")
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual([s["provider"] for s in data["sessions"]], ["p2", "p1", "p0"])
        self.assertEqual(data["totals"]["sessions"], 3)
        self.assertEqual(data["totals"]["rx_bytes"], 600)
        self.assertEqual(data["totals"]["usage"]["today_rx"], 600)

        status, data = self.server.json("/api/history", query={"limit": "1"})
        self.assertEqual([s["provider"] for s in data["sessions"]], ["p2"])
        self.assertEqual(data["totals"]["sessions"], 3)

        status, data = self.server.json("/api/history", query={"limit": "-5"})
        self.assertEqual((status, data["sessions"]), (200, []))

        status, err = self.server.json("/api/history", query={"limit": "ten"})
        self.assertEqual(status, 400)
        self.assertEqual(err, {"ok": False, "error": "limit must be an integer"})

    def test_history_clear(self):
        self._seed_history()
        status, data = self.server.json("/api/history/clear", body={})
        self.assertEqual((status, data), (200, {"ok": True}))
        self.assertEqual(self.server.json("/api/history")[1]["sessions"], [])
        # Usage counters survive a history clear.
        self.assertEqual(self.server.json("/api/usage")[1]["today"]["rx"], 600)

    def test_usage_days_and_validation(self):
        self._seed_history()
        status, data = self.server.json("/api/usage")
        self.assertEqual(status, 200)
        self.assertEqual(data["today"], {"rx": 600, "tx": 30})
        self.assertEqual(data["month"], {"rx": 600, "tx": 30})
        self.assertEqual(len(data["by_day"]), 30)
        self.assertEqual(data["by_day"][-1]["rx"], 600)

        self.assertEqual(len(self.server.json("/api/usage", query={"days": "7"})[1]["by_day"]), 7)
        self.assertEqual(len(self.server.json("/api/usage", query={"days": "0"})[1]["by_day"]), 1)
        # Huge values are clamped rather than building a giant response.
        self.assertEqual(len(self.server.json("/api/usage", query={"days": "99999999"})[1]["by_day"]), 366)

        status, err = self.server.json("/api/usage", query={"days": "x"})
        self.assertEqual((status, err["error"]), (400, "days must be an integer"))


class TestScheduleFavoritesRoutes(GatewayApiTestCase):
    def test_schedule_get_and_update(self):
        status, data = self.server.json("/api/schedule")
        self.assertEqual(status, 200)
        self.assertEqual(
            data,
            {
                "ok": True,
                "auto_rotate_minutes": 0,
                "auto_connect": {"enabled": False, "country": "US", "provider": None},
                "quiet_hours": {"enabled": False, "start": "23:00", "end": "07:00"},
                "auto_connect_on_client": True,
            },
        )
        status, data = self.server.json(
            "/api/schedule",
            body={
                "auto_rotate_minutes": 45,
                "auto_connect": {"enabled": True, "country": "de", "provider": "auto"},
                "quiet_hours": {"enabled": "on", "start": "1:05", "end": "06:30"},
                "unknown_field": "ignored",
            },
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["auto_rotate_minutes"], 45)
        self.assertEqual(data["auto_connect"], {"enabled": True, "country": "DE", "provider": None})
        self.assertEqual(data["quiet_hours"], {"enabled": True, "start": "01:05", "end": "06:30"})
        self.assertNotIn("unknown_field", data)
        self.assertEqual(self.server.json("/api/schedule")[1], data)

    def test_schedule_rejects_bad_input_without_partial_writes(self):
        self.server.json("/api/schedule", body={"auto_rotate_minutes": 10})
        bad_bodies = [
            {"auto_rotate_minutes": -1},
            {"auto_rotate_minutes": "soon"},
            {"auto_rotate_minutes": True},
            {"auto_rotate_minutes": 1.5},
            {"auto_rotate_minutes": 10**9},
            {"quiet_hours": {"start": "25:00"}},
            {"quiet_hours": "always"},
            {"auto_connect": {"enabled": "maybe"}},
            {"auto_rotate_minutes": 20, "quiet_hours": {"end": "7pm"}},
        ]
        for body in bad_bodies:
            with self.subTest(body=body):
                status, err = self.server.json("/api/schedule", body=body)
                self.assertEqual(status, 400)
                self.assertFalse(err["ok"])
        self.assertEqual(self.server.json("/api/schedule")[1]["auto_rotate_minutes"], 10)

    def test_favorites_get_add_remove(self):
        status, data = self.server.json("/api/favorites")
        self.assertEqual((status, data), (200, {"ok": True, "favorites": []}))

        status, data = self.server.json(
            "/api/favorites", body={"action": "add", "country": "jp", "provider": "vpngate"}
        )
        self.assertEqual(status, 200)
        self.assertEqual(data["favorites"], [{"country": "JP", "provider": "vpngate", "label": "Japan - VPNGate"}])
        status, data = self.server.json(
            "/api/favorites", body={"action": "add", "country": "US", "label": "  Home   base "}
        )
        self.assertEqual(data["favorites"][1], {"country": "US", "provider": None, "label": "Home base"})

        status, data = self.server.json(
            "/api/favorites", body={"action": "remove", "country": "JP", "provider": "vpngate"}
        )
        self.assertEqual([f["country"] for f in data["favorites"]], ["US"])
        self.assertEqual(self.server.json("/api/favorites")[1]["favorites"], data["favorites"])

        for body in ({"action": "toggle", "country": "US"}, {"action": "add"}, {}):
            with self.subTest(body=body):
                status, err = self.server.json("/api/favorites", body=body)
                self.assertEqual(status, 400)
                self.assertFalse(err["ok"])


# -- gateway-admin CLI ---------------------------------------------------------


class _FakeResponse(io.BytesIO):
    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.close()


class _FakeGateway:
    """Records ``urlopen`` requests and answers from a ``{(method, path): payload}`` table."""

    def __init__(self, responses: Dict[Tuple[str, str], Any]) -> None:
        self.responses = responses
        self.requests: List[Dict[str, Any]] = []

    def __call__(self, req: urllib.request.Request, timeout: float = 0) -> _FakeResponse:
        parsed = urllib.parse.urlparse(req.full_url)
        method = req.get_method()
        self.requests.append(
            {
                "method": method,
                "url": req.full_url,
                "path": parsed.path,
                "query": urllib.parse.parse_qs(parsed.query),
                "body": json.loads(req.data.decode()) if req.data else None,
                "auth": req.get_header("Authorization"),
                "content_type": req.get_header("Content-type"),
                "timeout": timeout,
            }
        )
        payload = self.responses[(method, parsed.path)]
        if isinstance(payload, BaseException):
            raise payload
        if isinstance(payload, bytes):
            return _FakeResponse(payload)
        return _FakeResponse(json.dumps(payload).encode())


def _http_error(code: int, body: bytes) -> urllib.error.HTTPError:
    return urllib.error.HTTPError("http://gw/x", code, "err", {}, io.BytesIO(body))


DEVICES = {
    "ok": True,
    "devices": [
        {"id": "default", "name": "iPhone", "address": "10.66.66.2", "online": True,
         "rx_bytes": 2048, "tx_bytes": 10},
        {"id": "ab12cd34", "name": "A very long laptop name here", "address": "10.66.66.3",
         "online": False, "rx_bytes": 0, "tx_bytes": 0},
    ],
}
CONFIG = "[Interface]\nPrivateKey=PRIV\nAddress=10.66.66.3/32\n"
ADDED = {
    "ok": True,
    "device": {"id": "ab12cd34", "name": "Pixel", "address": "10.66.66.3"},
    "endpoint": "192.168.1.5:51820",
    "config": CONFIG,
    "qr_svg": "<svg/>",
}
SCHEDULE = {
    "ok": True,
    "auto_rotate_minutes": 60,
    "auto_connect": {"enabled": True, "country": "DE", "provider": None},
    "quiet_hours": {"enabled": True, "start": "23:00", "end": "07:00"},
}
HISTORY = {
    "ok": True,
    "sessions": [
        {"started_at": 1_700_000_000, "country": "US", "provider": "riseup", "duration_s": 3725,
         "rx_bytes": 5 * 1024 * 1024, "tx_bytes": 1536, "end_reason": None},
        {"started_at": 1_699_990_000, "country": "JP", "provider": "vpngate", "duration_s": 65,
         "rx_bytes": 100, "tx_bytes": 0, "end_reason": "rotate"},
    ],
    "totals": {"sessions": 2, "duration_s": 3790, "rx_bytes": 5 * 1024 * 1024 + 100, "tx_bytes": 1536},
}
USAGE = {
    "ok": True,
    "today": {"rx": 2048, "tx": 512},
    "month": {"rx": 3 * 1024**3, "tx": 0},
    "by_day": [{"date": "2026-12-12", "rx": 0, "tx": 0}, {"date": "2026-12-13", "rx": 2048, "tx": 512}],
}
FAVORITES = {"ok": True, "favorites": [{"country": "JP", "provider": "vpngate", "label": "Japan - VPNGate"},
                                       {"country": "US", "provider": None, "label": "United States"}]}


class AdminTestCase(unittest.TestCase):
    def setUp(self) -> None:
        env = mock.patch.dict(os.environ, {"FREEVPN_URL": "http://gw.test:8787", "FREEVPN_TOKEN": "tok"})
        env.start()
        self.addCleanup(env.stop)
        # gw.test over plain http would print the once-per-process warning;
        # TestAdminPlainHttpWarning covers it, everything else keeps stderr clean.
        warned = mock.patch.object(gateway_admin, "_warned_plain_http", True)
        warned.start()
        self.addCleanup(warned.stop)
        parser = argparse.ArgumentParser(prog="us-proxy")
        gateway_admin.register(parser.add_subparsers(dest="command"))
        self.parser = parser

    def run_cli(self, argv: List[str], responses: Dict[Tuple[str, str], Any]) -> Tuple[int, str, str, _FakeGateway]:
        fake = _FakeGateway(responses)
        args = self.parser.parse_args(["gateway-admin", *argv])
        out, err = io.StringIO(), io.StringIO()
        # api_request goes through its own opener (no redirects with credentials).
        with mock.patch.object(gateway_admin._OPENER, "open", fake), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = args.func(args)
        return code, out.getvalue(), err.getvalue(), fake


class TestAdminDevices(AdminTestCase):
    def test_list_text_and_json(self):
        code, out, _err, fake = self.run_cli(["devices", "list"], {("GET", "/api/devices"): DEVICES})
        self.assertEqual(code, 0)
        req = fake.requests[0]
        self.assertEqual((req["method"], req["url"], req["auth"]), ("GET", "http://gw.test:8787/api/devices", "Bearer tok"))
        lines = out.splitlines()
        self.assertTrue(lines[0].startswith("ID"))
        self.assertIn("default", lines[1])
        self.assertIn("online", lines[1])
        self.assertIn("2.0 KB", lines[1])
        self.assertIn("A very long laptop n ", lines[2])
        self.assertIn("offline", lines[2])

        # Bare "devices" also lists; --json prints the raw payload.
        code, out, _err, _ = self.run_cli(["--json", "devices"], {("GET", "/api/devices"): DEVICES})
        self.assertEqual((code, json.loads(out)), (0, DEVICES))

    def test_url_and_token_flags_override_env(self):
        code, _out, err, fake = self.run_cli(
            ["--url", "http://other:1/", "--token", "", "devices", "list"], {("GET", "/api/devices"): DEVICES}
        )
        self.assertEqual(code, 0)
        self.assertEqual(fake.requests[0]["url"], "http://other:1/api/devices")
        self.assertIsNone(fake.requests[0]["auth"])
        self.assertEqual(err, "")  # an empty --token exposes nothing

    def test_token_on_argv_warns(self):
        code, _out, err, fake = self.run_cli(["--token", "argv-secret", "devices", "list"], {("GET", "/api/devices"): DEVICES})
        self.assertEqual(code, 0)
        self.assertEqual(fake.requests[0]["auth"], "Bearer argv-secret")
        self.assertIn("gateway-admin: warning: --token", err)
        self.assertIn("--token-file", err)
        self.assertNotIn("argv-secret", err)
        # The environment form stays quiet.
        _code, _out, err, fake = self.run_cli(["devices", "list"], {("GET", "/api/devices"): DEVICES})
        self.assertEqual((fake.requests[0]["auth"], err), ("Bearer tok", ""))

    def test_token_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "token"
            path.write_text("# gateway admin token\n\n  file-secret  \n")
            path.chmod(0o600)
            code, _out, err, fake = self.run_cli(
                ["--token-file", str(path), "devices", "list"], {("GET", "/api/devices"): DEVICES}
            )
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(fake.requests[0]["auth"], "Bearer file-secret")  # beats $FREEVPN_TOKEN

            path.chmod(0o644)
            code, _out, err, fake = self.run_cli(
                ["--token-file", str(path), "devices", "list"], {("GET", "/api/devices"): DEVICES}
            )
            self.assertEqual(code, 1)
            self.assertIn("readable by other users", err)
            self.assertIn("chmod 600", err)
            self.assertNotIn("file-secret", err)
            self.assertEqual(fake.requests, [])  # never sent anything
            # Windows has no POSIX mode bits (every file reads 0o666): no refusal there.
            with mock.patch.object(gateway_admin, "_CHECK_TOKEN_FILE_MODE", False):
                code, _out, err, fake = self.run_cli(
                    ["--token-file", str(path), "devices", "list"], {("GET", "/api/devices"): DEVICES}
                )
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(fake.requests[0]["auth"], "Bearer file-secret")

            path.write_text("\n# nothing\n")
            path.chmod(0o600)
            code, _out, err, _fake = self.run_cli(["--token-file", str(path), "status"], {})
            self.assertEqual(code, 1)
            self.assertIn("is empty", err)
            code, _out, err, _fake = self.run_cli(["--token-file", str(Path(tmp) / "missing"), "status"], {})
            self.assertEqual(code, 1)
            self.assertIn("cannot read token file", err)

    def test_help_and_docs_prefer_env_or_file(self):
        self.assertIn("--token-file", gateway_admin.__doc__)
        self.assertNotIn("--token SECRET devices", gateway_admin.__doc__)
        readme = (Path(__file__).resolve().parents[1] / "README.md").read_text(encoding="utf-8")
        self.assertIn("gateway-admin --token-file", readme)
        self.assertNotRegex(readme, r"gateway-admin [^\n]*--token [A-Za-z]")

    def test_add_prints_config_and_qr(self):
        code, out, err, fake = self.run_cli(
            ["devices", "add", "Pixel", "--endpoint", "vpn.example.net", "--qr"],
            {("POST", "/api/devices"): ADDED},
        )
        self.assertEqual(code, 0)
        req = fake.requests[0]
        self.assertEqual(req["body"], {"name": "Pixel", "endpoint": "vpn.example.net"})
        self.assertEqual(req["content_type"], "application/json")
        self.assertIn("Added Pixel (ab12cd34) at 10.66.66.3", err)
        self.assertTrue(out.startswith(CONFIG))
        self.assertGreater(len(out), len(CONFIG) + 100)  # QR follows the config

        code, out, err, fake = self.run_cli(["--json", "devices", "add", "Pixel"], {("POST", "/api/devices"): ADDED})
        self.assertEqual(fake.requests[0]["body"], {"name": "Pixel", "endpoint": None})
        self.assertEqual((code, json.loads(out), err), (0, ADDED, ""))

    def test_add_and_config_write_private_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "pixel.conf"
            target.write_text("old")
            os.chmod(target, 0o644)
            code, out, _err, _ = self.run_cli(
                ["devices", "add", "Pixel", "-o", str(target)], {("POST", "/api/devices"): ADDED}
            )
            self.assertEqual(code, 0)
            self.assertEqual(out, f"Wrote {target}\n")
            self.assertEqual(target.read_text(), CONFIG)
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)

            fresh = Path(tmp) / "fresh.conf"
            cfg = {"ok": True, "config": CONFIG, "filename": "x.conf"}
            code, _out, _err, fake = self.run_cli(
                ["devices", "config", "ab12cd34", "--endpoint", "1.2.3.4", "--output", str(fresh)],
                {("GET", "/api/devices/config"): cfg},
            )
            self.assertEqual(code, 0)
            self.assertEqual(fake.requests[0]["query"], {"id": ["ab12cd34"], "endpoint": ["1.2.3.4"]})
            self.assertEqual(stat.S_IMODE(fresh.stat().st_mode), 0o600)

            code, _out, err, _ = self.run_cli(
                ["devices", "config", "x", "-o", str(Path(tmp) / "missing" / "a.conf")],
                {("GET", "/api/devices/config"): cfg},
            )
            self.assertEqual(code, 1)
            self.assertIn("gateway-admin: Cannot write", err)

    def test_config_without_endpoint_omits_query_param(self):
        code, out, _err, fake = self.run_cli(
            ["devices", "config", "default"], {("GET", "/api/devices/config"): {"ok": True, "config": CONFIG}}
        )
        self.assertEqual((code, out), (0, CONFIG))
        self.assertEqual(fake.requests[0]["query"], {"id": ["default"]})

    def test_rename_and_remove(self):
        renamed = {"ok": True, "device": {"id": "ab12cd34", "name": "Work Laptop"}}
        code, out, _err, fake = self.run_cli(
            ["devices", "rename", "ab12cd34", "Work Laptop"], {("POST", "/api/devices/rename"): renamed}
        )
        self.assertEqual((code, out), (0, "Renamed ab12cd34 to Work Laptop\n"))
        self.assertEqual(fake.requests[0]["body"], {"id": "ab12cd34", "name": "Work Laptop"})

        code, out, _err, fake = self.run_cli(
            ["devices", "remove", "ab12cd34"], {("POST", "/api/devices/remove"): {"ok": True}}
        )
        self.assertEqual((code, out), (0, "Removed device ab12cd34\n"))
        self.assertEqual(fake.requests[0]["body"], {"id": "ab12cd34"})

        code, out, _err, _ = self.run_cli(
            ["--json", "devices", "remove", "x"], {("POST", "/api/devices/remove"): {"ok": True}}
        )
        self.assertEqual(json.loads(out), {"ok": True})


class TestAdminHistoryUsage(AdminTestCase):
    def test_history_text_and_json(self):
        code, out, _err, fake = self.run_cli(["history", "--limit", "5"], {("GET", "/api/history"): HISTORY})
        self.assertEqual(code, 0)
        self.assertEqual(fake.requests[0]["query"], {"limit": ["5"]})
        lines = out.splitlines()
        self.assertTrue(lines[0].startswith("STARTED"))
        self.assertIn("riseup", lines[1])
        self.assertIn("1h02m", lines[1])
        self.assertIn("5.0 MB", lines[1])
        self.assertTrue(lines[1].endswith("active"))
        self.assertIn("1m05s", lines[2])
        self.assertTrue(lines[2].endswith("rotate"))
        self.assertEqual(lines[3], "2 sessions, 1h03m, 5.0 MB down / 1.5 KB up")

        code, out, _err, fake = self.run_cli(["--json", "history"], {("GET", "/api/history"): HISTORY})
        self.assertEqual(json.loads(out), HISTORY)
        self.assertEqual(fake.requests[0]["query"], {"limit": ["50"]})

    def test_history_clear(self):
        code, out, _err, fake = self.run_cli(["history", "clear"], {("POST", "/api/history/clear"): {"ok": True}})
        self.assertEqual((code, out), (0, "History cleared\n"))
        self.assertEqual(fake.requests[0]["body"], {})

    def test_usage_text_and_json(self):
        code, out, _err, fake = self.run_cli(["usage", "--days", "2"], {("GET", "/api/usage"): USAGE})
        self.assertEqual(code, 0)
        self.assertEqual(fake.requests[0]["query"], {"days": ["2"]})
        lines = out.splitlines()
        self.assertEqual(lines[0], "Today: 2.0 KB down / 512 B up")
        self.assertEqual(lines[1], "Month: 3.0 GB down / 0 B up")
        self.assertEqual(len(lines), 3)  # empty days are skipped
        self.assertIn("2026-12-13", lines[2])

        code, out, _err, _ = self.run_cli(["--json", "usage"], {("GET", "/api/usage"): USAGE})
        self.assertEqual(json.loads(out), USAGE)


class TestAdminScheduleFavorites(AdminTestCase):
    def test_schedule_show(self):
        for argv in (["schedule"], ["schedule", "show"]):
            code, out, _err, _ = self.run_cli(argv, {("GET", "/api/schedule"): SCHEDULE})
            self.assertEqual(code, 0)
            self.assertEqual(
                out.splitlines(),
                ["Auto-rotate:  every 60 min", "Auto-connect: on (DE, auto)", "Quiet hours:  23:00-07:00"],
            )
        off = {"ok": True, "auto_rotate_minutes": 0,
               "auto_connect": {"enabled": False, "country": "US", "provider": None},
               "quiet_hours": {"enabled": False, "start": "23:00", "end": "07:00"}}
        code, out, _err, _ = self.run_cli(["schedule"], {("GET", "/api/schedule"): off})
        self.assertEqual(out.splitlines(), ["Auto-rotate:  off", "Auto-connect: off", "Quiet hours:  off"])
        code, out, _err, _ = self.run_cli(["--json", "schedule"], {("GET", "/api/schedule"): SCHEDULE})
        self.assertEqual(json.loads(out), SCHEDULE)

    def test_schedule_set_builds_patch(self):
        code, out, _err, fake = self.run_cli(
            ["schedule", "set", "--auto-rotate", "60", "--auto-connect", "on", "--country", "de",
             "--provider", "auto", "--quiet", "23:00-07:00"],
            {("POST", "/api/schedule"): SCHEDULE},
        )
        self.assertEqual(code, 0)
        self.assertEqual(
            fake.requests[0]["body"],
            {
                "auto_rotate_minutes": 60,
                "auto_connect": {"enabled": True, "country": "de", "provider": "auto"},
                "quiet_hours": {"enabled": True, "start": "23:00", "end": "07:00"},
            },
        )
        self.assertIn("every 60 min", out)

        code, _out, _err, fake = self.run_cli(
            ["schedule", "set", "--quiet", "off", "--auto-connect", "off"], {("POST", "/api/schedule"): SCHEDULE}
        )
        self.assertEqual(
            fake.requests[0]["body"], {"auto_connect": {"enabled": False}, "quiet_hours": {"enabled": False}}
        )

    def test_schedule_set_local_validation(self):
        code, _out, err, fake = self.run_cli(["schedule", "set"], {})
        self.assertEqual(code, 1)
        self.assertIn("Nothing to change", err)
        self.assertEqual(fake.requests, [])
        code, _out, err, fake = self.run_cli(["schedule", "set", "--quiet", "2300"], {})
        self.assertEqual(code, 1)
        self.assertIn("--quiet takes HH:MM-HH:MM or off", err)
        self.assertEqual(fake.requests, [])

    def test_favorites_list_add_remove(self):
        for argv in (["favorites"], ["favorites", "list"]):
            code, out, _err, _ = self.run_cli(argv, {("GET", "/api/favorites"): FAVORITES})
            self.assertEqual(code, 0)
            self.assertEqual(out.splitlines()[0].split(), ["JP", "vpngate", "Japan", "-", "VPNGate"])
            self.assertEqual(out.splitlines()[1].split(), ["US", "auto", "United", "States"])
        code, out, _err, _ = self.run_cli(["favorites"], {("GET", "/api/favorites"): {"ok": True, "favorites": []}})
        self.assertEqual(out, "No favorites.\n")

        code, _out, _err, fake = self.run_cli(
            ["favorites", "add", "jp", "--provider", "vpngate", "--label", "Tokyo"],
            {("POST", "/api/favorites"): FAVORITES},
        )
        self.assertEqual(code, 0)
        self.assertEqual(
            fake.requests[0]["body"], {"action": "add", "country": "jp", "provider": "vpngate", "label": "Tokyo"}
        )
        code, out, _err, fake = self.run_cli(
            ["--json", "favorites", "remove", "US"], {("POST", "/api/favorites"): FAVORITES}
        )
        self.assertEqual(fake.requests[0]["body"], {"action": "remove", "country": "US", "provider": None})
        self.assertEqual(json.loads(out), FAVORITES)


class TestAdminErrors(AdminTestCase):
    def _assert_error(self, response: Any, expected: str, argv: Optional[List[str]] = None) -> None:
        code, out, err, _ = self.run_cli(argv or ["devices", "list"], {("GET", "/api/devices"): response})
        self.assertEqual(code, 1)
        self.assertEqual(out, "")
        self.assertIn(expected, err)
        self.assertTrue(err.startswith("gateway-admin: "))

    def test_http_error_uses_json_error_message(self):
        self._assert_error(_http_error(404, b'{"ok": false, "error": "Unknown device \'x\'"}'),
                           "HTTP 404: Unknown device 'x'")
        self._assert_error(_http_error(401, b'{"ok": false, "error": "Unauthorized"}'), "HTTP 401: Unauthorized")

    def test_http_error_with_non_json_body(self):
        self._assert_error(_http_error(502, b"Bad Gateway"), "HTTP 502: Bad Gateway")
        self._assert_error(_http_error(500, b"[1, 2]"), "HTTP 500: [1, 2]")

    def test_unreachable_and_broken_connections(self):
        self._assert_error(urllib.error.URLError("Connection refused"), "Cannot reach gateway at http://gw.test:8787")
        self._assert_error(TimeoutError("timed out"), "Cannot reach gateway")
        self._assert_error(http.client.RemoteDisconnected("closed"), "Cannot reach gateway")
        self._assert_error(http.client.IncompleteRead(b"x"), "Cannot reach gateway")

    def test_ok_false_and_non_json_payloads(self):
        self._assert_error({"ok": False, "error": "boom"}, "boom")
        self._assert_error({"ok": False}, "Gateway reported an error")
        self._assert_error(b"<html>not json</html>", "returned a non-JSON response")
        self._assert_error(b"\xff\xfe", "returned a non-JSON response")

    def test_invalid_url(self):
        code, _out, err, fake = self.run_cli(["--url", "gw.test:8787", "devices", "list"], {})
        self.assertEqual(code, 1)
        self.assertIn("Invalid gateway URL", err)
        self.assertEqual(fake.requests, [])

    def test_missing_subcommand_prints_help(self):
        out = io.StringIO()
        args = self.parser.parse_args(["gateway-admin"])
        with contextlib.redirect_stdout(out):
            self.assertEqual(args.func(args), 1)
        self.assertIn("devices", out.getvalue())

    def test_api_request_raw_and_query_filtering(self):
        fake = _FakeGateway({("GET", "/api/x"): b"raw-bytes"})
        with mock.patch.object(gateway_admin._OPENER, "open", fake):
            out = gateway_admin.api_request("http://h/", "/api/x", query={"a": 1, "b": None}, raw=True, timeout=3)
        self.assertEqual(out, b"raw-bytes")
        self.assertEqual(fake.requests[0]["url"], "http://h/api/x?a=1")
        self.assertEqual(fake.requests[0]["timeout"], 3)


class _RedirectPair:
    """Server A answers 302 to server B; B records the headers it receives."""

    def __init__(self, status: int = 302) -> None:
        self.seen: List[Dict[str, str]] = []
        pair = self

        class B(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                pair.seen.append({k: v for k, v in self.headers.items()})
                body = b'{"ok": true, "leaked": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *a):
                pass

        self.b = http.server.HTTPServer(("127.0.0.1", 0), B)
        b_url = f"http://127.0.0.1:{self.b.server_address[1]}/api/devices"

        class A(B):
            def do_GET(self):
                self.send_response(status)
                self.send_header("Location", b_url)
                self.send_header("Content-Length", "0")
                self.end_headers()

        self.a = http.server.HTTPServer(("127.0.0.1", 0), A)
        self.url = f"http://127.0.0.1:{self.a.server_address[1]}"
        for srv in (self.a, self.b):
            threading.Thread(target=srv.serve_forever, daemon=True).start()

    def close(self) -> None:
        for srv in (self.a, self.b):
            srv.shutdown()
            srv.server_close()


class TestAdminRedirects(unittest.TestCase):
    """The bearer token must never follow a redirect (audit: https->http downgrade)."""

    def setUp(self) -> None:
        self.pair = _RedirectPair()
        self.addCleanup(self.pair.close)

    def test_redirect_with_token_is_refused(self):
        with self.assertRaises(gateway_admin.GatewayAdminError) as ctx:
            gateway_admin.api_request(self.pair.url, "/api/devices", token="s3cret", timeout=5)
        self.assertIn("refusing to follow", str(ctx.exception))
        self.assertEqual(self.pair.seen, [])

    def test_redirect_without_token_still_follows(self):
        with mock.patch.object(gateway_admin, "_warned_plain_http", True):
            out = gateway_admin.api_request(self.pair.url, "/api/devices", timeout=5)
        self.assertEqual(out["leaked"], True)
        self.assertEqual(len(self.pair.seen), 1)
        self.assertNotIn("Authorization", self.pair.seen[0])


class TestAdminPlainHttpWarning(unittest.TestCase):
    def _warning(self, url: str, token: str = "tok") -> str:
        err = io.StringIO()
        with mock.patch.object(gateway_admin, "_warned_plain_http", False), contextlib.redirect_stderr(err):
            gateway_admin._warn_plain_http(url, token)
            gateway_admin._warn_plain_http(url, token)  # once per process
        return err.getvalue()

    def test_warns_once_for_plain_http_off_loopback(self):
        text = self._warning("http://nas.lan:8787")
        self.assertEqual(text.count("gateway-admin: warning"), 1)
        self.assertIn("plain http", text)
        self.assertTrue(text.startswith("gateway-admin: "))

    def test_silent_for_https_loopback_or_no_token(self):
        self.assertEqual(self._warning("https://vpn.example.com"), "")
        self.assertEqual(self._warning("http://127.0.0.1:8787"), "")
        self.assertEqual(self._warning("http://localhost:8787"), "")
        self.assertEqual(self._warning("http://nas.lan:8787", token=""), "")


HOME_EXIT = {"enabled": True, "available": True, "provider": "home", "provider_name": "Home Server",
             "ip": "103.206.79.2", "country": "KH", "country_name": "Cambodia",
             "city": "Phnom Penh", "region": "Phnom Penh"}
HOME_STATUS = {"ok": True, "running": True, "connecting": False, "disconnecting": False, "mode": "home",
               "country": "KH", "country_name": "Cambodia", "city": "Phnom Penh", "provider": "home",
               "provider_name": "Home Server", "ip": "103.206.79.2", "bytes_in": 2048, "bytes_out": 512,
               "error": None, "home_exit": HOME_EXIT}
IDLE_STATUS = {"ok": True, "running": False, "connecting": False, "disconnecting": False, "mode": "idle",
               "country": "KH", "error": None, "home_exit": HOME_EXIT}


class TestAdminConnection(AdminTestCase):
    def test_status_text_and_json(self):
        code, out, _err, fake = self.run_cli(["status"], {("GET", "/api/status"): HOME_STATUS})
        self.assertEqual(code, 0)
        self.assertEqual(fake.requests[0]["method"], "GET")
        self.assertEqual(
            out.splitlines(),
            [
                "Connected: Cambodia (Phnom Penh) via Home Server",
                "Exit IP:   103.206.79.2",
                "Mode:      home",
                "Traffic:   2.0 KB down / 512 B up",
                "Home exit: Phnom Penh, Cambodia (103.206.79.2) - connect -c KH",
            ],
        )
        code, out, _err, _ = self.run_cli(["--json", "status"], {("GET", "/api/status"): IDLE_STATUS})
        self.assertEqual(json.loads(out), IDLE_STATUS)
        code, out, _err, _ = self.run_cli(["status"], {("GET", "/api/status"): IDLE_STATUS})
        self.assertEqual(out.splitlines()[0], "Disconnected")
        off = {**IDLE_STATUS, "home_exit": {**HOME_EXIT, "enabled": False, "available": False}}
        code, out, _err, _ = self.run_cli(["status"], {("GET", "/api/status"): off})
        self.assertIn("Home exit: off (FREEVPN_HOME_ENABLE=0)", out)

    def test_connect_country_and_provider(self):
        code, out, _err, fake = self.run_cli(["connect", "-c", "KH"], {("POST", "/api/connect"): HOME_STATUS})
        self.assertEqual(code, 0)
        self.assertEqual(fake.requests[0]["body"], {"country": "KH", "async": False})
        self.assertEqual(fake.requests[0]["timeout"], 120.0)
        self.assertTrue(out.startswith("Connected: Cambodia (Phnom Penh) via Home Server"))

        code, _out, _err, fake = self.run_cli(
            ["connect", "--provider", "home", "--background", "--timeout", "30"],
            {("POST", "/api/connect"): {**HOME_STATUS, "running": False, "connecting": True,
                                        "status_detail": "Switching to Home Server exit..."}},
        )
        self.assertEqual(code, 0)
        self.assertEqual(fake.requests[0]["body"], {"provider": "home", "async": True})
        self.assertEqual(fake.requests[0]["timeout"], 30.0)

        code, _out, _err, fake = self.run_cli(
            ["connect", "-c", "JP", "-p", "riseup", "--server", "riseup:jp1"],
            {("POST", "/api/connect"): HOME_STATUS},
        )
        self.assertEqual(fake.requests[0]["body"],
                         {"country": "JP", "provider": "riseup", "server_id": "riseup:jp1", "async": False})

    def test_connect_failure_exits_nonzero(self):
        failed = {**IDLE_STATUS, "error": "No servers available for JP."}
        code, out, err, _ = self.run_cli(["connect", "-c", "JP"], {("POST", "/api/connect"): failed})
        self.assertEqual((code, out), (1, ""))
        self.assertIn("No servers available for JP.", err)

    def test_disconnect(self):
        code, out, _err, fake = self.run_cli(["disconnect"], {("POST", "/api/disconnect"): IDLE_STATUS})
        self.assertEqual(code, 0)
        self.assertEqual(fake.requests[0]["body"], {})
        self.assertEqual(out.splitlines()[0], "Disconnected")


class TestHomeExitApi(unittest.TestCase):
    """POST /api/connect with the Home Server exit over a live loopback server."""

    def test_connect_kh_and_disconnect_over_http(self):
        from us_proxy import geo

        kh = geo.GeoInfo(ip="103.206.79.2", country_code="KH", city="Phnom Penh", region="Phnom Penh")
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {}):
            for key in ("FREEVPN_HOME_ENABLE", "FREEVPN_HOME_CITY", "FREEVPN_HOME_REGION"):
                os.environ.pop(key, None)
            os.environ["FREEVPN_HOME_COUNTRY"] = "KH"
            gw, _runner = make_gateway(tmp, geo_lookup=lambda **kw: kh)
            gw.bootstrap()
            srv = web_app.create_server(gw, host="127.0.0.1", port=0, auth_token=TOKEN)
            thread = threading.Thread(target=srv.serve_forever, daemon=True)
            thread.start()
            try:
                base = f"http://127.0.0.1:{srv.server_address[1]}"

                def call(path, body=None):
                    data = json.dumps(body).encode() if body is not None else None
                    req = urllib.request.Request(base + path, data=data, method="POST" if data else "GET")
                    req.add_header("Authorization", f"Bearer {TOKEN}")
                    if data:
                        req.add_header("Content-Type", "application/json")
                    with _OPENER.open(req, timeout=10) as resp:
                        return json.loads(resp.read())

                with mock.patch.object(linux_gateway, "_pid_alive", return_value=False):
                    st = call("/api/connect", {"country": "KH"})
                    self.assertTrue(st["running"])
                    self.assertEqual((st["mode"], st["provider"], st["country"]), ("home", "home", "KH"))
                    self.assertEqual(call("/api/status")["mode"], "home")
                    rot = call("/api/rotate", {})
                    self.assertFalse(rot["rotated"])
                    st = call("/api/disconnect", {})
                    self.assertFalse(st["running"])
                    self.assertEqual(st["mode"], "idle")
            finally:
                srv.shutdown()
                srv.server_close()
                thread.join(5)


class TestGatewayHardening(unittest.TestCase):
    """Direct gateway checks for the audit fixes behind the routes above."""

    def test_endpoint_override_validation(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            gw.bootstrap()
            for ok, expected in (
                ("vpn.example.net", "vpn.example.net:51820"),
                ("203.0.113.9:443", "203.0.113.9:443"),
                ("[2001:db8::1]", "[2001:db8::1]:51820"),
                ("[2001:db8::1]:51820", "[2001:db8::1]:51820"),
            ):
                self.assertEqual(gw._wg_endpoint(ok), expected)
            for bad in ("a b", "1.2.3.4\nDNS=6.6.6.6", "host:port", "x=y", "2001:db8::1"):
                with self.subTest(bad=bad), self.assertRaises(ValueError):
                    gw._wg_endpoint(bad)

    def test_add_device_rolls_back_live_peer_when_save_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            runner.commands.clear()
            with mock.patch.object(gw, "_save_devices", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    gw.add_device("Pixel")
            sets = [c for c in runner.commands if c[:2] == ["wg", "set"]]
            self.assertEqual(len(sets), 2)
            self.assertEqual(sets[1][-1], "remove")
            self.assertEqual(sets[0][4], sets[1][4])
            self.assertEqual(len(gw.list_devices()["devices"]), 1)

    def test_unknown_device_error_is_a_key_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            with self.assertRaises(linux_gateway.UnknownDeviceError):
                gw.rename_device("nope", "x")
            with self.assertRaises(KeyError):
                gw.render_device_config("nope")

    def test_sample_usage_survives_store_write_errors(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, _ = make_gateway(tmp)
            counters = {"v": (0, 0)}
            with mock.patch.object(linux_gateway, "_read_sys_net_bytes", side_effect=lambda _i: counters["v"]):
                gw._start_session("US", "riseup", "198.51.100.1")
                counters["v"] = (10, 1)
                with mock.patch.object(gw._usage, "add", side_effect=OSError("ro fs")):
                    gw._sample_usage()  # must not raise
                counters["v"] = (30, 3)
                gw._sample_usage()
            self.assertEqual(gw._history.active["rx_bytes"], 30)

    def test_corrupt_history_file_does_not_break_startup(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Path(tmp) / "history.json"
            store.write_text(json.dumps({
                "sessions": [{"id": "a", "started_at": "garbage", "ended_at": "bad"}],
                "active": {"id": "b", "started_at": "nope", "updated_at": "also-bad"},
            }))
            from us_proxy import gateway_store

            hist = gateway_store.HistoryStore(store)
            snap = hist.snapshot()
            self.assertEqual(snap["totals"]["sessions"], 2)
            self.assertEqual(snap["sessions"][0]["end_reason"], "restart")


if __name__ == "__main__":
    unittest.main()
