"""The phone API under hostile or unlucky clients: every answer is JSON with a
stable ``{"ok": false, "error": ...}`` shape, bad field types are a 400 (never a
500 with a traceback), and nothing the client sends is read by Python truthiness.
"""

from __future__ import annotations

import contextlib
import io
import unittest
from unittest import mock

from us_proxy import linux_gateway, vpn_providers

from test_web_security import TOKEN, SecurityTestCase


class TestEveryErrorIsJson(SecurityTestCase):
    def test_unsupported_methods_answer_json(self):
        for method in ("PUT", "DELETE", "PATCH", "OPTIONS"):
            with self.subTest(method=method):
                status, headers, raw = self.server.request(method, "/api/connect", body={})
                self.assertEqual(status, 501)
                self.assertTrue(headers["Content-Type"].startswith("application/json"))
                self.assertEqual(raw, b'{"ok": false, "error": "Method not allowed"}')
                self.assertEqual(headers["Allow"], "GET, POST")

    def test_head_gets_headers_only(self):
        status, headers, raw = self.server.request("HEAD", "/api/status")
        self.assertEqual((status, raw), (501, b""))
        self.assertTrue(headers["Content-Type"].startswith("application/json"))

    def test_unknown_paths_answer_json(self):
        for method, path in (("GET", "/nope"), ("POST", "/nope"), ("GET", "/static/..%2fapp.js")):
            with self.subTest(method=method, path=path):
                status, data = self.server.json(method, path, body={} if method == "POST" else None)
                self.assertEqual((status, data), (404, {"ok": False, "error": "Not found"}))

    def test_body_errors_have_no_parser_detail(self):
        status, data = self.server.json(
            "POST", "/api/connect", raw_body=b'{"a":"\xff"}', headers={"Content-Type": "application/json"}
        )
        self.assertEqual((status, data), (400, {"ok": False, "error": "Invalid JSON body"}))
        status, data = self.server.json(
            "POST", "/api/connect", raw_body=b"{", headers={"Content-Type": "application/json"}
        )
        self.assertEqual((status, data), (400, {"ok": False, "error": "Invalid JSON body"}))

    def test_negative_content_length_is_refused(self):
        status, data = self.server.json(
            "POST", "/api/disconnect", raw_body=b"{}",
            headers={"Content-Type": "application/json", "Content-Length": "-1"},
        )
        self.assertEqual(status, 400)


class TestBodyFieldTypes(SecurityTestCase):
    def _post(self, path, body):
        err = io.StringIO()
        with contextlib.redirect_stderr(err), \
                mock.patch.object(vpn_providers, "fetch_all_servers", return_value=([], {})):
            status, data = self.server.json("POST", path, body=body)
        self.assertNotIn("Traceback", err.getvalue())
        return status, data

    def test_wrong_types_are_400_not_500(self):
        cases = [
            ("/api/connect", {"index": [1]}, "index"),
            ("/api/connect", {"index": "abc"}, "index"),
            ("/api/connect", {"index": True}, "index"),
            ("/api/connect", {"index": 1.5}, "index"),
            ("/api/connect", {"index": -1}, "index"),
            ("/api/connect", {"provider": {"a": 1}, "async": True}, "provider"),
            ("/api/connect", {"country": ["US"]}, "country"),
            ("/api/connect", {"server_id": 5}, "server_id"),
            ("/api/connect", {"killswitch": "maybe"}, "killswitch"),
            ("/api/rotate", {"country": 5}, "country"),
            ("/api/probe", {"countries": "US"}, "countries"),
            ("/api/probe", {"countries": [{}]}, "countries"),
            ("/api/killswitch", {"enabled": [False]}, "enabled"),
            ("/api/devices", {"name": ["x"]}, "name"),
        ]
        for path, body, field in cases:
            with self.subTest(path=path, body=body):
                status, data = self._post(path, body)
                self.assertEqual(status, 400)
                self.assertFalse(data["ok"])
                self.assertIn(field, data["error"])

    def test_non_finite_numbers_are_400(self):
        for raw in (b'{"index": NaN}', b'{"index": Infinity}', b'{"index": 1e400}'):
            with self.subTest(raw=raw):
                err = io.StringIO()
                with contextlib.redirect_stderr(err):
                    status, data = self.server.json(
                        "POST", "/api/connect", raw_body=raw, headers={"Content-Type": "application/json"}
                    )
                self.assertEqual(status, 400)
                self.assertNotIn("Traceback", err.getvalue())

    def test_string_false_turns_the_kill_switch_off(self):
        # bool("false") is True: the old code armed the kill switch here.
        self.gw.set_killswitch(True)
        status, data = self._post("/api/killswitch", {"enabled": "false"})
        self.assertEqual(status, 200)
        self.assertFalse(data["killswitch"])
        status, data = self._post("/api/killswitch", {"enabled": 1})
        self.assertTrue(data["killswitch"])

    def test_connect_killswitch_string_is_read_by_meaning(self):
        seen = {}

        def fake_connect(**kwargs):
            seen.update(kwargs)
            return self.gw.status()

        with mock.patch.object(self.gw, "connect", side_effect=fake_connect):
            status, _data = self._post("/api/connect", {"country": "US", "killswitch": "false", "index": "2"})
        self.assertEqual(status, 200)
        self.assertIs(seen["killswitch"], False)
        self.assertEqual(seen["index"], 2)
        self.assertIsNone(seen["provider"])
        self.assertIsNone(seen["server_id"])

    def test_pwa_connect_body_still_works(self):
        # What app.js sends: provider "auto", server_id null, a boolean kill switch.
        seen = {}

        def fake_connect_async(**kwargs):
            seen.update(kwargs)
            return self.gw.status()

        with mock.patch.object(self.gw, "connect_async", side_effect=fake_connect_async):
            status, _data = self._post(
                "/api/connect",
                {"country": "DE", "provider": "auto", "server_id": None, "killswitch": True, "async": True},
            )
        self.assertEqual(status, 200)
        self.assertEqual(seen, {"country": "DE", "provider": "auto", "server_id": None,
                                "killswitch": True, "index": 0})

    def test_unknown_provider_is_400_and_keeps_the_tunnel(self):
        with mock.patch.object(linux_gateway.LinuxVpnGateway, "_stop_openvpn_process",
                               side_effect=AssertionError("tunnel stopped")):
            status, data = self._post("/api/connect", {"country": "US", "provider": "removed-provider"})
        self.assertEqual(status, 400)
        self.assertIn("Unknown VPN provider", data["error"])
        self.assertFalse(self.gw.status()["connecting"])

    def test_unknown_provider_in_a_listing_is_400(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            status, data = self.server.json("GET", "/api/countries?provider=%00")
        self.assertEqual(status, 400)
        self.assertIn("Unknown VPN provider", data["error"])
        self.assertEqual(err.getvalue(), "")

    def test_provider_fetch_failure_is_502_with_its_message(self):
        with mock.patch.object(self.gw, "list_countries",
                               side_effect=vpn_providers.VpnProviderError("RiseupVPN returned invalid eip-service.json")):
            status, data = self.server.json("GET", "/api/countries")
        self.assertEqual((status, data["error"]), (502, "RiseupVPN returned invalid eip-service.json"))

    def test_servers_limit_is_validated_and_bounded(self):
        status, data = self.server.json("GET", "/api/servers?limit=abc")
        self.assertEqual((status, data["error"]), (400, "limit must be an integer"))
        seen = {}

        def fake_list(**kwargs):
            seen.update(kwargs)
            return {"ok": True}

        with mock.patch.object(self.gw, "list_servers", side_effect=fake_list):
            self.server.json("GET", "/api/servers?limit=999999999999")
            self.assertEqual(seen["limit"], 200)
            self.server.json("GET", "/api/servers?limit=-4")
            self.assertEqual(seen["limit"], 1)


class TestTokenRotationMidSession(SecurityTestCase):
    def test_old_token_stops_working_at_once(self):
        from pathlib import Path

        self.server.srv.token_file = Path(self._tmp.name) / "web_token"
        status, data = self.server.json("POST", "/api/token/rotate", body={})
        self.assertEqual(status, 200)
        new = data["token"]
        self.assertNotEqual(new, TOKEN)
        status, _ = self.server.json("GET", "/api/status")  # old token
        self.assertEqual(status, 401)
        status, _ = self.server.json("GET", "/api/status", token=new)
        self.assertEqual(status, 200)
        self.assertEqual((Path(self._tmp.name) / "web_token").read_text().strip(), new)



from test_web_security import TestTunnelSplice as _SpliceBase, _recv_all  # noqa: E402


class TestPerClientCapEvictsIdleSplices(unittest.TestCase):
    """Every phone on the home Wi-Fi reaches cloudflared from one public IP, and
    a phone that slept on the LAN leaves dead splices behind. With the client's
    slots full, idle splices make room instead of the new flow getting a 503."""

    # Borrow the splice fixture without re-running its tests here.
    setUp = _SpliceBase.setUp
    _upgrade = _SpliceBase._upgrade

    def test_idle_splices_make_room(self):
        import time
        from us_proxy import web_app

        self.server.srv.ws_per_client = 2
        first = self._upgrade()
        self.addCleanup(first.close)
        self.assertTrue(self.up.accepted.wait(5))
        self.up.accepted.clear()
        second = self._upgrade()
        self.addCleanup(second.close)
        self.assertTrue(self.up.accepted.wait(5))
        time.sleep(0.3)
        self.up.accepted.clear()
        with mock.patch.object(web_app, "WS_EVICT_IDLE", 0.2):
            third = self._upgrade()
            self.addCleanup(third.close)
            self.assertTrue(self.up.accepted.wait(5), "the third splice was refused")
        # The longest-idle splice (the first) was closed to make room.
        self.assertTrue(_recv_all(first).startswith(b"HTTP/1.1 101"))
        self.assertEqual(self.server.srv.ws_clients(), {"127.0.0.1": 2})

    def test_busy_splices_still_get_503(self):
        self.server.srv.ws_per_client = 1
        first = self._upgrade()
        self.addCleanup(first.close)
        self.assertTrue(self.up.accepted.wait(5))
        second = self._upgrade()
        resp = _recv_all(second)
        second.close()
        self.assertIn(b" 503 ", resp.split(b"\r\n", 1)[0])
        self.assertEqual(self.server.srv.ws_clients(), {"127.0.0.1": 1})

    def test_concurrent_waiters_each_evict_their_own_splice(self):
        # A page load opens several flows at once through one full client
        # key: each must close its own idle splice, not all the same one.
        import threading
        import time

        srv = self.server.srv
        srv.ws_per_client = 4
        key = "203.0.113.7"

        class FakeUpstream:
            def __init__(self):
                self.shutdowns = 0

            def shutdown(self, _how):
                self.shutdowns += 1
                if self.shutdowns == 1:
                    # Its splice thread notices a moment later and gives the slot back.
                    threading.Timer(0.3, lambda: (srv.ws_untrack(self, sessions[self]),
                                                  srv.ws_client_release(key))).start()

        sessions = {}
        for _ in range(4):
            self.assertTrue(srv.ws_client_acquire(key))
            up = FakeUpstream()
            sessions[up] = srv.ws_track(up, key)
            sessions[up].last_io -= 120  # idle for two minutes
        start = threading.Barrier(3)
        results = []

        def acquire():
            start.wait()
            results.append(srv.ws_client_acquire_evicting(key))

        threads = [threading.Thread(target=acquire) for _ in range(3)]
        began = time.monotonic()
        for t in threads:
            t.start()
        for t in threads:
            t.join(10)
        took = time.monotonic() - began
        self.assertEqual(results, [True, True, True])
        self.assertEqual(sorted(up.shutdowns for up in sessions), [0, 1, 1, 1])
        self.assertLess(took, 1.5)  # nobody sat out WS_EVICT_WAIT
        self.assertEqual(srv.ws_clients(), {key: 4})


if __name__ == "__main__":
    unittest.main()
