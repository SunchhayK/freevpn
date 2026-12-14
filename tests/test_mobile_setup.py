"""Mobile setup: phone auto-connect, magic pairing, /api/phone/prepare, PWA shortcuts.

Gateway tests drive :class:`LinuxVpnGateway` with a fake command runner and a
mocked ``connect`` so nothing dials out. HTTP tests run a real web app on
127.0.0.1; CLI tests mock ``urllib.request.urlopen``.
"""

from __future__ import annotations

import json
import re
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from us_proxy import linux_gateway, web_app

from test_gateway_api_and_admin import TOKEN, AdminTestCase, GatewayApiTestCase
from test_gateway_devices import connect as connect_gateway
from test_gateway_devices import make_gateway

WEB_UI = Path(web_app.WEB_UI_DIR)
STATIC = WEB_UI / "static"


def _english_keys() -> set:
    src = (STATIC / "i18n.js").read_text(encoding="utf-8")
    en_block = src[src.index("en: {"): src.index("es: {")]
    return set(re.findall(r'^\s*"([\w.]+)":', en_block, re.M))


def _wait(thread, timeout: float = 5.0) -> None:
    if thread is not None:
        thread.join(timeout)


class PhoneArrivalTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.gw, self.runner = make_gateway(self._tmp.name, enable_phone_auto_connect=True)
        patcher = mock.patch.object(self.gw, "connect", return_value={"ok": True})
        self.connect = patcher.start()
        self.addCleanup(patcher.stop)

    def arrive(self) -> None:
        """A phone opens its first Quick Tunnel stream, then the test waits for the connect."""
        self.gw.record_tunnel_connect()
        _wait(self.gw._phone_ac_thread)
        _wait(self.gw._async_thread)

    def go_idle(self) -> None:
        """All streams closed and the tunnel quiet for longer than the activity window."""
        while self.gw._tunnel_active_conns:
            self.gw.record_tunnel_disconnect()
        self.gw._tunnel_last_activity = time.time() - linux_gateway.TUNNEL_ACTIVITY_WINDOW - 1
        # The mocked connect never finishes the "connecting" state a real one clears.
        self.gw._state["connecting"] = False


class TestPhoneAutoConnect(PhoneArrivalTestCase):
    def test_arrival_starts_vpn_in_last_country(self):
        self.gw._state["country"] = "JP"
        self.arrive()
        # Automated connects keep the kill switch closed while dialing.
        self.connect.assert_called_once_with(country="JP", provider=None, _automatic=True)
        self.assertIsNotNone(self.gw.status()["phone_auto_connected_at"])

    def test_only_the_first_stream_of_a_session_counts(self):
        self.arrive()
        for _ in range(5):
            self.gw.record_tunnel_connect()
            _wait(self.gw._phone_ac_thread)
        self.assertEqual(self.connect.call_count, 1)

    def test_phone_returning_after_idle_counts_again(self):
        self.arrive()
        self.go_idle()
        self.arrive()
        self.assertEqual(self.connect.call_count, 2)

    def test_no_auto_connect_when_running_or_busy(self):
        for flag in ("running", "connecting", "disconnecting"):
            with self.subTest(flag=flag):
                self.connect.reset_mock()
                self.gw._state[flag] = True
                try:
                    self.arrive()
                finally:
                    self.gw._state[flag] = False
                    self.go_idle()
                self.connect.assert_not_called()

    def test_no_auto_connect_when_openvpn_process_alive(self):
        with mock.patch.object(self.gw, "_is_openvpn_running", return_value=True):
            self.arrive()
        self.connect.assert_not_called()

    def test_recent_explicit_disconnect_cooldown(self):
        self.gw._last_user_disconnect_at = time.time() - 10
        self.gw._disconnect_with_phone = False
        self.arrive()
        self.connect.assert_not_called()

        self.go_idle()
        self.gw._last_user_disconnect_at = time.time() - linux_gateway.PHONE_AUTOCONNECT_COOLDOWN - 1
        self.arrive()
        self.connect.assert_called_once()

    def test_disconnect_while_phone_connected_holds_longer(self):
        self.gw._disconnect_with_phone = True
        self.gw._last_user_disconnect_at = time.time() - linux_gateway.PHONE_AUTOCONNECT_COOLDOWN - 5
        self.arrive()
        self.connect.assert_not_called()

        self.go_idle()
        self.gw._last_user_disconnect_at = time.time() - linux_gateway.PHONE_AUTOCONNECT_HOLD - 1
        self.arrive()
        self.connect.assert_called_once()

    def test_explicit_disconnect_records_phone_presence(self):
        self.gw.disconnect()
        self.assertAlmostEqual(self.gw._last_user_disconnect_at, time.time(), delta=5)
        self.assertFalse(self.gw._disconnect_with_phone)

        self.gw._tunnel_active_conns = 1
        self.gw.disconnect_async(delay=0)
        self.assertTrue(self.gw._disconnect_with_phone)
        time.sleep(0.2)

    def test_opt_out_setting(self):
        self.gw.update_schedule({"auto_connect_on_client": False})
        self.assertFalse(self.gw.status()["auto_connect_on_client"])
        self.arrive()
        self.connect.assert_not_called()

    def test_engine_off_by_default_with_fake_runner(self):
        gw, _runner = make_gateway(self._tmp.name)
        with mock.patch.object(gw, "connect") as fake_connect:
            gw.record_tunnel_connect()
            self.assertIsNone(gw._phone_ac_thread)
        fake_connect.assert_not_called()
        self.assertTrue(gw.status()["auto_connect_on_client"])

    def test_arrival_never_blocks_the_caller(self):
        slow = mock.Mock(side_effect=lambda **kw: time.sleep(0.5) or {"ok": True})
        with mock.patch.object(self.gw, "connect", slow):
            t0 = time.monotonic()
            self.gw.record_tunnel_connect()
            self.assertLess(time.monotonic() - t0, 0.25)
            _wait(self.gw._phone_ac_thread)
            _wait(self.gw._async_thread)
        slow.assert_called_once()

    def test_schedule_setting_validates_and_persists(self):
        self.assertTrue(self.gw.get_schedule()["auto_connect_on_client"])
        with self.assertRaises(ValueError):
            self.gw.update_schedule({"auto_connect_on_client": "maybe"})
        self.gw.update_schedule({"auto_connect_on_client": "off"})
        again, _ = make_gateway(self._tmp.name)
        self.assertFalse(again.get_schedule()["auto_connect_on_client"])


class TestPreparePhone(PhoneArrivalTestCase):
    def test_prepare_starts_vpn_when_idle(self):
        res = self.gw.prepare_phone("https://vpn.example.com", country="de")
        _wait(self.gw._async_thread)
        self.assertEqual(res["vpn"], "starting")
        self.assertTrue(res["vless_uri"].startswith("vless://"))
        self.assertIn("hiddify://import/https://vpn.example.com/api/tunnel/sub?key=", res["deep_links"]["hiddify"])
        self.assertIn("status", res)
        self.connect.assert_called_once_with(
            country="DE", provider=None, server_id=None, killswitch=None, index=0, _automatic=True
        )

    def test_prepare_skips_when_running_busy_or_off(self):
        self.gw._state["connecting"] = True
        self.assertEqual(self.gw.prepare_phone()["vpn"], "busy")
        self.gw._state["connecting"] = False
        self.assertEqual(self.gw.prepare_phone(connect=False)["vpn"], "skipped")
        self.gw.update_schedule({"auto_connect_on_client": False})
        self.assertEqual(self.gw.prepare_phone()["vpn"], "skipped")
        self.connect.assert_not_called()

    def test_prepare_reports_running(self):
        with tempfile.TemporaryDirectory() as tmp:
            gw, runner = make_gateway(tmp)
            gw.bootstrap()
            connect_gateway(gw)
            runner.tun_up = True
            with mock.patch.object(linux_gateway, "_pid_alive", return_value=True), \
                    mock.patch.object(gw, "connect") as fake_connect:
                self.assertEqual(gw.prepare_phone()["vpn"], "running")
            fake_connect.assert_not_called()


class TestPairingCodes(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.gw, _ = make_gateway(self._tmp.name)

    def test_single_use(self):
        minted = self.gw.create_pairing_code()
        self.assertEqual(minted["ttl"], linux_gateway.PAIR_TTL_DEFAULT)
        self.assertGreaterEqual(len(minted["code"]), 32)
        self.assertAlmostEqual(minted["expires_at"], time.time() + 300, delta=5)
        self.assertTrue(self.gw.claim_pairing_code(minted["code"]))
        self.assertFalse(self.gw.claim_pairing_code(minted["code"]))

    def test_codes_are_unique_and_random(self):
        codes = {self.gw.create_pairing_code()["code"] for _ in range(20)}
        self.assertEqual(len(codes), 20)

    def test_invalid_and_expired(self):
        for bad in (None, "", "   ", "nope", "x" * 500, 12345):
            self.assertFalse(self.gw.claim_pairing_code(bad), bad)
        minted = self.gw.create_pairing_code()
        self.gw._pair_codes[minted["code"]] = time.time() - 1
        self.assertFalse(self.gw.claim_pairing_code(minted["code"]))
        self.assertNotIn(minted["code"], self.gw._pair_codes)

    def test_ttl_clamped_and_validated(self):
        self.assertEqual(self.gw.create_pairing_code(5)["ttl"], linux_gateway.PAIR_TTL_MIN)
        self.assertEqual(self.gw.create_pairing_code("99999")["ttl"], linux_gateway.PAIR_TTL_MAX)
        self.assertEqual(self.gw.create_pairing_code(600)["ttl"], 600)
        for bad in ("soon", True, [1]):
            with self.assertRaises(ValueError):
                self.gw.create_pairing_code(bad)

    def test_bounded_active_codes(self):
        first = self.gw.create_pairing_code()["code"]
        for _ in range(linux_gateway.PAIR_MAX_ACTIVE):
            self.gw.create_pairing_code()
        self.assertEqual(len(self.gw._pair_codes), linux_gateway.PAIR_MAX_ACTIVE)
        self.assertFalse(self.gw.claim_pairing_code(first))


class TestPairingHttp(GatewayApiTestCase):
    def test_pair_requires_token(self):
        for token in (None, "wrong"):
            status, data = self.server.json("/api/pair", body={}, token=token)
            self.assertEqual((status, data), (401, {"ok": False, "error": "Unauthorized"}))
        self.assertEqual(self.gw._pair_codes, {})

    def test_pair_and_claim_once(self):
        status, data = self.server.json("/api/pair", body={"origin": "https://vpn.example.com/", "ttl": 120})
        self.assertEqual(status, 200)
        self.assertTrue(data["ok"])
        self.assertEqual(data["ttl"], 120)
        self.assertEqual(data["pair_url"], f"https://vpn.example.com/setup?pair={data['code']}")
        self.assertTrue(data["qr_svg"].startswith("<svg "))

        status, claimed = self.server.json("/api/pair/claim", body={"code": data["code"]}, token=None)
        self.assertEqual((status, claimed), (200, {"ok": True, "token": TOKEN}))
        status, again = self.server.json("/api/pair/claim", body={"code": data["code"]}, token=None)
        self.assertEqual(status, 401)
        self.assertFalse(again["ok"])

    def test_pair_url_uses_public_url_or_request_host(self):
        _, data = self.server.json("/api/pair", body={})
        self.assertTrue(data["pair_url"].startswith(self.server.base + "/setup?pair="), data["pair_url"])
        self.gw.public_url = "https://gw.example.net"
        _, data = self.server.json("/api/pair", body={})
        self.assertTrue(data["pair_url"].startswith("https://gw.example.net/setup?pair="))

    def test_claim_rejects_bad_input(self):
        for body in ({}, {"code": ""}, {"code": 42}):
            status, data = self.server.json("/api/pair/claim", body=body, token=None)
            self.assertEqual(status, 400, body)
            self.assertFalse(data["ok"])
        status, data = self.server.json("/api/pair/claim", body={"code": "forged-code"}, token=None)
        self.assertEqual(status, 401)
        status, _hdrs, raw = self.server.request("/api/pair", body=None, token=None)
        self.assertEqual(status, 401)  # GET is not a pairing route either

    def test_bad_ttl_is_400(self):
        status, data = self.server.json("/api/pair", body={"ttl": "soon"})
        self.assertEqual((status, data["ok"]), (400, False))

    def test_setup_route_serves_app_shell(self):
        index = (WEB_UI / "index.html").read_bytes()
        for path in ("/setup", "/setup/", "/setup?pair=abc"):
            status, headers, body = self.server.request(path, token=None)
            self.assertEqual(status, 200, path)
            self.assertTrue(headers["Content-Type"].startswith("text/html"))
            self.assertEqual(body, index)

    def test_phone_prepare(self):
        status, data = self.server.json("/api/phone/prepare", body={}, token=None)
        self.assertEqual(status, 401)
        with mock.patch.object(self.gw, "connect", return_value={"ok": True}) as fake_connect:
            status, data = self.server.json("/api/phone/prepare", body={"origin": "https://vpn.example.com"})
            self.gw._async_thread.join(5)
        self.assertEqual(status, 200)
        self.assertEqual(data["vpn"], "starting")
        self.assertEqual(data["origin"], "https://vpn.example.com")
        self.assertIn("hiddify", data["deep_links"])
        self.assertIn("phone_tunnel_active", data["status"])
        fake_connect.assert_called_once()

        status, data = self.server.json("/api/phone/prepare", body={"connect": False})
        self.assertEqual((status, data["vpn"]), (200, "skipped"))

    def test_schedule_and_status_expose_setting(self):
        status, data = self.server.json("/api/schedule", body={"auto_connect_on_client": False})
        self.assertEqual(status, 200)
        self.assertFalse(data["auto_connect_on_client"])
        _, st = self.server.json("/api/status")
        self.assertFalse(st["auto_connect_on_client"])
        status, err = self.server.json("/api/schedule", body={"auto_connect_on_client": "maybe"})
        self.assertEqual(status, 400)


PAIRED = {
    "ok": True,
    "code": "abcDEF123",
    "ttl": 300,
    "expires_at": 1_900_000_000,
    "pair_url": "https://vpn.example.com/setup?pair=abcDEF123",
    "qr_svg": "<svg/>",
}


class TestAdminPair(AdminTestCase):
    def test_pair_prints_link_and_qr(self):
        code, out, err, fake = self.run_cli(
            ["pair", "--origin", "https://vpn.example.com/", "--ttl", "120"], {("POST", "/api/pair"): PAIRED}
        )
        self.assertEqual(code, 0)
        self.assertEqual(fake.requests[0]["body"], {"ttl": 120, "origin": "https://vpn.example.com"})
        self.assertEqual(fake.requests[0]["auth"], "Bearer tok")
        self.assertIn(PAIRED["pair_url"], out)
        self.assertIn("expires in 5 min", out)
        self.assertIn("\x1b[40m", out)  # terminal QR modules
        self.assertEqual(err, "")

    def test_pair_no_qr_and_json(self):
        code, out, _err, fake = self.run_cli(["pair", "--no-qr"], {("POST", "/api/pair"): PAIRED})
        self.assertEqual(code, 0)
        self.assertNotIn("\x1b[40m", out)
        self.assertEqual(fake.requests[0]["body"], {"ttl": 300})
        for argv in (["pair", "--json"], ["--json", "pair"]):
            code, out, _err, _ = self.run_cli(argv, {("POST", "/api/pair"): PAIRED})
            self.assertEqual(json.loads(out), PAIRED)

    def test_pair_warns_about_loopback_links(self):
        local = {**PAIRED, "pair_url": "http://127.0.0.1:8787/setup?pair=abc"}
        code, _out, err, _ = self.run_cli(["pair", "--no-qr"], {("POST", "/api/pair"): local})
        self.assertEqual(code, 0)
        self.assertIn("--origin", err)

    def test_schedule_phone_auto_connect(self):
        sched = {
            "ok": True,
            "auto_rotate_minutes": 0,
            "auto_connect": {"enabled": False, "country": "US", "provider": None},
            "quiet_hours": {"enabled": False, "start": "23:00", "end": "07:00"},
            "auto_connect_on_client": True,
        }
        code, out, _err, _ = self.run_cli(["schedule"], {("GET", "/api/schedule"): sched})
        self.assertEqual(out.splitlines()[-1], "Phone auto-connect: on")
        code, _out, _err, fake = self.run_cli(
            ["schedule", "set", "--phone-auto-connect", "off"], {("POST", "/api/schedule"): sched}
        )
        self.assertEqual(code, 0)
        self.assertEqual(fake.requests[0]["body"], {"auto_connect_on_client": False})


class TestMobileWebUi(unittest.TestCase):
    def setUp(self) -> None:
        self.index = (WEB_UI / "index.html").read_text(encoding="utf-8")
        self.app = (WEB_UI / "app.js").read_text(encoding="utf-8")
        self.sheets = (STATIC / "sheets.js").read_text(encoding="utf-8")

    def test_manifest_shortcuts(self):
        manifest = json.loads((WEB_UI / "manifest.json").read_text(encoding="utf-8"))
        urls = {s["name"]: s["url"] for s in manifest["shortcuts"]}
        self.assertEqual(
            urls,
            {
                "Toggle VPN": "/?action=toggle",
                "Connect US": "/?action=connect&country=US",
                "Rotate Server": "/?action=rotate",
                "Phone Setup": "/setup",
            },
        )
        for shortcut in manifest["shortcuts"]:
            self.assertTrue(shortcut["short_name"])

    def test_service_worker_treats_setup_as_shell(self):
        src = (STATIC / "sw.js").read_text(encoding="utf-8")
        body = src[src.index("function isShellRequest"): src.index('self.addEventListener("fetch"')]
        self.assertIn('path === "/setup"', body)
        for never in ('"/api/"', '"/ws"', '"/healthz"', '"/sw.js"'):
            self.assertIn(never, body)
        self.assertLess(body.index('"/api/"'), body.index('path === "/setup"'))

    def test_one_setup_affordance_on_home(self):
        for gone in ('id="footerSetupBtn"', 'id="quickStartBtn"', 'id="quickStart"', 'id="favStrip"'):
            self.assertNotIn(gone, self.index)
        home = self.index[: self.index.index('id="setupModal"')]
        self.assertEqual(home.count('id="setupBtn"'), 1)
        self.assertNotIn('<button class="pill pill-btn" id="wgPill"', home)

    def test_home_layout_order(self):
        order = ["powerBtn", "powerLabel", "quickPills", "phoneCallout", "detailsTools", "toolsCard", "countryPicker"]
        positions = [self.index.index(f'id="{i}"') for i in order]
        self.assertEqual(positions, sorted(positions))
        details = self.index[self.index.index('id="detailsTools"'): self.index.index('id="countryPicker"')]
        for inside in ('id="sparkline"', 'id="toolsCard"', 'id="speedTestBtn"'):
            self.assertIn(inside, details)
        self.assertIn('id="providerFilter"', self.index)

    def test_setup_sheet_keeps_other_methods_inside_details(self):
        sheet = self.index[self.index.index('id="setupModal"'): self.index.index("<!-- Devices -->")]
        other = sheet[sheet.index('id="otherMethods"'):]
        for panel in ("panelTunnel", "panelOvpn", "panelWireguard", "legacyTailscale"):
            self.assertIn(f'id="{panel}"', other)
        before = sheet[: sheet.index('id="otherMethods"')]
        for guide in ("phoneProgress", "phoneDone", "guideDesktop", "guideMobile", "openHiddifyBtn",
                      "storeLink", "pairQrBox", "copyVlessBtn"):
            self.assertIn(f'id="{guide}"', before)
        self.assertEqual(sheet.count("<details"), sheet.count("</details>"))

    def test_app_handles_launch_urls(self):
        for needle in ('"toggle"', '"connect"', '"disconnect"', '"rotate"', '"setup"', '"/setup"',
                       '"/api/pair/claim"', '"/api/pair"', '"/api/phone/prepare"', "history.replaceState",
                       "keepalive: true", "maxTouchPoints"):
            self.assertIn(needle, self.app, needle)
        self.assertIn('"/api/schedule"', self.sheets)
        self.assertIn("auto_connect_on_client", self.sheets)
        self.assertIn("/?action=toggle", self.sheets)
        # Settings signs the action URLs with the per-install nonce app.js checks.
        self.assertIn('"freevpn_shortcut_nonce"', self.app)
        self.assertIn("A.shortcutNonce()", self.sheets)

    def test_app_js_t_keys_defined(self):
        keys = _english_keys()
        used = set(re.findall(r'\bt\("([\w.]*\w)"\s*[,)]', self.app))
        self.assertIn("setup.protected", used)
        self.assertEqual(sorted(used - keys), [], "app.js t() keys missing from i18n.js (en)")

    def test_css_covers_new_components(self):
        css = (WEB_UI / "style.css").read_text(encoding="utf-8")
        for cls in (".quick-pill", ".power-label", ".phone-callout", ".details-card", ".phone-progress",
                    ".phone-done", ".import-btn", ".alt-chips", ".pair-qr", ".shortcut-url", ".setup-pill.linked"):
            self.assertIn(cls, css, cls)
        self.assertIn(":root[data-theme=\"light\"] .details-card", css)
        self.assertEqual(css.count("{"), css.count("}"))
        quick = css[css.index(".quick-pill {"):]
        self.assertIn("min-height: 44px", quick[: quick.index("}")])
        power = css[css.index(".power-btn {\n  width: 72px"):]
        self.assertIn("height: 72px", power[: power.index("}")])


if __name__ == "__main__":
    unittest.main()
