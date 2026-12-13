"""This device's egress check: the PWA only turns green on proof.

The pure state machine lives in web_ui/static/verify.js. When Node is
available the scenarios run against that file directly; the static checks
(DOM ids, i18n keys, CSS classes, script order) always run.
"""

from __future__ import annotations

import glob
import json
import os
import re
import shutil
import subprocess
import unittest
from pathlib import Path

from us_proxy import web_app

WEB_UI = Path(web_app.WEB_UI_DIR)
STATIC = WEB_UI / "static"
VERIFY_JS = STATIC / "verify.js"


def _find_node() -> str:
    found = shutil.which("node")
    if found:
        return found
    candidates = sorted(glob.glob(os.path.expanduser("~/.nvm/versions/node/*/bin/node")))
    return candidates[-1] if candidates else ""


NODE = _find_node()


def _english_keys() -> set:
    src = (STATIC / "i18n.js").read_text(encoding="utf-8")
    en_block = src[src.index("en: {"): src.index("es: {")]
    return set(re.findall(r'"([\w.]+)":', en_block))


def _run_node(script: str) -> object:
    proc = subprocess.run(
        [NODE, "-e", script, str(VERIFY_JS)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode != 0:
        raise AssertionError(proc.stderr or proc.stdout)
    return json.loads(proc.stdout)


GW = "203.0.113.45"
PHONE = "198.51.100.7"

# name -> (classify input, expected kind, expected visual)
SCENARIOS = {
    "disconnected": ({"running": False, "busy": False, "gatewayIp": "", "clientProtected": None,
                      "verify": {"status": "idle"}}, "off", ""),
    "disconnected_ignores_stale_ok": ({"running": False, "busy": False, "gatewayIp": GW, "clientProtected": None,
                                       "verify": {"status": "ok", "ip": GW, "gatewayIp": GW}}, "off", ""),
    "connecting": ({"running": False, "busy": True, "gatewayIp": "", "clientProtected": None,
                    "verify": {"status": "idle"}}, "busy", "busy"),
    "rotating_while_verified": ({"running": True, "busy": True, "gatewayIp": GW, "clientProtected": None,
                                 "verify": {"status": "ok", "ip": GW, "gatewayIp": GW}}, "busy", "busy"),
    "gateway_on_idle": ({"running": True, "busy": False, "gatewayIp": GW, "clientProtected": None,
                         "verify": {"status": "idle"}}, "verifying", "busy"),
    "gateway_on_checking": ({"running": True, "busy": False, "gatewayIp": GW, "clientProtected": None,
                             "verify": {"status": "checking"}}, "verifying", "busy"),
    # LAN Wi-Fi: client_protected is null and the gateway reports a tunnel
    # that may belong to another device. Still not green until checked.
    "lan_stale_tunnel_flag_checking": ({"running": True, "busy": False, "gatewayIp": GW, "clientProtected": None,
                                        "phoneTunnelActive": True, "verify": {"status": "checking"}},
                                       "verifying", "busy"),
    "verified_match": ({"running": True, "busy": False, "gatewayIp": GW, "clientProtected": None,
                        "verify": {"status": "ok", "ip": GW, "gatewayIp": GW}}, "verified", "connected"),
    "verified_match_case_and_space": ({"running": True, "busy": False, "gatewayIp": " 2001:DB8::1 ",
                                       "clientProtected": False,
                                       "verify": {"status": "ok", "ip": "2001:db8::1", "gatewayIp": ""}},
                                      "verified", "connected"),
    "mismatch_lan_bypassed": ({"running": True, "busy": False, "gatewayIp": GW, "clientProtected": None,
                               "phoneTunnelActive": True,
                               "verify": {"status": "ok", "ip": PHONE, "gatewayIp": GW}}, "bypassed", "warn"),
    "mismatch_quick_tunnel_bypassed": ({"running": True, "busy": False, "gatewayIp": GW, "clientProtected": False,
                                        "verify": {"status": "ok", "ip": PHONE, "gatewayIp": GW}},
                                       "bypassed", "warn"),
    "mismatch_against_old_gateway_ip_is_stale": ({"running": True, "busy": False, "gatewayIp": GW,
                                                  "clientProtected": None,
                                                  "verify": {"status": "ok", "ip": PHONE,
                                                             "gatewayIp": "192.0.2.9"}},
                                                 "verifying", "busy"),
    "ok_but_gateway_ip_unknown": ({"running": True, "busy": False, "gatewayIp": "", "clientProtected": None,
                                   "verify": {"status": "ok", "ip": PHONE, "gatewayIp": ""}},
                                  "verifying", "busy"),
    "check_failed": ({"running": True, "busy": False, "gatewayIp": GW, "clientProtected": None,
                      "verify": {"status": "error", "ip": "", "gatewayIp": GW}}, "failed", "error"),
    "client_protected_true": ({"running": True, "busy": False, "gatewayIp": GW, "clientProtected": True,
                               "verify": {"status": "idle"}}, "verified", "connected"),
    "client_protected_true_wins_over_failed_check": ({"running": True, "busy": False, "gatewayIp": GW,
                                                      "clientProtected": True,
                                                      "verify": {"status": "error"}}, "verified", "connected"),
}


@unittest.skipUnless(NODE, "node not installed")
class TestVerifyStateMachine(unittest.TestCase):
    def test_node_check_all_ui_scripts(self):
        for js in (WEB_UI / "app.js", VERIFY_JS, STATIC / "sheets.js", STATIC / "i18n.js",
                   STATIC / "theme.js", STATIC / "sw.js"):
            proc = subprocess.run([NODE, "--check", str(js)], capture_output=True, text=True, timeout=30)
            self.assertEqual(proc.returncode, 0, f"{js.name}: {proc.stderr}")

    def test_classify_scenarios(self):
        inputs = {name: case[0] for name, case in SCENARIOS.items()}
        script = (
            "const V = require(process.argv[1]);"
            f"const cases = {json.dumps(inputs)};"
            "const out = {};"
            "for (const [k, v] of Object.entries(cases)) out[k] = V.classify(v);"
            "process.stdout.write(JSON.stringify(out));"
        )
        results = _run_node(script)
        for name, (_inp, kind, visual) in SCENARIOS.items():
            with self.subTest(name):
                got = results[name]
                self.assertEqual(got["kind"], kind)
                self.assertEqual(got["visual"], visual)
                self.assertEqual(got["verified"], kind == "verified")
                self.assertEqual(got["bypassed"], kind == "bypassed")
        # Zero false greens: "connected" only ever comes with verified.
        for name, got in results.items():
            if got["visual"] == "connected":
                self.assertTrue(got["verified"], name)
        self.assertEqual(results["client_protected_true"]["source"], "server")
        self.assertEqual(results["verified_match"]["source"], "browser")

    def test_parse_echo_bodies(self):
        script = (
            "const V = require(process.argv[1]);"
            "const out = {"
            " text: V.parseEchoBody('text', '203.0.113.45\\n'),"
            " json: V.parseEchoBody('json', '{\"ip\": \"203.0.113.45\"}'),"
            " jsonObj: V.parseEchoBody('json', {ip: '2001:DB8::1'}),"
            " html: V.parseEchoBody('text', '<html>Login to Wi-Fi</html>'),"
            " badJson: V.parseEchoBody('json', 'not json'),"
            " noIp: V.parseEchoBody('json', '{\"origin\": \"1.2.3.4\"}'),"
            " octet: V.parseEchoBody('text', '256.1.1.1'),"
            " empty: V.parseEchoBody('text', ''),"
            " v6full: V.isIpLiteral('2001:0db8:0000:0000:0000:ff00:0042:8329'),"
            " v6mapped: V.isIpLiteral('::ffff:192.0.2.1'),"
            " v6double: V.isIpLiteral('1::2::3'),"
            " v6short: V.isIpLiteral('1:2:3'),"
            " endpoints: V.ENDPOINTS.map((e) => e.url),"
            "};"
            "process.stdout.write(JSON.stringify(out));"
        )
        out = _run_node(script)
        self.assertEqual(out["text"], "203.0.113.45")
        self.assertEqual(out["json"], "203.0.113.45")
        self.assertEqual(out["jsonObj"], "2001:db8::1")
        for bad in ("html", "badJson", "noIp", "octet", "empty"):
            self.assertEqual(out[bad], "", bad)
        self.assertTrue(out["v6full"])
        self.assertTrue(out["v6mapped"])
        self.assertFalse(out["v6double"])
        self.assertFalse(out["v6short"])
        self.assertEqual(out["endpoints"], [
            "https://ipv4.icanhazip.com/",
            "https://api4.ipify.org?format=json",
            "https://ifconfig.me/ip",
        ])

    def test_ago_parts(self):
        script = (
            "const V = require(process.argv[1]);"
            "const now = 1000000;"
            "process.stdout.write(JSON.stringify(["
            " V.agoParts(now - 2000, now), V.agoParts(now - 12000, now),"
            " V.agoParts(now - 300000, now), V.agoParts(0, now)]));"
        )
        out = _run_node(script)
        self.assertEqual([o["key"] for o in out],
                         ["verify.justNow", "verify.secondsAgo", "verify.minutesAgo", "verify.justNow"])
        self.assertEqual(out[1]["vars"], {"n": 12})
        self.assertEqual(out[2]["vars"], {"n": 5})


class TestVerifyWiring(unittest.TestCase):
    def setUp(self) -> None:
        self.index = (WEB_UI / "index.html").read_text(encoding="utf-8")
        self.app = (WEB_UI / "app.js").read_text(encoding="utf-8")
        self.css = (WEB_UI / "style.css").read_text(encoding="utf-8")
        self.verify = VERIFY_JS.read_text(encoding="utf-8")

    def test_script_loads_before_app_and_is_cached(self):
        refs = re.findall(r'<script src="([^"?]+)', self.index)
        self.assertIn("/static/verify.js", refs)
        self.assertLess(refs.index("/static/i18n.js"), refs.index("/static/verify.js"))
        self.assertLess(refs.index("/static/verify.js"), refs.index("/app.js"))
        self.assertIn('"/static/verify.js"', (STATIC / "sw.js").read_text(encoding="utf-8"))

    def test_dom_ids(self):
        for el in ("verifyRow", "verifyBadge", "verifyText", "verifyBtn", "deviceNotice",
                   "deviceNoticeText", "noticeRecheckBtn", "noticeSetupBtn", "noticeRotateBtn"):
            self.assertIn(f'id="{el}"', self.index, el)
        # The notice holds buttons, so it must not itself be a <button>.
        self.assertNotIn('<button class="device-notice" id="deviceNotice"', self.index)

    def test_i18n_keys_for_new_states(self):
        keys = _english_keys()
        dynamic = set(re.findall(r'"(verify\.\w+)"', self.verify))
        self.assertTrue(dynamic)
        for key in sorted(dynamic | {
            "status.verifying", "status.checkFailed", "status.notOnVpn", "status.protected",
            "power.verifying", "power.notVerified", "hero.verifiedIp", "hero.thisPhone", "hero.thisDevice",
            "hero.recheck", "hero.checking", "verify.checking", "verify.ok", "verify.server", "verify.mismatch",
            "verify.failed", "verify.checkedAt", "notice.bypassedPhone", "notice.bypassedDevice",
            "notice.failed", "setup.checking", "setup.notRouted", "setup.checkFailed", "tunnel.checking",
            "tunnel.notRouted", "tunnel.linked", "tunnel.ready", "tunnel.engineDown",
        }):
            self.assertIn(key, keys, key)
        src = (STATIC / "i18n.js").read_text(encoding="utf-8")
        en = src[src.index("en: {"): src.index("es: {")]
        notice = re.search(r'"notice\.bypassedPhone": "([^"]*)"', en).group(1)
        for var in ("{device}", "{country}", "{vpn}"):
            self.assertIn(var, notice)
        # The setup sheet no longer claims "connected" before the check passes.
        starting = re.search(r'"setup\.starting": "([^"]*)"', en).group(1)
        self.assertNotIn("connected", starting.lower())

    def test_css_state_classes_dark_and_light(self):
        for cls in (".verify-row", ".verify-row.verified", ".verify-row.bypassed", ".verify-row.failed",
                    ".verify-row.verifying", ".verify-badge", ".status-pill.error", ".power-btn.error",
                    ".power-label.error", ".brand-icon.error", ".device-notice.error", ".device-notice-actions",
                    ".ip-value.verified", ".ip-value.warn", ".setup-pill.attention",
                    ':root[data-theme="light"] .device-notice', ':root[data-theme="light"] .device-notice.error'):
            self.assertIn(cls, self.css, cls)
        self.assertEqual(self.css.count("{"), self.css.count("}"))

    def test_green_comes_only_from_the_state_machine(self):
        self.assertIn("V.classify(", self.app)
        self.assertIn("const visualState = protection.visual;", self.app)
        # The old LAN false-green rule must be gone.
        self.assertNotIn("!st.phone_tunnel_active && st.client_protected === false", self.app)
        self.assertNotIn('running ? "connected"', self.app)

    def test_verification_triggers(self):
        for needle in ("verifySeq", "AbortController", 'cache: "no-store"', "VERIFY_TIMEOUT_MS = 4000",
                       '"visibilitychange"', 'addEventListener("focus"', 'addEventListener("online"',
                       "settle", "clearVerify()", 'verifyDeviceIp({ force: true })', "VERIFY_SETUP_MS"):
            self.assertIn(needle, self.app, needle)


if __name__ == "__main__":
    unittest.main()
